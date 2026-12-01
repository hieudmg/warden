package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	charmssh "github.com/charmbracelet/ssh"
	wishserver "github.com/charmbracelet/wish"
	"golang.org/x/crypto/ssh"

	"warden/internal/store"
	"warden/internal/wishwire"
)

const wishAuthTimeout = 15 * time.Second

type connContextKey struct{}

type callerSessionUse uint8

const (
	callerNoSession callerSessionUse = iota
	callerOneSession
	callerSharedSessions
	callerDedicatedRelay
)

type callerConn struct {
	net.Conn
	owner        *listener
	ctx          context.Context
	cancel       context.CancelFunc
	authDeadline time.Time
	fingerprint  string           // Written only after proof of key ownership; guarded by owner.mu.
	sessionUse   callerSessionUse // Guarded by owner.mu; never reset on channel close.
}

// Charm's SSH server resets deadlines before each read and write. Keep the
// absolute accept-time limit until a signed key attempt has been verified.
func (c *callerConn) SetDeadline(deadline time.Time) error {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if c.fingerprint == "" && (deadline.IsZero() || deadline.After(c.authDeadline)) {
		deadline = c.authDeadline
	}
	return c.Conn.SetDeadline(deadline)
}

func (c *callerConn) Close() error {
	c.cancel()
	c.owner.mu.Lock()
	delete(c.owner.conns, c)
	c.owner.mu.Unlock()
	return c.Conn.Close()
}

type listener struct {
	net.Listener
	server      *charmssh.Server
	authTimeout time.Duration

	mu          sync.Mutex // Shared by accept, verified authentication and policy changes.
	stopped     bool
	keys        map[string]bool
	conns       map[*callerConn]struct{}
	portWatches map[wishwire.PortWatchID]*wishPortWatch
}

type executeFunc func(context.Context, string, string, io.Writer, io.Writer) int

func newListener(addr string, cfg store.WishSettings, execute executeFunc, shell shellFunc, data dataFunc) (*listener, error) {
	l := &listener{authTimeout: wishAuthTimeout, keys: make(map[string]bool), conns: make(map[*callerConn]struct{})}
	for _, key := range cfg.Keys {
		l.keys[key.Fingerprint] = true
	}
	srv, err := wishserver.NewServer(
		wishserver.WithVersion("Warden-Wish"),
		wishserver.WithHostKeyPEM(cfg.HostKey),
		wishserver.WithPublicKeyAuth(func(_ charmssh.Context, key charmssh.PublicKey) bool {
			l.mu.Lock()
			defer l.mu.Unlock()
			return !l.stopped && l.keys[ssh.FingerprintSHA256(key)]
		}),
		charmssh.WrapConn(func(ctx charmssh.Context, conn net.Conn) net.Conn {
			ctx.SetValue(connContextKey{}, conn.(*callerConn))
			return conn
		}),
	)
	if err != nil {
		return nil, err
	}
	srv.ServerConfigCallback = func(ctx charmssh.Context) *ssh.ServerConfig {
		return &ssh.ServerConfig{
			// PublicKeyHandler may be called for a speculative probe.
			// Recheck here before x/crypto/ssh accepts a signed attempt.
			VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, perms *ssh.Permissions, _ string) (*ssh.Permissions, error) {
				c := ctx.Value(connContextKey{}).(*callerConn)
				fp := ssh.FingerprintSHA256(key)
				l.mu.Lock()
				defer l.mu.Unlock()
				if l.stopped || !l.keys[fp] {
					return nil, errors.New("Wish key is not enrolled")
				}
				if _, ok := l.conns[c]; !ok {
					return nil, errors.New("Wish connection is closed")
				}
				if !time.Now().Before(c.authDeadline) {
					return nil, errors.New("Wish authentication deadline exceeded")
				}
				if err := c.Conn.SetDeadline(time.Time{}); err != nil {
					return nil, err
				}
				c.fingerprint = fp
				return perms, nil
			},
		}
	}
	// The stock session handler accepts requests for env and agent forwarding.
	// Only our encoded exec requests can start work; no forwarding handlers.
	srv.ChannelHandlers = map[string]charmssh.ChannelHandler{
		"session": func(_ *charmssh.Server, _ *ssh.ServerConn, ch ssh.NewChannel, ctx charmssh.Context) {
			serveSession(ctx.Value(connContextKey{}).(*callerConn), ch, execute, shell, data)
		},
	}
	srv.RequestHandlers = map[string]charmssh.RequestHandler{}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot bind Wish to %s: %v", errConflict, addr, err)
	}
	l.Listener, l.server = ln, srv
	return l, nil
}

func (l *listener) start() {
	go func() {
		if err := l.server.Serve(l); !errors.Is(err, net.ErrClosed) && !errors.Is(err, charmssh.ErrServerClosed) {
			slog.Error("Wish listener stopped", "error", err)
		}
		l.stop()
	}()
}

func (l *listener) running() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.stopped
}

func (l *listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	authDeadline := time.Now().Add(l.authTimeout)
	_ = raw.SetDeadline(authDeadline)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		raw.Close()
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(context.Background())
	conn := &callerConn{Conn: raw, owner: l, ctx: ctx, cancel: cancel, authDeadline: authDeadline}
	l.conns[conn] = struct{}{}
	return conn, nil
}

func (l *listener) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return
	}
	l.stopped = true
	_ = l.Listener.Close()
	for c := range l.conns {
		c.cancel()
		_ = c.Conn.Close()
		delete(l.conns, c)
	}
}

func (l *listener) enroll(fp string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys[fp] = true
}

func (l *listener) revoke(fp string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.keys, fp)
	for c := range l.conns {
		if c.fingerprint == fp {
			c.cancel()
			_ = c.Conn.Close()
			delete(l.conns, c)
		}
	}
}

func (c *callerConn) admitSession() bool {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	switch c.sessionUse {
	case callerDedicatedRelay:
		return false
	case callerNoSession:
		c.sessionUse = callerOneSession
	default:
		c.sessionUse = callerSharedSessions
	}
	return true
}

// SSH channel close can't interrupt every blocked channel I/O operation.
// Reserve a fresh transport permanently before any relay can close it.
func (c *callerConn) dedicateToPortWatchRelay() bool {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if c.sessionUse != callerOneSession {
		return false
	}
	c.sessionUse = callerDedicatedRelay
	return true
}

func sendWishExitStatus(ch ssh.Channel, status int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
}

func serveSession(conn *callerConn, request ssh.NewChannel, execute executeFunc, shell shellFunc, data dataFunc) {
	connCtx := conn.ctx
	if connCtx.Err() != nil || len(request.ExtraData()) != 0 || !conn.admitSession() {
		_ = request.Reject(ssh.Prohibited, "invalid Wish session")
		return
	}
	ch, reqs, err := request.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	var pty *terminalPTY
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			// OpenSSH negotiates dimensions before it sends the exec.
			// Retain metadata only; this never allocates a PTY on the Hub.
			ok := false
			if pty == nil && shell != nil {
				pty, ok = parseTerminalPTY(req.Payload)
			}
			_ = req.Reply(ok, nil)
		case "exec":
			var payload struct{ Command string }
			if connCtx.Err() != nil || ssh.Unmarshal(req.Payload, &payload) != nil {
				_ = req.Reply(false, nil)
				return
			}
			profile, command, err := wishwire.Decode(payload.Command)
			shellProfile, shellErr := wishwire.DecodeXSSH(payload.Command)
			interactive := pty != nil && shellErr == nil
			framed := pty == nil && data != nil && isDataCommand(payload.Command)
			if !(interactive || framed || pty == nil && err == nil && execute != nil) {
				_ = req.Reply(false, nil)
				return
			}
			if framed && wishwire.IsPortWatchRelay(payload.Command) && !conn.dedicateToPortWatchRelay() {
				_ = req.Reply(false, nil)
				return
			}
			if req.Reply(true, nil) != nil {
				return
			}
			ctx, cancel := context.WithCancel(connCtx)
			defer cancel()
			var terminal *shellTerminal
			if interactive {
				terminal = newShellTerminal(ctx, ch, *pty, func() { _ = conn.Close() })
			}
			go func() {
				defer cancel()
				for req := range reqs {
					ok := terminal != nil && req.Type == "window-change" && terminal.resize(req.Payload)
					_ = req.Reply(ok, nil)
				}
			}()
			var status int
			if interactive {
				status = shell(ctx, shellProfile, terminal)
			} else if framed {
				data(ctx, conn, payload.Command, ch, func(status int) {
					stop := time.AfterFunc(wishDataIOTimeout, func() { _ = conn.Close() })
					defer stop.Stop()
					sendWishExitStatus(ch, status)
					_ = ch.Close()
				})
				return
			} else {
				status = execute(ctx, profile, command, ch, ch.Stderr())
			}
			sendWishExitStatus(ch, status)
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}
