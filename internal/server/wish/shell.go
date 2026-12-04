package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	clientssh "warden/internal/client/ssh"
)

// The interactive setup budget covers routing, handshakes, and typing one
// or more explicit host-key approvals. It does not limit the shell.
const interactiveSetupTimeout = 2 * time.Minute

type shellFunc func(context.Context, string, *shellTerminal) int

func (m *Manager) shell(ctx context.Context, profile string, terminal *shellTerminal) int {
	if profile == "" {
		return m.pickShell(ctx, terminal)
	}
	return m.shellOnProfile(ctx, profile, terminal)
}

func (m *Manager) shellOnProfile(ctx context.Context, profile string, terminal *shellTerminal) int {
	return m.shellOnProfileWithTimeout(ctx, profile, terminal, interactiveSetupTimeout)
}

func (m *Manager) shellOnProfileWithTimeout(ctx context.Context, profile string, terminal *shellTerminal, timeout time.Duration) int {
	setupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// SSH channels have no write deadline. Closing the underlying caller
	// transport releases a write stuck waiting for channel window space.
	stopSetup := context.AfterFunc(setupCtx, func() {
		if errors.Is(setupCtx.Err(), context.DeadlineExceeded) {
			terminal.disconnect()
		}
	})
	defer stopSetup()

	bundle, err := m.activeBundle(setupCtx, profile)
	if err != nil {
		reportBundleError(terminal.ch.Stderr(), "xssh", err)
		return 1
	}
	trust := newHostTrust(clientssh.DefaultKnownHostsPath())
	verify := interactiveHostVerifier(ctx, setupCtx, terminal, trust)
	graph, err := clientssh.DialGraph(setupCtx, bundle, clientssh.DialOptions{
		HostKeyCallback: verify, MaxProxyResponseHeadBytes: 32 * 1024,
		HandshakeTimeout: timeout,
	})
	if err != nil {
		if ctx.Err() != nil {
			return 1
		}
		msg := "could not connect to target (check routing, credentials and host trust)"
		var changed *knownhosts.KeyError
		var revoked *knownhosts.RevokedError
		switch {
		case errors.Is(err, errHostKeyStore):
			msg = errHostKeyStore.Error()
		case errors.Is(err, errHostKeyDeclined):
			msg = errHostKeyDeclined.Error()
		case errors.Is(err, errStaleHostKeyApproval):
			msg = errStaleHostKeyApproval.Error()
		case errors.As(err, &changed):
			msg = "host key has changed; refusing to connect"
		case errors.As(err, &revoked):
			msg = "host key is revoked; refusing to connect"
		case errors.Is(err, context.DeadlineExceeded):
			msg = "connection setup timed out"
		}
		fmt.Fprintf(terminal.ch.Stderr(), "xssh: %s\r\n", msg)
		return 1
	}

	defer graph.Close()
	stop := context.AfterFunc(ctx, graph.Abort)
	defer stop()
	if ctx.Err() != nil {
		graph.Abort()
		return 1
	}
	status, err := relayShell(ctx, graph, terminal, func() bool {
		if !stopSetup() {
			return false
		}
		cancel()
		return true
	})
	if err != nil && ctx.Err() == nil {
		fmt.Fprint(terminal.ch.Stderr(), "xssh: remote shell could not complete\r\n")
	}
	return status
}

func interactiveHostVerifier(sessionCtx, setupCtx context.Context, terminal *shellTerminal, trust hostTrust) ssh.HostKeyCallback {
	var verified sync.Map
	return func(host string, remote net.Addr, key ssh.PublicKey) error {
		_, seen := verified.Load(host)
		verifyCtx := setupCtx
		if seen {
			// The setup context is canceled once the shell starts;
			// rekey checks remain bound to the caller's lifetime.
			verifyCtx = sessionCtx
		}
		oldKey, err := trust.check(verifyCtx, host, remote, key)
		if err == nil {
			verified.Store(host, struct{}{})
			return nil
		}
		// Re-keying a connected hop must never take input from the
		// next hop's prompt or an already running shell.
		if !approveHostPins || seen || setupCtx.Err() != nil {
			return err
		}
		if oldKey != nil {
			if err := promptHostKeyReplacement(setupCtx, terminal, host, oldKey, key); err != nil {
				return err
			}
			if err := trust.updateApprovedPin(setupCtx, host, remote, oldKey, key, (*os.File).Sync); err != nil {
				return err
			}
		} else {
			if !errors.Is(err, errUnknownHost) {
				return err
			}
			if err := promptHostKey(setupCtx, terminal, host, key); err != nil {
				return err
			}
			if err := trust.saveApprovedPin(setupCtx, host, remote, key, (*os.File).Sync); err != nil {
				return err
			}
		}
		if err := trust.verify(setupCtx, host, remote, key); err != nil {
			return err
		}
		verified.Store(host, struct{}{})
		return nil
	}
}

func relayShell(ctx context.Context, graph *clientssh.Graph, terminal *shellTerminal, finishSetup func() bool) (int, error) {
	session, err := graph.Target().NewSession()
	if err != nil {
		return 1, err
	}
	defer graph.Abort()
	initial := terminal.snapshot()
	ok, err := session.SendRequest("pty-req", true, ssh.Marshal(initial))
	if err != nil {
		return 1, err
	}
	if !ok {
		return 1, errors.New("target rejected PTY")
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return 1, err
	}
	// x/crypto copies these concurrently; each SSH stream uses its own
	// packet buffer. A real PTY already carries merged output on stdout.
	session.Stdout, session.Stderr = terminal.ch, terminal.ch.Stderr()
	if err := session.Shell(); err != nil {
		return 1, err
	}
	if !finishSetup() {
		graph.Abort()
		_ = session.Wait()
		return 1, context.Canceled
	}
	shellCtx, cancel := context.WithCancel(ctx)
	var pumps sync.WaitGroup
	pumps.Go(func() {
		_, _ = io.Copy(stdin, terminalReader{shellCtx, terminal.input})
		_ = stdin.Close()
	})
	pumps.Go(func() {
		last := initial.size()
		for {
			select {
			case <-terminal.windows:
				size := terminal.snapshot().size()
				if size == last {
					continue
				}
				if _, err := session.SendRequest("window-change", false, ssh.Marshal(size)); err != nil {
					return
				}
				last = size
			case <-shellCtx.Done():
				return
			}
		}
	})
	err = session.Wait()
	cancel()
	graph.Abort() // Unblock pending writes before the picker may reclaim input.
	pumps.Wait()

	if err == nil {
		return 0, nil
	}
	var exited *ssh.ExitError
	if errors.As(err, &exited) && exited.ExitStatus() > 0 {
		return exited.ExitStatus(), nil
	}
	return 1, err
}
