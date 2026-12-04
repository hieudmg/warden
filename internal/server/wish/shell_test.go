package wish

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/model"
	"warden/internal/server/profiles"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestShellRelaysConcurrentStdoutAndStderrAfterSetupDeadline(t *testing.T) {
	const setupTimeout = 400 * time.Millisecond
	stdout := bytes.Repeat([]byte("stdout fixture\n"), 24000)
	stderr := bytes.Repeat([]byte("STDERR fixture\n"), 24000)
	release := make(chan struct{})
	target, hostname, _ := testShellTarget(t, func(ch ssh.Channel) {
		_, _ = io.WriteString(ch, "shell-ready\n")
		<-release
		var streams sync.WaitGroup
		streams.Go(func() { _, _ = io.Copy(ch, bytes.NewReader(stdout)) })
		streams.Go(func() { _, _ = io.Copy(ch.Stderr(), bytes.NewReader(stderr)) })
		streams.Wait()
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{37}))
	})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	m := testShellManager(t, target, hostname)
	_, caller, _ := testShellListener(t, func(ctx context.Context, profile string, term *shellTerminal) int {
		return m.shellOnProfileWithTimeout(ctx, profile, term, setupTimeout)
	})
	defer caller.Close()

	session, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	var gotErr bytes.Buffer
	session.Stderr = &gotErr
	reader, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start(testShellRequest(t)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		data []byte
		err  error
	}
	ready, rest := make(chan result, 1), make(chan result, 1)
	go func() {
		header := make([]byte, len("shell-ready\n"))
		_, err := io.ReadFull(reader, header)
		ready <- result{header, err}
		body, err := io.ReadAll(reader)
		rest <- result{body, err}
	}()
	select {
	case got := <-ready:
		if got.err != nil || string(got.data) != "shell-ready\n" {
			t.Fatalf("target shell not ready: %q, %v", got.data, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target shell did not start")
	}
	time.Sleep(2 * setupTimeout)
	releaseOnce.Do(func() { close(release) })
	select {
	case got := <-rest:
		if got.err != nil || !bytes.Equal(got.data, stdout) {
			t.Errorf("stdout integrity: got %d bytes, want %d; %v", len(got.data), len(stdout), got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shell streams stalled")
	}
	err = session.Wait()
	status, ok := err.(*ssh.ExitError)
	if !ok || status.ExitStatus() != 37 {
		t.Fatalf("target status after setup deadline: %v", err)
	}
	if !bytes.Equal(gotErr.Bytes(), stderr) {
		t.Fatalf("stderr integrity: got %d bytes, want %d", gotErr.Len(), len(stderr))
	}
	// Same transport is still available after the setup timer would have run.
	if ch, _, err := caller.OpenChannel("session", nil); err != nil {
		t.Fatalf("setup timer closed a healthy caller: %v", err)
	} else {
		_ = ch.Close()
	}
}

func TestShellBlockedHostKeyPromptEndsOnTimeoutOrRevocation(t *testing.T) {
	if !approveHostPins {
		t.Skip("interactive host-key approval is Linux-only")
	}
	for _, tc := range []struct {
		name             string
		revoke, rotating bool
	}{
		{name: "first-use setup deadline"},
		{name: "first-use caller revocation", revoke: true},
		{name: "rotation setup deadline", rotating: true},
		{name: "rotation caller revocation", rotating: true, revoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, _, auth := testShellTarget(t, func(ssh.Channel) {})
			m := testShellManager(t, target, nil)
			home := os.Getenv("HOME")
			manual := filepath.Join(home, ".ssh", "known_hosts")
			approved := filepath.Join(home, ".warden-wish", "approved_hosts")
			var before []byte
			if tc.rotating {
				if err := os.Chmod(home, 0700); err != nil {
					t.Fatal(err)
				}
				old, _ := wishTestSigner(t)
				trust := newHostTrust(manual)
				if err := trust.saveApprovedPin(t.Context(), target, &net.TCPAddr{Port: 2222}, old.PublicKey(), (*os.File).Sync); err != nil {
					t.Fatal(err)
				}
				var err error
				before, err = os.ReadFile(approved)
				if err != nil {
					t.Fatal(err)
				}
			}
			promptWrite := make(chan struct{})
			workerDone := make(chan struct{})
			timeout := 500 * time.Millisecond
			if tc.revoke {
				timeout = 10 * time.Second
			}
			l, caller, signer := testShellListener(t, func(ctx context.Context, profile string, terminal *shellTerminal) int {
				defer close(workerDone)
				// x/crypto v0.58.0 advertises 64 * 32 KiB. The caller
				// never reads, so the next write has no window to use.
				if _, err := io.CopyN(terminal.ch, zeroShellInput{}, 64*32*1024); err != nil {
					return 1
				}
				terminal.ch = promptWriteChannel{Channel: terminal.ch, entered: sync.OnceFunc(func() { close(promptWrite) })}
				return m.shellOnProfileWithTimeout(ctx, profile, terminal, timeout)
			})
			defer caller.Close()
			ch, requests, err := caller.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(requests)
			ok, err := ch.SendRequest("pty-req", true, ssh.Marshal(terminalPTY{Term: "xterm", Cols: 80, Rows: 24, Modes: "\x00"}))
			if err != nil || !ok {
				t.Fatalf("pty-req: %v, %v", ok, err)
			}
			ok, err = ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{testShellRequest(t)}))
			if err != nil || !ok {
				t.Fatalf("exec: %v, %v", ok, err)
			}
			select {
			case <-promptWrite:
			case <-time.After(5 * time.Second):
				t.Fatal("prompt write never reached the exhausted SSH channel")
			}
			if tc.revoke {
				l.revoke(ssh.FingerprintSHA256(signer.PublicKey()))
			}
			select {
			case <-workerDone:
			case <-time.After(3 * time.Second):
				t.Fatal("setup worker remained blocked writing the prompt")
			}
			if auth.Load() != 0 {
				t.Fatal("authentication reached the unapproved target")
			}
			if _, err := os.Lstat(manual); !os.IsNotExist(err) {
				t.Fatalf("manual trust modified: %v", err)
			}
			got, err := os.ReadFile(approved)
			if tc.rotating {
				if err != nil || !bytes.Equal(got, before) {
					t.Fatalf("aborted rotation changed the old pin: %q, %v", got, err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("unapproved pin written at %s: %v", approved, err)
			}
		})
	}
}

type zeroShellInput struct{}

func (zeroShellInput) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type promptWriteChannel struct {
	ssh.Channel
	entered func()
}

func (ch promptWriteChannel) Write(p []byte) (int, error) {
	ch.entered()
	return ch.Channel.Write(p)
}

func testShellRequest(t *testing.T) string {
	t.Helper()
	req, err := wishwire.EncodeXSSH("fixture")
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func testShellManager(t *testing.T, target string, key ssh.PublicKey) *Manager {
	t.Helper()
	ctx, db, _ := newTestWishStore(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if key != nil {
		dir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(knownhosts.Line([]string{target}, key)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	host, rawPort, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(rawPort)
	_, err = db.CreateSSH(ctx, model.SSHProfile{
		Name: "fixture", Host: host, Port: port, Username: "target", Password: []byte("fixture"), JumpConnectionIDs: "[]",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Manager{store: db, resolveSSHBundle: profiles.NewResolver(db).ResolveSSHBundle}
}

func testShellListener(t *testing.T, shell shellFunc) (*listener, *ssh.Client, ssh.Signer) {
	t.Helper()
	host, pem := wishTestSigner(t)
	caller, _ := wishTestSigner(t)
	l, err := newListener("127.0.0.1:0", store.WishSettings{
		HostKey: pem, Keys: []store.WishCallerKey{{Fingerprint: ssh.FingerprintSHA256(caller.PublicKey())}},
	}, nil, shell, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.stop)
	l.start()
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User: "warden", Auth: []ssh.AuthMethod{ssh.PublicKeys(caller)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return l, client, caller
}

func testShellTarget(t *testing.T, shell func(ssh.Channel)) (string, ssh.PublicKey, *atomic.Int32) {
	t.Helper()
	key, _ := wishTestSigner(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	auth := new(atomic.Int32)
	cfg := &ssh.ServerConfig{
		AuthLogCallback:  func(ssh.ConnMetadata, string, error) { auth.Add(1) },
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(key)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			return
		}
		ch, reqs, err := incoming.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for req := range reqs {
			switch req.Type {
			case "pty-req":
				_ = req.Reply(true, nil)
			case "shell":
				_ = req.Reply(true, nil)
				shell(ch)
				_ = ch.Close()
				// Let the caller drain the channel close and status
				// before tearing down the whole TCP transport.
				_ = conn.Wait()
				return
			default:
				_ = req.Reply(false, nil)
			}
		}
	}()
	return ln.Addr().String(), key.PublicKey(), auth
}
