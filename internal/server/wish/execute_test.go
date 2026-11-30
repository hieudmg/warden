package wish

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/model"
	"warden/internal/server/profiles"
)

func TestStrictHostVerifierRekeySpansSuccessfulDialHandoff(t *testing.T) {
	for _, change := range []string{"none", "manual revocation", "caller cancellation"} {
		t.Run(change, func(t *testing.T) {
			key, _ := wishTestSigner(t)
			host := "127.0.0.1:2222"
			remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
			home := t.TempDir()
			manual := filepath.Join(home, ".ssh", "known_hosts")
			if err := os.Mkdir(filepath.Dir(manual), 0700); err != nil {
				t.Fatal(err)
			}
			pin := knownhosts.Line([]string{host}, key.PublicKey()) + "\n"
			if err := os.WriteFile(manual, []byte(pin), 0600); err != nil {
				t.Fatal(err)
			}
			trust := newHostTrust(manual)
			requestCtx, cancelRequest := context.WithCancel(t.Context())
			defer cancelRequest()
			started := make(chan context.Context, 1)
			resume := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(resume) })
			defer unblock()
			var calls atomic.Int32
			dialCtx, callback, finish := strictHostVerifier(requestCtx, time.Minute,
				func(ctx context.Context, host string, remote net.Addr, hostKey ssh.PublicKey) error {
					n := calls.Add(1)
					err := trust.verify(ctx, host, remote, hostKey)
					if n == 2 {
						started <- ctx
						<-resume
						// Model a cancellation checkpoint after the
						// in-flight verification already loaded trust.
						if canceled := ctx.Err(); canceled != nil {
							return canceled
						}
					}
					return err
				})
			defer finish(false)
			if err := callback(host, remote, key.PublicKey()); err != nil {
				t.Fatalf("initial handshake verification: %v", err)
			}
			done := make(chan error, 1)
			go func() { done <- callback(host, remote, key.PublicKey()) }()
			select {
			case selected := <-started:
				if selected != dialCtx {
					t.Fatal("overlapping callback did not select the setup context")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("rekey did not start")
			}

			finish(true)
			if change == "manual revocation" {
				if err := os.WriteFile(manual, []byte("@revoked "+pin), 0600); err != nil {
					t.Fatal(err)
				}
			} else if change == "caller cancellation" {
				cancelRequest()
			}
			unblock()

			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("rekey did not finish")
			}
			switch change {
			case "none":
				if err != nil {
					t.Fatalf("successful setup cleanup invalidated the rekey: %v", err)
				}
			case "manual revocation":
				var revoked *knownhosts.RevokedError
				if !errors.As(err, &revoked) {
					t.Fatalf("rekey did not observe the active revocation: %v", err)
				}
			case "caller cancellation":
				if !errors.Is(err, context.Canceled) || calls.Load() != 2 {
					t.Fatalf("caller cancellation was retried or ignored: calls=%d err=%v", calls.Load(), err)
				}
			}
		})
	}
}

func TestStrictHostVerifierPreservesSetupDeadline(t *testing.T) {
	_, callback, finish := strictHostVerifier(t.Context(), 0,
		func(ctx context.Context, _ string, _ net.Addr, _ ssh.PublicKey) error { return ctx.Err() })
	defer finish(false)
	if err := callback("", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired setup verification: got %v, want deadline exceeded", err)
	}
}

func TestExecuteRejectsProfileRenamedBetweenLookupAndResolution(t *testing.T) {
	ctx, db, _ := newTestWishStore(t)
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".ssh", "known_hosts"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialed := make(chan struct{})
	go func() {
		if c, err := ln.Accept(); err == nil {
			close(dialed)
			c.Close()
		}
	}()
	profile, err := db.CreateSSH(ctx, model.SSHProfile{
		Name: "original", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
		Username: "fixture", JumpConnectionIDs: "[]",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolver := profiles.NewResolver(db)
	m := &Manager{
		store: db,
		resolveSSHBundle: func(ctx context.Context, id int64) (model.SSHBundle, error) {
			profile.Name = "renamed"
			if err := db.UpdateSSH(ctx, profile); err != nil {
				return model.SSHBundle{}, err
			}
			return resolver.ResolveSSHBundle(ctx, id)
		},
	}
	var stdout, stderr bytes.Buffer
	if code := m.execute(ctx, "original", "fixture", &stdout, &stderr); code != 1 ||
		stdout.Len() != 0 || stderr.String() != "wish ssh: connection not found\n" {
		t.Fatalf("renamed profile produced status %d, stdout=%q stderr=%q", code, &stdout, &stderr)
	}
	select {
	case <-dialed:
		t.Fatal("dialed a profile renamed after lookup")
	default:
	}
}
