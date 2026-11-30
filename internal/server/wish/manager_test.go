package wish

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func newTestWishStore(t *testing.T) (context.Context, *store.Store, string) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "warden.db")
	s, err := store.Open(ctx, path, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return ctx, s, path
}

func wishTestSigner(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

func wishTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestManagerReportsWishAddressWithHTTPBindHost(t *testing.T) {
	// Keep Wish disabled: this test must not bind any of these addresses.
	for _, tt := range []struct {
		httpAddr string
		want     string
	}{
		{"127.0.0.1:8080", "127.0.0.1:2222"},
		{"localhost:8080", "localhost:2222"},
		{"100.64.0.1:8080", "100.64.0.1:2222"},
		{"192.168.1.20:8080", "192.168.1.20:2222"},
		{"203.0.113.20:8080", "203.0.113.20:2222"},
		{"warden.example:8080", "warden.example:2222"},
		{"[2001:db8::1]:8080", "[2001:db8::1]:2222"},
		{"[fe80::1%eth0]:8080", "[fe80::1%eth0]:2222"},
		{"0.0.0.0:8080", "0.0.0.0:2222"},
		{"[::]:8080", "[::]:2222"},
	} {
		t.Run(tt.httpAddr, func(t *testing.T) {
			ctx, db, _ := newTestWishStore(t)
			m := NewManager(ctx, db, tt.httpAddr)
			defer m.Close()
			settings, err := m.settingsView()
			if err != nil {
				t.Fatal(err)
			}
			if settings.Enabled || settings.Listening || settings.Address != tt.want {
				t.Fatalf("settings = %+v, want disabled Wish with address %q", settings, tt.want)
			}
		})
	}
}

func TestManagerSaveFailureKeepsListenerSessionAndReleasesReplacement(t *testing.T) {
	ctx, db, path := newTestWishStore(t)
	m := NewManager(ctx, db, "127.0.0.1:8080")
	defer m.Close()
	if _, err := db.CreateSSH(ctx, model.SSHProfile{
		Name: "fixture", Host: "127.0.0.1", Port: 22, Username: "fixture", JumpConnectionIDs: "[]",
	}); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	m.resolveSSHBundle = func(ctx context.Context, _ int64) (model.SSHBundle, error) {
		close(started)
		select {
		case <-ctx.Done():
			return model.SSHBundle{}, ctx.Err()
		case <-release:
			return model.SSHBundle{}, store.ErrNotFound
		}
	}
	caller, _ := wishTestSigner(t)
	if _, err := m.enroll(ctx, "caller", string(ssh.MarshalAuthorizedKey(caller.PublicKey()))); err != nil {
		t.Fatal(err)
	}
	originalPort := wishTestPort(t)
	state, err := m.update(ctx, true, originalPort)
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(state.HostPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", state.Address, &ssh.ClientConfig{
		User: "warden", Auth: []ssh.AuthMethod{ssh.PublicKeys(caller)}, HostKeyCallback: ssh.FixedHostKey(key),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, err := wishwire.Encode("fixture", "hold")
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		output []byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		out, err := session.CombinedOutput(request)
		done <- result{out, err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("command never started on original SSH connection")
	}

	replacement := wishTestPort(t)
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if _, err := sqlDB.Exec(fmt.Sprintf(`CREATE TRIGGER fail_replacement BEFORE UPDATE ON wish_settings
		WHEN NEW.port = %d BEGIN SELECT RAISE(ABORT, 'fixture save failure'); END`, replacement)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.update(ctx, true, replacement); err == nil || !strings.Contains(err.Error(), "fixture save failure") {
		t.Fatalf("replacement error = %v, want injected SQLite write failure", err)
	}
	settings, err := m.settingsView()
	if err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWishSettings(ctx)
	if err != nil || stored.Port != originalPort || !settings.Listening || settings.Address != state.Address ||
		settings.HostPublicKey != state.HostPublicKey {
		t.Fatalf("rollback state = %+v, persisted port=%d, err=%v", settings, stored.Port, err)
	}
	close(release)
	select {
	case r := <-done:
		var exit *ssh.ExitError
		if !errors.As(r.err, &exit) || exit.ExitStatus() != 1 || string(r.output) != "wish ssh: connection not found\n" {
			t.Fatalf("original live session did not survive: %q, %v", r.output, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("original command did not finish after save failure")
	}
	probe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(replacement)))
	if err != nil {
		t.Fatalf("failed replacement port still reserved: %v", err)
	}
	probe.Close()
}
