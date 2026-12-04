package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestWishXSSHNativePTY(t *testing.T) {
	native := requireWishNativeSSH(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir, home, callerHome := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	clientBin, serverBin := buildWishBinaries(ctx, t, dir)
	key, _ := wishTestKey(t)
	otherKey, _ := wishTestKey(t)
	caller, callerKey := wishTestKey(t)
	backup, _ := wishTestKey(t)
	manual := filepath.Join(home, ".ssh", "known_hosts")
	approved := filepath.Join(home, ".warden-wish", "approved_hosts")
	target := newWishPTYTarget(t, key, approved, "")
	denied := newWishPTYTarget(t, key, approved, "")
	changed := newWishPTYTarget(t, key, approved, "")
	jump := newWishPTYTarget(t, otherKey, approved, target.addr)
	db := filepath.Join(dir, "db")
	s, err := store.Open(ctx, db, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	group, err := s.CreateGroup(ctx, model.Group{Name: "Operations"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(name, addr, jumps string) int64 {
		host, rawPort, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(rawPort)
		p, err := s.CreateSSH(ctx, model.SSHProfile{
			Name: name, Host: host, Port: port, Username: "fixture",
			Password: []byte(wishFixturePassword), JumpConnectionIDs: jumps,
			GroupID: group.ID, Note: "DO-NOT-SHOW-FREE-FORM-NOTE",
		})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	jumpID := create("jump", jump.addr, "[]")
	create("via-jump", target.addr, fmt.Sprintf("[%d]", jumpID))
	create("shell-profile", target.addr, "[]")
	create("denied", denied.addr, "[]")
	create("changed", changed.addr, "[]")
	if err := s.SetSSHArchived(ctx, create("archived-profile", target.addr, "[]"), true); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	addr, httpAddr := reserveWishAddress(t), reserveWishAddress(t)
	_, portString, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portString)
	settingsURL := "http://" + httpAddr + "/api/v1/settings/wish"
	log, _ := startWishProcess(t, ctx, serverBin, []string{
		"HOME=" + home, "WARDEN_SERVER_DB_PATH=" + db, "WARDEN_SERVER_LISTEN_ADDR=" + httpAddr,
		"WARDEN_SERVER_CONFIG=" + wishTestFile(t, dir, "server.json", []byte("{}")),
		"WARDEN_SERVER_MASTER_KEY_PATH=" + wishTestFile(t, dir, "master", make([]byte, 32)),
	})
	waitForWishHTTP(t, log, settingsURL)
	for name, signer := range map[string]ssh.Signer{"caller": caller, "backup": backup} {
		requestWishSettings(t, http.MethodPost, settingsURL+"/keys",
			map[string]any{"name": name, "public_key": string(ssh.MarshalAuthorizedKey(signer.PublicKey()))}, http.StatusCreated)
	}
	settings := requestWishSettings(t, http.MethodPut, settingsURL, map[string]any{"enabled": true, "port": port}, http.StatusOK)
	wishKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(settings.HostPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pins := wishTestFile(t, callerHome, "wish", []byte(knownhosts.Line([]string{addr}, wishKey)+"\n"))
	path := wishNativeSSHPath(t, native, "RequestTTY no\nForwardAgent yes\nForwardX11 yes\nIdentityFile none\nCertificateFile none\n")
	env := []string{"HOME=" + callerHome, "PATH=" + path, "WARDEN_WISH_ADDR=" + addr,
		"WARDEN_WISH_CLIENT_KNOWN_HOSTS=" + pins, "WARDEN_WISH_CLIENT_KEY=" + callerKey, "TERM=xterm",
		"WARDEN_CLIENT_CONFIG=/must-not-be-read"}
	command := func(args ...string) *exec.Cmd {
		return newWishProcess(ctx, clientBin, env, args...)
	}
	strict := func(profile string) (string, error) {
		out, err := command("ssh", profile, "strict fixture").CombinedOutput()
		return string(out), err
	}

	if out, err := command("xssh", "shell-profile").CombinedOutput(); err == nil || !strings.Contains(string(out), "terminal") {
		t.Errorf("without a terminal: %q, %v", out, err)
	}
	if out, err := strict("shell-profile"); err == nil || strings.Contains(out, "yes/no") {
		t.Fatalf("strict Wish unexpectedly prompted/accepted: %q, %v", out, err)
	}
	if target.auth.Load() != 0 {
		t.Fatal("strict Wish authenticated to unknown target")
	}
	unpinned := wishTestFile(t, callerHome, "unknown-wish", nil)
	untrustedWish := startWishNativePTY(t, newWishProcess(ctx, clientBin,
		append(env, "WARDEN_WISH_CLIENT_KNOWN_HOSTS="+unpinned), "xssh", "shell-profile"))
	untrustedWish.wait(t, 255)
	if !strings.Contains(untrustedWish.output(), "Host key verification failed") || target.auth.Load() != 0 {
		t.Fatalf("interactive caller failed to enforce its own Wish pin: %s", untrustedWish.output())
	}

	shell := startWishNativePTY(t, command("xssh", "shell-profile"))
	shell.await(t, ssh.FingerprintSHA256(key.PublicKey()))
	shell.await(t, "yes/no/[fingerprint]")
	if target.auth.Load() != 0 {
		t.Fatal("target authentication began before key approval")
	}
	if _, err := os.Stat(approved); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unapproved pin created: %v", err)
	}
	shell.send(t, "yes\r")
	shell.await(t, "fixture-shell> ")
	if _, err := os.Stat(filepath.Dir(manual)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("approval created the administrator's SSH directory: %v", err)
	}
	for file, mode := range map[string]os.FileMode{approved: 0600, filepath.Dir(approved): 0700} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("unsafe pin storage %s: %v, %v", file, info, err)
		}
	}
	shell.send(t, "test -t 0 && test -t 1 && pwd && stty size\r")
	shell.await(t, target.dir)
	shell.await(t, "24 80")
	if err := pty.Setsize(shell.tty, &pty.Winsize{Rows: 37, Cols: 101}); err != nil {
		t.Fatal(err)
	}
	select {
	case size := <-target.resize:
		if size != (pty.Winsize{Rows: 37, Cols: 101}) {
			t.Fatalf("wrong target resize: %+v", size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target did not receive native resize")
	}
	shell.send(t, "stty size\r")
	shell.await(t, "37 101")
	shell.send(t, "echo target-sleep-started; sleep 60; echo control-failed\r")
	shell.await(t, "\r\ntarget-sleep-started\r\n")
	shell.send(t, "\x03")
	shell.send(t, "exit 37\r")
	shell.wait(t, 37)
	if out, err := strict("shell-profile"); err != nil || out != "strict fixture reached target\n" {
		t.Fatalf("strict Wish did not reuse accepted pin: %q, %v", out, err)
	}

	if err := os.Mkdir(filepath.Dir(manual), 0700); err != nil {
		t.Fatal(err)
	}
	manualInitial := []byte("# preserve the administrator's file exactly\n")
	if err := os.WriteFile(manual, manualInitial, 0640); err != nil {
		t.Fatal(err)
	}
	beforeManual, err := os.Stat(manual)
	if err != nil {
		t.Fatal(err)
	}
	via := startWishNativePTY(t, command("xssh", "via-jump"))
	via.await(t, ssh.FingerprintSHA256(otherKey.PublicKey()))
	if jump.auth.Load() != 0 {
		t.Fatal("jump authentication began before key approval")
	}
	via.send(t, ssh.FingerprintSHA256(otherKey.PublicKey())+"\r\n")
	via.await(t, "fixture-shell> ")
	via.send(t, "\x04")
	via.wait(t, 0)
	if data, err := os.ReadFile(manual); err != nil || !bytes.Equal(data, manualInitial) {
		t.Fatalf("approval changed the administrator's file: %q, %v", data, err)
	}
	if after, err := os.Stat(manual); err != nil || !os.SameFile(beforeManual, after) ||
		after.Mode() != beforeManual.Mode() || !after.ModTime().Equal(beforeManual.ModTime()) {
		t.Fatalf("approval replaced the administrator's file or changed its metadata: %v", err)
	}
	if target.unpinned.Load() || jump.unpinned.Load() {
		t.Fatal("authentication packet reached a target or jump before its accepted pin was stored")
	}
	if jump.shells.Load() != 0 || target.shells.Load() != 2 || target.unexpected.Load() != 0 || jump.unexpected.Load() != 0 {
		t.Fatalf("unexpected target requests: jump shells %d target shells %d jump extra %d target extra %d",
			jump.shells.Load(), target.shells.Load(), jump.unexpected.Load(), target.unexpected.Load())
	}

	t.Run("picker filter and return after shell", func(t *testing.T) {
		menu := startWishNativePTY(t, command("xssh"))
		menu.await(t, "pick a connection")
		menu.await(t, "Operations")
		menu.await(t, "shell-profile")
		if strings.Contains(menu.output(), "archived-profile") || strings.Contains(menu.output(), "DO-NOT-SHOW-FREE-FORM-NOTE") {
			t.Fatalf("picker exposed archived/free-form data: %s", menu.output())
		}
		menu.send(t, "f") // Only shell-profile matches the search.
		menu.await(t, "\x1b[33mf")
		menu.send(t, "\r")
		menu.await(t, "fixture-shell> ")
		menu.send(t, "exit\r")
		menu.awaitOccurrences(t, "pick a connection", 2)
		menu.send(t, "f\r")
		menu.awaitOccurrences(t, "fixture-shell> ", 2)
		target.disconnect()
		menu.awaitOccurrences(t, "pick a connection", 3)
		menu.send(t, "\x1b")
		menu.wait(t, 0)
	})
	t.Run("picker Ctrl-C cancels without connecting", func(t *testing.T) {
		before := target.shells.Load()
		menu := startWishNativePTY(t, command("xssh"))
		menu.await(t, "pick a connection")
		menu.send(t, "\x03")
		menu.wait(t, 0)
		if target.shells.Load() != before {
			t.Fatal("cancelling picker opened a shell")
		}
	})

	beforeRefusal, err := os.ReadFile(approved)
	if err != nil {
		t.Fatal(err)
	}
	refusal := startWishNativePTY(t, command("xssh", "denied"))
	refusal.await(t, "yes/no/[fingerprint]")
	refusal.send(t, "no\r")
	refusal.wait(t, 1)
	canceled := startWishNativePTY(t, command("xssh", "denied"))
	canceled.await(t, "yes/no/[fingerprint]")
	canceled.send(t, "\x03")
	canceled.wait(t, 1)
	eof := startWishNativePTY(t, command("xssh", "denied"))
	eof.await(t, "yes/no/[fingerprint]")
	eof.send(t, "yes\x04") // No complete affirmative line, even though the prefix is yes.
	eof.wait(t, 1)
	// Send a real SSH EOF after a partial approval, not just the Ctrl-D byte.
	goCaller := dialWishCaller(t, addr, wishKey, caller)
	ss, err := goCaller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	ss.Stdin = strings.NewReader("yes")
	if err := ss.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	wire, err := wishwire.EncodeXSSH("denied")
	if err != nil {
		t.Fatal(err)
	}
	if output, err := ss.CombinedOutput(wire); err == nil || !bytes.Contains(output, []byte("host key not accepted")) {
		t.Fatalf("partial answer unexpectedly accepted: %q, %v", output, err)
	}
	goCaller.Close()
	storageError := startWishNativePTY(t, command("xssh", "denied"))
	storageError.await(t, "yes/no/[fingerprint]")
	backupPins := approved + ".backup"
	if err := os.Rename(approved, backupPins); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(approved, 0700); err != nil {
		t.Fatal(err)
	}
	storageError.send(t, "yes\r")
	storageError.wait(t, 1)
	if !strings.Contains(storageError.output(), "could not read or save") {
		t.Fatalf("storage failure did not report a known_hosts error: %s", storageError.output())
	}
	if err := os.Remove(approved); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backupPins, approved); err != nil {
		t.Fatal(err)
	}
	if denied.auth.Load() != 0 {
		t.Fatal("target authentication followed a refused/cancelled/unstored key")
	}
	existing, err := os.ReadFile(approved)
	if err != nil || !bytes.Equal(existing, beforeRefusal) {
		t.Fatalf("refused, cancelled or unstored key changed pins: %q, %v", existing, err)
	}
	conflict := startWishNativePTY(t, command("xssh", "changed"))
	conflict.await(t, "yes/no/[fingerprint]")
	withMismatch := append(bytes.Clone(manualInitial), wishKnownHost(changed.addr, otherKey)...)
	if err := os.WriteFile(manual, withMismatch, 0640); err != nil {
		t.Fatal(err)
	}
	conflict.send(t, "yes\r")
	conflict.wait(t, 1)
	existing, err = os.ReadFile(manual)
	if err != nil || !bytes.Equal(existing, withMismatch) || changed.auth.Load() != 0 {
		t.Fatalf("conflicting acceptance changed pins or attempted authentication: %q, %v", existing, err)
	}
	mismatch := startWishNativePTY(t, command("xssh", "changed"))
	mismatch.wait(t, 1)
	if strings.Contains(mismatch.output(), "yes/no") || changed.auth.Load() != 0 {
		t.Fatalf("known changed key was offered or used: %s", mismatch.output())
	}
	got, err := os.ReadFile(manual)
	if err != nil || !bytes.Equal(got, withMismatch) {
		t.Fatalf("changed pin store rewritten: %q, %v", got, err)
	}

	// The manual file vetoes an already-approved target for both commands.
	beforeVeto := target.auth.Load()
	for _, tc := range []struct {
		entry   []byte
		message string
	}{
		{wishKnownHost(target.addr, otherKey), "host key has changed"},
		{[]byte("@revoked " + string(wishKnownHost(denied.addr, key))), "host key is revoked"},
	} {
		veto := append(bytes.Clone(withMismatch), tc.entry...)
		if err := os.WriteFile(manual, veto, 0640); err != nil {
			t.Fatal(err)
		}
		if out, err := strict("shell-profile"); err == nil {
			t.Fatalf("strict Wish bypassed manual veto: %q", out)
		}
		blocked := startWishNativePTY(t, command("xssh", "shell-profile"))
		blocked.wait(t, 1)
		if !strings.Contains(blocked.output(), tc.message) || strings.Contains(blocked.output(), "yes/no") || target.auth.Load() != beforeVeto {
			t.Fatalf("manual veto offered approval or started authentication: %s", blocked.output())
		}
	}
	if err := os.WriteFile(manual, withMismatch, 0640); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(approved); err != nil || !bytes.Equal(got, beforeRefusal) {
		t.Fatalf("manual veto changed Warden pins: %q, %v", got, err)
	}

	if !t.Run("rotate managed target and jump pins", func(t *testing.T) {
		readFile := func(path string) []byte {
			t.Helper()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		writeManual := func(data []byte) {
			t.Helper()
			if err := os.WriteFile(manual, data, 0640); err != nil {
				t.Fatal(err)
			}
		}
		expectPrompt := func(p *wishNativePTY, endpoint string, old, next ssh.Signer) {
			t.Helper()
			p.await(t, "Replace saved key")
			for _, want := range []string{strconv.Quote(endpoint),
				"Old fingerprint: " + ssh.FingerprintSHA256(old.PublicKey()),
				"New fingerprint: " + ssh.FingerprintSHA256(next.PublicKey()),
				"trusted channel", "stored SSH password", "full new fingerprint"} {
				p.await(t, want)
			}
		}
		rotate := func(profile string) *wishNativePTY {
			return startWishNativePTY(t, command("xssh", profile))
		}
		winner := otherKey
		stale, _ := wishTestKey(t)
		target.setHostKey(winner)
		beforeAuth := target.auth.Load()
		if out, err := strict("shell-profile"); err == nil || strings.Contains(out, "Replace saved key") {
			t.Fatalf("strict command offered or used rotation: %q, %v", out, err)
		}
		for _, veto := range [][]byte{
			wishKnownHost(target.addr, key),
			[]byte("@revoked " + string(wishKnownHost(target.addr, winner))),
			[]byte("invalid known_hosts record\n"),
		} {
			writeManual(veto)
			blocked := rotate("shell-profile")
			blocked.wait(t, 1)
			if strings.Contains(blocked.output(), "Replace saved key") || !bytes.Equal(readFile(manual), veto) {
				t.Fatalf("manual trust veto was not respected: %s", blocked.output())
			}
		}
		writeManual(withMismatch)
		for _, answer := range []string{"yes\r", ssh.FingerprintSHA256(stale.PublicKey()) + "\r", "\x03"} {
			declined := rotate("shell-profile")
			expectPrompt(declined, target.addr, key, winner)
			declined.send(t, answer)
			declined.wait(t, 1)
		}
		vetoed := rotate("shell-profile")
		expectPrompt(vetoed, target.addr, key, winner)
		revocation := []byte("@revoked " + string(wishKnownHost(target.addr, winner)))
		writeManual(revocation)
		vetoed.send(t, ssh.FingerprintSHA256(winner.PublicKey())+"\r")
		vetoed.wait(t, 1)
		if !strings.Contains(vetoed.output(), "host key is revoked") || !bytes.Equal(readFile(manual), revocation) {
			t.Fatalf("manual policy added during approval was not respected: %s", vetoed.output())
		}
		writeManual(withMismatch)
		if target.auth.Load() != beforeAuth || !bytes.Equal(readFile(approved), beforeRefusal) {
			t.Fatal("strict, vetoed, or declined rotation authenticated or changed trust")
		}

		target.setHostKey(stale)
		losing := rotate("shell-profile")
		expectPrompt(losing, target.addr, key, stale)
		target.setHostKey(winner)
		winning := rotate("shell-profile")
		expectPrompt(winning, target.addr, key, winner)
		if target.auth.Load() != beforeAuth || !bytes.Equal(readFile(approved), beforeRefusal) {
			t.Fatal("rotation authenticated or changed trust before approval")
		}
		winning.send(t, ssh.FingerprintSHA256(winner.PublicKey())+"\r")
		winning.await(t, "fixture-shell> ")
		winning.send(t, "exit\r")
		winning.wait(t, 0)
		afterWin, afterAuth := readFile(approved), target.auth.Load()
		if afterAuth <= beforeAuth || target.unpinned.Load() {
			t.Fatal("replacement was not published before target authentication")
		}
		pinRecord := func(addr string, key ssh.Signer) []byte {
			return []byte("\n" + base64.RawURLEncoding.EncodeToString([]byte(addr)) + " " +
				base64.StdEncoding.EncodeToString(key.PublicKey().Marshal()) + "\n")
		}
		if want := bytes.Replace(beforeRefusal, pinRecord(target.addr, key), pinRecord(target.addr, winner), 1); !bytes.Equal(afterWin, want) {
			t.Fatal("rotation did not replace only the exact target pin")
		}
		losing.send(t, ssh.FingerprintSHA256(stale.PublicKey())+"\r")
		losing.await(t, "saved host key changed during approval; reconnect to verify the current fingerprints")
		losing.wait(t, 1)
		if target.auth.Load() != afterAuth || !bytes.Equal(readFile(approved), afterWin) {
			t.Fatal("stale approval authenticated or overwrote a concurrent replacement")
		}
		if out, err := strict("shell-profile"); err != nil || out != "strict fixture reached target\n" {
			t.Fatalf("strict command did not reuse rotated pin: %q, %v", out, err)
		}

		manualJump := append(bytes.Clone(withMismatch), wishKnownHost(jump.addr, key)...)
		writeManual(manualJump)
		jump.setHostKey(key)
		beforeJumpAuth := jump.auth.Load()
		via := rotate("via-jump")
		expectPrompt(via, jump.addr, otherKey, key)
		if jump.auth.Load() != beforeJumpAuth || !bytes.Equal(readFile(approved), afterWin) {
			t.Fatal("jump rotation authenticated or changed trust before approval")
		}
		via.send(t, ssh.FingerprintSHA256(key.PublicKey())+"\r\n")
		via.await(t, "fixture-shell> ")
		via.send(t, "exit\r")
		via.wait(t, 0)
		wantPins := bytes.Replace(afterWin, pinRecord(jump.addr, otherKey), pinRecord(jump.addr, key), 1)
		if jump.auth.Load() <= beforeJumpAuth || jump.unpinned.Load() || target.unpinned.Load() ||
			!bytes.Equal(readFile(manual), manualJump) || !bytes.Equal(readFile(approved), wantPins) {
			t.Fatal("jump rotation did not preserve manual trust and publish the pin before authentication")
		}
	}) {
		return
	}

	// A bare session shell must remain rejected even after a PTY request.
	cl := dialWishCaller(t, addr, wishKey, caller)
	defer cl.Close()
	ss, err = cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = ss.RequestPty("xterm", 24, 80, nil)
	if err := ss.Shell(); err == nil {
		t.Fatal("Wish accepted a bare shell on the Hub")
	}
	ss.Close()

	disconnect := startWishNativePTY(t, command("xssh", "shell-profile"))
	disconnect.await(t, "fixture-shell> ")
	disconnect.send(t, "~.")
	disconnect.wait(t, -1)
	deadline := time.Now().Add(5 * time.Second)
	for target.active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if target.active.Load() != 0 {
		t.Fatal("disconnect left target shell running")
	}
	revoked := startWishNativePTY(t, command("xssh", "shell-profile"))
	revoked.await(t, "fixture-shell> ")
	requestWishSettings(t, http.MethodDelete, settingsURL+"/keys?fingerprint="+url.QueryEscape(ssh.FingerprintSHA256(caller.PublicKey())), nil, http.StatusOK)
	revoked.wait(t, -1)
	deadline = time.Now().Add(5 * time.Second)
	for target.active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if target.active.Load() != 0 {
		t.Fatal("revocation left target shell running")
	}
	if logBytes, err := os.ReadFile(log); err != nil || bytes.Contains(logBytes, []byte(wishFixturePassword)) ||
		bytes.Contains(logBytes, []byte("target-sleep-started")) || bytes.Contains(logBytes, []byte("yes/no/[fingerprint]")) ||
		bytes.Contains(logBytes, []byte("Replace saved key")) {
		t.Fatalf("server log exposed session data or could not be read: %v", err)
	}
}

type wishNativePTY struct {
	tty      *os.File
	mu       sync.Mutex
	out      bytes.Buffer
	done     chan error
	readDone chan struct{}
}

func startWishNativePTY(t *testing.T, cmd *exec.Cmd) *wishNativePTY {
	t.Helper()
	tty, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
	if err != nil {
		t.Fatal(err)
	}
	s := &wishNativePTY{tty: tty, done: make(chan error, 1), readDone: make(chan struct{})}
	t.Cleanup(func() {
		_ = tty.Close()
		_ = cmd.Process.Kill()
	})
	go func() { s.done <- cmd.Wait() }()
	go func() {
		defer close(s.readDone)
		var b [4096]byte
		for {
			n, err := tty.Read(b[:])
			s.mu.Lock()
			s.out.Write(b[:n])
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *wishNativePTY) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

func (s *wishNativePTY) await(t *testing.T, want string) {
	t.Helper()
	s.awaitOccurrences(t, want, 1)
}

func (s *wishNativePTY) awaitOccurrences(t *testing.T, want string, count int) {
	t.Helper()
	deadline := time.After(8 * time.Second)
	for strings.Count(s.output(), want) < count {
		select {
		case <-s.readDone:
			if strings.Count(s.output(), want) < count {
				t.Fatalf("PTY exited before %q: %s", want, s.output())
			}
		case <-deadline:
			t.Fatalf("PTY did not show %q: %s", want, s.output())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (s *wishNativePTY) send(t *testing.T, input string) {
	t.Helper()
	if _, err := io.WriteString(s.tty, input); err != nil {
		t.Fatal(err)
	}
}

func (s *wishNativePTY) wait(t *testing.T, want int) {
	t.Helper()
	select {
	case err := <-s.done:
		code := 0
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatal(err)
			}
			code = exit.ExitCode()
		}
		if (want < 0 && code == 0) || (want >= 0 && code != want) {
			t.Fatalf("PTY exit %d, want %d: %s", code, want, s.output())
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("PTY did not exit: %s", s.output())
	}
	select {
	case <-s.readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("open PTY after caller exit")
	}
}

type wishPTYTarget struct {
	addr, dir                        string
	resize                           chan pty.Winsize
	auth, active, shells, unexpected atomic.Int32
	unpinned                         atomic.Bool
	hostKey                          atomic.Pointer[ssh.Signer]
	connections                      sync.Map // net.Conn -> struct{}
}

func newWishPTYTarget(t *testing.T, key ssh.Signer, approved, jumpTarget string) *wishPTYTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	target := &wishPTYTarget{addr: ln.Addr().String(), dir: t.TempDir(), resize: make(chan pty.Winsize, 8)}
	target.setHostKey(key)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			key := *target.hostKey.Load()
			go target.serve(raw, target.config(key, approved), jumpTarget)
		}
	}()
	return target
}

func (t *wishPTYTarget) setHostKey(key ssh.Signer) { t.hostKey.Store(&key) }

func (target *wishPTYTarget) config(key ssh.Signer, approved string) *ssh.ServerConfig {
	config := &ssh.ServerConfig{
		AuthLogCallback: func(ssh.ConnMetadata, string, error) {
			target.auth.Add(1)
			pins, err := os.ReadFile(approved)
			record := "\n" + base64.RawURLEncoding.EncodeToString([]byte(target.addr)) + " " +
				base64.StdEncoding.EncodeToString(key.PublicKey().Marshal()) + "\n"
			if err != nil || !bytes.Contains(pins, []byte(record)) {
				target.unpinned.Store(true)
			}
		},
		PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if string(password) == wishFixturePassword {
				return nil, nil
			}
			return nil, errors.New("invalid fixture password")
		},
	}
	config.AddHostKey(key)
	return config
}

func (t *wishPTYTarget) disconnect() {
	t.connections.Range(func(key, _ any) bool {
		key.(net.Conn).Close()
		return true
	})
}

func (t *wishPTYTarget) serve(raw net.Conn, config *ssh.ServerConfig, jumpTarget string) {
	defer raw.Close()
	t.connections.Store(raw, struct{}{})
	defer t.connections.Delete(raw)
	c, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer c.Close()
	go func() {
		for req := range requests {
			t.unexpected.Add(1)
			req.Reply(false, nil)
		}
	}()
	for offer := range channels {
		if offer.ChannelType() == "direct-tcpip" && jumpTarget != "" {
			var route struct {
				Host       string
				Port       uint32
				Origin     string
				OriginPort uint32
			}
			if ssh.Unmarshal(offer.ExtraData(), &route) == nil && net.JoinHostPort(route.Host, strconv.Itoa(int(route.Port))) == jumpTarget {
				upstream, err := net.Dial("tcp", jumpTarget)
				if err == nil {
					ch, requests, err := offer.Accept()
					if err == nil {
						go ssh.DiscardRequests(requests)
						go func() { defer ch.Close(); defer upstream.Close(); io.Copy(ch, upstream) }()
						go func() { defer ch.Close(); defer upstream.Close(); io.Copy(upstream, ch) }()
					} else {
						upstream.Close()
					}
					continue
				}
			}
		}
		if offer.ChannelType() != "session" || jumpTarget != "" {
			t.unexpected.Add(1)
			offer.Reject(ssh.Prohibited, "not a target session")
			continue
		}
		ch, requests, err := offer.Accept()
		if err == nil {
			go t.session(ch, requests)
		}
	}
}

func (t *wishPTYTarget) session(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	var tty *os.File
	var process *os.Process
	defer func() {
		if process != nil {
			_ = process.Signal(syscall.SIGHUP)
			_ = tty.Close()
		}
	}()
	var size pty.Winsize
	var term string
	initial := false
	for req := range requests {
		switch req.Type {
		case "pty-req":
			var payload struct {
				Term             string
				Cols, Rows, X, Y uint32
				Modes            string
			}
			if ssh.Unmarshal(req.Payload, &payload) == nil && !initial && tty == nil {
				term, size.Cols, size.Rows = payload.Term, uint16(payload.Cols), uint16(payload.Rows)
				initial = true
				req.Reply(true, nil)
				continue
			}
		case "shell":
			if initial && tty == nil && term == "xterm" && len(req.Payload) == 0 {
				cmd := exec.Command("/bin/sh", "-i")
				cmd.Dir = t.dir
				cmd.Env = []string{"TERM=" + term, "HOME=" + t.dir, "PATH=/usr/bin:/bin", "PS1=fixture-shell> "}
				var err error
				tty, err = pty.StartWithSize(cmd, &size)
				if err == nil {
					ptmx := tty
					process = cmd.Process
					t.shells.Add(1)
					t.active.Add(1)
					req.Reply(true, nil)
					go io.Copy(ptmx, ch)
					go func() {
						defer ch.Close()
						defer t.active.Add(-1)
						// The session closes the PTY master on SSH disconnect.
						_, _ = io.Copy(ch, ptmx)
						code := 0
						if err := cmd.Wait(); err != nil {
							code = cmd.ProcessState.ExitCode()
						}
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
					}()
					continue
				}
			}
		case "window-change":
			var payload struct{ Cols, Rows, X, Y uint32 }
			if tty != nil && ssh.Unmarshal(req.Payload, &payload) == nil {
				size.Cols, size.Rows = uint16(payload.Cols), uint16(payload.Rows)
				pty.Setsize(tty, &size)
				t.resize <- size
				req.Reply(true, nil)
				continue
			}
		case "exec":
			var payload struct{ Command string }
			if !initial && ssh.Unmarshal(req.Payload, &payload) == nil && payload.Command == "strict fixture" {
				req.Reply(true, nil)
				io.WriteString(ch, "strict fixture reached target\n")
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}
		t.unexpected.Add(1)
		req.Reply(false, nil)
	}
}
