package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestWishCPNativeFileLoopback(t *testing.T) {
	rsync := requireWishCPRsync(t)
	const password = "target-loopback-only"
	target := newCLITestSSHServer(t, password)
	journey := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "fixture-ssh", target, password)
		writeWishCPTargetPins(t, home, target)
	}, "PATH="+t.TempDir())
	installWishCPRsync(t, journey, rsync)
	local := t.TempDir()
	source := filepath.Join(local, "upload")
	payload := bytes.Repeat([]byte{0, 255, 'x', '\n'}, 32<<10)
	writeWishCPFile(t, source, payload)
	const targetPath = "-space ' double \" $x ; touch INJECTED ; * ? [ ]"
	status, _, stderr := journey.invoke(t, nil, "wish", "cp", "--", source, "fixture-ssh:"+targetPath)
	if status != 0 || stderr != "" {
		t.Fatalf("upload status=%d stderr=%q", status, stderr)
	}
	readWishCPFile(t, filepath.Join(target.root, targetPath), payload)
	dest := filepath.Join(local, "downloaded")
	status, _, stderr = journey.invoke(t, nil, "wish", "cp", "fixture-ssh:"+targetPath, dest)
	if status != 0 || stderr != "" {
		t.Fatalf("download status=%d stderr=%q", status, stderr)
	}
	readWishCPFile(t, dest, payload)
	if count := target.execs.Load(); count != 2 {
		t.Fatalf("expected one target exec per copy, got %d", count)
	}
	if _, err := os.Stat(filepath.Join(target.root, "INJECTED")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("literal path was evaluated by the shell: %v", err)
	}

	// Actual OpenSSH alias and listener pin for the host spelling that
	// would start an rsync daemon request without rsync host brackets.
	_, port, err := net.SplitHostPort(journey.addr)
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("rsync", port)
	pins := wishTestFile(t, local, "alias-pins", []byte(knownhosts.Line([]string{addr}, journey.host)+"\n"))
	aliasSSH := wishNativeSSHPath(t, requireWishNativeSSH(t), "Host rsync\n HostName 127.0.0.1\n IdentityFile none\n CertificateFile none\n IdentityAgent none\n")
	journey.env = append(journey.env, "WARDEN_WISH_ADDR="+addr, "WARDEN_WISH_CLIENT_KNOWN_HOSTS="+pins, "PATH="+aliasSSH)
	if err := os.Symlink(rsync, filepath.Join(aliasSSH, "rsync")); err != nil {
		t.Fatal(err)
	}
	aliasPath := filepath.Join(target.root, `report\[12].txt`)
	remote := "fixture-ssh:/" + filepath.ToSlash(aliasPath) // Preserve leading "//".
	code, _, stderr := journey.invoke(t, nil, "wish", "cp", source, remote)
	if code != 0 || stderr != "" {
		t.Fatalf("alias upload: status=%d stderr=%q", code, stderr)
	}
	readWishCPFile(t, aliasPath, payload)
	aliasDest := filepath.Join(local, "alias-download")
	code, _, stderr = journey.invoke(t, nil, "wish", "cp", remote, aliasDest)
	if code != 0 || stderr != "" {
		t.Fatalf("alias download: status=%d stderr=%q", code, stderr)
	}
	readWishCPFile(t, aliasDest, payload)
}

func TestWishCPNativeRecursiveAndOverwrite(t *testing.T) {
	rsync := requireWishCPRsync(t)
	const password = "loopback"
	target := newCLITestSSHServer(t, password)
	journey := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "fixture", target, password)
		writeWishCPTargetPins(t, home, target)
	})
	installWishCPRsync(t, journey, rsync)
	// Include quotes and token lookalikes in the literal OpenSSH pin-file
	// pathname. Ambient rsync variables must not change its transport.
	var pin []byte
	for _, line := range journey.env {
		if value, ok := strings.CutPrefix(line, "WARDEN_WISH_CLIENT_KNOWN_HOSTS="); ok {
			var err error
			pin, err = os.ReadFile(value)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	pinFile := wishTestFile(t, t.TempDir(), `pin ' " %h list`, pin)
	journey.env = append(journey.env, "WARDEN_WISH_CLIENT_KNOWN_HOSTS="+pinFile, "RSYNC_PROTECT_ARGS=1",
		"RSYNC_OLD_ARGS=2", "RSYNC_RSH=/must-not-run")

	local := t.TempDir()
	tree := filepath.Join(local, "caller tree")
	if err := os.MkdirAll(filepath.Join(tree, "nested", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("tree")
	writeWishCPFile(t, filepath.Join(tree, "nested", "file"), body)
	const remoteDir = "contents[1]?"
	for _, parent := range []string{"named", remoteDir} {
		if err := os.Mkdir(filepath.Join(target.root, parent), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cp := func(src, dst string) {
		t.Helper()
		code, _, stderr := journey.invoke(t, nil, "wish", "cp", src, dst)
		if code != 0 || stderr != "" {
			t.Fatalf("copy %q to %q: status=%d stderr=%q", src, dst, code, stderr)
		}
	}
	cp(tree, "fixture:named/")
	cp(tree+"/", "fixture:"+remoteDir+"/")
	readWishCPFile(t, filepath.Join(target.root, "named", "caller tree", "nested", "file"), body)
	readWishCPFile(t, filepath.Join(target.root, remoteDir, "nested", "file"), body)

	named, contents := filepath.Join(local, "named"), filepath.Join(local, "contents")
	for _, dir := range []string{named, contents} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cp("fixture:"+remoteDir, named+"/")
	cp("fixture:"+remoteDir+"/", contents+"/")
	readWishCPFile(t, filepath.Join(named, remoteDir, "nested", "file"), body)
	readWishCPFile(t, filepath.Join(contents, "nested", "file"), body)
	if info, err := os.Stat(filepath.Join(contents, "nested", "empty")); err != nil || !info.IsDir() {
		t.Fatalf("empty directory was not copied: %v", err)
	}

	// Overwrite an equal-size file whose timestamp also matches, without
	// deleting unrelated destination entries.
	unrelated := filepath.Join(target.root, remoteDir, "extra")
	writeWishCPFile(t, unrelated, []byte("leave me"))
	newBody := []byte("next")
	srcFile := filepath.Join(tree, "nested", "file")
	targetFile := filepath.Join(target.root, remoteDir, "nested", "file")
	writeWishCPFile(t, srcFile, newBody)
	sameTime := time.Unix(1_700_000_000, 0)
	for _, path := range []string{srcFile, targetFile} {
		if err := os.Chtimes(path, sameTime, sameTime); err != nil {
			t.Fatal(err)
		}
	}
	cp(tree+"/", "fixture:"+remoteDir+"/")
	readWishCPFile(t, targetFile, newBody)
	readWishCPFile(t, unrelated, []byte("leave me"))
	cp("fixture:"+remoteDir+"/nested/file", filepath.Join(contents, "nested", "file"))
	readWishCPFile(t, filepath.Join(contents, "nested", "file"), newBody)
}

func TestWishCPRejectsBeforeConnecting(t *testing.T) {
	for _, args := range [][]string{
		{"local", "local"}, {"one:path", "two:path"}, {"local", ":path"}, {"named:", "local"},
		{"--backend=rsync", "local", "named:path"}, {"--delete", "named:path"}, {"", "named:path"},
	} {
		var out, stderr bytes.Buffer
		code := run(append([]string{"wish", "cp"}, args...), &out, &stderr, func(string) (string, bool) {
			t.Error("invalid copy must not read configuration")
			return "", false
		})
		if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), "wish cp") {
			t.Errorf("%q: status=%d, stdout=%q, stderr=%q", args, code, &out, &stderr)
		}
	}
	t.Setenv("PATH", t.TempDir())
	var out, stderr bytes.Buffer
	code := run([]string{"wish", "cp", "fixture:source", filepath.Join(t.TempDir(), "new")}, &out, &stderr,
		func(string) (string, bool) {
			t.Error("missing caller rsync must be detected before SSH config is read")
			return "", false
		})
	if code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), "rsync is required on the caller's PATH") {
		t.Fatalf("status=%d stdout=%q stderr=%q", code, &out, &stderr)
	}
}

func TestWishCPNativeBoundariesAndExit(t *testing.T) {
	rsync := requireWishCPRsync(t)
	const password = "loopback"
	emptyPATH := t.TempDir()
	missing := newCLITestSSHServer(t, password, func(target *cliTestSSHServer) {
		target.execEnv = []string{"PATH=" + emptyPATH}
	})
	unpinned := newCLITestSSHServer(t, password)
	healthy := newCLITestSSHServer(t, password)
	journey := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "no-rsync", missing, password)
		addWishCPTarget(t, s, "unpinned", unpinned, password)
		addWishCPTarget(t, s, "healthy", healthy, password)
		p := addWishCPTarget(t, s, "archived", healthy, password)
		if err := s.SetSSHArchived(context.Background(), p.ID, true); err != nil {
			t.Fatal(err)
		}
		writeWishCPTargetPins(t, home, healthy, missing)
	})
	installWishCPRsync(t, journey, rsync)
	source := filepath.Join(t.TempDir(), "source")
	writeWishCPFile(t, source, []byte("loopback"))
	code, _, stderr := journey.invoke(t, nil, "wish", "cp", source, "no-rsync:dest")
	if code == 0 || !strings.Contains(stderr, "rsync is required on the target's PATH") || missing.execs.Load() != 1 {
		t.Fatalf("missing target rsync: status=%d stderr=%q execs=%d", code, stderr, missing.execs.Load())
	}
	if _, err := os.Stat(filepath.Join(missing.root, "dest")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing rsync touched destination: %v", err)
	}
	for _, tc := range []struct{ profile, want string }{
		{"unpinned", "host trust"}, {"archived", "connection not found"}, {"healt", "connection not found"},
	} {
		code, _, stderr := journey.invoke(t, nil, "wish", "cp", source, tc.profile+":dest")
		if code == 0 || !strings.Contains(stderr, tc.want) {
			t.Fatalf("%s: status=%d stderr=%q", tc.profile, code, stderr)
		}
	}

	untrusted := journey
	untrusted.env = append(append([]string{}, journey.env...),
		"WARDEN_WISH_CLIENT_KNOWN_HOSTS="+wishTestFile(t, t.TempDir(), "empty-pins", nil))
	code, _, stderr = untrusted.invoke(t, nil, "wish", "cp", source, "healthy:dest")
	if code == 0 || !strings.Contains(stderr, "Host key verification failed") {
		t.Fatalf("unknown Wish listener key: status=%d stderr=%q", code, stderr)
	}

	caller := dialWishCaller(t, journey.addr, journey.host, journey.caller)
	defer caller.Close()

	// The Hub preserves the target exit on SSH. rsync itself can report a
	// protocol error if the transport closes before negotiation.
	prefix, err := wishwire.CopyRsyncPath("no-rsync", "dest")
	if err != nil {
		t.Fatal(err)
	}
	missingSession, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	err = missingSession.Run(prefix + " --server -prIe.iLsfxCIvu --timeout=60 . ./dest")
	var missingExit *ssh.ExitError
	if !errors.As(err, &missingExit) || missingExit.ExitStatus() != 127 {
		t.Fatalf("Wish lost the target exit status: %v", err)
	}

	prefix, err = wishwire.CopyRsyncPath("healthy", "unused")
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{
		" --server --daemon .", " --server -sprIe.iLsfxCIvu --timeout=60 . unused",
		" --server -prIe.iLsfxCIvu --delete --timeout=60 . unused",
		" --server -prIe.\x27 --timeout=60 . unused",
		" --server --sender -prIe.iLsfxCIvu --timeout=60", "",
	} {
		session, err := caller.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out, stderr bytes.Buffer
		session.Stdout, session.Stderr = &out, &stderr
		err = session.Run(prefix + suffix)
		var exited *ssh.ExitError
		if !errors.As(err, &exited) || exited.ExitStatus() != 2 || out.Len() != 0 ||
			stderr.String() != "wish cp: invalid native rsync request\n" {
			t.Errorf("invalid exec %q: status=%v stdout=%q stderr=%q", suffix, err, &out, &stderr)
		}
	}
	if unpinned.execs.Load() != 0 || healthy.execs.Load() != 0 {
		t.Fatal("denied requests reached target exec")
	}
	code, _, stderr = journey.invoke(t, nil, "wish", "cp", "healthy:missing-source", source)
	if code != 23 || !strings.Contains(stderr, "missing-source") || healthy.execs.Load() != 1 {
		t.Fatalf("native transfer failure: status=%d stderr=%q execs=%d", code, stderr, healthy.execs.Load())
	}
	readWishCPFile(t, source, []byte("loopback"))
}

func TestWishCPInterruptAndKeyRevocationCloseTarget(t *testing.T) {
	rsync := requireWishCPRsync(t)
	const password = "loopback"
	target := newCLITestSSHServer(t, password, func(target *cliTestSSHServer) {
		target.execThrottle = 30 * time.Millisecond
	})
	journey := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "slow", target, password)
		writeWishCPTargetPins(t, home, target)
	})
	installWishCPRsync(t, journey, rsync)
	standby, _ := wishTestKey(t)
	requestWishSettings(t, http.MethodPost, journey.url+"/keys", map[string]any{
		"name": "standby", "public_key": string(ssh.MarshalAuthorizedKey(standby.PublicKey())),
	}, http.StatusCreated)
	source := filepath.Join(t.TempDir(), "payload")
	writeWishCPFile(t, source, bytes.Repeat([]byte("fixture-data"), 1<<20))
	destination := filepath.Join(target.root, "dest")
	prior := []byte("prior contents")
	writeWishCPFile(t, destination, prior)
	for i, test := range []struct {
		name string
		stop func(*testing.T, *exec.Cmd)
	}{
		{"interrupt", func(t *testing.T, cmd *exec.Cmd) {
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
		}},
		{"revocation", func(t *testing.T, _ *exec.Cmd) {
			fingerprint := ssh.FingerprintSHA256(journey.caller.PublicKey())
			requestWishSettings(t, http.MethodDelete, journey.url+"/keys?fingerprint="+url.QueryEscape(fingerprint), nil, http.StatusOK)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(journey.ctx, 7*time.Second)
			defer cancel()
			cmd := newWishProcess(ctx, journey.bin, journey.env, "wish", "cp", source, "slow:dest")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			cmd.WaitDelay = time.Second
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			var waitErr error
			go func() {
				waitErr = cmd.Wait()
				close(done)
			}()
			defer func() {
				cancel()
				<-done
			}()
			waitWishCP(t, ctx, func() bool { return target.execs.Load() == int64(i+1) && target.conns.Load() == 1 })
			test.stop(t, cmd)
			<-done
			var exited *exec.ExitError
			if !errors.As(waitErr, &exited) || exited.ExitCode() <= 0 || ctx.Err() != nil {
				t.Fatalf("%s: client did not report failed transfer: %v stderr=%q", test.name, waitErr, &stderr)
			}
			waitWishCP(t, ctx, func() bool { return target.conns.Load() == 0 })
			readWishCPFile(t, destination, prior)
		})
	}
}

func waitWishCP(t *testing.T, ctx context.Context, check func() bool) {
	t.Helper()
	for !check() {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for the fixture target connection")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func requireWishCPRsync(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("loopback fixtures require a POSIX target shell and filenames")
	}
	binary, err := exec.LookPath("rsync")
	if err != nil {
		t.Skip("native rsync is not installed")
	}
	return binary
}

func installWishCPRsync(t *testing.T, journey wishDataJourney, rsync string) {
	t.Helper()
	for _, line := range journey.env {
		if dir, ok := strings.CutPrefix(line, "PATH="); ok {
			if err := os.Symlink(rsync, filepath.Join(dir, "rsync")); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("fixture missing PATH")
}

func addWishCPTarget(t *testing.T, s *store.Store, name string, target *cliTestSSHServer, password string) model.SSHProfile {
	t.Helper()
	host, rawPort, err := net.SplitHostPort(target.addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.CreateSSH(context.Background(), model.SSHProfile{Name: name, Host: host, Port: port,
		Username: "fixture", Password: []byte(password), JumpConnectionIDs: "[]"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func writeWishCPTargetPins(t *testing.T, home string, targets ...*cliTestSSHServer) {
	t.Helper()
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var pins strings.Builder
	for _, target := range targets {
		pins.WriteString(knownhosts.Line([]string{target.addr}, target.hostKey) + "\n")
	}
	writeWishCPFile(t, filepath.Join(dir, "known_hosts"), []byte(pins.String()))
}

func writeWishCPFile(t *testing.T, name string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(name, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readWishCPFile(t *testing.T, name string, want []byte) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("%q contents mismatch (%d bytes, want %d)", name, len(b), len(want))
	}
}
