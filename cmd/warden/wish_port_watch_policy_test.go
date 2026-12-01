package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestWishPortWatchRejectsInvalidRangesBeforeConnecting(t *testing.T) {
	for _, args := range [][]string{
		nil, {"profile"}, {"profile", ""}, {"profile", "0"}, {"profile", "3001-3000"},
		{"profile", "1, 2"}, {"profile", "3000", "127.0.0.1"},
	} {
		var out, stderr bytes.Buffer
		code := run(append([]string{"wish", "port-watch"}, args...), &out, &stderr, func(string) (string, bool) {
			t.Error("invalid port watch must not load SSH configuration")
			return "", false
		})
		if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), "wish port-watch") {
			t.Errorf("%q: status=%d stdout=%q stderr=%q", args, code, &out, &stderr)
		}
	}
}

func TestWishPortWatchPlainBindConflictDisappearanceAndDisable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX target shell")
	}
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	addr := occupied.Addr().String()
	port := occupied.Addr().(*net.TCPAddr).Port
	row := fmt.Sprintf("LISTEN 0 5 0.0.0.0:%d 0.0.0.0:*", port)
	remote := make(chan *net.TCPConn, 1)
	app := newWishPortWatchApp(t, remote)
	var streams atomic.Int64
	const password = "target-only"
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		s.directTCPIP = func(ch ssh.NewChannel) {
			streams.Add(1)
			defer streams.Add(-1)
			wishPortWatchTargetDial(ch, port, app.Addr().String())
		}
		wishPortWatchSS(t, s, row)
	})
	j := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "watched", target, password)
		writeWishCPTargetPins(t, home, target)
	})
	ctx, cancel := context.WithTimeout(j.ctx, 18*time.Second)
	output, err := os.Create(filepath.Join(t.TempDir(), "watch.log"))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer output.Close()
	cmd := newWishProcess(ctx, j.bin, j.env, "wish", "port-watch", "watched", strconv.Itoa(port))
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		cancel()
		if done != nil {
			<-done
		}
	}()
	logs := func() string {
		b, _ := os.ReadFile(output.Name())
		return string(b)
	}
	await := func(text string, count int) {
		t.Helper()
		for strings.Count(logs(), text) < count {
			select {
			case err := <-done:
				done = nil
				t.Fatalf("watch stopped before %q: %v\n%s", text, err, logs())
			case <-ctx.Done():
				t.Fatalf("no %q: %s", text, logs())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	await(fmt.Sprintf("cannot forward localhost:%d:", port), 1)
	occupied.Close()
	await("forwarding http://"+addr+"/", 1)

	local, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	select {
	case peer := <-remote:
		defer peer.Close()
	case <-ctx.Done():
		t.Fatal("occupied port did not recover")
	}

	setWishPortWatchRows(t, target, "")
	await("closed http://"+addr+"/ (remote listener stopped)", 1)
	_ = local.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := local.Read(make([]byte, 1)); err == nil || wishPortWatchTimeout(err) {
		t.Fatalf("disappearance left an active stream: %v", err)
	}
	waitWishCP(t, ctx, func() bool { return streams.Load() == 0 && target.conns.Load() == 1 })

	setWishPortWatchRows(t, target, row)
	await("forwarding http://"+addr+"/", 2)
	_, wishPortText, _ := net.SplitHostPort(j.addr)
	wishPort, _ := strconv.Atoi(wishPortText)
	requestWishSettings(t, http.MethodPut, j.url, map[string]any{"port": wishPort, "enabled": false}, http.StatusOK)
	select {
	case err := <-done:
		done = nil
		if err == nil {
			t.Fatalf("disabled watch reported success: %s", logs())
		}
	case <-ctx.Done():
		t.Fatalf("disabled watch did not exit: %s", logs())
	}
	if strings.ContainsRune(logs(), '\x1b') || !strings.Contains(logs(), "port-watch: watching") {
		t.Fatalf("redirected output was not plain: %q", logs())
	}
	waitWishCP(t, ctx, func() bool { return target.conns.Load() == 0 })
	if ln, err := net.Listen("tcp4", addr); err != nil {
		t.Fatalf("disable left listener bound: %v", err)
	} else {
		ln.Close()
	}
}

func TestWishPortWatchOwnershipAndObservedLoopbackRefusal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX target shell")
	}
	const password = "target-only"
	remote := make(chan *net.TCPConn, 2)
	app := newWishPortWatchApp(t, remote)
	const allowed = 3000
	var targetDials atomic.Int64
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		s.directTCPIP = func(ch ssh.NewChannel) {
			targetDials.Add(1)
			wishPortWatchTargetDial(ch, allowed, app.Addr().String())
		}
		wishPortWatchSS(t, s, "LISTEN 0 5 127.0.0.1:3000 0.0.0.0:*\n"+
			"LISTEN 0 5 127.0.0.2:3001 0.0.0.0:*\n"+
			"LISTEN 0 5 [::1]:3002 [::]:*\n"+
			"LISTEN 0 5 127.0.0.1:3004 0.0.0.0:*")
	})
	unpinned := newCLITestSSHServer(t, password)
	j := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "watched", target, password)
		p := addWishCPTarget(t, s, "archived", target, password)
		if err := s.SetSSHArchived(context.Background(), p.ID, true); err != nil {
			t.Fatal(err)
		}
		addWishCPTarget(t, s, "unpinned", unpinned, password)
		writeWishCPTargetPins(t, home, target)
	})
	for profile, diagnostic := range map[string]string{"archive": "connection not found", "archived": "connection not found", "unpinned": "host trust"} {
		code, _, stderr := j.invoke(t, nil, "wish", "port-watch", profile, "3000-3003")
		if code != 1 || !strings.Contains(stderr, diagnostic) {
			t.Errorf("%s: exit=%d, stderr=%q", profile, code, stderr)
		}
	}
	if unpinned.execs.Load() != 0 || target.execs.Load() != 0 {
		t.Fatal("refused profiles reached a target exec")
	}

	other, _ := wishTestKey(t)
	requestWishSettings(t, http.MethodPost, j.url+"/keys", map[string]any{
		"name": "other", "public_key": string(ssh.MarshalAuthorizedKey(other.PublicKey())),
	}, http.StatusCreated)
	owner := dialRawPortWatch(t, j, j.caller)
	ownerRelay := dialRawPortWatch(t, j, j.caller)
	otherCaller := dialRawPortWatch(t, j, other)
	id := openRawPortWatch(t, owner)
	otherID := openRawPortWatch(t, otherCaller)
	for _, tc := range []struct {
		caller  *ssh.Client
		command string
		want    int
	}{
		{otherCaller, wishwire.EncodePortWatchRelay(id, allowed), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(otherID, allowed), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(wishwire.PortWatchID{}, allowed), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(id, 3001), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(id, 3002), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(id, 3003), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(id, 3004), 1},
		{ownerRelay, wishwire.EncodePortWatchRelay(id, allowed) + " 127.0.0.1", 2},
	} {
		expectRawPortWatchRefusal(t, tc.caller, tc.command, tc.want)
	}
	if targetDials.Load() != 0 {
		t.Fatalf("refused relays reached the target: %d", targetDials.Load())
	}
	if conn, err := ownerRelay.Dial("tcp", "127.0.0.1:3000"); err == nil {
		conn.Close()
		t.Fatal("Wish accepted a generic forwarding channel")
	}
	// Both watches use the same target port independently. Drop only the
	// first control transport while its relay and the other are active.
	_, one := rawPortWatchRelay(t, ownerRelay, id)
	_, two := rawPortWatchRelay(t, otherCaller, otherID)
	peer1, peer2 := waitPortWatchApp(t, remote), waitPortWatchApp(t, remote)
	defer peer1.Close()
	defer peer2.Close()
	if _, err := io.WriteString(peer1, "one"); err != nil {
		t.Fatal(err)
	}
	if got := readRawPortWatch(t, one, 3); got != "one" {
		t.Fatalf("first watch received %q", got)
	}
	owner.Close()
	if _, err := one.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("disconnect of first control did not end its relay: %v", err)
	}
	if _, err := io.WriteString(peer2, "two"); err != nil {
		t.Fatal(err)
	}
	if got := readRawPortWatch(t, two, 3); got != "two" {
		t.Fatalf("other watch was disrupted: %q", got)
	}
	retry := dialRawPortWatch(t, j, j.caller)
	expectRawPortWatchRefusal(t, retry, wishwire.EncodePortWatchRelay(id, allowed), 1)

	// A target can close entirely without waiting for local EOF. Deliver
	// its final bytes and finish the relay even with caller stdin open.
	finished, out := rawPortWatchRelay(t, otherCaller, otherID)
	peer3 := waitPortWatchApp(t, remote)
	if _, err := io.WriteString(peer3, "target closed first"); err != nil {
		peer3.Close()
		t.Fatal(err)
	}
	peer3.Close()
	if b, err := io.ReadAll(out); err != nil || string(b) != "target closed first" {
		t.Fatalf("final TCP bytes = %q, %v", b, err)
	}
	if err := finished.Wait(); err != nil {
		t.Fatalf("target close left the Wish relay running: %v", err)
	}
}

func dialRawPortWatch(t *testing.T, j wishDataJourney, signer ssh.Signer) *ssh.Client {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", j.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(12 * time.Second))
	conn, chans, reqs, err := ssh.NewClientConn(raw, j.addr, &ssh.ClientConfig{
		User: "warden", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(j.host),
	})
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	client := ssh.NewClient(conn, chans, reqs)
	t.Cleanup(func() { client.Close() })
	return client
}

func openRawPortWatch(t *testing.T, caller *ssh.Client) wishwire.PortWatchID {
	t.Helper()
	s, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Stdin = wishwire.Fields([]byte("watched"), []byte("3000-3003"), []byte{0})
	stdout, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(wishwire.PortWatchExec); err != nil {
		t.Fatal(err)
	}
	var id wishwire.PortWatchID
	data, err := wishwire.ReadField(stdout, uint32(len(id)))
	if err != nil || len(data) != len(id) {
		t.Fatalf("no watch ID: %v", err)
	}
	copy(id[:], data)
	ports, err := wishwire.ReadPortWatchSnapshot(stdout)
	if _, ok := ports[3000]; err != nil || !ok || len(ports) != 1 {
		t.Fatalf("grants = %v, %v", ports, err)
	}
	return id
}

func expectRawPortWatchRefusal(t *testing.T, caller *ssh.Client, command string, want int) {
	t.Helper()
	s, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.Output(command)
	var exited *ssh.ExitError
	if len(b) != 0 || !errors.As(err, &exited) || exited.ExitStatus() != want {
		t.Fatalf("relay not refused: output=%x, err=%v", b, err)
	}
}

func rawPortWatchRelay(t *testing.T, caller *ssh.Client, id wishwire.PortWatchID) (*ssh.Session, io.Reader) {
	t.Helper()
	s, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	// Keep both directions open until the tests deliberately disconnect.
	in, hold := io.Pipe()
	t.Cleanup(func() { hold.Close(); in.Close() })
	s.Stdin = in
	out, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(wishwire.EncodePortWatchRelay(id, 3000)); err != nil {
		t.Fatal(err)
	}
	if got := readRawPortWatch(t, out, 1); !bytes.Equal([]byte(got), []byte{wishwire.PortWatchRelayReady}) {
		t.Fatalf("relay did not grant access: %x", got)
	}
	return s, out
}

func readRawPortWatch(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		t.Fatal(err)
	}
	return string(p)
}

func waitPortWatchApp(t *testing.T, remote <-chan *net.TCPConn) *net.TCPConn {
	t.Helper()
	select {
	case conn := <-remote:
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		return conn
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not reach fixture app")
		return nil
	}
}

func setWishPortWatchRows(t *testing.T, s *cliTestSSHServer, rows string) {
	t.Helper()
	stage := filepath.Join(s.root, "next-ss-rows")
	if err := os.WriteFile(stage, []byte(rows+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(stage, filepath.Join(s.root, "ss-rows")); err != nil {
		t.Fatal(err)
	}
}
