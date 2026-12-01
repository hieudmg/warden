package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	var fullTargetClose atomic.Bool
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		s.directTCPIP = func(ch ssh.NewChannel) {
			targetDials.Add(1)
			wishPortWatchTargetDialWithClose(ch, allowed, app.Addr().String(), fullTargetClose.Load())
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
	otherCaller := dialRawPortWatch(t, j, other)
	id := openRawPortWatch(t, owner)
	otherID := openRawPortWatch(t, otherCaller)
	for _, tc := range []struct {
		signer  ssh.Signer
		command string
		want    int
	}{
		{other, wishwire.EncodePortWatchRelay(id, allowed), 1},
		{j.caller, wishwire.EncodePortWatchRelay(otherID, allowed), 1},
		{j.caller, wishwire.EncodePortWatchRelay(wishwire.PortWatchID{}, allowed), 1},
		{j.caller, wishwire.EncodePortWatchRelay(id, 3001), 1},
		{j.caller, wishwire.EncodePortWatchRelay(id, 3002), 1},
		{j.caller, wishwire.EncodePortWatchRelay(id, 3003), 1},
		{j.caller, wishwire.EncodePortWatchRelay(id, 3004), 1},
		{j.caller, wishwire.EncodePortWatchRelay(id, allowed) + " 127.0.0.1", 2},
	} {
		relay := dialRawPortWatch(t, j, tc.signer)
		expectRawPortWatchRefusal(t, relay, tc.command, tc.want)
		relay.Close()
	}
	if targetDials.Load() != 0 {
		t.Fatalf("refused relays reached the target: %d", targetDials.Load())
	}
	if conn, err := owner.Dial("tcp", "127.0.0.1:3000"); err == nil {
		conn.Close()
		t.Fatal("Wish accepted a generic forwarding channel")
	}
	// Both watches use the same target port independently. Drop only the
	// first control transport while its relay and the other are active.
	_, one := rawPortWatchRelayAt(t, dialRawPortWatch(t, j, j.caller), id, allowed)
	_, two := rawPortWatchRelayAt(t, dialRawPortWatch(t, j, other), otherID, allowed)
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
	fullTargetClose.Store(true)
	finishedConn := dialRawPortWatch(t, j, other)
	finished, out := rawPortWatchRelayAt(t, finishedConn, otherID, allowed)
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
	if sibling, err := finishedConn.NewSession(); err == nil {
		sibling.Close()
		t.Fatal("completed relay transport was reused for another session")
	}
}

func TestWishPortWatchRelayTransportRejectsMultiplexing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX target shell")
	}
	const rowA = "LISTEN 0 5 127.0.0.1:3000 0.0.0.0:*"
	const rowB = "LISTEN 0 5 127.0.0.1:3001 0.0.0.0:*"
	remote := make(chan *net.TCPConn, 3)
	app := newWishPortWatchApp(t, remote)
	const password = "target-only"
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		s.directTCPIP = func(ch ssh.NewChannel) {
			var request struct {
				Host       string
				Port       uint32
				Origin     string
				OriginPort uint32
			}
			if ssh.Unmarshal(ch.ExtraData(), &request) != nil || (request.Port != 3000 && request.Port != 3001) {
				_ = ch.Reject(ssh.Prohibited, "not fixture loopback")
				return
			}
			wishPortWatchTargetDial(ch, int(request.Port), app.Addr().String())
		}
		wishPortWatchSS(t, s, rowA+"\n"+rowB)
	})
	j := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "watched", target, password)
		writeWishCPTargetPins(t, home, target)
	})
	control := dialRawPortWatch(t, j, j.caller)
	id, watch, ports := startRawPortWatch(t, control, "3000-3001")
	if len(ports) != 2 {
		t.Fatalf("first watch grants = %v", ports)
	}
	otherID, otherWatch, ports := startRawPortWatch(t, control, "3001")
	if len(ports) != 1 {
		t.Fatalf("sibling watch grants = %v", ports)
	}

	// A session opened alongside control channels cannot turn this shared
	// connection into one that a disappearing relay is allowed to close.
	multiplexed, err := control.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer multiplexed.Close()
	if err := multiplexed.Start(wishwire.EncodePortWatchRelay(id, 3000)); err == nil {
		t.Fatal("relay exec admitted on a shared control transport")
	}

	removedConn := dialRawPortWatch(t, j, j.caller)
	_, removed := rawPortWatchRelayAt(t, removedConn, id, 3000)
	removedPeer := waitPortWatchApp(t, remote)
	defer removedPeer.Close()
	if sibling, err := removedConn.NewSession(); err == nil {
		sibling.Close()
		t.Fatal("dedicated relay transport accepted a sibling session")
	}
	keptConn := dialRawPortWatch(t, j, j.caller)
	_, kept := rawPortWatchRelayAt(t, keptConn, id, 3001)
	keptPeer := waitPortWatchApp(t, remote)
	defer keptPeer.Close()

	setWishPortWatchRows(t, target, rowB)
	deadline := time.Now().Add(5 * time.Second)
	for {
		ports, err := wishwire.ReadPortWatchSnapshot(watch)
		if err != nil {
			t.Fatalf("watch stopped on port disappearance: %v", err)
		}
		if _, exists := ports[3000]; !exists {
			if _, exists := ports[3001]; !exists {
				t.Fatal("watch lost unaffected port")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("disappearance was not observed")
		}
	}
	if _, err := removed.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("removed relay still open: %v", err)
	}
	if _, err := removedPeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("removed target stream still open: %v", err)
	}
	if ports, err := wishwire.ReadPortWatchSnapshot(otherWatch); err != nil || len(ports) != 1 {
		t.Fatalf("sibling watch lost control: %v, %v", ports, err)
	}
	if _, err := io.WriteString(keptPeer, "kept"); err != nil {
		t.Fatal(err)
	}
	if got := readRawPortWatch(t, kept, 4); got != "kept" {
		t.Fatalf("unaffected existing relay returned %q", got)
	}
	_, newRelay := rawPortWatchRelayAt(t, dialRawPortWatch(t, j, j.caller), otherID, 3001)
	newPeer := waitPortWatchApp(t, remote)
	defer newPeer.Close()
	if _, err := io.WriteString(newPeer, "new"); err != nil {
		t.Fatal(err)
	}
	if got := readRawPortWatch(t, newRelay, 3); got != "new" {
		t.Fatalf("unaffected new relay returned %q", got)
	}
}

func TestWishPortWatchRelayDrainLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX target shell")
	}
	const port = 3000
	const password = "target-only"
	body := []byte("late caller input")
	type targetDrain struct {
		staged chan []byte
		flush  chan struct{}
		closed chan struct{}
	}
	drains := make(chan targetDrain, 1)
	remote := make(chan *net.TCPConn, 1)
	app := newWishPortWatchApp(t, remote)
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		s.directTCPIP = func(ch ssh.NewChannel) {
			var drain targetDrain
			select {
			case drain = <-drains:
			default:
				_ = ch.Reject(ssh.Prohibited, "no drain fixture")
				return
			}
			defer close(drain.closed)
			wishPortWatchTargetRelay(ch, port, app.Addr().String(), false, func(dst io.Writer, src io.Reader, closed <-chan struct{}) error {
				// Receive all SSH data and EOF, but don't flush the
				// final bytes to the TCP app until the test releases us.
				b, err := io.ReadAll(io.LimitReader(src, int64(len(body)+1)))
				if err != nil {
					return err
				}
				drain.staged <- b
				select {
				case <-drain.flush:
					_, err := dst.Write(b)
					return err
				case <-closed:
					return net.ErrClosed
				}
			})
		}
		wishPortWatchSS(t, s, fmt.Sprintf("LISTEN 0 5 127.0.0.1:%d 0.0.0.0:*", port))
	})
	j := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "watched", target, password)
		writeWishCPTargetPins(t, home, target)
	})
	standby, _ := wishTestKey(t)
	requestWishSettings(t, http.MethodPost, j.url+"/keys", map[string]any{
		"name": "standby", "public_key": string(ssh.MarshalAuthorizedKey(standby.PublicKey())),
	}, http.StatusCreated)
	id := openRawPortWatch(t, dialRawPortWatch(t, j, j.caller))
	for _, name := range []string{"clean", "timeout", "revoked"} {
		t.Run(name, func(t *testing.T) {
			drain := targetDrain{make(chan []byte, 1), make(chan struct{}), make(chan struct{})}
			drains <- drain
			session, input, output := startRawPortWatchRelay(t, dialRawPortWatch(t, j, j.caller), id, port)
			peer := waitPortWatchApp(t, remote)
			defer peer.Close()
			if _, err := io.WriteString(peer, "target greeting"); err != nil {
				t.Fatal(err)
			}
			if err := peer.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(output); err != nil || string(b) != "target greeting" {
				t.Fatalf("did not see the target half-close: %q, %v", b, err)
			}
			if _, err := input.Write(body); err != nil {
				t.Fatal(err)
			}
			if err := input.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case b := <-drain.staged:
				if !bytes.Equal(b, body) {
					t.Fatalf("target SSH input before drain = %q", b)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("target did not see SSH EOF")
			}

			if name != "clean" {
				deadline := 7 * time.Second
				if name == "revoked" {
					fp := ssh.FingerprintSHA256(j.caller.PublicKey())
					requestWishSettings(t, http.MethodDelete, j.url+"/keys?fingerprint="+url.QueryEscape(fp), nil, http.StatusOK)
					deadline = 2 * time.Second
				}
				select {
				case <-drain.closed:
				case <-time.After(deadline):
					t.Fatalf("%s did not abort the pending target drain", name)
				}
				if b, err := io.ReadAll(peer); err != nil || len(b) != 0 {
					t.Fatalf("%s stream delivered pending input: %q, %v", name, b, err)
				}
				err := session.Wait()
				if err == nil {
					t.Fatalf("%s stream reported success", name)
				}
				if name == "timeout" {
					var exit *ssh.ExitError
					if !errors.As(err, &exit) || exit.ExitStatus() != 1 {
						t.Fatalf("drain timeout did not report failure on the live caller connection: %v", err)
					}
				}
				return
			}

			// The drain is gated on this side of the SSH EOF. The Hub
			// must not send SSH CLOSE while the target still owns bytes.
			select {
			case <-drain.closed:
				t.Fatal("Wish closed the target channel before the TCP tail could drain")
			case <-time.After(200 * time.Millisecond):
			}
			close(drain.flush)
			if b, err := io.ReadAll(peer); err != nil || !bytes.Equal(b, body) {
				t.Fatalf("target TCP tail = %q, %v; want %q", b, err, body)
			}
			if err := session.Wait(); err != nil {
				t.Fatalf("orderly drain didn't complete: %v", err)
			}
		})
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
	id, _, ports := startRawPortWatch(t, caller, "3000-3003")
	if _, ok := ports[3000]; !ok || len(ports) != 1 {
		t.Fatalf("grants = %v", ports)
	}
	return id
}

func startRawPortWatch(t *testing.T, caller *ssh.Client, ranges string) (wishwire.PortWatchID, io.Reader, map[int]string) {
	t.Helper()
	s, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Stdin = wishwire.Fields([]byte("watched"), []byte(ranges), []byte{0})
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
	if err != nil {
		t.Fatalf("read initial grants: %v", err)
	}
	return id, stdout, ports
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

func rawPortWatchRelayAt(t *testing.T, caller *ssh.Client, id wishwire.PortWatchID, port int) (*ssh.Session, io.Reader) {
	t.Helper()
	s, _, out := startRawPortWatchRelay(t, caller, id, port)
	return s, out
}

func startRawPortWatchRelay(t *testing.T, caller *ssh.Client, id wishwire.PortWatchID, port int) (*ssh.Session, io.WriteCloser, io.Reader) {
	t.Helper()
	s, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	in, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(wishwire.EncodePortWatchRelay(id, port)); err != nil {
		t.Fatal(err)
	}
	if got := readRawPortWatch(t, out, 1); !bytes.Equal([]byte(got), []byte{wishwire.PortWatchRelayReady}) {
		t.Fatalf("relay did not grant access: %x", got)
	}
	return s, in, out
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
