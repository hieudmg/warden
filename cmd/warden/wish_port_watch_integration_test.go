package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/store"
)

func TestWishPortWatchNativeConcurrentRelayAndRevocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX target shell")
	}
	addr := reserveWishAddress(t)
	_, portText, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portText)
	remote := make(chan *net.TCPConn, 4)
	app := newWishPortWatchApp(t, remote)
	const password = "port-watch-target-only"
	var targetStreams atomic.Int64
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		s.directTCPIP = func(ch ssh.NewChannel) {
			targetStreams.Add(1)
			defer targetStreams.Add(-1)
			wishPortWatchTargetDial(ch, port, app.Addr().String())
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

	ctx, cancel := context.WithTimeout(j.ctx, 15*time.Second)
	cmd := newWishProcess(ctx, j.bin, j.env, "wish", "port-watch", "watched", portText)
	// Child writes to a file, so readiness and diagnostics are observable
	// without sharing a bytes.Buffer with os/exec's writer.
	output, err := os.Create(filepath.Join(t.TempDir(), "watch.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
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
	logs := func() []byte {
		b, _ := os.ReadFile(output.Name())
		return b
	}
	for !bytes.Contains(logs(), []byte("forwarding http://"+addr+"/")) {
		select {
		case err := <-done:
			done = nil
			t.Fatalf("watch stopped before forwarding: %v\n%s", err, logs())
		case <-ctx.Done():
			t.Fatalf("no forwarding: %s", logs())
		case <-time.After(10 * time.Millisecond):
		}
	}

	for i := range 12 {
		t.Run(fmt.Sprintf("target half closes first %d", i), func(t *testing.T) {
			local, err := net.DialTimeout("tcp4", addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			_ = local.SetDeadline(time.Now().Add(3 * time.Second))
			peer := waitPortWatchApp(t, remote)
			defer peer.Close()

			if _, err := io.WriteString(peer, "target greeting"); err != nil {
				t.Fatal(err)
			}
			if err := peer.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			// The peer intentionally remains open for reads. Seeing EOF here
			// must not depend on finishing the caller's write half.
			if got, err := io.ReadAll(local); err != nil || string(got) != "target greeting" {
				t.Fatalf("local did not receive target bytes and directional EOF: %q, %v", got, err)
			}
			want := bytes.Repeat([]byte{byte(i), 0, 255, 'x'}, 16<<10)
			if i%2 == 0 {
				want = []byte("late caller input")
			}
			if _, err := local.Write(want); err != nil {
				t.Fatal(err)
			}
			if err := local.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(peer); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("target did not receive caller bytes and EOF after CloseWrite: got %d bytes, want %d, equal=%t, err=%v",
					len(got), len(want), bytes.Equal(got, want), err)
			}
		})
	}

	// Open both before making either request. Require each request's EOF
	// before replying, then keep both accepted streams open for revocation.
	locals := make([]*net.TCPConn, 2)
	for i := range locals {
		conn, err := net.DialTimeout("tcp4", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		locals[i] = conn.(*net.TCPConn)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(conn, "request %d\n", i); err != nil {
			t.Fatal(err)
		}
		if err := locals[i].CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	upstreams := make([]*net.TCPConn, 2)
	for i := range upstreams {
		select {
		case upstream := <-remote:
			upstreams[i] = upstream
			defer upstream.Close()
			_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
			payload, err := io.ReadAll(upstream)
			if err != nil || !bytes.HasPrefix(payload, []byte("request ")) {
				t.Fatalf("target did not see data and EOF: %q, %v", payload, err)
			}
			if _, err := upstream.Write(payload); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("missing concurrent target stream")
		}
	}
	for i, local := range locals {
		want := fmt.Sprintf("request %d\n", i)
		b := make([]byte, len(want))
		if _, err := io.ReadFull(local, b); err != nil || string(b) != want {
			t.Fatalf("local stream %d = %q, %v", i, b, err)
		}
	}

	fingerprint := ssh.FingerprintSHA256(j.caller.PublicKey())
	requestWishSettings(t, http.MethodDelete, j.url+"/keys?fingerprint="+url.QueryEscape(fingerprint), nil, http.StatusOK)
	select {
	case err := <-done:
		done = nil
		if err == nil {
			t.Fatalf("revoked watch reported success: %s", logs())
		}
	case <-ctx.Done():
		t.Fatalf("revoked watch did not exit: %s", logs())
	}
	for i, local := range locals {
		_ = local.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := local.Read(make([]byte, 1)); err == nil || wishPortWatchTimeout(err) {
			t.Fatalf("revocation did not close stream %d: %v", i, err)
		}
	}
	// The target relay handlers must exit even though the fixture
	// applications still have the write side open.
	waitWishCP(t, ctx, func() bool { return target.conns.Load() == 0 && targetStreams.Load() == 0 })
	rebound, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("revocation left caller listener bound: %v", err)
	}
	rebound.Close()
}

func wishPortWatchTimeout(err error) bool {
	e, ok := err.(net.Error)
	return ok && e.Timeout()
}

func newWishPortWatchApp(t *testing.T, accepted chan<- *net.TCPConn) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- conn.(*net.TCPConn):
			default:
				conn.Close()
			}
		}
	}()
	return ln
}

// The fixture gives the target a separate port namespace without requiring
// namespace privileges. Only this exact target loopback address is mapped.
func wishPortWatchTargetDial(offer ssh.NewChannel, port int, appAddr string) {
	wishPortWatchTargetDialWithClose(offer, port, appAddr, false)
}

func wishPortWatchTargetDialWithClose(offer ssh.NewChannel, port int, appAddr string, closeChannelOnEOF bool) {
	wishPortWatchTargetRelay(offer, port, appAddr, closeChannelOnEOF, nil)
}

func wishPortWatchTargetRelay(offer ssh.NewChannel, port int, appAddr string, closeChannelOnEOF bool,
	copyInput func(io.Writer, io.Reader, <-chan struct{}) error) {
	var request struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if ssh.Unmarshal(offer.ExtraData(), &request) != nil || request.Host != "127.0.0.1" || int(request.Port) != port {
		offer.Reject(ssh.Prohibited, "not fixture loopback")
		return
	}
	out, err := net.DialTimeout("tcp4", appAddr, time.Second)
	if err != nil {
		offer.Reject(ssh.ConnectionFailed, "not listening")
		return
	}
	defer out.Close()
	ch, requests, err := offer.Accept()
	if err != nil {
		return
	}
	closed := make(chan struct{})
	go func() {
		ssh.DiscardRequests(requests)
		// Full SSH CLOSE aborts pending TCP I/O; directional EOF does not.
		out.Close()
		close(closed)
	}()
	defer func() {
		_ = ch.Close()
		<-closed
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var err error
		if copyInput == nil {
			_, err = io.Copy(out, ch)
		} else {
			err = copyInput(out, ch, closed)
		}
		if err != nil {
			_ = out.Close()
			_ = ch.Close()
			return
		}
		_ = out.(*net.TCPConn).CloseWrite()
	}()
	_, err = io.Copy(ch, out)
	if err != nil || closeChannelOnEOF { // Simulate a target-initiated full SSH close.
		_ = ch.Close()
	} else {
		_ = ch.CloseWrite()
	}
	// The target sends its orderly SSH CLOSE only after its TCP writer
	// has delivered the trailing bytes and propagated the TCP FIN.
	<-done
}

func wishPortWatchSS(t *testing.T, s *cliTestSSHServer, rows string) {
	t.Helper()
	bin := t.TempDir()
	s.execEnv = []string{"PATH=" + bin}
	if err := os.WriteFile(filepath.Join(s.root, "ss-rows"), []byte(rows+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// No real host ss invocation, and no caller-supplied target commands.
	if err := os.WriteFile(filepath.Join(bin, "ss"), []byte("#!/bin/sh\ncase \"$*\" in\n  '-H -4 -ltn'|'-H -4 -ltnp') while IFS= read -r line; do printf '%s\\n' \"$line\"; done < ss-rows;;\n  *) exit 2;;\nesac\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}
