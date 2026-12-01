package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"warden/internal/store"
)

func TestWishPortWatchNativeTTYReportsSanitizedProcessesAndQuits(t *testing.T) {
	addr := reserveWishAddress(t)
	_, port, _ := net.SplitHostPort(addr)
	const password = "target-only"
	target := newCLITestSSHServer(t, password, func(s *cliTestSSHServer) {
		row := fmt.Sprintf("LISTEN 0 5 127.0.0.1:%s 0.0.0.0:* users:((\"fixture\x1b]777;bad\x07\u202e\",pid=1,fd=2))", port)
		wishPortWatchSS(t, s, row)
	})
	j := startWishDataJourney(t, func(s *store.Store, home string) {
		addWishCPTarget(t, s, "watched", target, password)
		writeWishCPTargetPins(t, home, target)
	})
	ctx, cancel := context.WithTimeout(j.ctx, 15*time.Second)
	defer cancel()
	cmd := newWishProcess(ctx, j.bin, append(j.env, "TERM=xterm"), "wish", "port-watch", "watched", port)
	tty := startWishNativePTY(t, cmd)
	tty.await(t, "Host process name")
	tty.await(t, "http://"+addr+"/")
	tty.await(t, "fixture]777;bad")
	if out := tty.output(); strings.Contains(out, "\x1b]777;bad") || strings.ContainsRune(out, '\u202e') {
		t.Fatalf("unsafe target process metadata in output: %q", out)
	}
	tty.send(t, "q")
	tty.wait(t, 0)
	waitWishCP(t, ctx, func() bool { return target.conns.Load() == 0 })
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("TUI quit did not release the caller listener: %v", err)
	}
	ln.Close()
}
