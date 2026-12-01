package portwatch

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParsePortRanges(t *testing.T) {
	ranges, err := ParsePortRanges("3000,5000-6000,9999-12222")
	if err != nil {
		t.Fatalf("ParsePortRanges: %v", err)
	}
	for _, port := range []int{3000, 5000, 5500, 6000, 9999, 12222} {
		if !ranges.Contains(port) {
			t.Errorf("Contains(%d) = false, want true", port)
		}
	}
	for _, port := range []int{2999, 3001, 4999, 6001, 9998, 12223} {
		if ranges.Contains(port) {
			t.Errorf("Contains(%d) = true, want false", port)
		}
	}
}

func TestParsePortRangesRejectsInvalidInput(t *testing.T) {
	for _, input := range []string{"", "0", "65536", "6000-5000", "1-", "-2", "1,,2", "1-2-3", " 80", "80 "} {
		t.Run(input, func(t *testing.T) {
			if _, err := ParsePortRanges(input); err == nil {
				t.Fatalf("ParsePortRanges(%q) succeeded, want error", input)
			}
		})
	}
}

func TestParseListeningPorts(t *testing.T) {
	output := "LISTEN 0 128 127.0.0.1:3000 0.0.0.0:*\n" +
		"LISTEN 0 128 [::]:5000 [::]:*\n" +
		"LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n" +
		"ESTAB 0 0 127.0.0.1:6000 127.0.0.1:80\n"
	got, err := ParseIPv4LoopbackListeners(output, false)
	if err != nil {
		t.Fatalf("ParseIPv4LoopbackListeners: %v", err)
	}
	if want := (map[int]string{3000: "", 8080: ""}); !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseIPv4LoopbackListeners = %v, want %v", got, want)
	}
}

func TestParseListeningPortsProcessMetadata(t *testing.T) {
	fixture := "LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:((\"node worker\",pid=8421,fd=22),(\"node worker\",pid=8419,fd=22))\n" +
		"LISTEN 0 511 0.0.0.0:3000 0.0.0.0:* users:((\"api\x1b\u009b\u202e\",pid=8490,fd=9))\n" +
		"LISTEN 0 128 192.0.2.12:443 0.0.0.0:*\n" +
		"LISTEN 0 128 *:8080 *:* users:((\"zeta\",pid=325,fd=3),(\"alpha\",pid=324,fd=4))\n" +
		"LISTEN 0 128 127.0.0.1:9000 0.0.0.0:* users:((unreadable))\n" +
		"LISTEN 0 128 127.0.0.1:9500 0.0.0.0:* users:((\"extra\",pid=77,fd=3))\n" +
		"ESTAB 0 0 127.0.0.1:6000 127.0.0.1:80 users:((\"curl\",pid=435,fd=4))\n"
	want := map[int]string{3000: "api", 8080: "alpha", 9000: "", 9500: "extra"}
	if got, err := ParseIPv4LoopbackListeners(fixture, true); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("process scan = %v, %v; want %v", got, err, want)
	}
}

func TestParseListeningPortsRejectsMalformedListenRow(t *testing.T) {
	if _, err := ParseIPv4LoopbackListeners("LISTEN 0 128 missing-port 0.0.0.0:*\n", false); err == nil {
		t.Fatal("ParseIPv4LoopbackListeners succeeded on malformed LISTEN row, want error")
	}
}

func TestPortForwardRelaysAndBindsLoopback(t *testing.T) {
	port := unusedLocalPort(t)
	forward, err := newHostedForward(context.Background(), port, echoHostedRelay, make(chan struct{}, 1))
	if err != nil {
		t.Fatalf("newHostedForward: %v", err)
	}
	address := forward.listener.Addr().String()
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", address, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("forward bound to %q, want 127.0.0.1", host)
	}

	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("connect to forwarded port: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("echo")); err != nil {
		t.Fatalf("write to forwarded port: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read forwarded response: %v", err)
	}
	if string(got) != "echo" {
		t.Fatalf("forwarded response = %q, want echo", got)
	}
	if err := forward.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		t.Fatalf("connection to %s succeeded after Close", address)
	}
}

func TestWatchPortsClosesForwardWhenRemotePortDisappears(t *testing.T) {
	port := unusedLocalPort(t)
	ranges, err := ParsePortRanges(strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scans := 0
	scan := func(context.Context) (map[int]string, error) {
		scans++
		switch scans {
		case 1:
			return map[int]string{port: "node"}, nil
		case 2:
			return nil, nil
		default:
			cancel()
			return nil, nil
		}
	}
	var stdout, stderr strings.Builder
	if err := reconcilePorts(ctx, scan, ranges, openTestForward(ctx), &stdout, &stderr, nil); err != nil {
		t.Fatalf("watchPorts: %v", err)
	}
	localURL := "http://127.0.0.1:" + strconv.Itoa(port) + "/"
	wantOutput := "forwarding " + localURL + " -> 127.0.0.1:" + strconv.Itoa(port) + "\n" +
		"closed " + localURL + " (remote listener stopped)\n"
	if got := stdout.String(); got != wantOutput {
		t.Fatalf("stdout = %q, want %q", got, wantOutput)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if _, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		t.Fatalf("connection to %s succeeded after remote port disappeared", address)
	}
}

func TestWatchPortsStopsAndClosesForwardsWhenListenerScanFails(t *testing.T) {
	port := unusedLocalPort(t)
	ranges, err := ParsePortRanges(strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("remote command exited with status 127: ss: not found")
	scans := 0
	scan := func(context.Context) (map[int]string, error) {
		scans++
		if scans == 1 {
			return map[int]string{port: ""}, nil
		}
		return nil, cause
	}
	var stdout, stderr strings.Builder
	err = reconcilePorts(context.Background(), scan, ranges, openTestForward(context.Background()), &stdout, &stderr, nil)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "inspect remote TCP listeners") {
		t.Fatalf("watchPorts error = %v, want wrapped ss failure", err)
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if _, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		t.Fatalf("connection to %s succeeded after listener scan failed", address)
	}
}

func TestHostedForwardCancelsAndJoinsRelay(t *testing.T) {
	started, finished := make(chan struct{}), make(chan struct{})
	forward, err := newHostedForward(context.Background(), unusedLocalPort(t), func(ctx context.Context, _ *net.TCPConn, _ int) {
		close(started)
		defer close(finished)
		<-ctx.Done()
	}, make(chan struct{}, 1))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", forward.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("relay did not start")
	}
	closed := make(chan struct{})
	go func() { _ = forward.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("forward did not close")
	}
	select {
	case <-finished:
	default:
		t.Fatal("forward closed before joining relay")
	}
}

func TestWatchPortsReportsLocalBindConflictAndKeepsWatching(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	_, rawPort, err := net.SplitHostPort(occupied.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(rawPort)
	ranges, err := ParsePortRanges(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scans := 0
	scan := func(context.Context) (map[int]string, error) {
		scans++
		if scans > 1 {
			cancel()
		}
		return map[int]string{port: ""}, nil
	}
	var stdout, stderr strings.Builder
	if err := reconcilePorts(ctx, scan, ranges, openTestForward(ctx), &stdout, &stderr, nil); err != nil {
		t.Fatalf("watchPorts: %v", err)
	}
	if scans < 2 {
		t.Fatalf("scan calls = %d, want watcher to continue after bind conflict", scans)
	}
	if got := stderr.String(); strings.Count(got, "cannot forward localhost:") != 1 {
		t.Fatalf("stderr = %q, want one local bind conflict warning", got)
	}
}

func unusedLocalPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, rawPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func echoHostedRelay(_ context.Context, conn *net.TCPConn, _ int) {
	_, _ = io.Copy(conn, conn)
}

func openTestForward(ctx context.Context) func(int) (io.Closer, error) {
	slots := make(chan struct{}, 8)
	return func(port int) (io.Closer, error) {
		return newHostedForward(ctx, port, echoHostedRelay, slots)
	}
}
