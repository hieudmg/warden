package wish

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestListenerClosesStalledSSHHandshake(t *testing.T) {
	_, host := wishTestSigner(t)
	l, err := newListener("127.0.0.1:0", store.WishSettings{HostKey: host},
		func(context.Context, string, string, io.Writer, io.Writer) int { return 1 }, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.stop()
	l.authTimeout = 150 * time.Millisecond
	l.start()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Receiving the banner proves the SSH library has begun resetting
	// deadlines. Don't send our banner; the server must reap the connection.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)
	banner, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "SSH-2.0-") {
		t.Fatalf("server SSH banner: %q, %v", banner, err)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("stalled handshake not closed by server: %v", err)
	}
}

func TestListenerAuthDeadlineDoesNotInterruptAuthenticatedCommand(t *testing.T) {
	host, pem := wishTestSigner(t)
	caller, _ := wishTestSigner(t)
	started := make(chan struct{})
	release := make(chan struct{})
	l, err := newListener("127.0.0.1:0", store.WishSettings{
		HostKey: pem, Keys: []store.WishCallerKey{{Fingerprint: ssh.FingerprintSHA256(caller.PublicKey())}},
	}, func(ctx context.Context, _, _ string, stdout, _ io.Writer) int {
		close(started)
		select {
		case <-ctx.Done():
			return 1
		case <-release:
		}
		_, _ = io.WriteString(stdout, "after handshake deadline")
		return 0
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.stop()
	l.authTimeout = 400 * time.Millisecond
	l.start()
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User: "warden", Auth: []ssh.AuthMethod{ssh.PublicKeys(caller)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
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
		output, err := session.Output(request)
		done <- result{output, err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("authenticated command did not start")
	}
	time.Sleep(l.authTimeout)
	close(release)
	select {
	case r := <-done:
		if r.err != nil || string(r.output) != "after handshake deadline" {
			t.Fatalf("authenticated command after handshake deadline: %q, %v", r.output, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("authenticated command did not finish")
	}
}
