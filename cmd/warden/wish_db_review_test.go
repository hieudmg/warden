package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func addWishReviewDB(t *testing.T, s *store.Store, address string, tunnel int64) {
	t.Helper()
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	_, err = s.CreateDB(context.Background(), model.DBProfile{Name: "review", Host: host, Port: port, Username: "fixture", Password: []byte(wishFixturePassword), Databases: []model.DatabaseInfo{{Name: "app", IsDefault: true}}, SSHConnectionID: tunnel})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWishDBCountsHiddenResultHeaders(t *testing.T) {
	addr, queries, _ := startWishMySQL(t)
	j := startWishDataJourney(t, func(s *store.Store, _ string) { addWishReviewDB(t, s, addr, 0) })
	for _, tc := range []struct {
		sql    string
		code   int
		stderr string
	}{
		{"CALL hidden_at_limit()", 0, ""},
		{"CALL hidden_over_limit()", 1, "wish db: database result exceeds 1024 sets\n"},
		{"CALL hidden_after_rows()", 1, "wish db: database result exceeds 1024 sets\n"},
	} {
		code, out, err := j.invoke(t, nil, "-n", "wish", "db", "review", tc.sql)
		if code != tc.code || len(out) != 0 || err != tc.stderr {
			t.Errorf("%s: status=%d stdout=%q stderr=%q", tc.sql, code, out, err)
		}
		select {
		case got := <-queries:
			if got != "app:"+tc.sql {
				t.Fatalf("statement replay or wrong result case: %q", got)
			}
		default:
			t.Fatal("statement did not reach fixture")
		}
	}
	if len(queries) != 0 {
		t.Fatal("unexpected statement replay")
	}
}

type stalledWishDBPeer struct {
	net.Conn
	stopReplies atomic.Bool
}

func (c *stalledWishDBPeer) Write(p []byte) (int, error) {
	if c.stopReplies.Load() {
		return len(p), nil // Drop the SSH mux's automatic channel-close reply.
	}
	return c.Conn.Write(p)
}

func TestWishDBAbortsStalledTunnelHandshake(t *testing.T) {
	rawTunnel, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawTunnel.Close() })
	key, _ := wishTestKey(t)
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if meta.User() != "fixture" || string(pass) != wishFixturePassword {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, nil
	}}
	cfg.AddHostKey(key)
	opened, closed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(closed)
		raw, err := rawTunnel.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		link := &stalledWishDBPeer{Conn: raw}
		peer, channels, requests, err := ssh.NewServerConn(link, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		ch := <-channels
		if ch == nil || ch.ChannelType() != "direct-tcpip" {
			return
		}
		_, _, err = ch.Accept()
		if err != nil {
			return
		}
		link.stopReplies.Store(true)
		close(opened)
		// No MySQL greeting and no SSH channel close reply: a channel-only
		// close cannot unblock the Hub's pending read.
		_ = peer.Wait()
	}()
	j := startWishDataJourney(t, func(s *store.Store, dir string) {
		addr := rawTunnel.Addr().String()
		host, p, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(p)
		route, err := s.CreateSSH(context.Background(), model.SSHProfile{Name: "review-ssh", Host: host, Port: port, Username: "fixture", Password: []byte(wishFixturePassword), JumpConnectionIDs: "[]"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0700); err != nil {
			t.Fatal(err)
		}
		wishTestFile(t, filepath.Join(dir, ".ssh"), "known_hosts", wishKnownHost(addr, key))
		addWishReviewDB(t, s, "127.0.0.1:3306", route.ID)
	})
	sshClient := dialWishCaller(t, j.addr, j.host, j.caller)
	defer sshClient.Close()
	session, err := sshClient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	session.Stdin = wishwire.Fields([]byte("review"), nil, []byte("SELECT 1"))
	var stderr bytes.Buffer
	session.Stderr = &stderr
	finished := make(chan error, 1)
	go func() { finished <- session.Run(wishwire.DBExec) }()
	select {
	case <-opened:
	case <-time.After(3 * time.Second):
		t.Fatal("SSH tunnel channel was not opened")
	}
	select {
	case err := <-finished:
		exit, ok := err.(*ssh.ExitError)
		if !ok || exit.ExitStatus() != 1 || stderr.String() != "wish db: database operation failed\n" {
			t.Fatalf("stalled handshake: status=%v stderr=%q", err, &stderr)
		}
	case <-time.After(19 * time.Second):
		_ = sshClient.Close()
		<-finished
		t.Fatal("setup timeout did not close the tunnel transport")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("target SSH connection remained live")
	}
}
