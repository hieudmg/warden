package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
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

	clientdb "warden/internal/client/db"
	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestWishDBLoopback(t *testing.T) {
	dbAddr, queries, interrupted := startWishMySQL(t)
	tunnelKey, _ := wishTestKey(t)
	tunnel, forwarded := startWishDBTunnel(t, tunnelKey, dbAddr)
	journey := startWishDataJourney(t, func(s *store.Store, dir string) {
		ctx := context.Background()
		host, rawPort, _ := net.SplitHostPort(tunnel)
		port, _ := strconv.Atoi(rawPort)
		route, err := s.CreateSSH(ctx, model.SSHProfile{Name: "tunnel", Host: host, Port: port, Username: "fixture", Password: []byte(wishFixturePassword), JumpConnectionIDs: "[]"})
		if err != nil {
			t.Fatal(err)
		}
		host, rawPort, _ = net.SplitHostPort(dbAddr)
		port, _ = strconv.Atoi(rawPort)
		for _, name := range []string{"direct", "tunneled", "archived"} {
			p := model.DBProfile{Name: name, Host: host, Port: port, Username: "fixture", Password: []byte(wishFixturePassword), Databases: []model.DatabaseInfo{{Name: "app", IsDefault: true}, {Name: "audit"}}}
			if name == "tunneled" {
				p.SSHConnectionID = route.ID
			}
			created, err := s.CreateDB(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			if name == "archived" {
				if err := s.SetDBArchived(ctx, created.ID, true); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
	checkQuery := func(want string) {
		t.Helper()
		select {
		case got := <-queries:
			if got != want {
				t.Fatalf("wrong database or SQL (got %d bytes, want %d)", len(got), len(want))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("database was not reached")
		}
	}
	run := func(mode, profile, query string, status int, stdout, stderr string) {
		t.Helper()
		code, out, err := journey.invoke(t, nil, mode, "wish", "db", profile, query)
		if code != status || string(out) != stdout || err != stderr {
			t.Fatalf("%s: got status=%d stdout=%q stderr=%q", profile, code, out, err)
		}
	}
	run("-n", "direct", "SELECT 1", 0, "name\nfirst row\n", "")
	checkQuery("app:SELECT 1")
	run("-n", "direct", "SELECT empty", 0, "name\n", "")
	checkQuery("app:SELECT empty")
	run("-n", "direct", "CALL visible_sets()", 0, "name\nfirst row\n", "")
	checkQuery("app:CALL visible_sets()")
	run("-i", "direct/audit", "UPDATE items SET n=2", 0, "Query OK\n", "")
	checkQuery("audit:UPDATE items SET n=2")
	run("-n", "direct/audit", "SELECT n FROM items", 0, "name\n2\n", "")
	checkQuery("audit:SELECT n FROM items")
	run("-n", "direct", "UPDATE drop", 1, "", "wish db: database operation failed\n")
	checkQuery("app:UPDATE drop")
	run("-n", "direct", "UPDATE broken", 1, "", "wish db: database operation failed\n")
	checkQuery("app:UPDATE broken")
	run("-n", "archived", "SELECT 1", 1, "", "wish db: connection not found\n")
	run("-n", "direct/missing", "SELECT 1", 1, "", "wish db: database selection is invalid\n")
	run("-n", "tunneled", "SELECT 1", 1, "", "wish db: could not connect to tunnel (check routing, credentials and host trust)\n")
	if len(queries) != 0 || len(forwarded) != 0 {
		t.Fatal("rejected requests reached the database")
	}
	dir := journey.home
	if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	manual := filepath.Join(dir, ".ssh", "known_hosts")
	if runtime.GOOS == "linux" {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		managed := filepath.Join(dir, ".warden-wish")
		if err := os.Mkdir(managed, 0700); err != nil {
			t.Fatal(err)
		}
		pin := fmt.Sprintf("warden-wish-approved-hosts-v1\n%s %s\n", base64.RawURLEncoding.EncodeToString([]byte(tunnel)), base64.StdEncoding.EncodeToString(tunnelKey.PublicKey().Marshal()))
		pinFile := wishTestFile(t, managed, "approved_hosts", []byte(pin))
		if err := os.Chmod(pinFile, 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		wishTestFile(t, filepath.Dir(manual), filepath.Base(manual), wishKnownHost(tunnel, tunnelKey))
	}
	run("-i", "tunneled/audit", "SELECT 1", 0, "+-----------+\n| name      |\n+-----------+\n| first row |\n+-----------+\n", "")
	checkQuery("audit:SELECT 1")
	run("-n", "tunneled", "DELETE FROM items", 0, "", "")
	checkQuery("app:DELETE FROM items")
	run("-n", "direct", "SELECT n FROM items", 0, "name\n0\n", "")
	checkQuery("app:SELECT n FROM items")
	if len(forwarded) != 2 {
		t.Fatalf("database not routed over SSH: %d", len(forwarded))
	}
	wrong, _ := wishTestKey(t)
	if err := os.WriteFile(manual, wishKnownHost(tunnel, wrong), 0600); err != nil {
		t.Fatal(err)
	}
	run("-i", "tunneled", "SELECT 1", 1, "", "wish db: could not connect to tunnel (check routing, credentials and host trust)\n")
	if len(queries) != 0 || len(forwarded) != 2 {
		t.Fatal("changed tunnel was used")
	}
	if err := os.WriteFile(manual, wishKnownHost(tunnel, tunnelKey), 0600); err != nil {
		t.Fatal(err)
	}

	longSQL := "UPDATE items SET n=3 -- " + strings.Repeat("x", 40<<10)
	if runtime.GOOS != "windows" {
		run("-n", "direct", longSQL, 0, "", "")
		checkQuery("app:" + longSQL)
	}

	raw := dialWishCaller(t, journey.addr, journey.host, journey.caller)
	defer raw.Close()
	exact := "UPDATE items SET n=4 -- "
	exact += strings.Repeat("x", clientdb.MaxSQLBytes-len(exact))
	for _, stmt := range []string{exact, exact + "x"} {
		session, err := raw.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		session.Stdin = wishwire.Fields([]byte("direct"), nil, []byte(stmt))
		err = session.Run(wishwire.DBExec)
		_ = session.Close()
		if len(stmt) == clientdb.MaxSQLBytes {
			if err != nil {
				t.Fatalf("SQL at wire limit: %v", err)
			}
			checkQuery("app:" + exact)
		} else {
			var exited *ssh.ExitError
			if !errors.As(err, &exited) || exited.ExitStatus() != 2 || len(queries) != 0 {
				t.Fatalf("oversize SQL reached target or returned wrong status: %v", err)
			}
		}
	}

	start := func(profile string) (func() error, func() error) {
		t.Helper()
		cmd := newWishProcess(journey.ctx, journey.bin, journey.env, "wish", "db", profile, "UPDATE wait")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		checkQuery("app:UPDATE wait")
		return func() error { return cmd.Wait() }, func() error { return cmd.Process.Signal(os.Interrupt) }
	}
	if runtime.GOOS != "windows" {
		wait, disconnect := start("direct")
		if err := disconnect(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-interrupted:
		case <-time.After(4 * time.Second):
			t.Fatal("disconnect did not release the direct database connection")
		}
		if err := wait(); err == nil {
			t.Fatal("interrupted mutation reported success")
		}
	}
	other, _ := wishTestKey(t)
	requestWishSettings(t, http.MethodPost, journey.url+"/keys", map[string]any{"name": "backup", "public_key": string(ssh.MarshalAuthorizedKey(other.PublicKey()))}, http.StatusCreated)
	wait, _ := start("tunneled")
	requestWishSettings(t, http.MethodDelete, journey.url+"/keys?fingerprint="+url.QueryEscape(ssh.FingerprintSHA256(journey.caller.PublicKey())), nil, http.StatusOK)
	select {
	case <-interrupted:
	case <-time.After(4 * time.Second):
		t.Fatal("revocation did not release the database connection")
	}
	if err := wait(); err == nil {
		t.Fatal("revoked mutation reported success")
	}
	if len(queries) != 0 {
		t.Fatal("mutation replayed")
	}
}

func startWishDBTunnel(t *testing.T, key ssh.Signer, target string) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	forwards := make(chan struct{}, 16)
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() == "fixture" && string(password) == wishFixturePassword {
			return nil, nil
		}
		return nil, io.ErrUnexpectedEOF
	}}
	cfg.AddHostKey(key)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_, channels, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for next := range channels {
					var dest struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if next.ChannelType() != "direct-tcpip" || ssh.Unmarshal(next.ExtraData(), &dest) != nil || net.JoinHostPort(dest.Host, strconv.Itoa(int(dest.Port))) != target {
						_ = next.Reject(ssh.Prohibited, "unexpected tunnel destination")
						continue
					}
					up, err := net.DialTimeout("tcp", target, time.Second)
					if err != nil {
						_ = next.Reject(ssh.ConnectionFailed, "fixture dial")
						continue
					}
					ch, requests, err := next.Accept()
					if err != nil {
						up.Close()
						continue
					}
					forwards <- struct{}{}
					go ssh.DiscardRequests(requests)
					go func() {
						defer up.Close()
						defer ch.Close()
						done := make(chan struct{})
						go func() { defer close(done); _, _ = io.Copy(up, ch); _ = up.Close() }()
						_, _ = io.Copy(ch, up)
						_ = ch.Close()
						<-done
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), forwards
}

func startWishMySQL(t *testing.T) (string, <-chan string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	calls := make(chan string, 16)
	cancelled := make(chan struct{}, 4)
	var value atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveWishMySQL(c, calls, cancelled, &value)
		}
	}()
	return ln.Addr().String(), calls, cancelled
}

func serveWishMySQL(c net.Conn, calls chan<- string, cancelled chan<- struct{}, value *atomic.Int32) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	const salt = "0123456789abcdefghij"
	greeting := []byte("\x0a8.0.36-warden-fixture\x00\x01\x00\x00\x00" + salt[:8] + "\x00\x08\x82\x21\x02\x00\x08\x00\x15")
	greeting = append(greeting, make([]byte, 10)...)
	greeting = append(greeting, []byte(salt[8:]+"\x00mysql_native_password\x00")...)
	write := func(seq byte, p []byte) {
		n := len(p)
		_, _ = c.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, p...))
	}
	read := func() []byte {
		var h [4]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return nil
		}
		p := make([]byte, int(h[0])+int(h[1])<<8+int(h[2])<<16)
		if _, err := io.ReadFull(c, p); err != nil {
			return nil
		}
		return p
	}
	write(0, greeting)
	handshake := read()
	if len(handshake) < 32 || binary.LittleEndian.Uint32(handshake)&8 == 0 {
		return
	}
	user, tail, ok := bytes.Cut(handshake[32:], []byte{0})
	if !ok || string(user) != "fixture" || len(tail) < 21 || tail[0] != 20 {
		return
	}
	first := sha1.Sum([]byte(wishFixturePassword))
	second := sha1.Sum(first[:])
	proof := sha1.Sum(append([]byte(salt), second[:]...))
	for i := range proof {
		proof[i] ^= first[i]
	}
	if !bytes.Equal(tail[1:21], proof[:]) {
		return
	}
	database, _, _ := bytes.Cut(tail[21:], []byte{0})
	okPacket := []byte{0, 0, 0, 2, 0, 0, 0}
	eof := []byte{0xfe, 0, 0, 2, 0}
	write(2, okPacket)
	query := read()
	if len(query) == 0 || query[0] != 3 {
		return
	}
	statement := string(query[1:])
	calls <- string(database) + ":" + statement
	switch statement {
	case "SELECT 1", "SELECT n FROM items", "SELECT empty", "CALL visible_sets()":
		column := []byte("\x03def\x00\x00\x00\x04name\x00\x0c\x21\x00\xff\x00\x00\x00\xfd\x00\x00\x00\x00\x00")
		write(1, []byte{1})
		write(2, column)
		write(3, eof)
		cell := "first\trow"
		if statement == "SELECT n FROM items" {
			cell = strconv.Itoa(int(value.Load()))
		}
		if statement == "SELECT empty" {
			write(4, eof)
			break
		}
		write(4, append([]byte{byte(len(cell))}, cell...))
		if statement == "CALL visible_sets()" {
			moreEOF := []byte{0xfe, 0, 0, 10, 0}
			write(5, moreEOF)
			write(6, []byte{1})
			write(7, column)
			write(8, eof)
			write(9, []byte{6, 's', 'e', 'c', 'o', 'n', 'd'})
			write(10, moreEOF)
			write(11, okPacket)
		} else {
			write(5, eof)
		}
	case "UPDATE items SET n=2":
		value.Store(2)
		write(1, okPacket)
	case "DELETE FROM items":
		value.Store(0)
		write(1, okPacket)
	case "UPDATE drop":
		return
	case "CALL hidden_at_limit()", "CALL hidden_over_limit()", "CALL hidden_after_rows()":
		count := 1024
		if statement != "CALL hidden_at_limit()" {
			count++
		}
		var seq byte = 1
		if statement == "CALL hidden_after_rows()" {
			write(1, []byte{1})
			write(2, []byte("\x03def\x00\x00\x00\x04name\x00\x0c\x21\x00\xff\x00\x00\x00\xfd\x00\x00\x00\x00\x00"))
			write(3, eof)
			write(4, []byte{0xfe, 0, 0, 10, 0})
			seq = 5
			count--
		}
		for i := 1; i <= count; i++ {
			pkt := okPacket
			if i != count {
				pkt = []byte{0, 0, 0, 10, 0, 0, 0}
			}
			write(seq, pkt)
			seq++
		}
	case "UPDATE wait":
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF {
			cancelled <- struct{}{}
		}
		return
	case "UPDATE broken":
		write(1, []byte("\xff\x7a\x04#42S02"+wishFixturePassword+" UPDATE broken"))
	default:
		write(1, okPacket)
	}
	_ = read()
}
