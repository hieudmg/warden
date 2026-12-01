package db

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"warden/internal/model"
)

func dbHostPort(addr string) (string, int) {
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	return host, port
}

// directBundle builds a direct DBBundle pointing at addr.
func directBundle(addr, username, password string) model.DBBundle {
	host, port := dbHostPort(addr)
	return model.DBBundle{
		Host:     host,
		Port:     port,
		Username: username,
		Password: []byte(password),
		Database: "testdb",
	}
}

func TestStreamHostedQueryWithDialContext(t *testing.T) {
	srv := newFakeMySQLServer(t, []string{"id", "name"}, [][]string{{"1", "alice"}})
	bundle := directBundle("127.0.0.1:3306", "dbuser", "dbpass")
	var gotNetwork, gotAddr string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		gotNetwork, gotAddr = network, addr
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.addr)
	}

	var out bytes.Buffer
	if err := runHostedQueryForTest(context.Background(), bundle, "SELECT id, name FROM users", &out, QueryOptions{}, &HostedRoute{DialContext: dial}); err != nil {
		t.Fatalf("RunQueryWithDialContext: %v", err)
	}
	want := "" +
		"+----+-------+\n" +
		"| id | name  |\n" +
		"+----+-------+\n" +
		"| 1  | alice |\n" +
		"+----+-------+\n"
	if out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
	if gotNetwork != "tcp" || gotAddr != "127.0.0.1:3306" {
		t.Fatalf("dial arguments = (%q, %q), want (tcp, 127.0.0.1:3306)", gotNetwork, gotAddr)
	}
}

func TestStreamHostedQueryNonInteractiveOutput(t *testing.T) {
	srv := newFakeMySQLServer(t, []string{"id", "name"}, [][]string{{"1", "alice"}, {"2", "bob"}})

	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle(srv.addr, "dbuser", "dbpass"), "SELECT id, name FROM users", &out, QueryOptions{NonInteractive: true}, nil)
	if err != nil {
		t.Fatalf("RunQueryWithOptions: %v", err)
	}
	want := "id\tname\n1\talice\n2\tbob\n"
	if out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
}

func TestStreamHostedQueryDirectOutput(t *testing.T) {
	srv := newFakeMySQLServer(t, []string{"id", "name"}, [][]string{{"1", "alice"}, {"2", "bob"}})

	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle(srv.addr, "dbuser", "dbpass"), "SELECT id, name FROM users", &out, QueryOptions{}, nil)
	if err != nil {
		t.Fatalf("RunQuery: %v", err)
	}

	want := "" +
		"+----+-------+\n" +
		"| id | name  |\n" +
		"+----+-------+\n" +
		"| 1  | alice |\n" +
		"| 2  | bob   |\n" +
		"+----+-------+\n"
	if out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
	if got := srv.queries(); len(got) != 1 || got[0] != "SELECT id, name FROM users" {
		t.Fatalf("server queries = %q, want the sent SQL", got)
	}
}

func TestStreamHostedQueryOKNoResultSet(t *testing.T) {
	srv := newFakeMySQLServer(t, nil, nil)

	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle(srv.addr, "dbuser", "dbpass"), "INSERT INTO t VALUES (1)", &out, QueryOptions{}, nil)
	if err != nil {
		t.Fatalf("RunQuery: %v", err)
	}
	if !strings.Contains(out.String(), "Query OK") {
		t.Fatalf("output = %q, want Query OK", out.String())
	}
}

func TestStreamHostedQueryDBError(t *testing.T) {
	srv := newFakeMySQLServer(t, nil, nil)
	// The server error deliberately embeds the password: sanitize must
	// keep it out of every error surfaced to the caller, so this test
	// genuinely detects a scrub regression.
	srv.errMsg = "Access denied: bad secret p4ssword"

	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle(srv.addr, "dbuser", "p4ssword"), "SELECT * FROM x", &out, QueryOptions{}, nil)
	if err == nil {
		t.Fatal("RunQuery: want error, got nil")
	}
	if err.Error() != "database operation failed" {
		t.Fatalf("error = %q, want generic failure", err.Error())
	}
	if strings.Contains(err.Error(), "p4ssword") {
		t.Fatalf("error leaks password: %q", err.Error())
	}
}

func TestStreamHostedQueryEmptySQL(t *testing.T) {
	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle("127.0.0.1:3306", "u", "p"), "   ", &out, QueryOptions{}, nil)
	if err == nil {
		t.Fatal("RunQuery: want error for empty SQL, got nil")
	}
}

func TestStreamHostedQuerySQLAtCapacityAccepted(t *testing.T) {
	// A query of exactly MaxSQLBytes must reach the server: the MySQL wire
	// packet adds a 1-byte COM_QUERY header, so the driver's
	// MaxAllowedPacket must exceed the input bound by one byte.
	srv := newFakeMySQLServer(t, []string{"id"}, [][]string{{"ok"}})
	sqlText := "SELECT " + strings.Repeat("x", MaxSQLBytes-len("SELECT "))
	if len(sqlText) != MaxSQLBytes {
		t.Fatalf("test bug: query length %d, want %d", len(sqlText), MaxSQLBytes)
	}

	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle(srv.addr, "dbuser", "dbpass"), sqlText, &out, QueryOptions{}, nil)
	if err != nil {
		t.Fatalf("RunQuery at MaxSQLBytes: %v", err)
	}
	if got := srv.queries(); len(got) != 1 || got[0] != sqlText {
		t.Fatalf("server queries length = %d, want the full %d-byte SQL", len(got), MaxSQLBytes)
	}
}

// TestSanitizeCellStripsControlCharacters verifies every control rune
// (C0, DEL, and NUL) is replaced so tabular output stays terminal-safe.
func TestSanitizeCellStripsControlCharacters(t *testing.T) {
	input := "a\x00b\x1bc\x1fd\te\nf\rg\x7fh"
	want := "a b c d e f g h"
	if got := sanitizeCell(input); got != want {
		t.Fatalf("sanitizeCell(%q) = %q, want %q", input, got, want)
	}
}

// TestSanitizeCellPreservesPrintable guards against over-stripping of
// printable Unicode text.
func TestSanitizeCellPreservesPrintable(t *testing.T) {
	if got := sanitizeCell("héllo wörld"); got != "héllo wörld" {
		t.Fatalf("sanitizeCell mangled printable text: %q", got)
	}
}

func TestStreamHostedQuerySQLTooLarge(t *testing.T) {
	srv := newFakeMySQLServer(t, nil, nil)
	big := strings.Repeat("x", MaxSQLBytes+1)

	var out bytes.Buffer
	err := runHostedQueryForTest(context.Background(), directBundle(srv.addr, "u", "p"), big, &out, QueryOptions{}, nil)
	if err == nil {
		t.Fatal("RunQuery: want error for oversized SQL, got nil")
	}
	if srv.connectionCount() != 0 {
		t.Fatalf("oversized SQL reached the server (%d connections)", srv.connectionCount())
	}
}

func TestStreamHostedQueryConnectionRefusedNoPasswordLeak(t *testing.T) {
	// Reserve and release a port so the address is guaranteed closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	password := "s3cr;t!p4ssw0rd"
	var out bytes.Buffer
	err = runHostedQueryForTest(context.Background(), directBundle(closedAddr, "dbuser", password), "SELECT 1", &out, QueryOptions{}, nil)
	if err == nil {
		t.Fatal("RunQuery: want dial error, got nil")
	}
	if strings.Contains(err.Error(), password) {
		t.Fatalf("error leaks password: %q", err.Error())
	}
}

func TestStreamHostedQueryContextCanceled(t *testing.T) {
	srv := newFakeMySQLServer(t, []string{"id"}, [][]string{{"1"}})
	srv.setBlock(true)
	defer srv.setBlock(false)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		errCh <- runHostedQueryForTest(ctx, directBundle(srv.addr, "dbuser", "dbpass"), "SELECT SLEEP(10)", &out, QueryOptions{}, nil)
	}()

	// Give the query time to reach the (blocking) server, then cancel.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(srv.queries()) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-errCh:
		if err == nil || err.Error() != "database operation failed" {
			t.Fatalf("RunQuery error = %v, want generic failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunQuery did not return after context cancel")
	}
}

func runHostedQueryForTest(ctx context.Context, bundle model.DBBundle, query string, out io.Writer, options QueryOptions, route *HostedRoute) error {
	var records [][]string
	if err := StreamHostedQuery(ctx, bundle, query, route, func(values []string) error {
		records = append(records, values)
		return nil
	}); err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("no result frame")
	}
	return WriteResult(out, records[0], records[1:], options)
}
