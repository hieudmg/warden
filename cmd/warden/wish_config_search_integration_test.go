package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func TestWishConfigSearchLoopback(t *testing.T) {
	journey := startWishDataJourney(t, func(s *store.Store, _ string) {
		ctx := context.Background()
		for _, p := range []model.SSHProfile{
			{Name: "aaa-production", Host: "edge.fixture.invalid", Note: "displayonly\n\x1b[2J\u0085 日本語\u202e", Password: []byte("onlysshpassword")},
			{Name: "prod", Host: "jump.hiddenzone.invalid", Password: []byte("onlysshpassword"), ProxyHost: "onlyproxyhost.invalid", ProxyPort: 3128, ProxyUsername: "onlyproxyuser", ProxyPassword: []byte("onlyproxypassword"), DefaultDir: "/onlydefaultdir"},
			{Name: "retired-archivemarker", Host: "prod.archivemarker.invalid"},
		} {
			p.Port, p.Username, p.JumpConnectionIDs = 22, "onlysshuser", "[]"
			p, err := s.CreateSSH(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			if p.Name == "retired-archivemarker" {
				if err := s.SetSSHArchived(ctx, p.ID, true); err != nil {
					t.Fatal(err)
				}
			}
		}
		db, err := s.CreateDB(ctx, model.DBProfile{
			Name: "reporting", Host: "db.prod.invalid:3306:3306", Port: 3306, Username: "onlydbuser",
			Password: []byte("onlydbpassword"), Note: "displayonly", SSHConnectionID: 2,
			Databases: []model.DatabaseInfo{{Name: "other", IsDefault: true}, {Name: "analytics"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		db.Name, db.Host, db.SSHConnectionID = "legacy-prod", "db.prod.invalid", 3
		db.Databases = []model.DatabaseInfo{{Name: "analytics", IsDefault: true}}
		db, err = s.CreateDB(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		db.Name = "retired-archivemarker"
		db, err = s.CreateDB(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetDBArchived(ctx, db.ID, true); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"prod-service", "retired-archivemarker"} {
			p, err := s.CreateHTTP(ctx, model.HTTPProfile{
				Name: name, Origin: "https://api.prod.invalid:8443", Note: "displayonly",
				AuthType: "basic", Username: []byte("onlyhttpuser"), Password: []byte("onlyhttppassword"),
			})
			if err != nil {
				t.Fatal(err)
			}
			if name == "retired-archivemarker" {
				if err := s.SetHTTPArchived(ctx, p.ID, true); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
	const bullets = "SSH\n- prod — jump.*\n- aaa-production — edge.* — Note: displayonly\\n\\x1b[2J\\u0085 日本語\\u202e\n\n" +
		"DB\n- legacy-prod/analytics — db.*/analytics — SSH: unavailable (id: 3) — Note: displayonly\n" +
		"- reporting/analytics — <invalid host>/analytics — SSH: prod — Note: displayonly\n" +
		"- reporting/other — <invalid host>/other — SSH: prod — Note: displayonly\n\n" +
		"HTTP\n- prod-service — https://api.*:8443 — Note: displayonly\n"
	const tree = "SSH\n├── prod — jump.*\n└── aaa-production — edge.* — Note: displayonly\\n\\x1b[2J\\u0085 日本語\\u202e\n\n" +
		"DB\n├── legacy-prod/analytics — db.*/analytics — SSH: unavailable (id: 3) — Note: displayonly\n" +
		"├── reporting/analytics — <invalid host>/analytics — SSH: prod — Note: displayonly\n" +
		"└── reporting/other — <invalid host>/other — SSH: prod — Note: displayonly\n\n" +
		"HTTP\n└── prod-service — https://api.*:8443 — Note: displayonly\n"
	// Metadata must still be usable when profile ciphertext cannot decrypt.
	// The listener's own SSH identity is unaffected.
	db, err := sql.Open("sqlite", filepath.Join(journey.home, "warden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mutate := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	mutate("UPDATE ssh_connections SET password=X'00', proxy_password=X'00'")
	mutate("UPDATE db_connections SET password=X'00'")
	mutate("UPDATE db_connections SET database='analytics' WHERE name='legacy-prod'")
	mutate("UPDATE http_connections SET username=X'00', password=X'00'")

	assert := func(query, flag, want string) {
		t.Helper()
		args := []string{"config", "search", query}
		if flag != "" {
			args = append([]string{flag}, args...)
		}
		code, out, stderr := journey.invoke(t, nil, args...)
		if code != 0 || string(out) != want || stderr != "" {
			t.Fatalf("%q %q: code=%d stdout=%q stderr=%q; want %q", flag, query, code, out, stderr, want)
		}
	}
	assert("prod analytcs", "-n", bullets)
	assert("prod analytcs", "-i", tree)
	assert("hiddenzone", "", "SSH\n- prod — jump.*\n")
	for _, query := range []string{"archivemarker", "displayonly", "onlysshpassword", "onlysshuser", "onlyproxyhost", "onlydefaultdir", "onlydbuser", "onlydbpassword", "onlyhttpuser", "onlyhttppassword", "!!!"} {
		assert(query, "", "No matching connections.\n")
	}

	var httpCalls atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpCalls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer trap.Close()
	configured := journey
	configured.env = nil
	for _, env := range journey.env {
		if !strings.HasPrefix(env, "WARDEN_WISH_ADDR=") {
			configured.env = append(configured.env, env)
		}
	}
	configFile := wishTestFile(t, t.TempDir(), "client.json",
		[]byte(fmt.Sprintf(`{"wish_addr":%q}`, journey.addr)))
	configured.env = append(configured.env, "WARDEN_CLIENT_API_BASE_URL="+trap.URL, "WARDEN_CLIENT_TIMEOUT=invalid")
	code, out, stderr := configured.invoke(t, nil, "--config", configFile, "-n", "config", "search", "prod analytcs")
	if code != 0 || string(out) != bullets || stderr != "" || httpCalls.Load() != 0 {
		t.Fatalf("explicit config: code=%d stdout=%q stderr=%q HTTP calls=%d", code, out, stderr, httpCalls.Load())
	}

	raw := dialWishCaller(t, journey.addr, journey.host, journey.caller)
	defer raw.Close()
	for _, payload := range []io.Reader{
		wishwire.Fields([]byte{0}, []byte(" ")),
		wishwire.Fields([]byte{2}, []byte("prod")),
		wishwire.Fields([]byte{0}, make([]byte, 32<<10)),
		strings.NewReader("\x00\x00\x00\x01\x00\x00\x00\x00\x04pro"),
		io.MultiReader(wishwire.Fields([]byte{0}, []byte("prod")), strings.NewReader("extra")),
	} {
		session, err := raw.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		session.Stdin, session.Stdout, session.Stderr = payload, &stdout, &stderr
		err = session.Run("warden-wish-config-search-v1")
		_ = session.Close()
		var exited *ssh.ExitError
		if !errors.As(err, &exited) || exited.ExitStatus() != 2 || stdout.Len() != 0 || stderr.String() != "config search: invalid request frame\n" {
			t.Fatalf("invalid search frame: %v, stdout=%q stderr=%q", err, &stdout, &stderr)
		}
	}
	t.Run("metadata and work limits fail without partial output", func(t *testing.T) {
		expectLimit := func(query, want string) {
			t.Helper()
			code, out, stderr := journey.invoke(t, nil, "config", "search", query)
			if code != 1 || len(out) != 0 || stderr != want {
				t.Fatalf("code=%d stdout=%q stderr=%q; want %q", code, out, stderr, want)
			}
		}
		mutate("UPDATE ssh_connections SET host=? WHERE name='prod'", strings.Repeat("x", 16<<10+1))
		expectLimit("prod", "config search: active metadata exceeds search limits\n")
		mutate("UPDATE ssh_connections SET host=? WHERE name='prod'", strings.Repeat("x", 16<<10))
		mutate("UPDATE db_connections SET host=? WHERE name='reporting'", strings.Repeat("x", 16<<10))
		expectLimit(strings.Repeat("x", 256), "config search: search exceeds work limit; try a shorter query\n")
	})

}

func TestWishConfigSearchUsageAndConfig(t *testing.T) {
	for _, args := range [][]string{
		{"config", "list"}, {"config", "search"},
		{"config", "search", " "}, {"config", "search", "one", "two"},
		{"config", "search", strings.Repeat("x", 32<<10)},
	} {
		var stdout, stderr bytes.Buffer
		status := run(args, &stdout, &stderr, func(string) (string, bool) {
			t.Error("invalid arguments must not load configuration")
			return "", false
		})
		if status != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "config search") {
			t.Fatalf("%q: %d stdout=%q stderr=%q", args, status, &stdout, &stderr)
		}
	}

	var stdout, stderr bytes.Buffer
	file := wishTestFile(t, t.TempDir(), "client.json", []byte(`{"wish_addr":"bad-port"}`))
	status := run([]string{"--config", file, "config", "search", "prod"}, &stdout, &stderr, emptyLookupEnv)
	if status != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "wish_addr must be a hostname or IP address with port") {
		t.Fatalf("config: %d stdout=%q stderr=%q", status, &stdout, &stderr)
	}
}
