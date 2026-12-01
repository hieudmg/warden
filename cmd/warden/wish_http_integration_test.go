package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

type wishDataJourney struct {
	ctx    context.Context
	bin    string
	home   string
	env    []string
	url    string
	addr   string
	host   ssh.PublicKey
	caller ssh.Signer
}

func startWishDataJourney(t *testing.T, seed func(*store.Store, string), serverEnv ...string) wishDataJourney {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	path := wishNativeSSHPath(t, requireWishNativeSSH(t), "IdentityFile none\nCertificateFile none\nIdentityAgent none\n")
	clientBin, serverBin := buildWishBinaries(ctx, t, dir)
	s, err := store.Open(ctx, filepath.Join(dir, "warden.db"), [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	seed(s, dir)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	addr, httpAddr := reserveWishAddress(t), reserveWishAddress(t)
	_, rawPort, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(rawPort)
	settings := "http://" + httpAddr + "/api/v1/settings/wish"
	log, _ := startWishProcess(t, ctx, serverBin, append([]string{
		"HOME=" + dir, "USERPROFILE=" + dir,
		"WARDEN_SERVER_CONFIG=" + wishTestFile(t, dir, "server.json", []byte("{}")),
		"WARDEN_SERVER_LISTEN_ADDR=" + httpAddr,
		"WARDEN_SERVER_DB_PATH=" + filepath.Join(dir, "warden.db"),
		"WARDEN_SERVER_MASTER_KEY_PATH=" + wishTestFile(t, dir, "master.key", make([]byte, 32)),
	}, serverEnv...))
	waitForWishHTTP(t, log, settings)
	caller, key := wishTestKey(t)
	requestWishSettings(t, http.MethodPost, settings+"/keys", map[string]any{"name": "data", "public_key": string(ssh.MarshalAuthorizedKey(caller.PublicKey()))}, http.StatusCreated)
	state := requestWishSettings(t, http.MethodPut, settings, map[string]any{"port": port, "enabled": true}, http.StatusOK)
	host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(state.HostPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pins := wishTestFile(t, dir, "wish-pins", []byte(knownhosts.Line([]string{addr}, host)+"\n"))
	return wishDataJourney{ctx, clientBin, dir, []string{
		"PATH=" + path, "WARDEN_WISH_ADDR=" + addr, "WARDEN_WISH_CLIENT_KNOWN_HOSTS=" + pins,
		"WARDEN_WISH_CLIENT_KEY=" + key, "WARDEN_CLIENT_CONFIG=/must-not-be-read",
		"SSH_ASKPASS_REQUIRE=never",
	}, settings, addr, host, caller}
}

func (j wishDataJourney) invoke(t *testing.T, input io.Reader, args ...string) (int, []byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(j.ctx, 8*time.Second)
	defer cancel()
	cmd := newWishProcess(ctx, j.bin, j.env, args...)
	var out, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, &out, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exited *exec.ExitError
		if !errors.As(err, &exited) || ctx.Err() != nil {
			t.Fatalf("client: %v: %s", err, &stderr)
		}
		code = exited.ExitCode()
	}
	return code, out.Bytes(), stderr.String()
}

func TestWishHTTPLoopback(t *testing.T) {
	type received struct {
		method, contentType, auth string
		body                      []byte
	}
	seen := make(chan received, 16)
	var writes atomic.Int32
	slow := make(chan struct{})
	stopped := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(slow)
			<-r.Context().Done()
			close(stopped)
			return
		}
		if r.Method == "POST" {
			writes.Add(1)
		}
		body, _ := io.ReadAll(r.Body)
		seen <- received{r.Method, r.Header.Get("Content-Type"), r.Header.Get("Authorization"), body}
		switch r.URL.Path {
		case "/error":
			w.WriteHeader(418)
		case "/redirect":
			w.Header().Set("Location", "/error")
			w.WriteHeader(307)
		case "/big":
			body = bytes.Repeat([]byte{0xff}, model.HTTPMaxResponseBytes+1)
		case "/max":
			body = bytes.Repeat([]byte{0xff}, model.HTTPMaxResponseBytes)
		}
		_, _ = w.Write(body)
	}))
	defer upstream.Close()
	journey := startWishDataJourney(t, func(s *store.Store, _ string) {
		_, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "fixture", Origin: upstream.URL, AuthType: "bearer", Credential: []byte("loopback-only")})
		if err != nil {
			t.Fatal(err)
		}
	})
	expect := func(input io.Reader, path, contentType, method string, body []byte, args ...string) {
		t.Helper()
		code, out, stderr := journey.invoke(t, input, args...)
		if code != 0 || stderr != "" || !bytes.Equal(out, body) {
			t.Fatalf("%s: status=%d stdout bytes=%d want=%d stderr=%q", path, code, len(out), len(body), stderr)
		}
		select {
		case got := <-seen:
			if got.method != method || got.contentType != contentType || got.auth != "Bearer loopback-only" || !bytes.Equal(got.body, body) {
				t.Fatalf("%s: wrong upstream method/content type/auth/body length", path)
			}
		default:
			t.Fatalf("%s: upstream not reached", path)
		}
	}
	post := []string{"wish", "http", "POST", "fixture", "/echo"}
	idle, idleWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// A literal must proceed even while redirected input is open and silent.
	expect(idle, "literal wins", "application/json", "POST", []byte("-"), append(post, "-")...)
	expect(idle, "empty literal", "application/json", "POST", nil, append(post, "")...)
	_ = idle.Close()
	_ = idleWriter.Close()
	expect(bytes.NewReader(nil), "empty pipe", "", "POST", nil, post...)
	expect(nil, "body absent", "", "GET", nil, "wish", "http", "GET", "fixture", "/echo")
	binary := bytes.Repeat([]byte{0, 0xff, 0xc0, '\n'}, model.HTTPMaxRequestBytes/4)
	expect(bytes.NewReader(binary), "maximum pipe", "application/json", "POST", binary, post...)
	file := wishTestFile(t, t.TempDir(), "body", []byte{0xff, 0xfe, 0})
	redirected, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer redirected.Close()
	expect(redirected, "redirected", "application/octet-stream", "POST", []byte{0xff, 0xfe, 0}, "wish", "http", "--content-type", "application/octet-stream", "POST", "fixture", "/echo")
	before := writes.Load()
	code, out, _ := journey.invoke(t, bytes.NewReader(make([]byte, model.HTTPMaxRequestBytes+1)), post...)
	if code != 2 || len(out) != 0 || writes.Load() != before {
		t.Fatalf("oversize sent a mutation: code=%d", code)
	}
	// The server independently rejects oversized or extra bytes before
	// executing a complete-looking frame from an enrolled client.
	raw := dialWishCaller(t, journey.addr, journey.host, journey.caller)
	defer raw.Close()
	for _, payload := range []io.Reader{
		wishwire.Fields([]byte("fixture"), []byte("POST"), []byte("/echo"), nil, []byte{1}, make([]byte, model.HTTPMaxRequestBytes+1)),
		io.MultiReader(wishwire.Fields([]byte("fixture"), []byte("POST"), []byte("/echo"), nil, []byte{0}, nil), strings.NewReader("extra")),
	} {
		session, err := raw.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		session.Stdin = payload
		err = session.Run(wishwire.HTTPExec)
		_ = session.Close()
		var exited *ssh.ExitError
		if !errors.As(err, &exited) || exited.ExitStatus() != 2 || writes.Load() != before {
			t.Fatalf("invalid frame reached upstream or returned the wrong status: %v", err)
		}
	}
	for path, status := range map[string]int{"/error": 418, "/redirect": 307} {
		code, out, stderr := journey.invoke(t, nil, "wish", "http", "POST", "fixture", path, "answer")
		if code != 1 || string(out) != "answer" || stderr != "wish http: upstream returned HTTP "+strconv.Itoa(status)+"\n" {
			t.Fatalf("%s: %d %q %q", path, code, out, stderr)
		}
		<-seen
	}
	if writes.Load() != before+2 || len(seen) != 0 {
		t.Fatal("mutation repeated or redirect followed")
	}
	code, out, stderr := journey.invoke(t, nil, "wish", "http", "GET", "fixture", "/max")
	if code != 0 || !bytes.Equal(out, bytes.Repeat([]byte{0xff}, model.HTTPMaxResponseBytes)) || stderr != "" {
		t.Fatalf("response boundary: %d %d %q", code, len(out), stderr)
	}
	<-seen
	code, out, stderr = journey.invoke(t, nil, "wish", "http", "GET", "fixture", "/big")
	if code != 1 || len(out) != 0 || stderr != "wish http: upstream request failed\n" {
		t.Fatalf("oversize response: %d %d %q", code, len(out), stderr)
	}
	<-seen
	// Revocation must cancel an upstream exchange, not merely hide the result.
	other, _ := wishTestKey(t)
	requestWishSettings(t, http.MethodPost, journey.url+"/keys", map[string]any{"name": "backup", "public_key": string(ssh.MarshalAuthorizedKey(other.PublicKey()))}, http.StatusCreated)
	cmd := newWishProcess(journey.ctx, journey.bin, journey.env, "wish", "http", "GET", "fixture", "/slow")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	select {
	case <-slow:
	case <-time.After(4 * time.Second):
		t.Fatal("HTTP operation did not start")
	}
	requestWishSettings(t, http.MethodDelete, journey.url+"/keys?fingerprint="+url.QueryEscape(ssh.FingerprintSHA256(journey.caller.PublicKey())), nil, http.StatusOK)
	select {
	case <-stopped:
	case <-time.After(4 * time.Second):
		t.Fatal("revocation did not cancel HTTP")
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("revoked HTTP command succeeded")
	}
	db, err := sql.Open("sqlite", filepath.Join(journey.home, "warden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT source, result, COALESCE(error,''), metadata FROM audit_events WHERE operation='http_connection.request'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var successes, failures int
	for rows.Next() {
		var source, result, msg, meta string
		if err := rows.Scan(&source, &result, &msg, &meta); err != nil {
			t.Fatal(err)
		}
		if source != "wish:"+ssh.FingerprintSHA256(journey.caller.PublicKey()) ||
			strings.Contains(msg+meta, "loopback-only") || strings.Contains(msg+meta, "answer") || strings.Contains(msg+meta, "/slow") {
			t.Fatal("HTTP audit recorded unsafe or incorrect data")
		}
		switch result {
		case "success":
			successes++
		case "failure":
			failures++
		}
	}
	if rows.Err() != nil || successes != 9 || failures < 1 {
		t.Fatalf("HTTP audit: %d successes, %d failures, %v", successes, failures, rows.Err())
	}
}
