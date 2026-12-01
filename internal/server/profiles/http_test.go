package profiles_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/model"
	"warden/internal/server/audit"
	"warden/internal/server/profiles"
)

func TestHTTPTransferAndGroupAPI(t *testing.T) {
	h, s, path := newTestAPI(t)
	ctx := context.Background()
	g, err := s.CreateGroup(ctx, model.Group{Name: "apis"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.CreateHTTP(ctx, model.HTTPProfile{Name: "api", Origin: "http://localhost:9000", AuthType: "basic", Username: []byte("user"), Password: []byte("password"), Note: "note", GroupID: g.ID})
	if err != nil {
		t.Fatal(err)
	}
	route := fmt.Sprintf("/api/v1/groups/%d", g.ID)
	r := doRequest(t, h, "GET", route, "")
	var group model.Group
	json.Unmarshal(r.Body.Bytes(), &group)
	if r.Code != 200 || group.HTTPConnectionCount != 1 {
		t.Fatalf("group=%d %s", r.Code, r.Body.String())
	}
	r = doRequest(t, h, "GET", route+"/dependents", "")
	var deps model.DependentsResponse
	json.Unmarshal(r.Body.Bytes(), &deps)
	if r.Code != 200 || len(deps.HTTP) != 1 || deps.HTTP[0].ID != p.ID {
		t.Fatalf("deps=%d %s", r.Code, r.Body.String())
	}
	r = doRequest(t, h, "GET", "/api/v1/data/export", "")
	if r.Code != 200 || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("export=%d", r.Code)
	}
	var bundle model.DataBundle
	if err := json.Unmarshal(r.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.HTTPConnections) != 1 || bundle.HTTPConnections[0].Password != "password" {
		t.Fatal("HTTP lost from transfer")
	}
	event := lastAuditEvent(t, path)
	var metadata map[string]any
	json.Unmarshal([]byte(event.Metadata), &metadata)
	if metadata["http_connections"] != float64(1) {
		t.Fatalf("transfer audit missing HTTP count: %s", event.Metadata)
	}
	dst, _, _ := newTestAPI(t)
	restored := doRequest(t, dst, "POST", "/api/v1/data/import", r.Body.String())
	if restored.Code != 204 {
		t.Fatalf("import=%d %s", restored.Code, restored.Body.String())
	}
	read := doRequest(t, dst, "GET", fmt.Sprintf("/api/v1/http-connections/%d", p.ID), "")
	if read.Code != 200 || strings.Contains(read.Body.String(), `"password":"password"`) {
		t.Fatalf("import metadata=%d %s", read.Code, read.Body.String())
	}
	conflict := doRequest(t, h, "POST", "/api/v1/data/import", r.Body.String())
	if conflict.Code != 409 {
		t.Fatalf("overwrite=%d", conflict.Code)
	}
}

func TestHTTPExecutorTimeoutAndConnectionIsolation(t *testing.T) {
	t.Run("operation timeout during response body", func(t *testing.T) {
		started := make(chan struct{})
		stopped := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			close(started)
			<-r.Context().Done()
			close(stopped)
		}))
		defer upstream.Close()
		_, s, _ := newTestAPI(t)
		h := profiles.New(s, audit.New(s))
		p, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "timeout", Origin: upstream.URL, AuthType: "bearer", Credential: []byte("saved")})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), model.HTTPOperationTimeout)
		defer cancel()
		begin := time.Now()
		_, err = h.RequestHTTPByName(ctx, p.Name, "fixture", model.HTTPProxyRequest{Method: "GET", Path: "/"})
		if err == nil || err.Error() != "upstream request canceled or timed out" || time.Since(begin) > model.HTTPOperationTimeout+2*time.Second {
			t.Fatalf("timeout=%v elapsed=%v", err, time.Since(begin))
		}
		select {
		case <-started:
		default:
			t.Fatal("upstream never started")
		}
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("timeout did not cancel upstream body")
		}
	})
	t.Run("no connection or cookie reuse", func(t *testing.T) {
		var addresses []string
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			addresses = append(addresses, r.RemoteAddr)
			if r.Header.Get("Cookie") != "" {
				t.Error("upstream cookie replayed")
			}
			w.Header().Set("Set-Cookie", "session=secret")
			fmt.Fprint(w, "ok")
		}))
		defer upstream.Close()
		_, s, _ := newTestAPI(t)
		h := profiles.New(s, audit.New(s))
		p, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "isolation", Origin: upstream.URL, AuthType: "bearer", Credential: []byte("saved")})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			out, err := h.RequestHTTPByName(context.Background(), p.Name, "fixture", model.HTTPProxyRequest{Method: "GET", Path: "/"})
			if err != nil || out.StatusCode != 200 || string(out.Body) != "ok" {
				t.Fatal(out, err)
			}
		}
		if len(addresses) != 2 || addresses[0] == addresses[1] {
			t.Fatalf("connection reused: %v", addresses)
		}
	})
}

func TestHTTPMetadataCRUD(t *testing.T) {
	h, s, path := newTestAPI(t)
	r := doRequest(t, h, "POST", "/api/v1/http-connections", `{"name":"api","origin":"https://example.test","auth_type":"bearer","credential":"hidden-token","note":"ops"}`)
	if r.Code != 201 {
		t.Fatalf("create=%d %s", r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "hidden-token") {
		t.Fatal("create leaked credential")
	}
	var p model.HTTPConnection
	if err := json.Unmarshal(r.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if !p.HasCredential {
		t.Fatal("presence missing")
	}
	route := fmt.Sprintf("/api/v1/http-connections/%d", p.ID)
	for _, target := range []string{route, "/api/v1/http-connections"} {
		r = doRequest(t, h, "GET", target, "")
		if r.Code != 200 || strings.Contains(r.Body.String(), "hidden-token") {
			t.Fatalf("get=%d %s", r.Code, r.Body.String())
		}
	}
	r = doRequest(t, h, "PUT", route, `{"name":"renamed","origin":"https://example.test","auth_type":"bearer","note":"new"}`)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	stored, _ := s.GetHTTP(context.Background(), p.ID)
	if string(stored.Credential) != "hidden-token" {
		t.Fatal("secret lost")
	}
	r = doRequest(t, h, "PUT", route+"/archive", `{"archived":true}`)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r = doRequest(t, h, "POST", route+"/request", `{"method":"GET","path":"/"}`)
	if r.Code != 404 {
		t.Fatalf("archived proxy=%d", r.Code)
	}
	r = doRequest(t, h, "PUT", route+"/archive", `{"archived":false}`)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r = doRequest(t, h, "PUT", route, `{"name":"renamed","origin":"https://example.test","auth_type":"x_api_key"}`)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	stored, _ = s.GetHTTP(context.Background(), p.ID)
	if len(stored.Credential) != 0 {
		t.Fatal("auth switch preserved token")
	}
	e := lastAuditEvent(t, path)
	if strings.Contains(fmt.Sprintf("%+v", e), "hidden-token") {
		t.Fatal("audit leaked")
	}
	r = doRequest(t, h, "DELETE", route, "")
	if r.Code != 204 {
		t.Fatal(r.Code)
	}
	r = doRequest(t, h, "GET", route, "")
	if r.Code != 404 {
		t.Fatal(r.Code)
	}
	for _, body := range []string{`null`, `{"name":"x","unknown":true}`, `{} {}`} {
		if r := doRequest(t, h, "POST", "/api/v1/http-connections", body); r.Code != 400 {
			t.Fatalf("strict decode %q: %d", body, r.Code)
		}
	}
}

func TestHTTPExecutorAuthAndIsolation(t *testing.T) {
	for _, mode := range []string{"bearer", "x_api_key", "basic"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.RequestURI() != "/v1/items?x=a%2Fb" || r.Method != "POST" {
					t.Errorf("request=%s %s", r.Method, r.URL.RequestURI())
				}
				b, _ := io.ReadAll(r.Body)
				if string(b) != "{\"x\":1}" || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("body/type=%q %q", b, r.Header.Get("Content-Type"))
				}
				if r.Host != r.Context().Value(http.LocalAddrContextKey).(net.Addr).String() {
					t.Error("request did not use saved origin")
				}
				if r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Incoming") != "" {
					t.Error("incoming headers forwarded")
				}
				switch mode {
				case "bearer":
					if r.Header.Get("Authorization") != "Bearer saved" || r.Header.Get("X-API-Key") != "" {
						t.Error("bearer")
					}
				case "x_api_key":
					if r.Header.Get("X-API-Key") != "saved" || r.Header.Get("Authorization") != "" {
						t.Error("api key")
					}
				case "basic":
					u, p, ok := r.BasicAuth()
					if !ok || u != "user" || p != "pass" || r.Header.Get("X-API-Key") != "" {
						t.Error("basic")
					}
				}
				w.Header().Set("Set-Cookie", "evil=1")
				w.Header().Set("Location", "https://unrelated.invalid")
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(422)
				w.Write([]byte{0, 255, 'x'})
			}))
			defer upstream.Close()
			_, s, _ := newTestAPI(t)
			h := profiles.New(s, audit.New(s))
			p := model.HTTPProfile{Name: "api", Origin: upstream.URL, AuthType: mode}
			if mode == "basic" {
				p.Username = []byte("user")
				p.Password = []byte("pass")
			} else {
				p.Credential = []byte("saved")
			}
			p, err := s.CreateHTTP(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			req := model.HTTPProxyRequest{Method: "POST", Path: "/v1/items?x=a%2Fb", Body: []byte(`{"x":1}`)}
			out, err := h.RequestHTTPByName(context.Background(), p.Name, "fixture", req)
			if err != nil {
				t.Fatal(err)
			}
			if out.StatusCode != 422 || !bytes.Equal(out.Body, []byte{0, 255, 'x'}) {
				t.Fatalf("out=%+v", out)
			}
			if calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
		})
	}
}

func TestHTTPExecutorRejectsOverridesAndRedirects(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls.Add(1) }))
	defer target.Close()
	var originCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		w.Header().Set("Location", target.URL+"/stolen")
		w.WriteHeader(307)
		w.Write([]byte("redirect"))
	}))
	defer origin.Close()
	_, s, _ := newTestAPI(t)
	h := profiles.New(s, audit.New(s))
	p, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "api", Origin: origin.URL, AuthType: "bearer", Credential: []byte("saved")})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path string) (model.HTTPProxyResponse, error) {
		return h.RequestHTTPByName(context.Background(), p.Name, "fixture", model.HTTPProxyRequest{Method: method, Path: path})
	}
	for _, path := range []string{target.URL, "//" + strings.TrimPrefix(target.URL, "http://"), "relative", "/x#fragment", "/x#", "/bad%zz", "/bad\r\n", "/\\host", ""} {
		if _, err := call("GET", path); err == nil {
			t.Fatalf("path %q accepted", path)
		}
	}
	for _, method := range []string{"", "BAD METHOD", "GET\r\nX: x", "CONNECT", "TRACE", "get"} {
		if _, err := call(method, "/"); err == nil {
			t.Fatalf("method %q accepted", method)
		}
	}
	if originCalls.Load() != 0 {
		t.Fatal("invalid requests reached upstream")
	}
	out, err := call("GET", "/")
	if err != nil || out.StatusCode != 307 || string(out.Body) != "redirect" {
		t.Fatalf("redirect=%v %s %v", out.StatusCode, out.Body, err)
	}
	if targetCalls.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestHTTPExecutorTLSBoundsAndCancellation(t *testing.T) {
	t.Run("untrusted TLS", func(t *testing.T) {
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS reached handler") }))
		defer up.Close()
		_, s, _ := newTestAPI(t)
		h := profiles.New(s, audit.New(s))
		p, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "tls", Origin: up.URL, AuthType: "bearer", Credential: []byte("saved")})
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.RequestHTTPByName(context.Background(), p.Name, "fixture", model.HTTPProxyRequest{Method: "GET", Path: "/"})
		if err == nil || err.Error() != "upstream request failed" {
			t.Fatalf("unsafe TLS error: %v", err)
		}
	})
	t.Run("sizes", func(t *testing.T) {
		var calls atomic.Int32
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("read fixture request: %v", err)
			}
			if r.URL.Path == "/exact" {
				w.Write(bytes.Repeat([]byte("x"), model.HTTPMaxResponseBytes))
				return
			}
			w.Write(bytes.Repeat([]byte("x"), model.HTTPMaxResponseBytes+1))
		}))
		defer up.Close()
		_, s, _ := newTestAPI(t)
		h := profiles.New(s, audit.New(s))
		p, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "size", Origin: up.URL, AuthType: "bearer", Credential: []byte("saved")})
		if err != nil {
			t.Fatal(err)
		}
		call := func(method, path string, body []byte) (model.HTTPProxyResponse, error) {
			return h.RequestHTTPByName(context.Background(), p.Name, "fixture", model.HTTPProxyRequest{Method: method, Path: path, Body: body})
		}
		if _, err := call("POST", "/", bytes.Repeat([]byte("x"), model.HTTPMaxRequestBytes+1)); err == nil || calls.Load() != 0 {
			t.Fatalf("oversize request dispatched: err=%v calls=%d", err, calls.Load())
		}
		if _, err := call("GET", "/", nil); err == nil || err.Error() != "upstream request failed" {
			t.Fatalf("response limit: %v", err)
		}
		out, err := call("POST", "/exact", bytes.Repeat([]byte("x"), model.HTTPMaxRequestBytes))
		if err != nil || out.StatusCode != 200 || len(out.Body) != model.HTTPMaxResponseBytes {
			t.Fatalf("exact limits: status=%d len=%d err=%v", out.StatusCode, len(out.Body), err)
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		started := make(chan struct{})
		stopped := make(chan struct{})
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done(); close(stopped) }))
		defer up.Close()
		_, s, _ := newTestAPI(t)
		h := profiles.New(s, audit.New(s))
		p, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "cancel", Origin: up.URL, AuthType: "bearer", Credential: []byte("saved")})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := h.RequestHTTPByName(ctx, p.Name, "fixture", model.HTTPProxyRequest{Method: "GET", Path: "/"})
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("not started")
		}
		cancel()
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream not canceled")
		}
		select {
		case err := <-done:
			if err == nil || err.Error() != "upstream request canceled or timed out" {
				t.Fatalf("cancel: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("handler not joined")
		}
	})
}
