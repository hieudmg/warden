package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/model"
	"warden/internal/store"
)

func TestHTTPCLIProductionJourney(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/items?limit=2" {
			t.Errorf("path=%s", r.URL.RequestURI())
		}
		if r.Header.Get("Authorization") != "Bearer server-only" {
			t.Errorf("auth=%q", r.Header.Get("Authorization"))
		}
		b, _ := io.ReadAll(r.Body)
		if r.Method == "POST" {
			if string(b) != `{"n":2}` || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("request body/type %q %q", b, r.Header.Get("Content-Type"))
			}
			w.WriteHeader(201)
			fmt.Fprint(w, "created")
			return
		}
		if r.Method == "PATCH" {
			if len(b) != 0 || r.Header.Get("Content-Type") != "application/json" {
				t.Error("empty BODY lost default content type")
			}
			fmt.Fprint(w, "empty")
			return
		}
		if r.Method == "PUT" {
			if string(b) != "hello" || r.Header.Get("Content-Type") != "text/plain" {
				t.Error("custom type")
			}
			fmt.Fprint(w, "updated")
			return
		}
		w.WriteHeader(409)
		fmt.Fprint(w, "upstream conflict\n")
	}))
	defer up.Close()
	journey := startWishDataJourney(t, func(*store.Store, string) {})
	token := "server-only"
	var created model.HTTPConnection
	collection := strings.TrimSuffix(journey.url, "/settings/wish") + "/http-connections"
	requestCLIAdmin(t, http.MethodPost, collection, model.HTTPConnectionRequest{Name: "service", Origin: up.URL, AuthType: "bearer", Credential: &token, Note: "operations"}, http.StatusCreated, &created)
	if !created.HasCredential {
		t.Fatal("secret presence")
	}
	for _, tc := range []struct {
		args            []string
		code            int
		out, diagnostic string
	}{
		{[]string{"http", "POST", "service", "/items?limit=2", `{"n":2}`}, 0, "created", ""},
		{[]string{"http", "--content-type", "text/plain", "PUT", "service", "/items?limit=2", "hello"}, 0, "updated", ""},
		{[]string{"http", "GET", "service", "/items?limit=2"}, 1, "upstream conflict\n", "409"},
		{[]string{"http", "PATCH", "service", "/items?limit=2", ""}, 0, "empty", ""},
		{[]string{"http", "GET", "missing", "/items?limit=2"}, 1, "", "not found"},
	} {
		code, out, diag := journey.invoke(t, nil, tc.args...)
		if code != tc.code || string(out) != tc.out || (tc.diagnostic == "" && diag != "") || (tc.diagnostic != "" && !strings.Contains(diag, tc.diagnostic)) {
			t.Fatalf("%v: code=%d out=%q diag=%q", tc.args, code, out, diag)
		}
		if strings.Contains(string(out)+diag, token) {
			t.Fatal("CLI secret leaked")
		}
	}
	requestCLIAdmin(t, http.MethodPut, fmt.Sprintf("%s/%d/archive", collection, created.ID), map[string]bool{"archived": true}, http.StatusOK, nil)
	if code, _, diag := journey.invoke(t, nil, "http", "GET", "service", "/items?limit=2"); code != 1 || !strings.Contains(diag, "not found") {
		t.Fatalf("archive code=%d %q", code, diag)
	}
}

func TestHTTPCLIAllAuthenticationModesPreserveAndRotate(t *testing.T) {
	var calls atomic.Int32
	received := make(chan http.Header, 6)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		received <- r.Header.Clone()
		fmt.Fprint(w, "ok")
	}))
	defer up.Close()
	journey := startWishDataJourney(t, func(*store.Store, string) {})
	collection := strings.TrimSuffix(journey.url, "/settings/wish") + "/http-connections"
	for _, mode := range []string{"bearer", "x_api_key", "basic"} {
		t.Run(mode, func(t *testing.T) {
			secret, user, password := "initial-token", "initial-user", "initial-password"
			req := model.HTTPConnectionRequest{Name: mode, Origin: up.URL, AuthType: mode}
			if mode == "basic" {
				req.Username = &user
				req.Password = &password
			} else {
				req.Credential = &secret
			}
			var p model.HTTPConnection
			requestCLIAdmin(t, http.MethodPost, collection, req, http.StatusCreated, &p)
			resource := fmt.Sprintf("%s/%d", collection, p.ID)
			req.Credential = nil
			req.Username = nil
			req.Password = nil
			req.Note = "metadata edit"
			requestCLIAdmin(t, http.MethodPut, resource, req, http.StatusOK, nil)
			invoke := func() {
				t.Helper()
				if code, out, diag := journey.invoke(t, nil, "http", "GET", mode, "/auth"); code != 0 || string(out) != "ok" {
					t.Fatalf("CLI=%d %q %q", code, out, diag)
				}
				headers := <-received
				switch mode {
				case "bearer":
					if headers.Get("Authorization") != "Bearer "+secret || headers.Get("X-API-Key") != "" {
						t.Fatal("bearer not preserved/rotated")
					}
				case "x_api_key":
					if headers.Get("X-API-Key") != secret || headers.Get("Authorization") != "" {
						t.Fatal("API key not preserved/rotated")
					}
				case "basic":
					request := &http.Request{Header: headers}
					u, p, ok := request.BasicAuth()
					if !ok || u != user || p != password || headers.Get("X-API-Key") != "" {
						t.Fatal("basic credentials not preserved/rotated")
					}
				}
			}
			invoke()
			secret, user, password = "rotated-token", "rotated-user", "rotated-password"
			if mode == "basic" {
				req.Username = &user
				req.Password = &password
			} else {
				req.Credential = &secret
			}
			requestCLIAdmin(t, http.MethodPut, resource, req, http.StatusOK, nil)
			invoke()
			req.Credential = nil
			req.Username = nil
			req.Password = nil
			if mode == "basic" {
				req.AuthType = "bearer"
			} else {
				req.AuthType = "basic"
			}
			requestCLIAdmin(t, http.MethodPut, resource, req, http.StatusOK, nil)
			before := calls.Load()
			if code, _, diag := journey.invoke(t, nil, "http", "GET", mode, "/auth"); code != 1 || !strings.Contains(diag, "credentials are incomplete") || calls.Load() != before {
				t.Fatalf("auth switch reused old credentials: %d %q", code, diag)
			}
		})
	}
}

func TestHTTPCLIHelpAndUsageOffline(t *testing.T) {
	for _, args := range [][]string{{"http", "--help"}, {"http", "-h"}} {
		var out, diag bytes.Buffer
		code := run(args, &out, &diag, func(string) (string, bool) { t.Fatal("help read config/environment"); return "", false })
		if code != 0 || !strings.Contains(out.String(), "warden http") || !strings.Contains(out.String(), "PATH") {
			t.Fatalf("help=%d %q %q", code, out.String(), diag.String())
		}
	}
	for _, args := range [][]string{{"http"}, {"http", "GET", "service"}, {"http", "GET", "service", "relative"}, {"http", "GET", "service", "//host"}, {"http", "GET", "service", "/", "a", "b"}, {"http", "TRACE", "service", "/"}, {"http", "GET", "service", "/bad%zz"}, {"http", "--content-type", "text/plain\r\nX: bad", "POST", "service", "/", "x"}} {
		var out, diag bytes.Buffer
		if code := run(args, &out, &diag, func(string) (string, bool) {
			t.Fatal("invalid usage must not read configuration/environment")
			return "", false
		}); code != 2 {
			t.Fatalf("usage %v: %d %q", args, code, diag.String())
		}
	}
}

func TestHTTPConfigSearchProductionMetadata(t *testing.T) {
	journey := startWishDataJourney(t, func(s *store.Store, _ string) {
		for _, p := range []model.HTTPProfile{{Name: "api-prod", Origin: "http://localhost:9000", AuthType: "x_api_key", Credential: []byte("unsearchable-secret"), Note: "operations\x1b[31m"}, {Name: "api-archived", Origin: "https://example.test", AuthType: "basic"}} {
			p, err := s.CreateHTTP(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			if p.Name == "api-archived" {
				if err := s.SetHTTPArchived(context.Background(), p.ID, true); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
	for _, query := range []string{"api", "localhost", "unsearchable-secret"} {
		code, payload, diag := journey.invoke(t, nil, "-n", "config", "search", query)
		out := string(payload)
		if code != 0 {
			t.Fatal(code, diag)
		}
		if query == "unsearchable-secret" {
			if out != "No matching connections.\n" {
				t.Fatal(out)
			}
			continue
		}
		if !strings.Contains(out, "HTTP\n- api-prod — http://localhost:9000 — Note: operations") || strings.Contains(out, "api-archived") || strings.Contains(out, "\x1b") || strings.Contains(out, "unsearchable-secret") {
			t.Fatalf("search=%q", out)
		}
	}
}

func requestCLIAdmin(t *testing.T, method, url string, payload any, status int, out any) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s %s: status=%d want=%d body=%q", method, url, resp.StatusCode, status, b)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}
