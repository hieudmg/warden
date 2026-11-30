package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/creack/pty"

	"warden/internal/model"
	"warden/internal/store"
)

func TestWishHTTPRejectsNonterminalInputBeforeDispatch(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	j := startWishDataJourney(t, func(s *store.Store, _ string) {
		_, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "fixture", Origin: upstream.URL, AuthType: "x_api_key", Credential: []byte("fixture")})
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct {
		name, path string
		code       int
		message    string
	}{
		{"device", "/dev/zero", 2, "wish http: BODY exceeds 1 MiB\n"},
		{"directory", t.TempDir(), 1, "wish http: could not read stdin\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, err := os.Open(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			before := requests.Load()
			code, out, stderr := j.invoke(t, input, "wish", "http", "POST", "fixture", "/")
			if code != tc.code || len(out) != 0 || stderr != tc.message || requests.Load() != before {
				t.Fatalf("status=%d stdout=%q stderr=%q dispatched=%t", code, out, stderr, requests.Load() != before)
			}
		})
	}
}

func TestWishHTTPDoesNotReadTerminalInput(t *testing.T) {
	type body struct {
		length int64
		media  string
	}
	seen := make(chan body, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- body{r.ContentLength, r.Header.Get("Content-Type")}
		_, _ = io.WriteString(w, "done")
	}))
	defer upstream.Close()
	j := startWishDataJourney(t, func(s *store.Store, _ string) {
		_, err := s.CreateHTTP(context.Background(), model.HTTPProfile{Name: "fixture", Origin: upstream.URL, AuthType: "x_api_key", Credential: []byte("fixture")})
		if err != nil {
			t.Fatal(err)
		}
	})
	terminal, input, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	defer input.Close()
	code, out, stderr := j.invoke(t, input, "wish", "http", "POST", "fixture", "/")
	if code != 0 || string(out) != "done" || stderr != "" {
		t.Fatalf("terminal input: %d %q %q", code, out, stderr)
	}
	select {
	case got := <-seen:
		if got.length != 0 || got.media != "" {
			t.Fatalf("terminal input was forwarded: %+v", got)
		}
	default:
		t.Fatal("request was not dispatched")
	}
}
