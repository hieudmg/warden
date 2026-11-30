package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWishClientConfigCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	client := filepath.Join(dir, "warden")
	build := exec.CommandContext(ctx, "go", "build", "-o", client, "./cmd/warden")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build client: %v\n%s", err, out)
	}
	// Capture the argv at the native SSH process boundary without dialing.
	ssh := wishTestFile(t, dir, "ssh", []byte("#!/bin/sh\nprintf 'ssh argv:\\n'\nprintf '%s\\n' \"$@\"\n"))
	if err := os.Chmod(ssh, 0700); err != nil {
		t.Fatal(err)
	}
	pins := wishTestFile(t, dir, "known_hosts", nil)
	xdg := filepath.Join(dir, "xdg")
	defaultDir := filepath.Join(xdg, "warden")
	if err := os.MkdirAll(defaultDir, 0700); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + dir, "HOME=" + dir, "XDG_CONFIG_HOME=" + xdg,
		"WARDEN_WISH_CLIENT_KNOWN_HOSTS=" + pins}
	argv := func(host, port, pin string) []string {
		return []string{"ssh argv:\n", "\n-p\n" + port + "\n--\n" + host + "\n", "\nHostKeyAlias=" + pin + "\n"}
	}
	capture := func(t *testing.T, settings []string, args []string, wantCode int, want ...string) {
		t.Helper()
		cmd := newWishProcess(ctx, client, append(env, settings...), args...)
		var out string
		if strings.Contains(strings.Join(args, " "), "wish xssh") {
			pty := startWishNativePTY(t, cmd)
			pty.wait(t, wantCode)
			out = strings.ReplaceAll(pty.output(), "\r\n", "\n")
		} else {
			data, err := cmd.CombinedOutput()
			out = string(data)
			code := 0
			if err != nil {
				exit, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			if code != wantCode {
				t.Fatalf("exit %d, want %d: %s", code, wantCode, out)
			}
		}
		if wantCode != 0 && strings.Contains(out, "ssh argv:") {
			t.Fatalf("invalid config reached native ssh:\n%s", out)
		}
		for _, s := range want {
			if !strings.Contains(out, s) {
				t.Errorf("output missing %q:\n%s", s, out)
			}
		}
	}
	strict := []string{"wish", "ssh", "profile", "true"}
	flag := func(path string) []string { return append([]string{"--config", path}, strict...) }
	file := func(name, json string) string { return wishTestFile(t, dir, name, []byte(json)) }

	t.Run("missing optional file and destination", func(t *testing.T) {
		capture(t, nil, strict, 1, "WARDEN_WISH_ADDR", "wish_addr")
	})
	defaultPath := wishTestFile(t, defaultDir, "client.json", []byte(`{"wish_addr":"default.example:2222"}`))
	envPath := file("env.json", `{"wish_addr":"env.example:2200"}`)
	flagPath := file("flag.json", `{"wish_addr":"[2001:db8::1]:2223"}`)
	t.Run("ssh default file", func(t *testing.T) {
		capture(t, nil, strict, 0, append(argv("default.example", "2222", "[default.example]:2222"), "ssh argv:\n-T\n")...)
	})
	t.Run("ssh config path from environment", func(t *testing.T) {
		capture(t, []string{"WARDEN_CLIENT_CONFIG=" + envPath}, strict, 0, argv("env.example", "2200", "[env.example]:2200")...)
	})
	t.Run("xssh explicit file with IPv6 takes precedence over config path env", func(t *testing.T) {
		args := []string{"--config", flagPath, "wish", "xssh", "profile"}
		capture(t, []string{"WARDEN_CLIENT_CONFIG=" + envPath}, args, 0,
			append(argv("2001:db8::1", "2223", "[2001:db8::1]:2223"), "ssh argv:\n-tt\n")...)
	})
	t.Run("endpoint environment overrides file for both commands", func(t *testing.T) {
		for _, args := range [][]string{flag(flagPath), {"--config", flagPath, "wish", "xssh"}} {
			capture(t, []string{"WARDEN_WISH_ADDR=override.example:22"}, args, 0, argv("override.example", "22", "override.example")...)
		}
	})
	t.Run("invalid endpoint environment does not fall back", func(t *testing.T) {
		for _, addr := range []string{"", "https://warden.example:2222"} {
			capture(t, []string{"WARDEN_WISH_ADDR=" + addr}, flag(defaultPath), 1, "WARDEN_WISH_ADDR")
		}
	})
	t.Run("invalid file destination", func(t *testing.T) {
		for _, addr := range []string{"", "warden.example", "warden.example:0", "warden.example:65536",
			"https://warden.example:2222", "user@warden.example:2222", "-V:2222", "bad;host:2222", "2001:db8::1:2222"} {
			t.Run(addr, func(t *testing.T) {
				path := file("invalid.json", fmt.Sprintf(`{"wish_addr":%q}`, addr))
				capture(t, nil, flag(path), 1, "wish_addr")
			})
		}
	})
	t.Run("strict client JSON", func(t *testing.T) {
		for _, tc := range []struct{ data, want string }{
			{`{"wish_addr":2222}`, "cannot unmarshal number"},
			{`{"wish_addr":"hub:2222","typo":true}`, "unknown field"},
			{`{"wish_addr":"hub:2222"} {}`, "single JSON object"},
		} {
			capture(t, nil, flag(file("strict.json", tc.data)), 1, "decode client config", tc.want)
		}
	})
	t.Run("explicitly selected file cannot be silently skipped", func(t *testing.T) {
		capture(t, nil, flag(filepath.Join(dir, "missing.json")), 1, "read config", "missing.json")
		capture(t, []string{"WARDEN_CLIENT_CONFIG="}, strict, 1, "WARDEN_CLIENT_CONFIG must not be empty")
	})
	t.Run("help is offline", func(t *testing.T) {
		for _, subcommand := range []string{"ssh", "xssh"} {
			capture(t, []string{"WARDEN_WISH_ADDR=bad"}, []string{"--config", "/missing.json", "wish", subcommand, "--help"},
				0, `{"wish_addr": "warden.example:2222"}`, "WARDEN_WISH_ADDR overrides wish_addr", "WARDEN_CLIENT_CONFIG")
		}
	})
	t.Run("other client commands accept config with or without Wish", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/ssh-connections", "/api/v1/db-connections", "/api/v1/http-connections":
				fmt.Fprint(w, `[]`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		for _, wishField := range []string{"", `,"wish_addr":"hub:2222"`} {
			path := file("api.json", fmt.Sprintf(`{"api_base_url":%q%s}`, server.URL, wishField))
			capture(t, []string{"WARDEN_WISH_ADDR=irrelevant"}, []string{"--config", path, "config", "search", "profile"}, 0, "No matching connections.")
		}
	})
}
