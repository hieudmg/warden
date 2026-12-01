package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"warden/internal/wishwire"
)

func TestCPRemoteSyntaxTreatsWindowsDriveAsLocal(t *testing.T) {
	for _, local := range []string{`C:\Users\caller\file.txt`, "D:/workspace/file.txt", "local/file.txt"} {
		if isCPRemoteSyntax(local) {
			t.Errorf("%q was classified as a remote profile", local)
		}
	}
	if !isCPRemoteSyntax("production:/srv/file.txt") {
		t.Fatal("profile operand was classified as local")
	}
}

func TestWishCPRsyncSelectsConfiguredHost(t *testing.T) {
	native := requireWishCPRsync(t)
	// Capture OpenSSH argv without resolving any names or opening sockets.
	setupWishCPRsyncProbe(t, native, `printf 'ssh <%s>\n' "$@" >&2
exit 42`)
	local := filepath.Join(t.TempDir(), "file")
	writeWishCPFile(t, local, []byte("fixture"))
	const path = "//fixture.invalid/nested/file"
	for _, host := range []string{"127.0.0.1", "wish.fixture.invalid", "::1", "fe80::1%test0", "rsync"} {
		for _, download := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/download=%t", host, download), func(t *testing.T) {
				args := []string{"cp", local, "profile:" + path}
				if download {
					args[1], args[2] = args[2], args[1]
				}
				code, stderr := invokeWishCPRsyncProbe(t, host, args)
				if code == 0 {
					t.Fatal("capture-only SSH launcher must not succeed")
				}
				if !strings.Contains(stderr, "ssh <-->\nssh <"+host+">\n") || strings.Contains(stderr, "ssh <--daemon>") {
					t.Errorf("did not use single-colon SSH syntax for %q: %s", host, stderr)
				}
				if !strings.Contains(stderr, "rsync <--no-s>\n") || !strings.Contains(stderr, "ssh <"+path+">\n") {
					t.Errorf("expected explicit --no-s and unchanged absolute path: %s", stderr)
				}
				if got := strings.Contains(stderr, "ssh <--sender>\n"); got != download {
					t.Errorf("target sender=%t, want %t: %s", got, download, stderr)
				}
			})
		}
	}
}

func TestWishCPRsyncDownloadChecksLiteralBasename(t *testing.T) {
	native := requireWishCPRsync(t)
	// A local native sender returns one known fixture file independently
	// of the requested operand. The real native receiver performs the
	// acceptance check and no network connection is opened.
	setupWishCPRsyncProbe(t, native, `exec "$WISH_TEST_NATIVE_RSYNC" --server --sender -prIe.iLsfxCIvu --timeout=60 . "$WISH_TEST_SENT_FILE"`)
	for _, tc := range []struct{ requested, alternate string }{
		{"report*.txt", "report-copy.txt"},
		{"report?.txt", "report1.txt"},
		{"report[12].txt", "report2.txt"},
		{"report*.txt", `report\*.txt`},
		{`report\*.txt`, "report*.txt"},
		{`report\x[12].txt`, `report\x2.txt`},
		{`report\archive.txt`, "reportarchive.txt"},
		{"close].txt", "close.txt"},
	} {
		t.Run(tc.requested, func(t *testing.T) {
			payload := []byte("fixture")
			remote := t.TempDir()
			for _, name := range []string{tc.alternate, tc.requested} {
				t.Run(name, func(t *testing.T) {
					file := filepath.Join(remote, name)
					writeWishCPFile(t, file, payload)
					t.Setenv("WISH_TEST_SENT_FILE", file)
					dest := filepath.Join(t.TempDir(), "dest")
					remotePath := "folder/" + tc.requested
					code, stderr := invokeWishCPRsyncProbe(t, "127.0.0.1", []string{"cp", "profile:" + remotePath, dest})
					command, err := wishwire.CopyRsyncPath("profile", remotePath)
					if err != nil || !strings.Contains(stderr, "rsync <--rsync-path="+command+">\n") {
						t.Fatalf("download selector changed the framed path: %v: %s", err, stderr)
					}
					if name == tc.requested {
						if code != 0 {
							t.Fatalf("literal filename rejected (status=%d): %s", code, stderr)
						}
						readWishCPFile(t, dest, payload)
					} else {
						if code == 0 || !strings.Contains(stderr, "rejecting unrequested file-list name") {
							t.Errorf("alternate filename was not rejected (status=%d): %s", code, stderr)
						}
						if _, err := os.Lstat(dest); !os.IsNotExist(err) {
							t.Errorf("alternate filename touched destination: %v", err)
						}
					}
				})
			}
		})
	}
}

func setupWishCPRsyncProbe(t *testing.T, native, sshScript string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("WISH_TEST_NATIVE_RSYNC", native)
	for name, script := range map[string]string{
		"ssh": sshScript,
		"rsync": `printf 'rsync <%s>\n' "$@" >&2
exec "$WISH_TEST_NATIVE_RSYNC" "$@"`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WARDEN_WISH_CLIENT_KNOWN_HOSTS", wishTestFile(t, dir, "pins", nil))
	t.Setenv("WARDEN_WISH_CLIENT_KEY", wishTestFile(t, dir, "key", nil))
}

func invokeWishCPRsyncProbe(t *testing.T, host string, args []string) (int, string) {
	t.Helper()
	t.Setenv("WARDEN_WISH_ADDR", "["+host+"]:2222")
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, os.LookupEnv)
	if stdout.Len() > 0 {
		t.Errorf("unexpected stdout: %q", &stdout)
	}
	return code, stderr.String()
}
