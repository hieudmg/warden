//go:build !windows

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func listenWishSSHAgent(t *testing.T) net.Listener {
	t.Helper()
	// Keep below the AF_UNIX path length limit even with long subtest names.
	dir, err := os.MkdirTemp("", "wish-agent-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	return ln
}
