//go:build !linux

package wish

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestShellManualOnlyRejectsUnknownTargetBeforePromptOrAuth(t *testing.T) {
	target, _, auth := testShellTarget(t, func(ssh.Channel) {})
	m := testShellManager(t, target, nil)
	_, caller, _ := testShellListener(t, func(ctx context.Context, profile string, term *shellTerminal) int {
		return m.shellOnProfileWithTimeout(ctx, profile, term, 2*time.Second)
	})
	defer caller.Close()

	session, err := caller.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	session.Stdin = strings.NewReader("yes\n")
	out, err := session.CombinedOutput(testShellRequest(t))
	var status *ssh.ExitError
	if !errors.As(err, &status) || status.ExitStatus() != 1 {
		t.Fatalf("unknown target: got output %q and error %v, want rejection", out, err)
	}
	if strings.Contains(string(out), "yes/no/") || strings.Contains(string(out), "key fingerprint") || auth.Load() != 0 {
		t.Fatalf("unknown target reached a prompt or authentication: %q, auth=%d", out, auth.Load())
	}
	pins := filepath.Join(os.Getenv("USERPROFILE"), ".warden-wish", "approved_hosts")
	if _, err := os.Lstat(pins); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("manual-only server created approval file: %v", err)
	}
}
