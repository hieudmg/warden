package wish

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"warden/internal/model"
	"warden/internal/server/profiles"
)

func TestExecuteRejectsProfileRenamedBetweenLookupAndResolution(t *testing.T) {
	ctx, db, _ := newTestWishStore(t)
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".ssh", "known_hosts"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialed := make(chan struct{})
	go func() {
		if c, err := ln.Accept(); err == nil {
			close(dialed)
			c.Close()
		}
	}()
	profile, err := db.CreateSSH(ctx, model.SSHProfile{
		Name: "original", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
		Username: "fixture", JumpConnectionIDs: "[]",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolver := profiles.NewResolver(db)
	m := &Manager{
		store: db,
		resolveSSHBundle: func(ctx context.Context, id int64) (model.SSHBundle, error) {
			profile.Name = "renamed"
			if err := db.UpdateSSH(ctx, profile); err != nil {
				return model.SSHBundle{}, err
			}
			return resolver.ResolveSSHBundle(ctx, id)
		},
	}
	var stdout, stderr bytes.Buffer
	if code := m.execute(ctx, "original", "fixture", &stdout, &stderr); code != 1 ||
		stdout.Len() != 0 || stderr.String() != "wish ssh: connection not found\n" {
		t.Fatalf("renamed profile produced status %d, stdout=%q stderr=%q", code, &stdout, &stderr)
	}
	select {
	case <-dialed:
		t.Fatal("dialed a profile renamed after lookup")
	default:
	}
}
