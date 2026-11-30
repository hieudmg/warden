package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWishAuthoritySidecarRejectsAliasesAndDatabaseCollisions(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "database", "empty SQLite database", "marker collision", "directory symlink"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), "warden.db")
			s, err := Open(ctx, path, [32]byte{})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			info, err := inspectWishPath(path)
			if err != nil {
				t.Fatal(err)
			}
			lockDir := wishSidecarDir(filepath.Dir(path), info)
			sidecar := filepath.Join(lockDir, "authority.lock")
			if kind != "directory symlink" {
				if err := os.Mkdir(lockDir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "marker collision":
				if err := os.WriteFile(sidecar, make([]byte, len(wishSidecarMarker)), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory symlink":
				target := t.TempDir()
				if err := os.WriteFile(filepath.Join(target, "authority.lock"), []byte(wishSidecarMarker), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, lockDir); err != nil {
					t.Skipf("cannot create a test directory symlink: %v", err)
				}
			case "symlink":
				if err := os.Symlink(path, sidecar); err != nil {
					t.Skipf("cannot create a test symlink: %v", err)
				}
			case "hardlink":
				// A different DB's live inode: validating only the main
				// database's link count would miss this collision.
				other := filepath.Join(filepath.Dir(path), "other.db")
				db, err := Open(ctx, other, [32]byte{})
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if err := os.Link(other, sidecar); err != nil {
					t.Skipf("cannot create a test hard link: %v", err)
				}
			case "database":
				db, err := Open(ctx, sidecar, [32]byte{})
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
			}
			if kind == "empty SQLite database" {
				db, err := sql.Open("sqlite", sidecar)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				var count int
				if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&count); err != nil {
					t.Fatal(err)
				}
				if info, err := os.Stat(sidecar); err != nil || info.Size() != 0 {
					t.Fatalf("fixture needs a live, zero-length SQLite file: %v, %v", info, err)
				}
			}
			if lock, err := s.AcquireWishAuthority(ctx); err == nil {
				lock.Close()
				t.Fatal("acquired Wish ownership using an unsafe sidecar path")
			}
			if _, err := s.ListSSH(ctx); err != nil {
				t.Fatalf("legacy DB reads disrupted: %v", err)
			}
		})
	}
}

func TestWishAuthoritySidecarSurvivesRelease(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "warden.db")
	db, err := Open(ctx, dbPath, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lock, err := db.AcquireWishAuthority(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := lock.Name()
	if path == dbPath {
		lock.Close()
		t.Fatal("Wish locked the main database instead of a sidecar")
	}
	before, err := lock.Stat()
	if err != nil {
		lock.Close()
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Wish removed the lock sidecar on release: %v", err)
	}
	next, err := db.AcquireWishAuthority(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	after, err := next.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if next.Name() != path || !os.SameFile(before, after) {
		t.Fatal("Wish recreated the sidecar instead of retaining the original lock inode")
	}
}

func TestWishAuthorityRejectsHardLinkedDatabase(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "warden.db")
	s, err := Open(ctx, path, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.Link(path, filepath.Join(dir, "hardlink.db")); err != nil {
		t.Skipf("fixture filesystem cannot create a hard link: %v", err)
	}
	if lock, err := s.AcquireWishAuthority(ctx); err == nil {
		lock.Close()
		t.Fatal("took Wish authority on a hard-linked database with potentially divergent SQLite sidecars")
	} else if !errors.Is(err, errWishDatabaseAlias) {
		t.Fatal(err)
	}
	if _, err := s.ListSSH(ctx); err != nil {
		t.Fatalf("legacy DB reads disrupted: %v", err)
	}
}
