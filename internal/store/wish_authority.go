package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var ErrWishAuthorityHeld = errors.New("another process owns Wish for this database")
var errWishDatabaseAlias = errors.New("Wish requires a database path that uses the same SQLite WAL and SHM files")
var errWishSidecarCollision = errors.New("unsafe Wish lock sidecar")

const wishSidecarName = "authority.lock"
const wishSidecarMarker = "warden-wish-authority-v1\n"

type wishPathInfo struct {
	base      string
	identity  string
	size      int64
	directory bool
}

// AcquireWishAuthority uses a permanent sidecar alongside SQLite's canonical
// main filename. Never open the main file here: closing any such descriptor on
// POSIX can release the process's SQLite record locks, even on contention.
func (s *Store) AcquireWishAuthority(ctx context.Context) (*os.File, error) {
	var path string
	err := s.db.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&path)
	if err != nil {
		return nil, fmt.Errorf("locate Wish database file: %w", err)
	}
	if path == "" {
		return nil, errors.New("Wish requires a database file")
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	base := filepath.Base(path)
	info, err := inspectWishPath(filepath.Join(dir, base))
	if err != nil {
		return nil, err
	}
	// SQLite must already have resolved any file alias that changes sidecar
	// names. Directory aliases may share the same physical DB directory.
	if info.directory || info.size == 0 ||
		(base != info.base && !(runtime.GOOS == "windows" && strings.EqualFold(base, info.base))) {
		return nil, errWishDatabaseAlias
	}
	lockDir := wishSidecarDir(dir, info)
	if err := ensureWishSidecarDir(lockDir); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(lockDir, wishSidecarName)
	// The directory is trusted. Check by pathname before opening. In
	// particular, an empty file could itself be a live SQLite database.
	info, err = inspectWishPath(lockPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errWishSidecarCollision, err)
	}
	if info.directory || info.size != int64(len(wishSidecarMarker)) {
		return nil, errWishSidecarCollision
	}
	f, err := openWishSidecar(lockPath)
	if err != nil {
		return nil, err
	}
	var marker [len(wishSidecarMarker)]byte
	if _, err := io.ReadFull(f, marker[:]); err != nil || string(marker[:]) != wishSidecarMarker {
		f.Close()
		return nil, errWishSidecarCollision
	}
	if err := lockWishSidecar(f); err != nil {
		f.Close()
		return nil, err
	}
	// Only close the descriptor on release. Unlinking the sidecar could
	// leave a concurrent opener locking a different file at the same path.
	return f, nil
}

// The physically shared directory and verified identity must yield the same
// sidecar even when the database path has another spelling.
func wishSidecarDir(dir string, info wishPathInfo) string {
	return filepath.Join(dir, fmt.Sprintf(".warden-wish-%x", sha256.Sum256([]byte(info.identity))))
}

func ensureWishSidecarDir(path string) error {
	info, err := inspectWishPath(path)
	if err == nil {
		if !info.directory {
			return errWishSidecarCollision
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Publish a populated directory, not an empty lock file. A process
	// crash cannot leave an ambiguous file at the authority path. Concurrent
	// publication cannot replace the other process's nonempty directory.
	stage, err := os.MkdirTemp(filepath.Dir(path), ".warden-wish-init-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.WriteFile(filepath.Join(stage, wishSidecarName), []byte(wishSidecarMarker), 0600); err != nil {
		return err
	}
	if err := os.Rename(stage, path); err != nil {
		info, statErr := inspectWishPath(path)
		if statErr == nil && info.directory {
			return nil
		}
		return err
	}
	return nil
}
