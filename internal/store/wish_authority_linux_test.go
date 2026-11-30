package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Use a separate process to observe SQLite's POSIX lock, since F_GETLK
// deliberately ignores locks owned by the caller's process.
func TestWishAuthorityContentionPreservesSQLiteRecordLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "warden.db")
	db, err := Open(ctx, path, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	owner := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWishAuthorityLockObserver$")
	owner.Env = append(os.Environ(), "WARDEN_TEST_WISH_LOCK_OBSERVER="+path)
	owner.Stderr = os.Stderr
	in, err := owner.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := owner.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		owner.Process.Kill()
		owner.Wait()
	}()
	lines := bufio.NewReader(out)
	if got, err := lines.ReadString('\n'); got != "ready\n" || err != nil {
		t.Fatalf("authority owner startup: %q, %v", got, err)
	}
	sqlConn, err := db.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlConn.Close()
	if _, err := sqlConn.ExecContext(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	defer sqlConn.ExecContext(ctx, "ROLLBACK")
	var n int
	if err := sqlConn.QueryRowContext(ctx, "SELECT count(*) FROM wish_settings").Scan(&n); err != nil || n != 1 {
		t.Fatalf("hold SQLite read transaction: count=%d, %v", n, err)
	}
	want := fmt.Sprintf("read lock %d\n", os.Getpid())
	assertRecordLock := func(stage string) {
		t.Helper()
		if _, err := fmt.Fprintln(in, "probe"); err != nil {
			t.Fatal(err)
		}
		if got, err := lines.ReadString('\n'); got != want || err != nil {
			t.Fatalf("%s: child observed %q (%v); want %q", stage, got, err, want)
		}
	}
	assertRecordLock("before contention")
	lock, err := db.AcquireWishAuthority(ctx)
	if lock != nil {
		lock.Close()
	}
	if !errors.Is(err, ErrWishAuthorityHeld) {
		t.Fatalf("competing Wish owner error = %v, want ErrWishAuthorityHeld", err)
	}
	assertRecordLock("after the failed Wish acquisition")
}

func TestWishAuthorityLockObserver(t *testing.T) {
	path := os.Getenv("WARDEN_TEST_WISH_LOCK_OBSERVER")
	if path == "" {
		return
	}
	ctx := t.Context()
	db, err := Open(ctx, path, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lock, err := db.AcquireWishAuthority(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	// This disposable observer opens the main file solely to query the
	// other process's POSIX locks. Keep the probe handle for its lifetime.
	probe, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	fmt.Println("ready")
	for input := bufio.NewScanner(os.Stdin); input.Scan(); {
		// SQLite's shared lock range starts two bytes after PENDING_BYTE.
		fl := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0, Start: 0x40000000 + 2, Len: 510}
		if err := unix.FcntlFlock(probe.Fd(), unix.F_GETLK, &fl); err != nil {
			t.Fatal(err)
		}
		if fl.Type == unix.F_RDLCK {
			fmt.Printf("read lock %d\n", fl.Pid)
		} else {
			fmt.Printf("lock type %d, PID %d\n", fl.Type, fl.Pid)
		}
	}
}
