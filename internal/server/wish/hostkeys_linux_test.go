package wish

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/sys/unix"
)

func TestWishHostTrustReadsManualPinInSearchOnlyHome(t *testing.T) {
	trust := testHostTrust(t)
	key, _ := wishTestSigner(t)
	writeTrustFixture(t, trust.manualFile, knownhosts.Line([]string{sharedWishHost}, key.PublicKey())+"\n")
	home := filepath.Dir(trust.approvedDir)
	if err := os.Chmod(home, 0100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0700) })
	if dir, err := os.Open(home); err == nil {
		_ = dir.Close()
		t.Skip("credentials bypass home read permission; run unprivileged")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(trust.manualFile); err != nil {
		t.Fatalf("fixture manual pin must be reachable through searchable home: %v", err)
	}
	remote := &net.TCPAddr{Port: 2222}
	if err := trust.verify(t.Context(), sharedWishHost, remote, key.PublicKey()); err != nil {
		t.Fatalf("readable manual pin rejected with no managed directory: %v", err)
	}
	if err := trust.saveApprovedPin(t.Context(), "new-target:22", remote, key.PublicKey(), (*os.File).Sync); !errors.Is(err, errHostKeyStore) {
		t.Fatalf("read-side traversal weakened writer checks: %v", err)
	}
	if _, err := os.Lstat(trust.approvedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed directory was created: %v", err)
	}
}

func TestWishApprovedPinsStrictVerificationSpanningAtomicRename(t *testing.T) {
	trust := testHostTrust(t)
	common, _ := wishTestSigner(t)
	added, _ := wishTestSigner(t)
	const otherHost = "other-target:22"
	remote := &net.TCPAddr{Port: 2222}
	if err := trust.saveApprovedPin(t.Context(), sharedWishHost, remote, common.PublicKey(), (*os.File).Sync); err != nil {
		t.Fatal(err)
	}
	store, err := openApprovedStore(trust.approvedDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	attempts := 0
	pins, err := store.readSnapshot(t.Context(), func(r io.Reader) (approvedHostPins, error) {
		attempts++
		if attempts == 1 {
			// The reader has an open snapshot. A real, unrelated
			// approval atomically replaces its name before validation.
			if err := trust.saveApprovedPin(t.Context(), otherHost, remote, added.PublicKey(), (*os.File).Sync); err != nil {
				t.Fatal(err)
			}
		}
		return parseApprovedPins(r)
	})
	if err != nil {
		t.Fatalf("safe atomic approval interrupted a strict read: %v", err)
	}
	if _, err := trust.checkHostKey(pins, sharedWishHost, remote, common.PublicKey()); err != nil {
		t.Fatalf("common pin must remain usable after replacement: %v", err)
	}
	if _, err := trust.checkHostKey(pins, otherHost, remote, added.PublicKey()); err != nil {
		t.Fatalf("strict reader did not use the replacement: %v", err)
	}
}

func TestWishApprovedPinsStrictReadRejectsUnusableReplacement(t *testing.T) {
	for _, kind := range []string{"malformed", "non-private", "removed"} {
		t.Run(kind, func(t *testing.T) {
			trust := testHostTrust(t)
			key, _ := wishTestSigner(t)
			path := filepath.Join(trust.approvedDir, approvedPinName)
			writeTrustFixture(t, path, approvedFixture(key.PublicKey()))
			store, err := openApprovedStore(trust.approvedDir, false)
			if err != nil {
				t.Fatal(err)
			}
			defer store.close()
			attempts := 0
			_, err = store.readSnapshot(t.Context(), func(r io.Reader) (approvedHostPins, error) {
				attempts++
				if attempts == 1 {
					if kind == "removed" {
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
					} else {
						replacement := filepath.Join(trust.approvedDir, ".replacement")
						data, mode := approvedFixture(key.PublicKey()), os.FileMode(0644)
						if kind == "malformed" {
							data, mode = "malformed\n", 0600
						}
						if err := os.WriteFile(replacement, []byte(data), 0600); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(replacement, mode); err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(replacement, path); err != nil {
							t.Fatal(err)
						}
					}
				}
				return parseApprovedPins(r)
			})
			if !errors.Is(err, errHostKeyStore) {
				t.Fatalf("strict reader accepted stale or unusable snapshot: %v", err)
			}
			wantParses := 1
			if kind == "malformed" {
				wantParses = 2 // Private replacement still needs validation.
			}
			if attempts != wantParses {
				t.Fatalf("strict reader parsed %d snapshots, want %d", attempts, wantParses)
			}
		})
	}
}

func TestWishApprovedPinsStrictReadRetryCancellationAndBound(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled=%v", canceled), func(t *testing.T) {
			trust := testHostTrust(t)
			key, _ := wishTestSigner(t)
			path := filepath.Join(trust.approvedDir, approvedPinName)
			data := approvedFixture(key.PublicKey())
			writeTrustFixture(t, path, data)
			store, err := openApprovedStore(trust.approvedDir, false)
			if err != nil {
				t.Fatal(err)
			}
			defer store.close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			attempts := 0
			_, err = store.readSnapshot(ctx, func(r io.Reader) (approvedHostPins, error) {
				attempts++
				if attempts > 10 {
					t.Fatal("strict reader is not bounded during repeated replacements")
				}
				tmp := filepath.Join(trust.approvedDir, ".replacement")
				if err := os.WriteFile(tmp, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, path); err != nil {
					t.Fatal(err)
				}
				if canceled {
					cancel()
				}
				return parseApprovedPins(r)
			})
			if canceled {
				if !errors.Is(err, context.Canceled) || attempts != 1 {
					t.Fatalf("strict reader did not stop after cancellation: parses=%d err=%v", attempts, err)
				}
			} else if !errors.Is(err, errHostKeyStore) || attempts < 2 {
				t.Fatalf("strict reader did not retry and fail closed: parses=%d err=%v", attempts, err)
			}
		})
	}
}

func TestWishApprovedPinsFailedSyncIsInvisibleToStrictReaders(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	trust := testHostTrust(t)
	old, _ := wishTestSigner(t)
	approved, _ := wishTestSigner(t)
	const oldHost = "already-pinned:22"
	remote := &net.TCPAddr{Port: 2222}
	if err := trust.saveApprovedPin(ctx, oldHost, remote, old.PublicKey(), (*os.File).Sync); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(trust.approvedDir, approvedPinName)
	initial, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	syncStarted, failSync := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- trust.saveApprovedPin(ctx, sharedWishHost, remote, approved.PublicKey(), func(f *os.File) error {
			info, err := f.Stat()
			if err != nil || info.Mode().Perm() != 0600 {
				return fmt.Errorf("staged file not private: %v, %v", info, err)
			}
			close(syncStarted)
			select {
			case <-failSync:
				return errors.New("injected sync failure")
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-syncStarted:
	case err := <-done:
		t.Fatalf("approval did not reach sync: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	strictCheck := func(phase string) {
		t.Helper()
		if err := trust.verify(t.Context(), oldHost, remote, old.PublicKey()); err != nil {
			t.Errorf("%s: old pin stopped verifying: %v", phase, err)
		}
		if err := trust.verify(t.Context(), sharedWishHost, remote, approved.PublicKey()); !errors.Is(err, errUnknownHost) {
			t.Errorf("%s: uncommitted pin became visible or broke trust: %v", phase, err)
		}
	}
	strictCheck("while sync is blocked")
	close(failSync)
	if err := <-done; !errors.Is(err, errHostKeyStore) {
		t.Fatalf("failed sync was not rejected: %v", err)
	}
	strictCheck("after sync error")
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("sync failure modified the original file: %q, %v", got, err)
	}
	if entries, err := os.ReadDir(trust.approvedDir); err != nil || len(entries) != 2 {
		t.Fatalf("staging artifacts left after failure: %v, %v", entries, err)
	}
	if _, err := os.Lstat(filepath.Dir(trust.manualFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("approval touched the manual trust directory: %v", err)
	}
}

func TestWishApprovedPinsRechecksManualRevocationBeforePublication(t *testing.T) {
	trust := testHostTrust(t)
	key, _ := wishTestSigner(t)
	writeTrustFixture(t, trust.manualFile, "# manual pins\n")
	remote := &net.TCPAddr{Port: 2222}
	var synced bool
	err := trust.saveApprovedPin(t.Context(), sharedWishHost, remote, key.PublicKey(), func(f *os.File) error {
		synced = true
		writeTrustFixture(t, trust.manualFile, "@revoked "+knownhosts.Line([]string{"*"}, key.PublicKey())+"\n")
		return f.Sync()
	})
	var revoked *knownhosts.RevokedError
	if !synced || !errors.As(err, &revoked) {
		t.Fatalf("approval did not honor newly added revocation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(trust.approvedDir, approvedPinName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revoked pin was published: %v", err)
	}
}

func TestWishApprovedPinRotationPreservesOldPinOnPublicationFailure(t *testing.T) {
	for _, failure := range []string{"manual revocation", "sync failure", "cancellation"} {
		t.Run(failure, func(t *testing.T) {
			trust := testHostTrust(t)
			old, _ := wishTestSigner(t)
			next, _ := wishTestSigner(t)
			remote := &net.TCPAddr{Port: 2222}
			manual := knownhosts.Line([]string{sharedWishHost}, next.PublicKey()) + "\n"
			path := filepath.Join(trust.approvedDir, approvedPinName)
			initial := approvedFixture(old.PublicKey())
			writeTrustFixture(t, path, initial)
			writeTrustFixture(t, trust.manualFile, manual)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var staged bool
			err := trust.updateApprovedPin(ctx, sharedWishHost, remote, old.PublicKey(), next.PublicKey(), func(f *os.File) error {
				staged = true
				switch failure {
				case "manual revocation":
					writeTrustFixture(t, trust.manualFile, "@revoked "+manual)
				case "sync failure":
					return errors.New("injected sync failure")
				case "cancellation":
					cancel()
				}
				return f.Sync()
			})
			var revoked *knownhosts.RevokedError
			switch {
			case !staged:
				t.Fatal("rotation did not reach staging:", err)
			case failure == "manual revocation" && !errors.As(err, &revoked):
				t.Fatal("rotation ignored newly added revocation:", err)
			case failure == "sync failure" && !errors.Is(err, errHostKeyStore):
				t.Fatal("rotation ignored a sync failure:", err)
			case failure == "cancellation" && !errors.Is(err, context.Canceled):
				t.Fatal("rotation ignored cancellation:", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != initial {
				t.Fatalf("failed rotation changed the old pin: %q, %v", got, err)
			}
		})
	}
}

func TestWishApprovedPinsRefusesForeignFilesAndAliases(t *testing.T) {
	key, _ := wishTestSigner(t)
	newKey, _ := wishTestSigner(t)
	for _, kind := range []string{"foreign file", "pin symlink", "pin hardlink", "lock symlink", "directory symlink", "nonprivate pins", "nonprivate directory"} {
		t.Run(kind, func(t *testing.T) {
			trust := testHostTrust(t)
			manual := knownhosts.Line([]string{sharedWishHost}, key.PublicKey()) + "\n"
			writeTrustFixture(t, trust.manualFile, manual)
			path := filepath.Join(trust.approvedDir, approvedPinName)
			var err error
			if kind != "directory symlink" {
				if err := os.Mkdir(trust.approvedDir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "foreign file":
				err = os.WriteFile(path, []byte(manual), 0600)
			case "pin symlink":
				err = os.Symlink(trust.manualFile, path)
			case "pin hardlink":
				err = os.Link(trust.manualFile, path)
			case "lock symlink":
				err = os.Symlink(trust.manualFile, filepath.Join(trust.approvedDir, approvedPinLock))
			case "directory symlink":
				err = os.Symlink(filepath.Dir(trust.manualFile), trust.approvedDir)
			case "nonprivate pins":
				writeTrustFixture(t, path, approvedFixture(key.PublicKey()))
				err = os.Chmod(path, 0644)
			case "nonprivate directory":
				err = os.Chmod(trust.approvedDir, 0755)
			}
			if err != nil {
				t.Fatal(err)
			}
			remote := &net.TCPAddr{Port: 2222}
			if kind != "lock symlink" {
				if err := trust.verify(t.Context(), sharedWishHost, remote, key.PublicKey()); !errors.Is(err, errHostKeyStore) {
					t.Errorf("unsafe managed store did not veto trust: %v", err)
				}
			}
			if err := trust.saveApprovedPin(t.Context(), "other-host:22", remote, newKey.PublicKey(), (*os.File).Sync); !errors.Is(err, errHostKeyStore) {
				t.Errorf("approved pin wrote through unsafe store: %v", err)
			}
			if got, err := os.ReadFile(trust.manualFile); err != nil || string(got) != manual {
				t.Fatalf("administrator's file changed: %q, %v", got, err)
			}
			if kind == "foreign file" {
				if got, err := os.ReadFile(path); err != nil || string(got) != manual {
					t.Fatalf("foreign file was replaced: %q, %v", got, err)
				}
			}
		})
	}
}

func TestWishApprovedPinsCannotPublishWhileLockIsHeld(t *testing.T) {
	trust := testHostTrust(t)
	store, err := openApprovedStore(trust.approvedDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	lock, _, err := store.openFile(approvedPinLock, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	key, _ := wishTestSigner(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err = trust.saveApprovedPin(ctx, sharedWishHost, &net.TCPAddr{Port: 2222}, key.PublicKey(), (*os.File).Sync)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("approval ignored held lock: %v", err)
	}
	if _, err := os.Stat(filepath.Join(trust.approvedDir, approvedPinName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("approval published while locked: %v", err)
	}
}

func TestWishApprovedPinsConflictingApprovalsAcrossProcesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	trust := testHostTrust(t)
	one, _ := wishTestSigner(t)
	two, _ := wishTestSigner(t)
	store, err := openApprovedStore(trust.approvedDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	lock, before, err := store.openFile(approvedPinLock, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type child struct {
		cmd   *exec.Cmd
		out   *bufio.Reader
		ready chan error
	}
	var approvals []child
	candidates := []ssh.PublicKey{one.PublicKey(), two.PublicKey()}
	for _, key := range candidates {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWishApprovedPinsHelper$")
		cmd.Env = append(os.Environ(), "WARDEN_WISH_TEST_KNOWN_HOSTS="+trust.manualFile,
			"WARDEN_WISH_TEST_HOST_KEY="+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		c := child{cmd, bufio.NewReader(out), make(chan error, 1)}
		approvals = append(approvals, c)
		go func() {
			line, err := c.out.ReadString('\n')
			if err == nil && line != "blocked by owner\n" {
				err = fmt.Errorf("unexpected handshake: %q", line)
			}
			c.ready <- err
		}()
	}
	for _, c := range approvals {
		if err := <-c.ready; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(filepath.Join(trust.approvedDir, approvedPinName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published while another process held lock: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	accepted := -1
	for i, c := range approvals {
		line, err := c.out.ReadString('\n')
		if err != nil {
			t.Fatalf("approval result %q: %v", line, err)
		}
		if err := c.cmd.Wait(); err != nil {
			t.Fatalf("approval process: %v (%q)", err, line)
		}
		switch line {
		case "accepted\n":
			if accepted != -1 {
				t.Fatal("both conflicting keys were accepted")
			}
			accepted = i
		case "conflict\n":
		default:
			t.Fatalf("unexpected approval result %q", line)
		}
	}
	if accepted == -1 {
		t.Fatal("neither key was accepted")
	}
	if !samePinFile(store.dir, approvedPinLock, before) {
		t.Fatal("publication replaced the lock inode")
	}
	for i, key := range candidates {
		if err := trust.verify(t.Context(), sharedWishHost, &net.TCPAddr{Port: 2222}, key); (err == nil) != (i == accepted) {
			t.Fatalf("wrong persisted key for candidate %d: %v", i, err)
		}
	}
	if pins, err := trust.readApprovedPins(t.Context()); err != nil || len(pins) != 1 {
		t.Fatalf("expected one exact pin, got %d, %v", len(pins), err)
	}
}

func TestWishApprovedPinsHelper(t *testing.T) {
	path := os.Getenv("WARDEN_WISH_TEST_KNOWN_HOSTS")
	if path == "" {
		return
	}
	trust := newHostTrust(path)
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(os.Getenv("WARDEN_WISH_TEST_HOST_KEY")))
	if err != nil {
		t.Fatal(err)
	}
	store, err := openApprovedStore(trust.approvedDir, false)
	if err != nil || store == nil {
		t.Fatal("open existing store:", err)
	}
	defer store.close()
	lock, _, err := store.openFile(approvedPinLock, unix.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	lock.Close()
	if !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("cooperating process did not observe the shared lock: %v", err)
	}
	fmt.Println("blocked by owner")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = trust.saveApprovedPin(ctx, sharedWishHost, &net.TCPAddr{Port: 2222}, key, (*os.File).Sync)
	var changed *knownhosts.KeyError
	switch {
	case err == nil:
		fmt.Println("accepted")
	case errors.As(err, &changed):
		fmt.Println("conflict")
	default:
		t.Fatal(err)
	}
}
