package wish

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const (
	approveHostPins    = true
	approvedPinName    = "approved_hosts"
	approvedPinLock    = "approved_hosts.lock"
	approvedPinHeader  = "warden-wish-approved-hosts-v1"
	maxPinReadAttempts = 4
)

var errApprovedPinReplaced = errors.New("approved pin snapshot was replaced")

func (trust hostTrust) readApprovedPins(ctx context.Context) (approvedHostPins, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if trust.approvedDir == "" {
		return nil, nil
	}
	store, err := openApprovedStore(trust.approvedDir, false)
	if err != nil || store == nil {
		return nil, err
	}
	defer store.close()
	return store.readSnapshot(ctx, parseApprovedPins)
}

// A nil expectedOld enrolls an unknown key; otherwise only the pin the
// caller was shown can be replaced.
func (trust hostTrust) updateApprovedPin(ctx context.Context, host string, remote net.Addr, expectedOld, key ssh.PublicKey, syncFile func(*os.File) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, cert := key.(*ssh.Certificate); cert || !validPinEndpoint(host) || trust.approvedDir == "" {
		return errHostKeyStore
	}
	store, err := openApprovedStore(trust.approvedDir, true)
	if err != nil {
		return errHostKeyStore
	}
	defer store.close()
	lock, lockInfo, err := store.openFile(approvedPinLock, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return errHostKeyStore
	}
	// Keep the lock file in place even on failure; another process may
	// already have opened the same inode.
	defer lock.Close()
	if lockInfo.Size != 0 {
		return errHostKeyStore
	}
	if err := lockApprovedStore(ctx, lock); err != nil {
		return err
	}
	if !samePinFile(store.dir, approvedPinLock, lockInfo) {
		return errHostKeyStore
	}

	pins, original, err := store.snapshot(parseApprovedPins)
	if err != nil {
		return errHostKeyStore
	}
	if expectedOld == nil {
		if _, err := trust.checkHostKey(pins, host, remote, key); !errors.Is(err, errUnknownHost) {
			if err != nil {
				return err
			}
			return ctx.Err()
		}
	} else {
		if manual := checkManualHostKey(trust.manualFile, host, remote, key); manual != nil && !errors.Is(manual, errUnknownHost) {
			return manual
		}
		if pin := pins[host]; pin == nil || !sameHostKey(pin, expectedOld) {
			return errStaleHostKeyApproval
		}
	}
	pins[host] = key
	stageName := ".approved-hosts-" + rand.Text()
	stage, _, err := store.openFile(stageName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return errHostKeyStore
	}
	defer unix.Unlinkat(int(store.dir.Fd()), stageName, 0)
	defer stage.Close()
	// The store is itself private and the staged inode never changes
	// ownership or permissions. Only a complete, synced file is published.
	if err := writeApprovedPins(stage, pins); err != nil || syncFile(stage) != nil {
		return errHostKeyStore
	}
	if _, err := stage.Seek(0, io.SeekStart); err != nil {
		return errHostKeyStore
	}
	staged, err := parseApprovedPins(stage)
	var stageInfo unix.Stat_t
	if err != nil || !maps.EqualFunc(staged, pins, sameHostKey) || unix.Fstat(int(stage.Fd()), &stageInfo) != nil {
		return errHostKeyStore
	}
	if err := stage.Close(); err != nil {
		return errHostKeyStore
	}
	if store.home.Sync() != nil || store.dir.Sync() != nil {
		return errHostKeyStore
	}
	// Catch manual policy edits during staging. The manual source is never
	// locked or written by Wish.
	if err := checkManualHostKey(trust.manualFile, host, remote, key); !errors.Is(err, errUnknownHost) {
		if err != nil {
			return err
		}
		if expectedOld == nil {
			return ctx.Err()
		}
	}
	if !store.currentDir() || !samePinFile(store.dir, approvedPinLock, lockInfo) ||
		!samePinFile(store.dir, approvedPinName, original) || !samePinFile(store.dir, stageName, &stageInfo) {
		return errHostKeyStore
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fd := int(store.dir.Fd())
	if original == nil {
		err = unix.Renameat2(fd, stageName, fd, approvedPinName, unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat(fd, stageName, fd, approvedPinName)
	}
	if err != nil {
		return errHostKeyStore
	}
	return nil
}

type approvedStore struct {
	home, dir *os.File
	name      string
}

func openApprovedStore(path string, create bool) (*approvedStore, error) {
	home, name := filepath.Dir(path), filepath.Base(path)
	flags := unix.O_RDONLY
	if !create {
		// Looking up the store only needs search access. Writers still
		// need a readable home descriptor for their durability checks.
		flags = unix.O_PATH
	}
	homeFD, err := unix.Open(home, flags|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	store := &approvedStore{home: os.NewFile(uintptr(homeFD), home), name: name}
	success := false
	defer func() {
		if !success {
			store.close()
		}
	}()
	openDir := func() (int, error) {
		return unix.Openat(homeFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	fd, err := openDir()
	if errors.Is(err, unix.ENOENT) && !create {
		return nil, nil
	}
	uid := uint32(os.Geteuid())
	var info unix.Stat_t
	if unix.Fstat(homeFD, &info) != nil || info.Mode&0022 != 0 || (info.Uid != uid && info.Uid != 0) {
		if err == nil {
			_ = unix.Close(fd)
		}
		return nil, errHostKeyStore
	}
	if errors.Is(err, unix.ENOENT) {
		if err := unix.Mkdirat(homeFD, name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
		fd, err = openDir()
	}
	if err != nil {
		return nil, err
	}
	store.dir = os.NewFile(uintptr(fd), path)
	if unix.Fstat(fd, &info) != nil || info.Mode&0777 != 0700 || info.Uid != uid || !store.currentDir() {
		return nil, errHostKeyStore
	}
	success = true
	return store, nil
}

func (store *approvedStore) close() {
	if store.dir != nil {
		_ = store.dir.Close()
	}
	_ = store.home.Close()
}

func (store *approvedStore) currentDir() bool {
	var open, named unix.Stat_t
	return unix.Fstat(int(store.dir.Fd()), &open) == nil &&
		unix.Fstatat(int(store.home.Fd()), store.name, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		open.Dev == named.Dev && open.Ino == named.Ino &&
		named.Mode&unix.S_IFMT == unix.S_IFDIR && named.Mode&0777 == 0700 && named.Uid == uint32(os.Geteuid())
}

func (store *approvedStore) openFile(name string, flags int) (*os.File, *unix.Stat_t, error) {
	fd := int(store.dir.Fd())
	// Check the name before opening; a device or FIFO is not a pin file.
	var named unix.Stat_t
	if err := unix.Fstatat(fd, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if !errors.Is(err, unix.ENOENT) || flags&unix.O_CREAT == 0 {
			return nil, nil, err
		}
	} else if !privatePinFile(&named) {
		return nil, nil, errHostKeyStore
	}
	handle, err := unix.Openat(fd, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		if flags == unix.O_RDONLY && errors.Is(err, unix.ENOENT) {
			// The name was present at Fstatat. An atomic rename does
			// not remove it, so don't treat this as an absent source.
			return nil, nil, errHostKeyStore
		}
		return nil, nil, err
	}
	var info unix.Stat_t
	if err := unix.Fstat(handle, &info); err != nil || !privatePinFile(&info) {
		_ = unix.Close(handle)
		if flags&unix.O_EXCL != 0 {
			_ = unix.Unlinkat(fd, name, 0)
		}
		// Publication can unlink the opened inode before Fstat. Never
		// parse it in that case; restart with the new private file.
		if err == nil && name == approvedPinName && flags == unix.O_RDONLY &&
			info.Nlink == 0 && privatePinInode(&info) && store.replacedPinFile(&info) {
			return nil, nil, errApprovedPinReplaced
		}
		return nil, nil, errHostKeyStore
	}
	return os.NewFile(uintptr(handle), name), &info, nil
}

func privatePinFile(info *unix.Stat_t) bool {
	return privatePinInode(info) && info.Nlink == 1
}

func privatePinInode(info *unix.Stat_t) bool {
	return info.Mode&unix.S_IFMT == unix.S_IFREG && info.Mode&07777 == 0600 && info.Uid == uint32(os.Geteuid())
}

func (store *approvedStore) replacedPinFile(want *unix.Stat_t) bool {
	var got unix.Stat_t
	return store.currentDir() &&
		unix.Fstatat(int(store.dir.Fd()), approvedPinName, &got, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		privatePinFile(&got) && (got.Dev != want.Dev || got.Ino != want.Ino)
}

func samePinFile(dir *os.File, name string, want *unix.Stat_t) bool {
	var got unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &got, unix.AT_SYMLINK_NOFOLLOW)
	if want == nil {
		return errors.Is(err, unix.ENOENT)
	}
	return err == nil && privatePinFile(&got) && got.Dev == want.Dev && got.Ino == want.Ino &&
		got.Size == want.Size && got.Ctim == want.Ctim && got.Mtim == want.Mtim
}

func lockApprovedStore(ctx context.Context, lock *os.File) error {
	for ctx.Err() == nil {
		switch err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); {
		case err == nil:
			return ctx.Err()
		case !errors.Is(err, unix.EWOULDBLOCK):
			return errHostKeyStore
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
		}
	}
	return ctx.Err()
}

func (store *approvedStore) readSnapshot(ctx context.Context, parse func(io.Reader) (approvedHostPins, error)) (approvedHostPins, error) {
	for attempt := range maxPinReadAttempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pins, info, err := store.snapshot(parse)
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		if errors.Is(err, errApprovedPinReplaced) {
			continue
		}
		if err == nil && info == nil && attempt != 0 {
			// Once a replacement has been observed, removal must not
			// silently fall back to manual-only trust.
			return nil, errHostKeyStore
		}
		return pins, err
	}
	return nil, errHostKeyStore
}

func (store *approvedStore) snapshot(parse func(io.Reader) (approvedHostPins, error)) (approvedHostPins, *unix.Stat_t, error) {
	file, info, err := store.openFile(approvedPinName, unix.O_RDONLY)
	if errors.Is(err, unix.ENOENT) {
		if !store.currentDir() {
			return nil, nil, errHostKeyStore
		}
		return make(approvedHostPins), nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	pins, err := parse(file)
	if err != nil || !store.currentDir() {
		return nil, nil, errHostKeyStore
	}
	if !samePinFile(store.dir, approvedPinName, info) {
		if store.replacedPinFile(info) {
			return nil, nil, errApprovedPinReplaced
		}
		return nil, nil, errHostKeyStore
	}
	return pins, info, nil
}

func parseApprovedPins(r io.Reader) (approvedHostPins, error) {
	sc := bufio.NewScanner(r)
	if !sc.Scan() || sc.Text() != approvedPinHeader {
		return nil, errHostKeyStore
	}
	pins := make(approvedHostPins)
	for sc.Scan() {
		endpoint, blob, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			return nil, errHostKeyStore
		}
		host, err := base64.RawURLEncoding.Strict().DecodeString(endpoint)
		if err != nil || !validPinEndpoint(string(host)) || pins[string(host)] != nil {
			return nil, errHostKeyStore
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(blob)
		if err != nil {
			return nil, errHostKeyStore
		}
		key, err := ssh.ParsePublicKey(raw)
		if _, cert := key.(*ssh.Certificate); err != nil || cert {
			return nil, errHostKeyStore
		}
		pins[string(host)] = key
	}
	return pins, sc.Err()
}

func validPinEndpoint(endpoint string) bool {
	host, port, err := net.SplitHostPort(endpoint)
	n, portErr := strconv.Atoi(port)
	return err == nil && host != "" && !strings.ContainsRune(host, 0) && portErr == nil &&
		n > 0 && n <= 65535 && strconv.Itoa(n) == port && net.JoinHostPort(host, port) == endpoint
}

func writeApprovedPins(w io.Writer, pins approvedHostPins) error {
	if _, err := fmt.Fprintln(w, approvedPinHeader); err != nil {
		return err
	}
	for _, host := range slices.Sorted(maps.Keys(pins)) {
		if _, err := fmt.Fprintln(w, base64.RawURLEncoding.EncodeToString([]byte(host)),
			base64.StdEncoding.EncodeToString(pins[host].Marshal())); err != nil {
			return err
		}
	}
	return nil
}
