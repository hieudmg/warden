//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func inspectWishPath(path string) (wishPathInfo, error) {
	var info unix.Stat_t
	if err := unix.Lstat(path, &info); err != nil {
		return wishPathInfo{}, err
	}
	switch info.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return wishPathInfo{directory: true}, nil
	case unix.S_IFREG:
		if info.Nlink == 1 {
			return wishPathInfo{
				base: filepath.Base(path), identity: fmt.Sprintf("%x:%x", info.Dev, info.Ino), size: info.Size,
			}, nil
		}
	}
	return wishPathInfo{}, errWishDatabaseAlias
}

func openWishSidecar(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func lockWishSidecar(file *os.File) error {
	fd := int(file.Fd())
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Nlink != 1 || info.Size != int64(len(wishSidecarMarker)) {
		return errWishSidecarCollision
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); errors.Is(err, unix.EWOULDBLOCK) {
		return ErrWishAuthorityHeld
	} else {
		return err
	}
}
