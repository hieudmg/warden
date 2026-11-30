//go:build !linux && !windows && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package store

import (
	"errors"
	"os"
)

var errWishAuthorityUnsupported = errors.New("Wish database locking is unsupported on this platform")

func inspectWishPath(string) (wishPathInfo, error) {
	return wishPathInfo{}, errWishAuthorityUnsupported
}

func openWishSidecar(string) (*os.File, error) {
	return nil, errWishAuthorityUnsupported
}

func lockWishSidecar(*os.File) error {
	return errWishAuthorityUnsupported
}
