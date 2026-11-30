package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wishKernel32       = windows.NewLazySystemDLL("kernel32.dll")
	findFirstFileNameW = wishKernel32.NewProc("FindFirstFileNameW")
	findNextFileNameW  = wishKernel32.NewProc("FindNextFileNameW")
)

func wishWindowsPath(path string) (*uint16, error) {
	if !strings.HasPrefix(path, `\\?\`) && filepath.IsAbs(path) {
		if strings.HasPrefix(path, `\\`) {
			path = `\\?\UNC\` + path[2:]
		} else {
			path = `\\?\` + path
		}
	}
	return windows.UTF16PtrFromString(path)
}

// Use name metadata and hard-link enumeration, not a handle opened on the DB.
func inspectWishPath(path string) (wishPathInfo, error) {
	wide, err := wishWindowsPath(path)
	if err != nil {
		return wishPathInfo{}, err
	}
	var data windows.Win32finddata
	search, err := windows.FindFirstFile(wide, &data)
	if err != nil {
		return wishPathInfo{}, err
	}
	windows.FindClose(search)
	if data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return wishPathInfo{}, errWishDatabaseAlias
	}
	if data.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return wishPathInfo{directory: true}, nil
	}

	// FindFirstFileNameW yields the first hard-link name. ANY next name,
	// including one that requires a larger buffer, makes the path unsafe.
	names := make([]uint16, 32768)
	count := uint32(len(names))
	h, _, err := findFirstFileNameW.Call(uintptr(unsafe.Pointer(wide)), 0, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&names[0])))
	if h == uintptr(windows.InvalidHandle) {
		return wishPathInfo{}, err
	}
	defer windows.FindClose(windows.Handle(h))
	count = uint32(len(names))
	ok, _, err := findNextFileNameW.Call(h, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&names[0])))
	if ok != 0 || errors.Is(err, windows.ERROR_MORE_DATA) {
		return wishPathInfo{}, errWishDatabaseAlias
	}
	if !errors.Is(err, windows.ERROR_HANDLE_EOF) {
		return wishPathInfo{}, err
	}
	size := int64(data.FileSizeHigh)<<32 | int64(data.FileSizeLow)
	base := windows.UTF16ToString(data.FileName[:])
	return wishPathInfo{base: base, identity: base, size: size}, nil
}

func openWishSidecar(path string) (*os.File, error) {
	wide, err := wishWindowsPath(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(wide, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func lockWishSidecar(file *os.File) error {
	handle := windows.Handle(file.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.NumberOfLinks != 1 || info.FileSizeHigh != 0 || info.FileSizeLow != uint32(len(wishSidecarMarker)) {
		return errWishSidecarCollision
	}
	// Lock one byte past the marker, so contenders can still read the
	// marker on Windows (whose byte-range locks are mandatory).
	offset := windows.Overlapped{Offset: uint32(len(wishSidecarMarker))}
	err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return ErrWishAuthorityHeld
	}
	return err
}
