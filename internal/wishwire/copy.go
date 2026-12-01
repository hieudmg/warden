package wishwire

import (
	"encoding/base64"
	"strings"
)

const (
	CopyExec         = "warden-wish-cp-v1"
	MaxCopyPath      = 4096
	CopyRsyncTimeout = "60"
)

type CopyRequest struct {
	Profile string
	Path    string
	Sender  bool // The target sends on a download.
	Options string
}

func IsCopyExec(command string) bool {
	return command == CopyExec || strings.HasPrefix(command, CopyExec+" ")
}

// CopyRsyncPath is passed to native rsync as --rsync-path. OpenSSH appends
// rsync's remote-server arguments; they never form a shell command on Wish.
func CopyRsyncPath(profile, path string) (string, error) {
	if !ValidProfile(profile) || !validCopyPath(path) {
		return "", ErrInvalidFrame
	}
	return CopyExec + " " + base64.RawURLEncoding.EncodeToString([]byte(profile)) +
		" " + base64.RawURLEncoding.EncodeToString([]byte(path)), nil
}

func validCopyPath(path string) bool {
	return path != "" && len(path) <= MaxCopyPath && !strings.ContainsRune(path, 0)
}

// RsyncTargetPath preserves trailing slashes and prevents a relative operand
// from being interpreted as an option, daemon module or home expansion.
func RsyncTargetPath(path string) string {
	if strings.HasPrefix(path, "/") {
		return path
	}
	return "./" + path
}

func DecodeCopy(command string) (CopyRequest, error) {
	const maxCommand = 128 << 10
	if len(command) > maxCommand {
		return CopyRequest{}, ErrInvalidFrame
	}
	prefix, payload, _ := strings.Cut(command, " ")
	profile64, payload, _ := strings.Cut(payload, " ")
	path64, payload, _ := strings.Cut(payload, " ")
	if prefix != CopyExec || len(profile64) > base64.RawURLEncoding.EncodedLen(MaxProfileName) ||
		len(path64) > base64.RawURLEncoding.EncodedLen(MaxCopyPath) {
		return CopyRequest{}, ErrInvalidFrame
	}
	profile, err1 := base64.RawURLEncoding.Strict().DecodeString(profile64)
	path, err2 := base64.RawURLEncoding.Strict().DecodeString(path64)
	if err1 != nil || err2 != nil || !ValidProfile(string(profile)) || !validCopyPath(string(path)) {
		return CopyRequest{}, ErrInvalidFrame
	}

	payload, server := strings.CutPrefix(payload, "--server ")
	payload, sender := strings.CutPrefix(payload, "--sender ")
	opts, payload, _ := strings.Cut(payload, " ")
	ignored, fixed := strings.CutPrefix(payload, "--timeout="+CopyRsyncTimeout+" . ")
	// The rsync client's path remains present in its argv for its own
	// download checks. OpenSSH flattened it into this ignored tail. The only
	// path used on the target is the independently framed one above.
	if !server || !fixed || ignored == "" || !validCopyOptions(opts) {
		return CopyRequest{}, ErrInvalidFrame
	}
	return CopyRequest{Profile: string(profile), Path: RsyncTargetPath(string(path)), Sender: sender, Options: opts}, nil
}

func validCopyOptions(options string) bool {
	// Native rsync emits -prI (permissions, recursion, ignore-times) and
	// packs protocol capabilities into the argument to -e. The dot is part
	// of that argument. Only allow the known capability letters in order,
	// so no other options (including -s / --secluded-args) can be enabled.
	caps, ok := strings.CutPrefix(options, "-prIe.")
	if !ok {
		return false
	}
	known := "iLsfxCIvu"
	for _, c := range caps {
		_, after, found := strings.Cut(known, string(c))
		if !found {
			return false
		}
		known = after
	}
	return true
}
