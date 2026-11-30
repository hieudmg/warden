// Package wishwire defines Wish SSH exec requests and data frames.
package wishwire

import (
	"encoding/base64"
	"errors"
	"strings"
)

// Bound the encoded request well below the SSH transport's packet limit.
const MaxRequest = 32 * 1024
const prefix = "warden-wish-v1"

var ErrInvalidExec = errors.New("expected one connection name and one nonempty command (Wish request limit: 32 KiB encoded)")

func Encode(profile, command string) (string, error) {
	enc := base64.RawURLEncoding
	if !valid(profile, command) || len(prefix)+2+enc.EncodedLen(len(profile))+enc.EncodedLen(len(command)) > MaxRequest {
		return "", ErrInvalidExec
	}
	return prefix + " " + enc.EncodeToString([]byte(profile)) + " " + enc.EncodeToString([]byte(command)), nil
}

func Decode(request string) (profile, command string, err error) {
	if len(request) > MaxRequest {
		return "", "", ErrInvalidExec
	}
	parts := strings.SplitN(request, " ", 4)
	if len(parts) != 3 || parts[0] != prefix {
		return "", "", ErrInvalidExec
	}
	p, pErr := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	c, cErr := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if pErr != nil || cErr != nil || !valid(string(p), string(c)) {
		return "", "", ErrInvalidExec
	}
	return string(p), string(c), nil
}

func valid(profile, command string) bool {
	return strings.TrimSpace(profile) != "" && strings.TrimSpace(command) != "" &&
		!strings.ContainsRune(profile, 0) && !strings.ContainsRune(command, 0)
}
