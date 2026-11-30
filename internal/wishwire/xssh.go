package wishwire

import (
	"encoding/base64"
	"errors"
	"strings"
)

const xsshPrefix = "warden-wish-xssh-v1"

var ErrInvalidXSSH = errors.New("invalid Wish interactive request")

// An empty profile requests the hosted picker, not an arbitrary SSH shell.
func EncodeXSSH(profile string) (string, error) {
	if profile == "" {
		return xsshPrefix, nil
	}
	enc := base64.RawURLEncoding
	if strings.TrimSpace(profile) == "" || strings.ContainsRune(profile, 0) ||
		len(xsshPrefix)+1+enc.EncodedLen(len(profile)) > MaxRequest {
		return "", ErrInvalidXSSH
	}
	return xsshPrefix + " " + enc.EncodeToString([]byte(profile)), nil
}

func DecodeXSSH(request string) (string, error) {
	if len(request) > MaxRequest {
		return "", ErrInvalidXSSH
	}
	if request == xsshPrefix {
		return "", nil
	}
	prefix, profile, ok := strings.Cut(request, " ")
	if !ok || prefix != xsshPrefix || strings.ContainsAny(profile, " \r\n\t") {
		return "", ErrInvalidXSSH
	}
	p, err := base64.RawURLEncoding.Strict().DecodeString(profile)
	if err != nil || strings.TrimSpace(string(p)) == "" || strings.ContainsRune(string(p), 0) {
		return "", ErrInvalidXSSH
	}
	return string(p), nil
}
