package wish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var errUnknownHost = errors.New("unknown host key")
var errHostKeyDeclined = errors.New("host key not accepted")
var errHostKeyStore = errors.New("could not read or save the server's target host trust")

type hostTrust struct {
	manualFile  string
	approvedDir string
}

func newHostTrust(manualFile string) hostTrust {
	trust := hostTrust{manualFile: manualFile}
	if manualFile != "" && approveHostPins {
		trust.approvedDir = filepath.Join(filepath.Dir(filepath.Dir(manualFile)), ".warden-wish")
	}
	return trust
}

func (trust hostTrust) verify(ctx context.Context, host string, remote net.Addr, key ssh.PublicKey) error {
	pins, err := trust.readApprovedPins(ctx)
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return errHostKeyStore
	}
	return trust.verifyHostKey(pins, host, remote, key)
}

// These are independent constraints, not a union of trusted keys. An
// unknown host in one source does not veto the other; a disagreement does.
func (trust hostTrust) verifyHostKey(pins approvedHostPins, host string, remote net.Addr, key ssh.PublicKey) error {
	manual := checkManualHostKey(trust.manualFile, host, remote, key)
	if manual != nil && !errors.Is(manual, errUnknownHost) {
		return manual
	}
	pin := pins[host]
	if pin == nil {
		return manual
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		// A pin constrains the certified key but never authorizes a CA.
		key = cert.Key
	}
	if !bytes.Equal(pin.Marshal(), key.Marshal()) {
		return &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Key: pin}}}
	}
	return nil
}

type approvedHostPins map[string]ssh.PublicKey

func checkManualHostKey(path, host string, remote net.Addr, key ssh.PublicKey) error {
	if path == "" {
		return errHostKeyStore
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		// A dangling link is a present, unusable source, not an opt-out.
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errHostKeyStore
		}
		// Without a file there is no trust, including no certificate authority.
		if _, cert := key.(*ssh.Certificate); !cert {
			return errUnknownHost
		}
		return errors.New("unverified host certificate")
	}
	if err != nil || !info.Mode().IsRegular() {
		return errHostKeyStore
	}
	verify, err := knownhosts.New(path)
	if err != nil {
		return errHostKeyStore
	}
	err = verify(host, remote, key)
	var mismatch *knownhosts.KeyError
	if errors.As(err, &mismatch) && len(mismatch.Want) == 0 {
		return errUnknownHost
	}
	return err
}

func promptHostKey(ctx context.Context, terminal *shellTerminal, host string, key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	if _, err := fmt.Fprintf(terminal.ch,
		"The authenticity of host %q can't be established.\r\n%s key fingerprint is %s.\r\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ",
		knownhosts.Normalize(host), key.Type(), fp); err != nil {
		return err
	}
	var answer []byte
	var b [1]byte
	for len(answer) <= 256 {
		n, err := terminal.input.read(ctx, b[:])
		if n != 1 || err != nil {
			return errHostKeyDeclined
		}
		switch b[0] {
		case '\x03', '\x04', '\x1b':
			return errHostKeyDeclined
		case '\r', '\n':
			terminal.input.skipLF = b[0] == '\r'
			if _, err := io.WriteString(terminal.ch, "\r\n"); err != nil {
				return err
			}
			if string(answer) == "yes" || string(answer) == fp {
				return ctx.Err()
			}
			return errHostKeyDeclined
		case '\b', '\x7f':
			if len(answer) > 0 {
				answer = answer[:len(answer)-1]
			}
		default:
			answer = append(answer, b[0])
		}
	}
	return errHostKeyDeclined
}
