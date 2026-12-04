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
	"strconv"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var errUnknownHost = errors.New("unknown host key")
var errHostKeyDeclined = errors.New("host key not accepted")
var errHostKeyStore = errors.New("could not read or save the server's target host trust")
var errStaleHostKeyApproval = errors.New("saved host key changed during approval; reconnect to verify the current fingerprints")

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
	_, err := trust.check(ctx, host, remote, key)
	return err
}

func (trust hostTrust) check(ctx context.Context, host string, remote net.Addr, key ssh.PublicKey) (ssh.PublicKey, error) {
	pins, err := trust.readApprovedPins(ctx)
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	if err != nil {
		return nil, errHostKeyStore
	}
	oldKey, err := trust.checkHostKey(pins, host, remote, key)
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	return oldKey, err
}

// Manual trust and approved pins constrain trust independently. Only a raw
// key blocked solely by a managed pin returns a candidate for replacement.
func (trust hostTrust) checkHostKey(pins approvedHostPins, host string, remote net.Addr, key ssh.PublicKey) (ssh.PublicKey, error) {
	manual := checkManualHostKey(trust.manualFile, host, remote, key)
	if manual != nil && !errors.Is(manual, errUnknownHost) {
		return nil, manual
	}
	pin := pins[host]
	if pin == nil {
		return nil, manual
	}
	cert, certified := key.(*ssh.Certificate)
	if certified {
		// A pin constrains the certified key but never authorizes a CA.
		key = cert.Key
	}
	if !sameHostKey(pin, key) {
		mismatch := &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Key: pin}}}
		if !certified {
			return pin, mismatch
		}
		return nil, mismatch
	}
	return nil, nil
}

func sameHostKey(a, b ssh.PublicKey) bool {
	return bytes.Equal(a.Marshal(), b.Marshal())
}

func (trust hostTrust) saveApprovedPin(ctx context.Context, host string, remote net.Addr, key ssh.PublicKey, syncFile func(*os.File) error) error {
	return trust.updateApprovedPin(ctx, host, remote, nil, key, syncFile)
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
	return confirmHostKey(ctx, terminal, fp, true)
}

func promptHostKeyReplacement(ctx context.Context, terminal *shellTerminal, host string, oldKey, newKey ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(newKey)
	if _, err := fmt.Fprintf(terminal.ch,
		"The saved host key for %s has changed.\r\n"+
			"Old fingerprint: %s\r\nNew fingerprint: %s\r\n"+
			"WARNING: Verify the new fingerprint through a trusted channel before continuing.\r\n"+
			"Replacing this key changes shared Hub trust and could expose a stored SSH password to the wrong host.\r\n"+
			"Replace saved key: type the full new fingerprint (Ctrl-C to cancel): ",
		strconv.QuoteToASCII(host), ssh.FingerprintSHA256(oldKey), fp); err != nil {
		return err
	}
	return confirmHostKey(ctx, terminal, fp, false)
}

func confirmHostKey(ctx context.Context, terminal *shellTerminal, fingerprint string, allowYes bool) error {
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
			if string(answer) == fingerprint || (allowYes && string(answer) == "yes") {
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
