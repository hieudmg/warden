package db

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
)

type hostedAuthPhase uint8

const (
	hostedDone hostedAuthPhase = iota
	hostedGreeting
	hostedAuthenticating
)

// Before Connect returns, the driver owns its connection watcher and the Hub
// has no driver.Conn to close on a parser panic. Reject truncated greetings,
// malformed auth packets, and auth values that the driver's parser assumes
// have a particular size or type. Return an ordinary read error so Connect
// can clean up its watcher.
func validHostedAuthPacket(phase hostedAuthPhase, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if data[0] == 0xff {
		return len(data) >= 4 && (data[3] != '#' || len(data) >= 9)
	}
	if phase == hostedGreeting {
		if data[0] < 10 {
			return true // The driver rejects older protocols without parsing.
		}
		end := bytes.IndexByte(data[1:], 0)
		pos := end + 2 + 4 + 8 + 1
		if end < 0 || len(data) < pos+2 {
			return false
		}
		const protocol41 = 0x0200
		if binary.LittleEndian.Uint16(data[pos:])&protocol41 == 0 {
			return true // The driver rejects this capability before reading more.
		}
		// Extended greeting, including the rest of the 20-byte scramble
		// used by native and default-fallback authentication.
		return len(data) >= pos+2+29
	}
	switch data[0] {
	case 0: // OK: two length-encoded integers, followed by status flags.
		n := hostedLengthWidth(data[1:])
		if n == 0 {
			return false
		}
		m := hostedLengthWidth(data[1+n:])
		return m != 0 && len(data) >= 1+n+m+2
	case 0xfe: // Auth switch.
		if len(data) == 1 {
			return true // Old auth request; disabled by the existing config.
		}
		plugin, challenge, found := bytes.Cut(data[1:], []byte{0})
		if !found {
			return false
		}
		if string(plugin) == "mysql_native_password" {
			challenge = bytes.TrimSuffix(challenge, []byte{0})
			return len(challenge) >= 20
		}
		return true
	case 1: // Auth more data (including an optional server RSA public key).
		if block, _ := pem.Decode(data[1:]); block != nil {
			if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
				_, ok := key.(*rsa.PublicKey)
				return ok
			}
		}
		return true
	default:
		return false
	}
}

func hostedLengthWidth(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := 1
	switch data[0] {
	case 0xfc:
		n = 3
	case 0xfd:
		n = 4
	case 0xfe:
		n = 9
	}
	if len(data) < n {
		return 0
	}
	return n
}
