package wishwire

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	PortWatchExec            = "warden-wish-port-watch-v1"
	portWatchRelayExec       = "warden-wish-port-watch-relay-v1"
	MaxPortWatchRanges       = 4096
	MaxPortWatchPorts        = 256
	MaxPortWatchStreams      = 32
	MaxPortWatchProcess      = 96
	PortWatchRelayReady byte = 1
)

type PortWatchID [32]byte

func EncodePortWatchRelay(id PortWatchID, port int) string {
	return fmt.Sprintf("%s %x %d", portWatchRelayExec, id, port)
}

func IsPortWatchRelay(command string) bool {
	return strings.HasPrefix(command, portWatchRelayExec+" ")
}

func DecodePortWatchRelay(command string) (PortWatchID, int, error) {
	var id PortWatchID
	if len(command) > len(portWatchRelayExec)+1+2*len(id)+1+5 || !IsPortWatchRelay(command) {
		return id, 0, ErrInvalidFrame
	}
	rawID, rawPort, ok := strings.Cut(command[len(portWatchRelayExec)+1:], " ")
	if !ok || len(rawID) != hex.EncodedLen(len(id)) {
		return id, 0, ErrInvalidFrame
	}
	_, err := hex.Decode(id[:], []byte(rawID))
	port, portErr := strconv.Atoi(rawPort)
	if err != nil || portErr != nil || port < 1 || port > 65535 || strconv.Itoa(port) != rawPort {
		return id, 0, ErrInvalidFrame
	}
	return id, port, nil
}

// Port snapshots are complete replacements. Each entry is a uint16 port
// followed by a byte count and the display-only UTF-8 process name.
func WritePortWatchSnapshot(w io.Writer, ports map[int]string) error {
	if len(ports) > MaxPortWatchPorts {
		return ErrInvalidFrame
	}
	var b bytes.Buffer
	for _, port := range slices.Sorted(maps.Keys(ports)) {
		if port < 1 || port > 65535 {
			return ErrInvalidFrame
		}
		name := SafePortWatchProcess(ports[port])
		b.WriteByte(byte(port >> 8))
		b.WriteByte(byte(port))
		b.WriteByte(byte(len(name)))
		b.WriteString(name)
	}
	_, err := io.Copy(w, Fields(b.Bytes()))
	return err
}

func ReadPortWatchSnapshot(r io.Reader) (map[int]string, error) {
	raw, err := ReadField(r, MaxPortWatchPorts*(3+MaxPortWatchProcess))
	if err != nil {
		return nil, err
	}
	ports := make(map[int]string)
	for len(raw) != 0 {
		if len(raw) < 3 || len(ports) >= MaxPortWatchPorts {
			return nil, ErrInvalidFrame
		}
		port, n := int(binary.BigEndian.Uint16(raw)), int(raw[2])
		raw = raw[3:]
		if _, exists := ports[port]; exists || port == 0 || n > MaxPortWatchProcess || n > len(raw) {
			return nil, ErrInvalidFrame
		}
		ports[port] = SafePortWatchProcess(string(raw[:n]))
		raw = raw[n:]
	}
	return ports, nil
}

func SafePortWatchProcess(raw string) string {
	var name strings.Builder
	for _, r := range raw {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			continue
		}
		if name.Len()+utf8.RuneLen(r) > MaxPortWatchProcess {
			break
		}
		name.WriteRune(r)
	}
	return strings.TrimSpace(name.String())
}
