package wishwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

// Data commands carry no arguments in the exec request. The SSH channel
// input is one sequence of length-prefixed fields, terminated by SSH EOF.
const (
	HTTPExec       = "warden-wish-http-v1"
	MaxProfileName = 32 << 10
)

func ValidProfile(name string) bool {
	return strings.TrimSpace(name) != "" && len(name) <= MaxProfileName && !strings.ContainsRune(name, 0)
}

var ErrInvalidFrame = errors.New("invalid Wish data frame")

func Fields(fields ...[]byte) io.Reader {
	readers := make([]io.Reader, 0, 2*len(fields))
	for _, field := range fields {
		var head [4]byte
		binary.BigEndian.PutUint32(head[:], uint32(len(field)))
		readers = append(readers, bytes.NewReader(head[:]), bytes.NewReader(field))
	}
	return io.MultiReader(readers...)
}

func ReadField(r io.Reader, limit uint32) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, ErrInvalidFrame
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > limit {
		return nil, ErrInvalidFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, ErrInvalidFrame
	}
	return b, nil
}

func ReadEnd(r io.Reader) error {
	var extra [1]byte
	if _, err := io.ReadFull(r, extra[:]); err != io.EOF {
		return ErrInvalidFrame
	}
	return nil
}

func ReadFields(r io.Reader, limits ...uint32) ([][]byte, error) {
	fields := make([][]byte, len(limits))
	for i, limit := range limits {
		f, err := ReadField(r, limit)
		if err != nil {
			return nil, err
		}
		fields[i] = f
	}
	return fields, ReadEnd(r)
}
