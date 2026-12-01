package wishwire

import (
	"bytes"
	"maps"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPortWatchSnapshotBoundsAndSanitizesNames(t *testing.T) {
	var wire bytes.Buffer
	long := strings.Repeat("界", MaxPortWatchProcess)
	ports := map[int]string{3000: "node\x1b]bad\x07\u202e", 65535: long}
	if err := WritePortWatchSnapshot(&wire, ports); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPortWatchSnapshot(&wire)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{3000: "node]bad", 65535: strings.Repeat("界", MaxPortWatchProcess/utf8.RuneLen('界'))}
	if !maps.Equal(got, want) {
		t.Fatalf("snapshot = %v, want %v", got, want)
	}
	for _, raw := range [][]byte{
		{0, 0, 0},          // port zero
		{0, 1, 0, 0, 1, 0}, // duplicate port
		{0, 1, 2, 'a'},     // truncated name
		{0, 1, MaxPortWatchProcess + 1},
		make([]byte, MaxPortWatchPorts*(3+MaxPortWatchProcess)+1),
	} {
		if _, err := ReadPortWatchSnapshot(Fields(raw)); err == nil {
			t.Errorf("accepted invalid snapshot of %d bytes", len(raw))
		}
	}
}

func TestPortWatchRelayAllowsOnlyIDAndPort(t *testing.T) {
	id := PortWatchID{1, 2, 3}
	ok := EncodePortWatchRelay(id, 65535)
	if got, port, err := DecodePortWatchRelay(ok); err != nil || got != id || port != 65535 {
		t.Fatalf("decode = %x, %d, %v", got, port, err)
	}
	for _, cmd := range []string{
		ok + " 127.0.0.1", ok + "\n", EncodePortWatchRelay(id, 0), EncodePortWatchRelay(id, 65536),
		strings.Replace(ok, "65535", "+1", 1), strings.Replace(ok, "65535", "01", 1),
	} {
		if _, _, err := DecodePortWatchRelay(cmd); err == nil {
			t.Errorf("accepted %q", cmd)
		}
	}
}
