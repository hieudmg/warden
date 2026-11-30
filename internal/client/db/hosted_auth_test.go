package db

import "testing"

func TestHostedAuthPacketRejectsTruncatedDriverInputs(t *testing.T) {
	var fixture fakeMySQLServer
	for _, tc := range []struct {
		name  string
		phase hostedAuthPhase
		data  []byte
		valid bool
	}{
		{"greeting", hostedGreeting, fixture.greeting(), true},
		{"truncated greeting", hostedGreeting, fixture.greeting()[:20], false},
		{"no server version delimiter", hostedGreeting, []byte("\x0aVersion"), false},
		{"valid authentication", hostedAuthenticating, okPacket(), true},
		{"short OK", hostedAuthenticating, []byte{0, 0}, false},
		{"short auth error", hostedAuthenticating, []byte{0xff, 1, 0, '#'}, false},
		{"truncated native switch", hostedAuthenticating, []byte("\xfemysql_native_password\x00short"), false},
		{"native switch", hostedAuthenticating, []byte("\xfemysql_native_password\x000123456789abcdefghij\x00"), true},
		{"caching SHA2 fast auth", hostedAuthenticating, []byte{1, 3}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validHostedAuthPacket(tc.phase, tc.data); got != tc.valid {
				t.Fatalf("valid=%t, want %t", got, tc.valid)
			}
		})
	}
}
