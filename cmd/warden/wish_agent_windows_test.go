package main

import (
	"net"
	"testing"

	"github.com/Microsoft/go-winio"
	"github.com/google/uuid"
)

func listenWishSSHAgent(t *testing.T) net.Listener {
	t.Helper()
	ln, err := winio.ListenPipe(`\\.\pipe\warden-wish-test-`+uuid.NewString(), &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;OW)"})
	if err != nil {
		t.Fatal(err)
	}
	return ln
}
