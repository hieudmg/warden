//go:build !linux

package wish

import (
	"context"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

const approveHostPins = false

func (hostTrust) readApprovedPins(context.Context) (approvedHostPins, error) { return nil, nil }

func (hostTrust) updateApprovedPin(context.Context, string, net.Addr, ssh.PublicKey, ssh.PublicKey, func(*os.File) error) error {
	return errHostKeyStore
}
