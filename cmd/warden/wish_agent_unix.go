//go:build !windows

package main

import (
	"context"
	"errors"
	"net"
)

func dialWishSSHAgent(ctx context.Context, socket string) (net.Conn, error) {
	if socket == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set; start ssh-agent or set WARDEN_WISH_CLIENT_KEY")
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", socket)
}
