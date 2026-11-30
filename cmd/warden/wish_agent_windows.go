package main

import (
	"context"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
)

func dialWishSSHAgent(ctx context.Context, socket string) (net.Conn, error) {
	const pipePrefix = `\\.\pipe\`
	if socket == "" {
		socket = pipePrefix + "openssh-ssh-agent"
	}
	if strings.HasPrefix(strings.ToLower(socket), pipePrefix) {
		return winio.DialPipeContext(ctx, socket)
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", socket)
}
