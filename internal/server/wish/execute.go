package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"

	clientssh "warden/internal/client/ssh"
	"warden/internal/store"
)

func (m *Manager) execute(ctx context.Context, profile, command string, stdout, stderr io.Writer) int {
	id, err := m.store.ActiveSSHIDByName(ctx, profile)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stderr, "wish ssh: connection not found")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "wish ssh: could not resolve connection")
		return 1
	}
	bundle, err := m.resolveSSHBundle(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintln(stderr, "wish ssh: connection not found")
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "wish ssh: could not resolve connection")
		return 1
	}
	if bundle.Target.Name != profile {
		fmt.Fprintln(stderr, "wish ssh: connection not found")
		return 1
	}
	verify, err := knownhosts.New(clientssh.DefaultKnownHostsPath())
	if err != nil {
		fmt.Fprintln(stderr, "wish ssh: could not load the server's target known_hosts")
		return 1
	}
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	graph, err := clientssh.DialGraph(dialCtx, bundle, clientssh.DialOptions{
		HostKeyCallback: verify, DisableAgent: true, MaxProxyResponseHeadBytes: 32 * 1024,
	})
	cancel()
	if err != nil {
		fmt.Fprintln(stderr, "wish ssh: could not connect to target (check routing, credentials and known_hosts)")
		return 1
	}
	defer graph.Close()
	stop := context.AfterFunc(ctx, graph.Abort)
	defer stop()
	if ctx.Err() != nil {
		return 1
	}

	err = clientssh.RunCommandOnClient(ctx, graph.Target(), command, clientssh.Streams{Stdout: stdout, Stderr: stderr})
	if err == nil {
		return 0
	}
	var exited *clientssh.ExitStatusError
	if errors.As(err, &exited) && exited.Status > 0 {
		return exited.Status
	}
	if ctx.Err() == nil {
		fmt.Fprintln(stderr, "wish ssh: remote command could not complete")
	}
	return 1
}
