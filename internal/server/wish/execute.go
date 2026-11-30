package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	clientssh "warden/internal/client/ssh"
	"warden/internal/model"
	"warden/internal/store"
)

func (m *Manager) activeBundle(ctx context.Context, profile string) (model.SSHBundle, error) {
	id, err := m.store.ActiveSSHIDByName(ctx, profile)
	if err != nil {
		return model.SSHBundle{}, err
	}
	bundle, err := m.resolveSSHBundle(ctx, id)
	if err == nil && bundle.Target.Name != profile {
		return model.SSHBundle{}, store.ErrNotFound
	}
	return bundle, err
}

func reportBundleError(stderr io.Writer, command string, err error) {
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stderr, "%s: connection not found\n", command)
	} else {
		fmt.Fprintf(stderr, "%s: could not resolve connection\n", command)
	}
}

func strictHostVerifier(ctx context.Context, setupTimeout time.Duration, verify func(context.Context, string, net.Addr, ssh.PublicKey) error) (context.Context, ssh.HostKeyCallback, func(bool)) {
	dialCtx, cancel := context.WithTimeout(ctx, setupTimeout)
	var connected atomic.Bool
	callback := func(host string, remote net.Addr, key ssh.PublicKey) error {
		if connected.Load() {
			return verify(ctx, host, remote, key)
		}
		err := verify(dialCtx, host, remote, key)
		// A rekey may already be reading trust when successful setup
		// cancels dialCtx. Retry from current trust for the live session,
		// not on caller cancellation or a real setup deadline.
		if errors.Is(err, context.Canceled) && dialCtx.Err() == context.Canceled &&
			connected.Load() && ctx.Err() == nil {
			return verify(ctx, host, remote, key)
		}
		return err
	}
	finish := func(success bool) {
		connected.Store(success)
		cancel()
	}
	return dialCtx, callback, finish
}

func dialStrictGraph(ctx context.Context, bundle model.SSHBundle) (*clientssh.Graph, error) {
	trust := newHostTrust(clientssh.DefaultKnownHostsPath())
	dialCtx, verify, finish := strictHostVerifier(ctx, 15*time.Second, trust.verify)
	graph, err := clientssh.DialGraph(dialCtx, bundle, clientssh.DialOptions{
		HostKeyCallback: verify, DisableAgent: true, MaxProxyResponseHeadBytes: 32 * 1024,
	})
	finish(err == nil)
	return graph, err
}

func (m *Manager) execute(ctx context.Context, profile, command string, stdout, stderr io.Writer) int {
	bundle, err := m.activeBundle(ctx, profile)
	if err != nil {
		reportBundleError(stderr, "wish ssh", err)
		return 1
	}
	graph, err := dialStrictGraph(ctx, bundle)
	if err != nil {
		fmt.Fprintln(stderr, "wish ssh: could not connect to target (check routing, credentials and host trust)")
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
