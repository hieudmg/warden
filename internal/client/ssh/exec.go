// Package ssh implements the Hub-to-target SSH transport and jump graph.
package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	golangssh "golang.org/x/crypto/ssh"
)

// Streams carries the local I/O endpoints for a remote command.
type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// DialOptions controls how transport connections are established.
type DialOptions struct {
	// HostKeyCallback is required and supplies the target trust policy.
	HostKeyCallback golangssh.HostKeyCallback
	// MaxProxyResponseHeadBytes limits CONNECT status and headers together.
	// Zero preserves the legacy unbounded response parser.
	MaxProxyResponseHeadBytes int
	// HandshakeTimeout allows interactive callers time for host-key
	// approval. Zero keeps the default handshake deadline.
	HandshakeTimeout time.Duration
}

// ExitStatusError reports a remote command that exited nonzero.
type ExitStatusError struct {
	Status int
}

func (e *ExitStatusError) Error() string {
	return "remote command exited with status " + strconv.Itoa(e.Status)
}

// RunCommandOnClient executes one command on an established SSH client,
// borrowing the client's connection without closing it. It streams the local
// I/O endpoints and propagates the remote exit status.
func RunCommandOnClient(ctx context.Context, client *golangssh.Client, command string, streams Streams) error {
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("open ssh session: %w", err)
	}
	defer session.Close()

	session.Stdout = streams.Stdout
	session.Stderr = streams.Stderr
	if streams.Stdin != nil {
		session.Stdin = streams.Stdin
	}

	if err := session.Start(command); err != nil {
		return fmt.Errorf("start remote command: %w", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- session.Wait() }()

	select {
	case err := <-errCh:
		if err == nil {
			return nil
		}
		var exitErr *golangssh.ExitError
		if errors.As(err, &exitErr) {
			return &ExitStatusError{Status: exitErr.ExitStatus()}
		}
		return fmt.Errorf("remote command failed: %w", err)
	case <-ctx.Done():
		// Closing the session aborts the running command; the Wait
		// goroutine then completes and exits.
		session.Close()
		return ctx.Err()
	}
}
