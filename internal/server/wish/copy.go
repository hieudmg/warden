package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	clientssh "warden/internal/client/ssh"
	"warden/internal/wishwire"
)

func (m *Manager) serveCopy(ctx context.Context, conn *callerConn, command string, stdin io.Reader, stdout, stderr io.Writer) (int, func()) {
	req, err := wishwire.DecodeCopy(command)
	if err != nil {
		fmt.Fprintln(stderr, "wish cp: invalid native rsync request")
		return 2, nil
	}
	bundle, err := m.activeBundle(ctx, req.Profile)
	if err != nil {
		reportBundleError(stderr, "wish cp", err)
		return 1, nil
	}
	graph, err := dialStrictGraph(ctx, bundle)
	if err != nil {
		fmt.Fprintln(stderr, "wish cp: could not connect to target (check routing, credentials and host trust)")
		return 1, nil
	}
	defer graph.Close()
	defer graph.Abort()
	stop := context.AfterFunc(ctx, graph.Abort)
	defer stop()

	exit, pump, err := relayCopy(graph, req, stdin, stdout, stderr)
	switch {
	case ctx.Err() != nil:
		exit = 1
	case exit == 127:
		fmt.Fprintln(stderr, "wish cp: native rsync is required on the target's PATH")
	case err != nil:
		fmt.Fprintln(stderr, "wish cp: target rsync session could not complete")
	}
	if pump == nil {
		return exit, nil
	}
	return exit, func() {
		timer := time.NewTimer(wishDataIOTimeout)
		defer timer.Stop()
		select {
		case <-pump:
		case <-timer.C:
			// An SSH channel isn't closed until the peer acknowledges
			// close. Bound the input pump even when the peer goes silent.
			_ = conn.Close()
			<-pump
		}
	}
}

func copyTargetCommand(req wishwire.CopyRequest) string {
	command := "unset RSYNC_PROTECT_ARGS RSYNC_OLD_ARGS RSYNC_PARTIAL_DIR RSYNC_ICONV; exec rsync --server "
	if req.Sender {
		command += "--sender "
	}
	// Options have already passed the fixed protocol-capability grammar.
	// The sole operand is a literal POSIX path, not a glob or shell fragment.
	return command + req.Options + " --timeout=" + wishwire.CopyRsyncTimeout + " . '" + strings.ReplaceAll(req.Path, "'", "'\\''") + "'"
}

func relayCopy(graph *clientssh.Graph, req wishwire.CopyRequest, stdin io.Reader, stdout, stderr io.Writer) (int, <-chan struct{}, error) {
	setup := time.AfterFunc(wishDataIOTimeout, graph.Abort)
	defer setup.Stop()
	session, err := graph.Target().NewSession()
	if err != nil {
		return 1, nil, err
	}
	input, err := session.StdinPipe()
	if err != nil {
		return 1, nil, err
	}

	seconds, _ := strconv.Atoi(wishwire.CopyRsyncTimeout)
	timeout := time.Duration(seconds) * time.Second
	// Bound a completely idle relay even when a configured target isn't
	// actually running rsync. An active transfer has no total duration cap.
	start := time.Now()
	var progress atomic.Int64
	activity := func() { progress.Store(time.Since(start).Nanoseconds()) }
	session.Stdout = copyProgressWriter{stdout, activity}
	session.Stderr = stderr
	if err := session.Start(copyTargetCommand(req)); err != nil {
		return 1, nil, err
	}
	if !setup.Stop() {
		return 1, nil, errors.New("rsync startup timed out")
	}

	watchDone, watchStop := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watchDone)
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case <-watchStop:
				return
			case <-timer.C:
				remaining := timeout - (time.Since(start) - time.Duration(progress.Load()))
				if remaining <= 0 {
					graph.Abort()
					return
				}
				timer.Reset(remaining)
			}
		}
	}()
	defer func() { close(watchStop); <-watchDone }()

	pump := make(chan struct{})
	go func() {
		defer close(pump)
		defer input.Close()
		_, _ = io.Copy(copyProgressWriter{input, activity}, stdin)
	}()

	err = session.Wait()
	if err == nil {
		return 0, pump, nil
	}
	var exited *ssh.ExitError
	if errors.As(err, &exited) && exited.ExitStatus() > 0 && exited.ExitStatus() <= 255 {
		return exited.ExitStatus(), pump, nil
	}
	return 1, pump, err
}

type copyProgressWriter struct {
	io.Writer
	activity func()
}

func (w copyProgressWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if n > 0 {
		w.activity()
	}
	return n, err
}
