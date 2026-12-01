package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"warden/internal/client/portwatch"
	"warden/internal/config"
	"warden/internal/wishwire"
)

const wishPortWatchRelayDrainTimeout = 15 * time.Second

func runPortWatch(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	const usage = "Usage: warden [-n|-i] port-watch <active-SSH-profile> <port-ranges>"
	if len(args) == 1 && isFlagHelp(args[0]) {
		printHelpAudience(stdout, "Watch forwarded ports in your terminal.\nTry: warden port-watch prod 3000,5000-5010\n", "Use an exact SSH profile; arrange interruption for this long-running command.\n")
		fmt.Fprintln(stdout, usage)
		fmt.Fprint(stdout, `Watch explicitly requested target TCP ports (example: 3000,5000-5010).
Only Hub-observed IPv4 loopback or wildcard listeners are eligible. Each
local forward binds 127.0.0.1 on the same port. Requires Linux ss on the
target and native OpenSSH with noninteractive caller authentication.
Target credentials remain on the Hub. Ctrl-C stops the watch.
Use comma-separated ports and inclusive ranges (1-65535). In the terminal
view, Up/Down scroll, Left/Right jump to the ends, and q quits. Redirected
output uses a plain-text forwarding log.
`)
		return 0
	}
	args, positional := positionalArgs(args)
	if !positional || len(args) != 2 || !wishwire.ValidProfile(args[0]) || len(args[1]) > wishwire.MaxPortWatchRanges {
		fmt.Fprintln(stderr, "port-watch:", usage)
		return 2
	}
	ranges, err := portwatch.ParsePortRanges(args[1])
	if err != nil {
		fmt.Fprintln(stderr, "port-watch:", err)
		return 2
	}
	native, err := wishOpenSSHCommand(opts, true, false)
	if err != nil {
		fmt.Fprintln(stderr, "port-watch:", err)
		return 1
	}
	// Independently authenticated relay processes must never prompt in a
	// fullscreen watch (or prompt concurrently for multiple local clients).
	native.args = append(native.args[:len(native.args)-1], "-o", "BatchMode=yes",
		"-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2", "--")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	err = portwatch.WatchHosted(ctx, args[0], args[1], ranges, stdout, stderr, mode == outputModeInteractive,
		func(ctx context.Context, processes bool) (portwatch.HostedScan, portwatch.HostedRelay, io.Closer, error) {
			return openWishPortWatch(ctx, native, args[0], args[1], processes)
		}, wishwire.MaxPortWatchStreams)
	if err != nil {
		fmt.Fprintln(stderr, "port-watch:", err)
		return 1
	}
	return 0
}

func openWishPortWatch(ctx context.Context, native wishSSHCommand, profile, spec string, processes bool) (portwatch.HostedScan, portwatch.HostedRelay, io.Closer, error) {
	var diagnostic portWatchDiagnostic
	var includeProcesses byte
	if processes {
		includeProcesses = 1
	}
	input := wishwire.Fields([]byte(profile), []byte(spec), []byte{includeProcesses})
	control, err := startPortWatchProcess(ctx, native, wishwire.PortWatchExec, input, &diagnostic)
	if err != nil {
		return nil, nil, nil, err
	}
	startup := time.AfterFunc(45*time.Second, control.cancel)
	raw, err := wishwire.ReadField(control.output, uint32(len(wishwire.PortWatchID{})))
	if err != nil || len(raw) != len(wishwire.PortWatchID{}) {
		startup.Stop()
		err := control.diagnose(&diagnostic)
		control.Close()
		return nil, nil, nil, err
	}
	var id wishwire.PortWatchID
	copy(id[:], raw)
	scan := func(context.Context) (map[int]string, error) {
		ports, err := wishwire.ReadPortWatchSnapshot(control.output)
		if !startup.Stop() && control.ctx.Err() != nil {
			return nil, control.diagnose(&diagnostic)
		}
		if err != nil {
			return nil, control.diagnose(&diagnostic)
		}
		return ports, nil
	}
	relay := func(ctx context.Context, socket *net.TCPConn, port int) {
		relayWishPortWatch(ctx, native, id, socket, port)
	}
	return scan, relay, control, nil
}

func relayWishPortWatch(ctx context.Context, native wishSSHCommand, id wishwire.PortWatchID, local *net.TCPConn, port int) {
	input, toSSH, err := os.Pipe()
	if err != nil {
		return
	}
	defer toSSH.Close()
	p, err := startPortWatchProcess(ctx, native, wishwire.EncodePortWatchRelay(id, port), input, io.Discard)
	input.Close()
	if err != nil {
		return
	}
	defer p.Close()
	setup := time.AfterFunc(20*time.Second, p.cancel)
	var ready [1]byte
	if _, err := io.ReadFull(p.output, ready[:]); !setup.Stop() || err != nil || ready[0] != wishwire.PortWatchRelayReady || ctx.Err() != nil {
		return
	}

	// Files passed directly to OpenSSH stay drainable after Wait. If it
	// exits first, stop the local input copy without truncating its output.
	readStopped := make(chan struct{})
	go func() {
		defer close(readStopped)
		<-p.done
		_ = local.CloseRead()
	}()
	defer func() {
		p.cancel()
		<-readStopped
	}()
	results := make(chan error, 2)
	go func() {
		_, err := io.Copy(toSSH, local)
		_ = toSSH.Close()
		// A native process that exits first may close stdin while its
		// output still has bytes to read. Let the output pump drain them.
		if errors.Is(err, syscall.EPIPE) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(109))) { // ERROR_BROKEN_PIPE
			err = nil
		}
		results <- err
	}()
	go func() {
		_, err := io.Copy(local, p.output)
		if err == nil {
			err = local.CloseWrite()
		}
		results <- err
	}()
	first := <-results
	if first != nil {
		p.cancel()
		_ = local.Close()
	}
	if second := <-results; first == nil && second == nil {
		// Local pipe EOF does not mean OpenSSH has sent its buffered
		// input yet. After a target-first half-close, wait for it to
		// flush late caller bytes before canceling the native process.
		timer := time.NewTimer(wishPortWatchRelayDrainTimeout)
		defer timer.Stop()
		select {
		case <-p.done:
		case <-ctx.Done():
		case <-timer.C:
		}
	}
}

type portWatchProcess struct {
	ctx    context.Context
	cancel context.CancelFunc
	output *os.File
	done   chan struct{}
}

func startPortWatchProcess(ctx context.Context, native wishSSHCommand, request string, input io.Reader, stderr io.Writer) (*portWatchProcess, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer write.Close()
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, native.path, append(slices.Clone(native.args), native.host, request)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, write, stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		read.Close()
		return nil, fmt.Errorf("start native OpenSSH: %w", err)
	}
	p := &portWatchProcess{ctx: ctx, cancel: cancel, output: read, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		_ = cmd.Wait()
	}()
	return p, nil
}

func (p *portWatchProcess) Close() error {
	p.cancel()
	err := p.output.Close()
	<-p.done
	return err
}

func (p *portWatchProcess) diagnose(d *portWatchDiagnostic) error {
	select {
	case <-p.done:
		if text := d.safeText(); text != "" {
			return errors.New(text)
		}
	case <-p.ctx.Done():
	case <-time.After(time.Second):
	}
	return errors.New("watch connection closed or returned an invalid snapshot")
}

// Transport diagnostics are shown only after returning to normal terminal
// mode. Bound retention and discard terminal controls, even on error paths.
type portWatchDiagnostic struct{ output bytes.Buffer }

func (d *portWatchDiagnostic) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := 4096 - d.output.Len(); len(p) > remaining {
		p = p[:remaining]
	}
	_, _ = d.output.Write(p)
	return n, nil
}

func (d *portWatchDiagnostic) safeText() string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, d.output.String()))
}
