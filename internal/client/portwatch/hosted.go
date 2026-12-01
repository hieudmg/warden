package portwatch

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"

	"warden/internal/client/terminal"
)

type HostedScan func(context.Context) (map[int]string, error)
type HostedRelay func(context.Context, *net.TCPConn, int)

// WatchHosted applies Hub snapshots and owns the caller's same-port listeners.
// A relay must return and stop using the local socket when its context ends.
func WatchHosted(ctx context.Context, name, spec string, ranges PortRanges, stdout, stderr io.Writer, interactive bool,
	watch func(context.Context, bool) (HostedScan, HostedRelay, io.Closer, error), maxStreams int) error {
	var openTerminal func() (terminal.Session, error)
	if interactive && terminalOutput(stdout) {
		openTerminal = terminal.NewSession
	}
	// Escape control characters in a selected profile, including in plain logs.
	quoted := strconv.Quote(name)
	return watchWithDisplay(ctx, quoted[1:len(quoted)-1], spec, stdout, openTerminal, func(ctx context.Context, update func([]portRow)) error {
		scan, relay, control, err := watch(ctx, update != nil)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		defer control.Close()
		slots := make(chan struct{}, maxStreams)
		out, log := stdout, stderr
		if update != nil {
			out, log = io.Discard, io.Discard
		}
		return reconcilePorts(ctx, scan, ranges, func(port int) (io.Closer, error) {
			return newHostedForward(ctx, port, relay, slots)
		}, out, log, 0, update, nil)
	})
}

type hostedForward struct {
	listener *net.TCPListener
	cancel   context.CancelFunc
	accepted chan struct{}
	streams  sync.WaitGroup
}

func newHostedForward(ctx context.Context, port int, relay HostedRelay, slots chan struct{}) (*hostedForward, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	f := &hostedForward{listener: ln, cancel: cancel, accepted: make(chan struct{})}
	go f.accept(ctx, port, relay, slots)
	return f, nil
}

func (f *hostedForward) accept(ctx context.Context, port int, relay HostedRelay, slots chan struct{}) {
	defer close(f.accepted)
	for {
		conn, err := f.listener.AcceptTCP()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			f.streams.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				if ctx.Err() == nil {
					relay(ctx, conn, port)
				}
			})
		default:
			_ = conn.Close()
		}
	}
}

func (f *hostedForward) Close() error {
	f.cancel()
	err := f.listener.Close()
	<-f.accepted
	f.streams.Wait()
	return err
}
