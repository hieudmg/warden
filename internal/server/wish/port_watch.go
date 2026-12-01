package wish

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/client/portwatch"
	clientssh "warden/internal/client/ssh"
	"warden/internal/model"
	"warden/internal/wishwire"
)

const (
	maxWishPortWatches          = 8
	wishPortWatchInterval       = 2 * time.Second
	maxWishPortScanOutput       = 1 << 20
	wishPortWatchLease          = 3 * wishPortWatchInterval
	wishPortWatchProcessTimeout = 500 * time.Millisecond
	wishPortWatchTargetDrain    = 5 * time.Second
)

var errPortWatchObservationExpired = errors.New("port watch observation expired")

type wishPortWatch struct {
	control *callerConn
	ctx     context.Context
	graph   *clientssh.Graph

	// Protected by control.owner.mu, together with registry membership.
	grants   map[int]portWatchGrant
	observed time.Time
	streams  int
	workers  sync.WaitGroup
}

type portWatchGrant struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (m *Manager) servePortWatch(ctx context.Context, conn *callerConn, stdin io.Reader, stdout, stderr io.Writer) int {
	select {
	case m.portWatchSlots <- struct{}{}:
		defer func() { <-m.portWatchSlots }()
	default:
		fmt.Fprintln(stderr, "wish port-watch: too many active watches")
		return 1
	}
	fields, err := readDataFrame(ctx, conn, stdin, wishwire.MaxProfileName, wishwire.MaxPortWatchRanges, 1)
	if err != nil || !wishwire.ValidProfile(string(fields[0])) || len(fields[2]) != 1 || fields[2][0] > 1 {
		fmt.Fprintln(stderr, "wish port-watch: invalid profile or port ranges")
		return 2
	}
	ranges, err := portwatch.ParsePortRanges(string(fields[1]))
	if err != nil {
		fmt.Fprintln(stderr, "wish port-watch: invalid port ranges")
		return 2
	}
	bundle, err := m.activeBundle(ctx, string(fields[0]))
	if err != nil {
		reportBundleError(stderr, "wish port-watch", err)
		return 1
	}
	graph, err := dialStrictGraph(ctx, bundle)
	if err != nil {
		fmt.Fprintln(stderr, "wish port-watch: could not connect to target (check routing, credentials and host trust)")
		return 1
	}
	defer graph.Close()
	defer graph.Abort()
	stopAbort := context.AfterFunc(ctx, graph.Abort)
	defer stopAbort()

	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := &wishPortWatch{control: conn, ctx: watchCtx, graph: graph, grants: make(map[int]portWatchGrant)}
	var id wishwire.PortWatchID
	if _, err := rand.Read(id[:]); err != nil || !w.register(id) {
		return 1
	}
	var stopProbe func()
	defer func() {
		w.unregister(id)
		cancel()
		graph.Abort()
		if stopProbe != nil {
			stopProbe()
		}
		w.workers.Wait()
	}()
	if _, err := io.Copy(stdout, wishwire.Fields(id[:])); err != nil {
		return 1
	}
	var requests chan<- uint64
	var results <-chan portWatchProcesses
	if fields[2][0] == 1 {
		requests, results, stopProbe = startPortWatchProcesses(watchCtx, bundle)
	}
	return w.poll(ranges, stdout, stderr, requests, results, func() (map[int]string, error) {
		return scanWatchPorts(graph, false, wishDataIOTimeout)
	})
}

func (w *wishPortWatch) poll(ranges portwatch.PortRanges, stdout, stderr io.Writer, requests chan<- uint64, results <-chan portWatchProcesses,
	scan func() (map[int]string, error)) int {
	var previous map[int]string
	for generation := uint64(1); ; generation++ {
		observed := time.Now()
		ports, err := scan()
		if err != nil {
			if w.ctx.Err() == nil {
				fmt.Fprintln(stderr, "wish port-watch: could not inspect target TCP listeners (Linux ss is required)")
			}
			return 1
		}
		for port := range ports {
			if !ranges.Contains(port) {
				delete(ports, port)
				continue
			}
			ports[port] = previous[port]
		}
		err = w.replaceGrants(ports, observed)
		if errors.Is(err, errPortWatchObservationExpired) {
			// An expired result must neither grant a port nor retract a
			// live stream. Keep polling; old grants age out for new relays.
			if err := w.awaitNextScan(stdout, nil, observed, generation, &requests, &results); err != nil {
				return 1
			}
			continue
		}
		if err != nil {
			fmt.Fprintf(stderr, "wish port-watch: %v\n", err)
			return 1
		}
		if err := wishwire.WritePortWatchSnapshot(stdout, ports); err != nil {
			return 1
		}
		if len(ports) > 0 {
			select {
			case requests <- generation:
			default:
			}
		}
		if err := w.awaitNextScan(stdout, ports, observed, generation, &requests, &results); err != nil {
			return 1
		}
		previous = ports
	}
}

func (w *wishPortWatch) awaitNextScan(stdout io.Writer, ports map[int]string, observed time.Time, generation uint64,
	requests *chan<- uint64, results *<-chan portWatchProcesses) error {
	timer := time.NewTimer(wishPortWatchInterval)
	defer timer.Stop()
	for {
		select {
		case <-w.ctx.Done():
			return w.ctx.Err()
		case <-timer.C:
			return nil
		case result, ok := <-*results:
			if !ok {
				*requests, *results = nil, nil
				for port := range ports {
					ports[port] = ""
				}
			} else if result.generation == generation {
				for port := range ports {
					ports[port] = result.names[port]
				}
			} else {
				continue
			}
			if freshPortWatchObservation(observed) {
				if err := wishwire.WritePortWatchSnapshot(stdout, ports); err != nil {
					return err
				}
			}
		}
	}
}

func (w *wishPortWatch) register(id wishwire.PortWatchID) bool {
	owner := w.control.owner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if !owner.verifiedCallerLocked(w.control) || w.ctx.Err() != nil || owner.portWatches[id] != nil {
		return false
	}
	if owner.portWatches == nil {
		owner.portWatches = make(map[wishwire.PortWatchID]*wishPortWatch)
	}
	owner.portWatches[id] = w
	return true
}

func (w *wishPortWatch) unregister(id wishwire.PortWatchID) {
	owner := w.control.owner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	delete(owner.portWatches, id)
}

func (l *listener) verifiedCallerLocked(c *callerConn) bool {
	_, registered := l.conns[c]
	return !l.stopped && registered && c.ctx.Err() == nil && l.keys[c.fingerprint]
}

func freshPortWatchObservation(started time.Time) bool {
	return time.Since(started) < wishPortWatchLease
}

func (w *wishPortWatch) replaceGrants(ports map[int]string, observed time.Time) error {
	owner := w.control.owner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if !freshPortWatchObservation(observed) {
		return errPortWatchObservationExpired
	}
	if len(ports) > wishwire.MaxPortWatchPorts {
		return errors.New("too many matching target TCP listeners; narrow the ranges")
	}
	w.observed = observed
	for port, grant := range w.grants {
		if _, stillObserved := ports[port]; !stillObserved {
			grant.cancel()
			delete(w.grants, port)
		}
	}
	for port := range ports {
		if _, exists := w.grants[port]; !exists {
			ctx, cancel := context.WithCancel(w.ctx)
			w.grants[port] = portWatchGrant{ctx, cancel}
		}
	}
	return nil
}

func (l *listener) acquirePortWatchRelay(conn *callerConn, id wishwire.PortWatchID, port int) (*wishPortWatch, context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.portWatches[id]
	if w == nil || !l.verifiedCallerLocked(conn) || !l.verifiedCallerLocked(w.control) ||
		conn.fingerprint != w.control.fingerprint || w.ctx.Err() != nil ||
		!freshPortWatchObservation(w.observed) || w.streams >= wishwire.MaxPortWatchStreams {
		return nil, nil
	}
	grant, exists := w.grants[port]
	if !exists || grant.ctx.Err() != nil {
		return nil, nil
	}
	w.workers.Add(1)
	w.streams++
	return w, grant.ctx
}

func (w *wishPortWatch) releaseStream() {
	l := w.control.owner
	l.mu.Lock()
	w.streams--
	l.mu.Unlock()
	w.workers.Done()
}

func servePortWatchRelay(ctx context.Context, caller *callerConn, ch ssh.Channel, command string, stdout io.Writer, finish func(int)) {
	id, port, err := wishwire.DecodePortWatchRelay(command)
	if err != nil {
		finish(2)
		return
	}
	w, grant := caller.owner.acquirePortWatchRelay(caller, id, port)
	if w == nil {
		finish(1)
		return
	}
	defer w.releaseStream()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// This native SSH process owns only the selected TCP stream. Closing
	// its transport unblocks the caller leg if its grant is canceled.
	stopGrant := context.AfterFunc(grant, func() {
		cancel()
		_ = caller.Close()
	})
	defer stopGrant()
	if ctx.Err() != nil || grant.Err() != nil {
		finish(1)
		return
	}
	status, join := w.relay(ctx, grant, ch, port, stdout, caller)
	if join != nil {
		defer join()
	}
	finish(status)
}

func (w *wishPortWatch) relay(ctx, grant context.Context, ch ssh.Channel, port int, stdout io.Writer, caller *callerConn) (int, func()) {
	// Send direct-tcpip only on the pinned target SSH connection. Keep its
	// request channel so the slot covers the peer's CLOSE acknowledgment.
	address := ssh.Marshal(struct {
		Host       string
		Port       uint32
		Source     string
		SourcePort uint32
	}{"127.0.0.1", uint32(port), "127.0.0.1", 0})
	stopOpen := time.AfterFunc(wishDataIOTimeout, w.graph.Abort)
	target, requests, err := w.graph.Target().OpenChannel("direct-tcpip", address)
	opened := stopOpen.Stop()
	if err != nil {
		return 1, nil
	}

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		ssh.DiscardRequests(requests)
	}()
	var input, output <-chan error
	join := func() {
		// A peer may ignore SSH channel CLOSE. Don't free a slot while
		// it still owns a channel or while a pump is blocked in SSH.
		stopTarget := time.AfterFunc(wishDataIOTimeout, w.graph.Abort)
		stopCaller := time.AfterFunc(wishDataIOTimeout, func() { _ = caller.Close() })
		defer stopCaller.Stop()
		_ = target.Close()
		<-closed
		stopTarget.Stop()
		if input != nil {
			<-input
		}
		if output != nil {
			<-output
		}
	}
	w.control.owner.mu.Lock()
	// Opening a channel may have overlapped a slow scan or grant removal.
	fresh := grant.Err() == nil && freshPortWatchObservation(w.observed)
	w.control.owner.mu.Unlock()
	if !opened || !fresh || ctx.Err() != nil {
		return 1, join
	}
	if _, err := stdout.Write([]byte{wishwire.PortWatchRelayReady}); err != nil {
		return 1, join
	}

	in, out := make(chan error, 1), make(chan error, 1)
	input, output = in, out
	go func() {
		_, err := io.Copy(target, ch)
		if err == nil {
			err = target.CloseWrite()
		}
		in <- err
	}()
	go func() {
		_, err := io.Copy(stdout, target)
		if err == nil {
			stop := time.AfterFunc(wishDataIOTimeout, func() { _ = caller.Close() })
			err = ch.CloseWrite()
			stop.Stop()
		}
		out <- err
	}()

	var targetOpen <-chan struct{} = closed
	for output != nil || (input != nil && targetOpen != nil) {
		select {
		case err := <-input:
			input = nil
			if err != nil && !errors.Is(err, io.EOF) {
				return 1, join
			}
		case err := <-output:
			output = nil
			if err != nil {
				return 1, join
			}
		case <-targetOpen:
			targetOpen = nil
		case <-ctx.Done():
			return 1, join
		}
	}
	// A target-initiated CLOSE ends the stream once its output drains.
	// After two directional EOFs, allow the target to finish its TCP pump
	// and send CLOSE first. Our own CLOSE may abort bytes still queued at
	// the target's SSH-to-TCP boundary.
	if targetOpen != nil {
		timer := time.NewTimer(wishPortWatchTargetDrain)
		defer timer.Stop()
		select {
		case <-targetOpen:
		case <-ctx.Done():
			return 1, join
		case <-timer.C:
			return 1, join
		}
	}
	if ctx.Err() != nil {
		return 1, join
	}
	return 0, join
}

type portWatchProcesses struct {
	generation uint64
	names      map[int]string
}

func startPortWatchProcesses(watch context.Context, bundle model.SSHBundle) (chan<- uint64, <-chan portWatchProcesses, func()) {
	ctx, cancel := context.WithCancel(watch)
	poll := make(chan uint64, 1)
	results := make(chan portWatchProcesses)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(results)
		select {
		case <-ctx.Done():
			return
		case first := <-poll:
			runPortWatchProcesses(ctx, bundle, first, poll, results)
		}
	}()
	return poll, results, func() {
		cancel()
		<-done
	}
}

func runPortWatchProcesses(ctx context.Context, bundle model.SSHBundle, generation uint64, poll <-chan uint64, results chan<- portWatchProcesses) {
	// Optional metadata has an independent strict graph: neither a slow
	// setup nor a target with MaxSessions=1 can delay the authoritative scan.
	graph, err := dialStrictGraph(ctx, bundle)
	if err != nil {
		return
	}
	defer graph.Close()
	defer graph.Abort()
	stop := context.AfterFunc(ctx, graph.Abort)
	defer stop()
	for {
		names, err := scanWatchPorts(graph, true, wishPortWatchProcessTimeout)
		if err != nil {
			return
		}
		select {
		case results <- portWatchProcesses{generation, names}:
		case <-ctx.Done():
			return
		}
		select {
		case generation = <-poll:
		case <-ctx.Done():
			return
		}
	}
}

func scanWatchPorts(graph *clientssh.Graph, processes bool, timeout time.Duration) (map[int]string, error) {
	timer := time.AfterFunc(timeout, graph.Abort)
	defer timer.Stop()
	session, err := graph.Target().NewSession()
	if err != nil {
		return nil, err
	}
	var out watchScanOutput
	session.Stdout, session.Stderr = &out, io.Discard
	command := "ss -H -4 -ltn"
	if processes {
		command = "ss -H -4 -ltnp"
	}
	err = session.Run(command)
	if !timer.Stop() || out.overflow {
		return nil, errors.New("target TCP listener scan exceeded its limits")
	}
	if err != nil {
		return nil, err
	}
	return portwatch.ParseIPv4LoopbackListeners(out.buf.String(), processes)
}

type watchScanOutput struct {
	buf      strings.Builder
	overflow bool
}

func (o *watchScanOutput) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := maxWishPortScanOutput - o.buf.Len(); n > remaining {
		o.overflow = true
		p = p[:remaining]
	}
	_, _ = o.buf.Write(p)
	return n, nil
}
