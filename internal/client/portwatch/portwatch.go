// Package portwatch watches remote TCP listeners and exposes matching ports
// through loopback-only local SSH forwards.
package portwatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"warden/internal/client/terminal"
)

type portRange struct {
	first int
	last  int
}

// PortRanges is a validated set of TCP port ranges.
type PortRanges struct {
	ranges []portRange
}

// ParsePortRanges parses a comma-separated list of TCP ports and inclusive
// ranges, for example "3000,5000-6000".
func ParsePortRanges(spec string) (PortRanges, error) {
	if spec == "" {
		return PortRanges{}, errors.New("port range list must not be empty")
	}
	var result PortRanges
	for _, part := range strings.Split(spec, ",") {
		if part == "" || strings.TrimSpace(part) != part {
			return PortRanges{}, fmt.Errorf("invalid port range %q", part)
		}
		low, high, hasDash := strings.Cut(part, "-")
		if hasDash && (low == "" || high == "" || strings.Contains(high, "-")) {
			return PortRanges{}, fmt.Errorf("invalid port range %q", part)
		}
		first, err := parsePort(low)
		if err != nil {
			return PortRanges{}, fmt.Errorf("invalid port range %q: %w", part, err)
		}
		last := first
		if hasDash {
			last, err = parsePort(high)
			if err != nil {
				return PortRanges{}, fmt.Errorf("invalid port range %q: %w", part, err)
			}
		}
		if first > last {
			return PortRanges{}, fmt.Errorf("invalid port range %q: start must not exceed end", part)
		}
		result.ranges = append(result.ranges, portRange{first: first, last: last})
	}
	return result, nil
}

func parsePort(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("port must not be empty")
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("port %q must contain only digits", raw)
		}
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", raw)
	}
	return port, nil
}

// Contains reports whether port is in one of the parsed ranges.
func (r PortRanges) Contains(port int) bool {
	for _, candidate := range r.ranges {
		if port >= candidate.first && port <= candidate.last {
			return true
		}
	}
	return false
}

func watchWithDisplay(ctx context.Context, name, rangeSpec string, stdout io.Writer, openTerminal func() (terminal.Session, error), watch func(context.Context, func([]portRow)) error) error {
	if openTerminal != nil {
		session, err := openTerminal()
		if err == nil {
			// On Windows, entering raw mode also attempts to enable VT output.
			if err := session.EnterRaw(); err != nil {
				if restoreErr := session.Restore(); restoreErr != nil {
					return errors.Join(err, fmt.Errorf("restore terminal after raw mode setup: %w", restoreErr))
				}
				return err
			}
			var modeErr error
			if session.SupportsANSI() {
				modeErr = terminal.EnableFullScreenOutput(session)
				if modeErr == nil {
					return runFullScreen(ctx, session, stdout, name, rangeSpec, watch)
				}
			}
			if err := session.Restore(); err != nil {
				return errors.Join(modeErr, fmt.Errorf("restore terminal before plain port-watch: %w", err))
			}
		}
	}
	fmt.Fprintf(stdout, "port-watch: watching %s on %s; forwards listen on 127.0.0.1\n", rangeSpec, name)
	return watch(ctx, nil)
}

func reconcilePorts(ctx context.Context, scan func(context.Context) (map[int]string, error), ranges PortRanges, open func(int) (io.Closer, error), stdout, stderr io.Writer, update func([]portRow)) error {
	active := make(map[int]io.Closer)
	lastFailure := make(map[int]error)
	var history map[int]portRow
	if update != nil {
		history = make(map[int]portRow)
	}
	publish := func() {
		rows := make([]portRow, 0, len(history))
		for _, port := range slices.Sorted(maps.Keys(history)) {
			rows = append(rows, history[port])
		}
		update(rows)
	}
	defer func() {
		for _, forward := range active {
			_ = forward.Close()
		}
	}()

	for ctx.Err() == nil {
		listening, err := scan(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("inspect remote TCP listeners: %w", err)
		}
		for port := range listening {
			if !ranges.Contains(port) {
				delete(listening, port)
			}
		}

		for port := range lastFailure {
			if _, ok := listening[port]; !ok {
				delete(lastFailure, port)
			}
		}
		for port, forward := range active {
			if _, ok := listening[port]; ok {
				continue
			}
			_ = forward.Close()
			delete(active, port)
			fmt.Fprintf(stdout, "closed http://127.0.0.1:%d/ (remote listener stopped)\n", port)
		}
		for _, port := range slices.Sorted(maps.Keys(listening)) {
			if active[port] != nil {
				continue
			}
			forward, err := open(port)
			if err != nil {
				if prior := lastFailure[port]; prior == nil || prior.Error() != err.Error() {
					fmt.Fprintf(stderr, "port-watch: cannot forward localhost:%d: %v\n", port, err)
				}
				lastFailure[port] = err
				continue
			}
			active[port] = forward
			delete(lastFailure, port)
			fmt.Fprintf(stdout, "forwarding http://127.0.0.1:%d/ -> 127.0.0.1:%d\n", port, port)
		}

		if update != nil {
			for port, row := range history {
				if _, ok := listening[port]; !ok && !row.closed {
					history[port] = portRow{port: port, process: row.process, closed: true}
				}
			}
			for port, process := range listening {
				row := portRow{port: port, process: process}
				if err := lastFailure[port]; err != nil {
					row.failure = err.Error()
					row.conflict = isAddressInUse(err)
				}
				history[port] = row
			}
			publish()
		}
	}
	return nil
}

func isAddressInUse(err error) bool {
	// Winsock returns WSAEADDRINUSE (10048), not the POSIX errno.
	return errors.Is(err, syscall.EADDRINUSE) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10048)))
}

var ssProcessTuple = regexp.MustCompile(`\("([^"]*)",pid=[0-9]+,fd=[0-9]+\)`)

// ParseIPv4LoopbackListeners parses IPv4-only ss output. A wildcard IPv4
// bind includes 127.0.0.1, but a bind to any other specific address does not.
func ParseIPv4LoopbackListeners(output string, processes bool) (map[int]string, error) {
	listeners := make(map[int]string)
	for lineNumber, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "LISTEN" {
			continue
		}
		if len(fields) < 4 {
			return nil, fmt.Errorf("malformed ss listener row %d", lineNumber+1)
		}
		address := fields[3]
		separator := strings.LastIndexByte(address, ':')
		if separator < 0 || separator == len(address)-1 {
			return nil, fmt.Errorf("malformed local address %q in ss row %d", address, lineNumber+1)
		}
		port, err := strconv.Atoi(address[separator+1:])
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid TCP port in ss row %d: %q", lineNumber+1, address)
		}
		host := address[:separator]
		if host != "127.0.0.1" && host != "0.0.0.0" && host != "*" {
			continue
		}
		name := listeners[port]
		if processes && len(fields) > 5 && strings.HasPrefix(fields[5], "users:((") {
			for _, match := range ssProcessTuple.FindAllStringSubmatch(line, -1) {
				candidate := strings.TrimSpace(strings.Map(func(r rune) rune {
					if !unicode.IsPrint(r) {
						return -1
					}
					return r
				}, match[1]))
				// Choose one stable name across processes and addresses for this port.
				if candidate != "" && (name == "" || candidate < name) {
					name = candidate
				}
			}
		}
		listeners[port] = name
	}
	return listeners, nil
}
