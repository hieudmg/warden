package db

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"warden/internal/model"
)

const (
	maxHostedRead       = 16 << 20
	MaxHostedColumns    = 4096
	MaxHostedResultSets = 1024
	hostedCloseTimeout  = 15 * time.Second
	hostedMoreResults   = 1 << 3
	hostedDeprecateEOF  = 1 << 8 // In the upper 16 bits of the greeting capabilities.
	// Replacing invalid UTF-8 with replacement runes can triple the size.
	MaxHostedCell = 3 * maxHostedRead
)

var (
	errHostedDB         = errors.New("database operation failed")
	ErrHostedResultSets = errors.New("database result exceeds hosted result-set limit")
)

type discardMySQLLog struct{}

func (discardMySQLLog) Print(...any) {}

// HostedRoute dials a configured tunnel. Abort interrupts the whole route,
// including channel operations that a channel close alone cannot unblock.
type HostedRoute struct {
	DialContext DialContextFunc
	Abort       func()
}

// StreamHostedQuery runs exactly one statement on an exclusive connection.
// It emits column names and rows from the first visible set, then drains any
// additional sets without retaining their rows.
func StreamHostedQuery(ctx context.Context, bundle model.DBBundle, statement string, route *HostedRoute, emit func([]string) error) error {
	return streamHostedQuery(ctx, bundle, statement, route, 15*time.Second, newHostedConnector, emit)
}

func newHostedConnector(bundle model.DBBundle, dial DialContextFunc) (driver.Connector, error) {
	return mysqlConnector(bundle, dial, discardMySQLLog{})
}

func streamHostedQuery(ctx context.Context, bundle model.DBBundle, statement string, route *HostedRoute, setupTimeout time.Duration, newConnector func(model.DBBundle, DialContextFunc) (driver.Connector, error), emit func([]string) error) (err error) {
	if err := validateSQL(statement); err != nil {
		return err
	}
	dial := (&net.Dialer{}).DialContext
	var abortRoute func()
	if route != nil {
		dial = route.DialContext
		if route.Abort != nil {
			abortRoute = sync.OnceFunc(route.Abort)
		}
	}
	var wire *hostedMySQLConn
	var conn driver.Conn
	var rows driver.Rows
	var complete bool
	closeTransport := func() {
		if abortRoute != nil {
			abortRoute()
		}
		if wire != nil {
			_ = wire.Close()
		}
	}
	defer func() {
		if complete {
			err = closeHostedQuery(ctx, rows, conn, wire, closeTransport)
			if abortRoute != nil {
				abortRoute()
			}
		} else {
			// Abort before calling the driver: Rows.Close may otherwise
			// try to drain an unfinished result.
			closeTransport()
			if rows != nil {
				_ = hostedDriverErrCall(rows.Close)
			}
			if conn != nil {
				_ = hostedDriverErrCall(conn.Close)
			}
		}
		if wire != nil && wire.exceededResultSets() {
			err = ErrHostedResultSets
		}
	}()
	connector, err := newConnector(bundle, func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		wire = &hostedMySQLConn{Conn: raw, abort: abortRoute, budget: maxHostedRead, auth: hostedGreeting}
		return wire, nil
	})
	if err != nil {
		return errHostedDB
	}
	setupCtx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	stopSetup := func() bool { return true }
	if abortRoute != nil {
		// Keep this armed through authentication, not just channel open.
		stopSetup = context.AfterFunc(setupCtx, abortRoute)
	}
	conn, err = hostedDriverCall(func() (driver.Conn, error) { return connector.Connect(setupCtx) })
	ready := stopSetup() && setupCtx.Err() == nil
	cancel()
	if err != nil || !ready || ctx.Err() != nil {
		return errHostedDB
	}
	stop := context.AfterFunc(ctx, closeTransport)
	defer stop()

	// Calling the driver directly keeps a parser panic out of database/sql
	// (where it can strand locks) and rules out retry or prepare fallback.
	queryer, ok := conn.(driver.QueryerContext)
	if !ok {
		return errHostedDB
	}
	wire.startStatement()
	rows, err = hostedDriverCall(func() (driver.Rows, error) { return queryer.QueryContext(ctx, statement, nil) })
	if err != nil {
		return errHostedDB
	}
	if err := streamHostedRows(rows, wire, emit); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errHostedDB
	}
	complete = true
	return nil
}

func closeHostedQuery(ctx context.Context, rows driver.Rows, conn driver.Conn, wire *hostedMySQLConn, abort func()) error {
	// Only confirmed results take the normal close path. Bound shutdown
	// separately so an unresponsive tunnel cannot hold a slot after SQL ends.
	ctx, cancel := context.WithTimeout(ctx, hostedCloseTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, abort)
	wire.gracefulClose.Store(true)
	rowsErr := hostedDriverErrCall(rows.Close)
	if rowsErr != nil {
		abort()
	}
	connErr := hostedDriverErrCall(conn.Close)
	wireErr := wire.Close() // The driver logs, but does not return, this error.
	if !stop() || ctx.Err() != nil || rowsErr != nil || connErr != nil || wireErr != nil {
		return errHostedDB
	}
	return nil
}

func streamHostedRows(rows driver.Rows, wire *hostedMySQLConn, emit func([]string) error) error {
	multiple, _ := rows.(driver.RowsNextResultSet)
	for first := true; ; first = false {
		cols, err := hostedDriverCall(func() ([]string, error) { return rows.Columns(), nil })
		if err != nil {
			return errHostedDB
		}
		if first {
			if err := emit(cols); err != nil {
				return err
			}
		}
		// The driver consumes status-only sets internally. If it exposes no
		// columns, it must already have consumed the final OK.
		if len(cols) == 0 {
			return wire.requireResultEnd(hostedFinalResult)
		}
		values := make([]driver.Value, len(cols))
		for {
			wire.beginRead(hostedRow)
			err := hostedDriverErrCall(func() error { return rows.Next(values) })
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return errHostedDB
			}
			if first {
				if err := emit(formatRow(values)); err != nil {
					return err
				}
			}
		}
		var hasNext bool
		if multiple != nil {
			hasNext, err = hostedDriverCall(func() (bool, error) { return multiple.HasNextResultSet(), nil })
			if err != nil {
				return errHostedDB
			}
		}
		if !hasNext {
			return wire.requireResultEnd(hostedFinalResult)
		}
		if err := wire.requireResultEnd(hostedMoreResultSets); err != nil {
			return err
		}
		wire.beginRead(hostedResultHeader)
		err = hostedDriverErrCall(multiple.NextResultSet)
		if errors.Is(err, io.EOF) {
			// EOF here is legitimate only after consuming trailing OKs.
			return wire.requireResultEnd(hostedFinalResult)
		}
		if err != nil {
			return errHostedDB
		}
	}
}

func hostedDriverCall[T any](call func() (T, error)) (value T, err error) {
	defer func() {
		if recover() != nil {
			err = errHostedDB
		}
	}()
	return call()
}

func hostedDriverErrCall(call func() error) error {
	_, err := hostedDriverCall(func() (struct{}, error) { return struct{}{}, call() })
	return err
}

type hostedReadPhase uint8

const (
	hostedMetadata hostedReadPhase = iota
	hostedResultHeader
	hostedRow
)

type hostedResultEnd uint8

const (
	hostedUnconfirmed hostedResultEnd = iota
	hostedMoreResultSets
	hostedFinalResult
)

// The driver can assemble arbitrarily many fragments into one packet and
// allocate column metadata from a count before reading it. Bound what it can
// read during setup, metadata, or a single row, not the total result size.
type hostedMySQLConn struct {
	net.Conn
	abort         func()
	gracefulClose atomic.Bool
	closeOnce     sync.Once
	closeErr      error
	mu            sync.Mutex
	budget        int
	phase         hostedReadPhase
	resultSets    int
	resultEnd     hostedResultEnd
	deprecateEOF  bool
	auth          hostedAuthPhase
	unread        int
	prefix        [4 + 1 + 9 + 9 + 2 + 2]byte // Header and maximum OK prefix through warnings.
	pending       []byte
}

func (c *hostedMySQLConn) Close() error {
	c.closeOnce.Do(func() {
		// The driver may close the transport itself after a read error.
		// Abort first so a stalled SSH peer cannot block channel close.
		if !c.gracefulClose.Load() && c.abort != nil {
			c.abort()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *hostedMySQLConn) startStatement() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.auth = hostedDone
	c.budget = maxHostedRead
	c.phase = hostedResultHeader
}

func (c *hostedMySQLConn) exceededResultSets() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resultSets > MaxHostedResultSets
}

func (c *hostedMySQLConn) beginRead(phase hostedReadPhase) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.budget = maxHostedRead
	c.phase = phase
	c.resultEnd = hostedUnconfirmed
}

func (c *hostedMySQLConn) requireResultEnd(want hostedResultEnd) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.resultEnd != want || c.unread != 0 || len(c.pending) != 0 {
		return errHostedDB
	}
	return nil
}

func (c *hostedMySQLConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) == 0 && c.unread == 0 {
		if c.budget < 4 {
			return 0, errHostedDB
		}
		if _, err := io.ReadFull(c.Conn, c.prefix[:4]); err != nil {
			return 0, err
		}
		length := int(c.prefix[0]) | int(c.prefix[1])<<8 | int(c.prefix[2])<<16
		if 4+length > c.budget {
			return 0, errHostedDB
		}
		c.budget -= 4 + length
		if c.auth != hostedDone {
			packet := make([]byte, 4+length)
			copy(packet, c.prefix[:4])
			if _, err := io.ReadFull(c.Conn, packet[4:]); err != nil {
				return 0, err
			}
			if !validHostedAuthPacket(c.auth, packet[4:]) {
				return 0, errHostedDB
			}
			if c.auth == hostedGreeting {
				c.deprecateEOF = hostedGreetingDeprecatesEOF(packet[4:])
			}
			c.auth = hostedAuthenticating
			c.pending = packet
		} else {
			if c.phase == hostedResultHeader {
				// Count at the wire boundary because the driver skips consecutive OKs.
				c.resultSets++
				if c.resultSets > MaxHostedResultSets {
					return 0, ErrHostedResultSets
				}
			}
			n := 0
			if c.phase != hostedMetadata {
				n = min(length, len(c.prefix)-4)
				if _, err := io.ReadFull(c.Conn, c.prefix[4:4+n]); err != nil {
					return 0, err
				}
				if err := c.recordResultPacket(c.prefix[4:4+n], length); err != nil {
					return 0, err
				}
			}
			c.pending = c.prefix[:4+n]
			c.unread = length - n
		}
	}
	if len(c.pending) != 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.unread)])
	c.unread -= n
	return n, err
}

func (c *hostedMySQLConn) recordResultPacket(data []byte, length int) error {
	switch c.phase {
	case hostedResultHeader:
		c.resultEnd = hostedUnconfirmed
		if !validHostedResultHeader(data) {
			return errHostedDB
		}
		if data[0] == 0 {
			c.resultEnd = hostedOKEnd(data)
			if c.resultEnd == hostedUnconfirmed {
				return errHostedDB
			}
		}
		// After a column count the driver first reads column metadata, not rows.
		if c.resultEnd != hostedMoreResultSets {
			c.phase = hostedMetadata
		}
	case hostedRow:
		if len(data) != 0 && data[0] == 0xfe && length < (1<<24)-1 {
			// 0xfe can also introduce a large text cell, not a terminator.
			if c.deprecateEOF {
				c.resultEnd = hostedOKEnd(data)
			} else if length == 5 {
				c.resultEnd = hostedEndFromStatus(data[3:5])
			}
		}
	}
	return nil
}

// The pinned driver requests CLIENT_DEPRECATE_EOF whenever the server offers it.
func hostedGreetingDeprecatesEOF(data []byte) bool {
	if data[0] < 10 || data[0] == 0xff {
		return false
	}
	end := bytes.IndexByte(data[1:], 0)
	pos := end + 2 + 4 + 8 + 1 + 5 // Upper capability flags in a HandshakeV10 greeting.
	return end >= 0 && len(data) >= pos+2 && binary.LittleEndian.Uint16(data[pos:])&hostedDeprecateEOF != 0
}

func hostedOKEnd(data []byte) hostedResultEnd {
	n := hostedLengthWidth(data[1:])
	if n == 0 {
		return hostedUnconfirmed
	}
	m := hostedLengthWidth(data[1+n:])
	pos := 1 + n + m
	if m == 0 || len(data) < pos+4 { // status and warnings
		return hostedUnconfirmed
	}
	return hostedEndFromStatus(data[pos : pos+2])
}

func hostedEndFromStatus(data []byte) hostedResultEnd {
	if binary.LittleEndian.Uint16(data)&hostedMoreResults != 0 {
		return hostedMoreResultSets
	}
	return hostedFinalResult
}

func validHostedResultHeader(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	switch data[0] {
	case 0, 0xff: // OK or server error
		return true
	case 0xfb: // Do not service upstream LOCAL INFILE requests on the Hub.
		return false
	case 0xfc:
		return len(data) >= 3 && validHostedColumnCount(uint64(binary.LittleEndian.Uint16(data[1:])))
	case 0xfd:
		return len(data) >= 4 && validHostedColumnCount(uint64(data[1])|uint64(data[2])<<8|uint64(data[3])<<16)
	case 0xfe:
		return len(data) >= 9 && validHostedColumnCount(binary.LittleEndian.Uint64(data[1:]))
	default:
		return true
	}
}

// A zero-column result is encoded as an OK, not a length-encoded column
// count. Reject the latter so the driver's hidden OK loop cannot skip the cap.
func validHostedColumnCount(n uint64) bool {
	return n > 0 && n <= MaxHostedColumns
}
