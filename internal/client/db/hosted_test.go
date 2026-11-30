package db

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"warden/internal/model"
)

type hostedEOFRows struct {
	driver.Rows
}

func (hostedEOFRows) Columns() []string         { return []string{"field"} }
func (hostedEOFRows) Next([]driver.Value) error { return io.EOF }

func TestStreamHostedRowsRequiresConfirmedTermination(t *testing.T) {
	// Driver EOF alone cannot distinguish an empty set from an unconfirmed
	// result. The wire recorder has not seen any result termination.
	err := streamHostedRows(hostedEOFRows{}, &hostedMySQLConn{}, func([]string) error { return nil })
	if !errors.Is(err, errHostedDB) {
		t.Fatalf("unconfirmed result returned %v; want database failure", err)
	}
}

type hostedTrailingOKRows struct {
	hostedEOFRows
	wire *hostedMySQLConn
	end  hostedResultEnd
}

func (r hostedTrailingOKRows) Next([]driver.Value) error {
	r.wire.resultEnd = hostedMoreResultSets
	return io.EOF
}

func (hostedTrailingOKRows) HasNextResultSet() bool { return true }

func (r hostedTrailingOKRows) NextResultSet() error {
	r.wire.resultEnd = r.end
	return io.EOF
}

func TestStreamHostedRowsRequiresFinalOKAfterAdvanceEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  hostedResultEnd
		want error
	}{
		{"unconfirmed", hostedUnconfirmed, errHostedDB},
		{"more results indicated", hostedMoreResultSets, errHostedDB},
		{"confirmed final OK", hostedFinalResult, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := &hostedMySQLConn{}
			err := streamHostedRows(hostedTrailingOKRows{wire: wire, end: tc.end}, wire, func([]string) error { return nil })
			if err != tc.want {
				t.Fatalf("result returned %v; want %v", err, tc.want)
			}
		})
	}
}

func TestHostedResultPacketRecordsTerminator(t *testing.T) {
	moreEOF := eofPacket()
	moreEOF[3] |= hostedMoreResults
	moreOK := okPacket()
	moreOK[3] |= hostedMoreResults
	finalModernEOF := okPacket()
	finalModernEOF[0] = 0xfe
	for _, tc := range []struct {
		name         string
		phase        hostedReadPhase
		deprecateEOF bool
		packet       []byte
		want         hostedResultEnd
	}{
		{"metadata EOF is not row termination", hostedMetadata, false, eofPacket(), hostedUnconfirmed},
		{"legacy final EOF", hostedRow, false, eofPacket(), hostedFinalResult},
		{"legacy EOF with more results", hostedRow, false, moreEOF, hostedMoreResultSets},
		{"modern final EOF", hostedRow, true, finalModernEOF, hostedFinalResult},
		{"modern EOF with wide integers", hostedRow, true, append([]byte{0xfe}, append(lenencBytes(1<<32), moreOK[2:]...)...), hostedMoreResultSets},
		{"status-only final OK", hostedResultHeader, false, okPacket(), hostedFinalResult},
		{"status-only OK with more results", hostedResultHeader, false, moreOK, hostedMoreResultSets},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := &hostedMySQLConn{phase: tc.phase, deprecateEOF: tc.deprecateEOF}
			if err := wire.recordResultPacket(tc.packet, len(tc.packet)); err != nil || wire.resultEnd != tc.want {
				t.Fatalf("recorded %v, error %v; want %v", wire.resultEnd, err, tc.want)
			}
		})
	}
}

type hostedCloseErrorConn struct {
	net.Conn
	failWrite bool
	failClose bool
}

func (c hostedCloseErrorConn) Write(p []byte) (int, error) {
	if c.failWrite && len(p) == 5 && p[4] == 1 { // COM_QUIT, not SQL.
		return 0, errors.New("private quit diagnostic")
	}
	return c.Conn.Write(p)
}

func (c hostedCloseErrorConn) Close() error {
	err := c.Conn.Close()
	if c.failClose {
		return errors.New("private close diagnostic")
	}
	return err
}

func TestStreamHostedQueryReportsCleanupErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failWrite bool
		failClose bool
	}{
		{name: "driver close", failWrite: true},
		{name: "transport close", failClose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newFakeMySQLServer(t, []string{"field"}, nil)
			route := &HostedRoute{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", target.addr)
				if err != nil {
					return nil, err
				}
				return hostedCloseErrorConn{Conn: raw, failWrite: tc.failWrite, failClose: tc.failClose}, nil
			}}
			const statement = "SELECT field"
			err := StreamHostedQuery(context.Background(), directBundle(target.addr, "fixture", "fixture"), statement, route, func([]string) error { return nil })
			if err != errHostedDB {
				t.Errorf("cleanup failure returned %v; want generic database failure", err)
			}
			if queries := target.queries(); len(queries) != 1 || queries[0] != statement {
				t.Fatalf("expected one query, got %q", queries)
			}
		})
	}
}

func TestStreamHostedQueryBoundsRowsNotResultSet(t *testing.T) {
	const rowsCount = 65
	cell := strings.Repeat("x", 256<<10)
	rows := make([][]string, rowsCount)
	for i := range rows {
		rows[i] = []string{cell}
	}
	target := newFakeMySQLServer(t, []string{"field"}, rows)
	bundle := directBundle(target.addr, "fixture", "fixture")
	count := 0
	err := StreamHostedQuery(context.Background(), bundle, "SELECT field", nil, func(cells []string) error {
		if len(cells) != 1 || (count == 0 && cells[0] != "field") || (count > 0 && cells[0] != cell) {
			return errors.New("incorrect row")
		}
		count++
		return nil
	})
	if err != nil || count != rowsCount+1 {
		t.Fatalf("emitted %d records: %v", count, err)
	}
}

type hostedRecordedConn struct {
	net.Conn
	reader *bytes.Reader
	closes int
}

func (c *hostedRecordedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *hostedRecordedConn) Close() error {
	c.closes++
	return nil
}

func TestHostedMySQLConnChecksRemainingBudgetBeforeReadingBody(t *testing.T) {
	body := okPacket()
	// A complete, ordinary reply; only the locally configured budget varies.
	record := append([]byte{byte(len(body)), 0, 0, 1}, body...)
	for _, tc := range []struct {
		name   string
		budget int
		want   error
	}{
		{"exact remaining budget", len(record), nil},
		{"insufficient remaining budget", len(record) - 1, errHostedDB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := bytes.NewReader(record)
			wire := &hostedMySQLConn{Conn: &hostedRecordedConn{reader: reader}, budget: tc.budget, phase: hostedResultHeader}
			got := make([]byte, len(record))
			n, err := io.ReadFull(wire, got)
			if err != tc.want {
				t.Fatalf("read returned %v; want %v", err, tc.want)
			}
			if tc.want == nil {
				if !bytes.Equal(got, record) || reader.Len() != 0 {
					t.Fatalf("reply not read intact: read %d bytes, %d remaining", n, reader.Len())
				}
			} else if n != 0 || reader.Len() != len(body) {
				t.Fatalf("over-budget reply exposed %d bytes or consumed part of the body (%d remain)", n, reader.Len())
			}
		})
	}
}

type hostedFaultConnector struct {
	driver.Connector
	connect func(context.Context) (driver.Conn, error)
}

func (c hostedFaultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	return c.connect(ctx)
}

type hostedFaultDriver struct {
	driver.Conn
	query   func(string) (driver.Rows, error)
	prepare func()
	close   func()
}

func (c hostedFaultDriver) Prepare(string) (driver.Stmt, error) {
	c.prepare()
	return nil, driver.ErrSkip
}

func (c hostedFaultDriver) QueryContext(_ context.Context, statement string, _ []driver.NamedValue) (driver.Rows, error) {
	return c.query(statement)
}

func (c hostedFaultDriver) Close() error {
	c.close()
	return nil
}

type hostedFaultRows struct {
	hostedEOFRows
	next  func() error
	close func()
}

func (r hostedFaultRows) Next([]driver.Value) error { return r.next() }
func (r hostedFaultRows) Close() error {
	r.close()
	return nil
}

func TestStreamHostedQueryDiscardsDriverFaultsWithoutReplay(t *testing.T) {
	const statement = "UPDATE fixture SET value = 1"
	for _, tc := range []struct {
		name  string
		stage string
		fault func() error
	}{
		{"query returns bad connection", "query", func() error { return driver.ErrBadConn }},
		{"query declines direct execution", "query", func() error { return driver.ErrSkip }},
		{"query panics", "query", func() error { panic("local query diagnostic") }},
		{"row returns error", "row", func() error { return errors.New("local row diagnostic") }},
		{"row panics", "row", func() error { panic("local row diagnostic") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &hostedRecordedConn{}
			dials, aborts := 0, 0
			route := &HostedRoute{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					dials++
					return raw, nil
				},
				Abort: func() { aborts++ },
			}
			queries, steps, rowCloses, connCloses, emitted := 0, 0, 0, 0, 0
			fake := hostedFaultDriver{
				query: func(got string) (driver.Rows, error) {
					queries++
					if got != statement {
						t.Errorf("query = %q, want %q", got, statement)
					}
					if tc.stage == "query" {
						return nil, tc.fault()
					}
					return hostedFaultRows{
						next: func() error { steps++; return tc.fault() },
						close: func() {
							rowCloses++
							if raw.closes != 1 || aborts != 1 {
								t.Error("transport still open when unfinished rows were closed")
							}
						},
					}, nil
				},
				prepare: func() { t.Error("attempted prepared-statement fallback") },
				close:   func() { connCloses++ },
			}
			newConnector := func(_ model.DBBundle, dial DialContextFunc) (driver.Connector, error) {
				return hostedFaultConnector{connect: func(ctx context.Context) (driver.Conn, error) {
					_, err := dial(ctx, "tcp", "fixture")
					return fake, err
				}}, nil
			}
			err := streamHostedQuery(t.Context(), model.DBBundle{}, statement, route, time.Second, newConnector, func(_ []string) error {
				emitted++
				return nil
			})
			if err != errHostedDB || dials != 1 || queries != 1 || connCloses != 1 || raw.closes != 1 || aborts != 1 {
				t.Fatalf("fault result: %v; dials=%d queries=%d driver closes=%d transport closes=%d aborts=%d", err, dials, queries, connCloses, raw.closes, aborts)
			}
			wantRows := 0
			if tc.stage == "row" {
				wantRows = 1 // Only the column record was emitted; the first row failed.
			}
			if steps != wantRows || rowCloses != wantRows || emitted != wantRows {
				t.Fatalf("want %d steps, closes and records; got steps=%d closes=%d records=%d", wantRows, steps, rowCloses, emitted)
			}
		})
	}
}

func TestHostedResultHeaderLimitsDriverMetadata(t *testing.T) {
	header := []byte{0xfc, 0, 0}
	binary.LittleEndian.PutUint16(header[1:], MaxHostedColumns)
	if !validHostedResultHeader(header) {
		t.Fatal("column count at limit was rejected")
	}
	binary.LittleEndian.PutUint16(header[1:], MaxHostedColumns+1)
	if validHostedResultHeader(header) {
		t.Fatal("column count over limit was accepted")
	}
	if validHostedResultHeader([]byte{0xfc, 0, 0}) {
		t.Fatal("non-OK zero-column header bypassed result tracking")
	}
	if validHostedResultHeader([]byte{0xfb, 'f'}) {
		t.Fatal("hosted query accepted a local file request")
	}
}

func TestStreamHostedQueryDisarmsSetupAbortBeforeStatement(t *testing.T) {
	client, target := net.Pipe()
	defer client.Close()
	defer target.Close()
	deadline := make(chan time.Time, 1)
	targetDone := make(chan error, 1)
	go func() {
		var fixture fakeMySQLServer
		if err := writePacket(target, 0, fixture.greeting()); err != nil {
			targetDone <- err
			return
		}
		if _, err := readPacket(target); err != nil {
			targetDone <- err
			return
		}
		if err := writePacket(target, 2, okPacket()); err != nil {
			targetDone <- err
			return
		}
		if _, err := readPacket(target); err != nil {
			targetDone <- err
			return
		}
		// The SQL reply arrives deliberately after the setup deadline.
		time.Sleep(time.Until(<-deadline) + 50*time.Millisecond)
		if err := writePacket(target, 1, okPacket()); err != nil {
			targetDone <- err
			return
		}
		// A successful operation closes the driver normally.
		quit, err := readPacket(target)
		if err == nil && (len(quit) != 1 || quit[0] != 1) {
			err = errors.New("expected COM_QUIT")
		}
		targetDone <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	route := &HostedRoute{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			until, _ := ctx.Deadline()
			deadline <- until
			return client, nil
		},
		Abort: func() { _ = client.Close() },
	}
	if err := streamHostedQuery(ctx, model.DBBundle{}, "UPDATE fixture", route, 500*time.Millisecond, newHostedConnector, func([]string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := <-targetDone; err != nil {
		t.Fatal(err)
	}
}

func TestStreamHostedQueryUsesSuppliedRouteOnly(t *testing.T) {
	bundle := model.DBBundle{Host: "127.0.0.1", Port: 1}
	dials := 0
	err := StreamHostedQuery(context.Background(), bundle, "UPDATE fixture", &HostedRoute{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("private route diagnostic")
	}}, func([]string) error {
		t.Error("emitted a result for a route failure")
		return nil
	})
	if !errors.Is(err, errHostedDB) || dials != 1 {
		t.Fatalf("failed route: error %v, dials %d", err, dials)
	}
}
