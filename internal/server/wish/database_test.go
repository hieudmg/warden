package wish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	clientdb "warden/internal/client/db"
	"warden/internal/model"
	"warden/internal/wishwire"
)

type wishDBTestChannel struct {
	ssh.Channel
	input          io.Reader
	stdout, stderr bytes.Buffer
}

func (c *wishDBTestChannel) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *wishDBTestChannel) Write(p []byte) (int, error) { return c.stdout.Write(p) }
func (c *wishDBTestChannel) Stderr() io.ReadWriter       { return &c.stderr }

func TestServeDataReusesSlotAfterDBFailure(t *testing.T) {
	ctx, s, _ := newTestWishStore(t)
	_, err := s.CreateDB(ctx, model.DBProfile{
		Name: "fixture", Host: "127.0.0.1", Port: 3306, Username: "fixture", Password: []byte("fixture"),
		Databases: []model.DatabaseInfo{{Name: "app", IsDefault: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(ctx, s, "127.0.0.1:8080")
	t.Cleanup(m.Close)
	// Reserve all but one of the shared slots; each failed request must
	// return the remaining slot before the next request arrives.
	held := cap(m.dataSlots) - 1
	for i := 0; i < held; i++ {
		m.dataSlots <- struct{}{}
	}
	const healthy = "SELECT value FROM fixture"
	// Force some output past the Hub's buffer before returning the fault.
	partialRow := []string{strings.Repeat("x", 40<<10)}
	var calls []string
	m.streamDBQuery = func(_ context.Context, bundle model.DBBundle, statement string, route *clientdb.HostedRoute, emit func([]string) error) error {
		calls = append(calls, statement)
		if len(m.dataSlots) != held+1 || bundle.Database != "app" || route != nil {
			t.Errorf("unexpected query setup: slots=%d database=%q tunneled=%t", len(m.dataSlots), bundle.Database, route != nil)
		}
		if err := emit([]string{"value"}); err != nil {
			return err
		}
		if statement != healthy {
			if err := emit(partialRow); err != nil {
				return err
			}
			return errors.New("private driver diagnostic")
		}
		return emit([]string{"1"})
	}

	conn := &callerConn{}
	invoke := func(statement string) (int, *wishDBTestChannel) {
		t.Helper()
		before := len(calls)
		ch := &wishDBTestChannel{input: wishwire.Fields([]byte("fixture"), nil, []byte(statement))}
		status := -1
		m.serveData(ctx, conn, wishwire.DBExec, ch, func(code int) { status = code })
		if len(calls) != before+1 || calls[before] != statement {
			t.Fatalf("expected exactly one execution of %q, new calls: %q", statement, calls[before:])
		}
		if got := len(m.dataSlots); got != held {
			t.Fatalf("request left %d slots occupied; want %d", got, held)
		}
		return status, ch
	}
	for i := 0; i <= maxWishDataOperations; i++ {
		status, ch := invoke(fmt.Sprintf("UPDATE fixture SET value = %d", i))
		if status != 1 || ch.stderr.String() != "wish db: database operation failed\n" {
			t.Fatalf("fault status=%d, stderr=%q", status, &ch.stderr)
		}
		if ch.stdout.Len() == 0 {
			t.Fatal("fixture did not stream a partial result")
		}
		if _, _, err := wishwire.ReadDBResult(&ch.stdout, clientdb.MaxHostedColumns, clientdb.MaxHostedCell); err == nil {
			t.Fatal("failed request sent a complete result")
		}
	}
	status, ch := invoke(healthy)
	columns, rows, err := wishwire.ReadDBResult(&ch.stdout, clientdb.MaxHostedColumns, clientdb.MaxHostedCell)
	if status != 0 || ch.stderr.Len() != 0 || err != nil || !reflect.DeepEqual(columns, []string{"value"}) || !reflect.DeepEqual(rows, [][]string{{"1"}}) {
		t.Fatalf("healthy request: status=%d stderr=%q columns=%q rows=%q error=%v", status, &ch.stderr, columns, rows, err)
	}
}
