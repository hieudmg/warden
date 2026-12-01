package wish

import (
	"context"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/model"
	"warden/internal/wishwire"
)

const (
	maxWishDataOperations = 8
	wishDataIOTimeout     = 15 * time.Second
)

type dataFunc func(context.Context, *callerConn, string, ssh.Channel) int

func isDataCommand(command string) bool {
	return command == wishwire.HTTPExec || command == wishwire.DBExec || command == wishwire.ConfigSearchExec
}

func (m *Manager) serveData(ctx context.Context, conn *callerConn, command string, ch ssh.Channel) int {
	stdout := dataWriter{conn, ch}
	stderr := dataWriter{conn, ch.Stderr()}
	select {
	case m.dataSlots <- struct{}{}:
		defer func() { <-m.dataSlots }()
	default:
		fmt.Fprintln(stderr, "Wish data commands are busy")
		return 1
	}
	switch command {
	case wishwire.DBExec:
		return m.serveDB(ctx, conn, ch, stdout, stderr)
	case wishwire.HTTPExec:
		return m.serveHTTP(ctx, conn, ch, stdout, stderr)
	case wishwire.ConfigSearchExec:
		return m.serveConfigSearch(ctx, conn, ch, stdout, stderr)
	default:
		return 2
	}
}

func readDataFrame(ctx context.Context, conn *callerConn, stdin io.Reader, limits ...uint32) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, wishDataIOTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	fields, err := wishwire.ReadFields(stdin, limits...)
	stop()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return fields, err
}

func (m *Manager) serveHTTP(ctx context.Context, conn *callerConn, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(ctx, model.HTTPOperationTimeout)
	defer cancel()
	fields, err := readDataFrame(ctx, conn, stdin, wishwire.MaxProfileName, 7, model.HTTPMaxPathBytes, model.HTTPMaxContentTypeBytes, 1, model.HTTPMaxRequestBytes)
	if ctx.Err() != nil {
		return 1
	}
	if err != nil || !wishwire.ValidProfile(string(fields[0])) ||
		len(fields[4]) != 1 || fields[4][0] > 1 || (fields[4][0] == 0 && len(fields[5]) != 0) {
		fmt.Fprintln(stderr, "wish http: invalid request frame")
		return 2
	}
	req := model.HTTPProxyRequest{Method: string(fields[1]), Path: string(fields[2]), ContentType: string(fields[3])}
	if fields[4][0] == 1 {
		req.Body = fields[5]
	}
	if err := model.ValidateHTTPProxyRequest(req); err != nil {
		fmt.Fprintf(stderr, "wish http: %v\n", err)
		return 2
	}
	conn.owner.mu.Lock()
	source := "wish:" + conn.fingerprint
	conn.owner.mu.Unlock()
	out, err := m.profiles.RequestHTTPByName(ctx, string(fields[0]), source, req)
	if err != nil {
		fmt.Fprintf(stderr, "wish http: %v\n", err)
		return 1
	}
	if _, err := stdout.Write(out.Body); err != nil {
		return 1
	}
	if out.StatusCode < 200 || out.StatusCode >= 300 {
		fmt.Fprintf(stderr, "wish http: upstream returned HTTP %d\n", out.StatusCode)
		return 1
	}
	return 0
}

// x/crypto SSH channels have no I/O deadline. Closing the caller transport
// interrupts a blocked write even when the peer stops sending window updates.
type dataWriter struct {
	conn *callerConn
	out  io.Writer
}

func (w dataWriter) Write(b []byte) (int, error) {
	stop := time.AfterFunc(wishDataIOTimeout, func() { _ = w.conn.Close() })
	defer stop.Stop()
	return w.out.Write(b)
}
