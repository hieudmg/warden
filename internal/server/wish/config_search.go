package wish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"warden/internal/configsearch"
	"warden/internal/store"
	"warden/internal/wishwire"
)

const (
	maxConfigSearchWork   = 8 << 20
	maxConfigSearchOutput = 2 << 20
)

func (m *Manager) serveConfigSearch(ctx context.Context, conn *callerConn, stdin io.Reader, stdout, stderr io.Writer) int {
	fields, err := readDataFrame(ctx, conn, stdin, 1, wishwire.MaxConfigSearchQuery)
	if ctx.Err() != nil {
		return 1
	}
	if err != nil || len(fields[0]) != 1 || fields[0][0] > 1 || !wishwire.ValidConfigSearchQuery(string(fields[1])) {
		fmt.Fprintln(stderr, "wish config search: invalid request frame")
		return 2
	}
	query := string(fields[1])
	ctx, cancel := context.WithTimeout(ctx, wishDataIOTimeout)
	defer cancel()
	sshConns, dbConns, httpConns, err := m.store.ActiveConfigSearchMetadata(ctx)
	if err != nil {
		if errors.Is(err, store.ErrConfigSearchLimit) {
			fmt.Fprintln(stderr, "wish config search: active metadata exceeds search limits")
		} else {
			fmt.Fprintln(stderr, "wish config search: could not read active metadata")
		}
		return 1
	}
	// The sum of byte lengths bounds rune counts. Charge host and profile
	// names once per named database because each is scored separately.
	searchableBytes := 0
	for _, c := range sshConns {
		searchableBytes += len(c.Name) + len(c.Host)
	}
	for _, c := range dbConns {
		for _, d := range c.Databases {
			searchableBytes += len(c.Name) + len(c.Host) + len(d.Name)
		}
	}
	for _, c := range httpConns {
		searchableBytes += len(c.Name) + len(c.Origin)
	}
	if searchableBytes > maxConfigSearchWork/len(query) {
		fmt.Fprintln(stderr, "wish config search: search exceeds work limit; try a shorter query")
		return 1
	}
	var out configSearchOutput
	if err := configsearch.Write(&out, query, sshConns, dbConns, httpConns, fields[0][0] == 1); err != nil {
		fmt.Fprintln(stderr, "wish config search: results exceed output limit")
		return 1
	}
	if ctx.Err() != nil {
		return 1
	}
	// Publish only a complete result; the SSH writer bounds a stalled peer.
	if _, err := stdout.Write(out.buf.Bytes()); err != nil {
		return 1
	}
	return 0
}

type configSearchOutput struct {
	buf bytes.Buffer
}

func (b *configSearchOutput) Write(p []byte) (int, error) {
	if len(p) > maxConfigSearchOutput-b.buf.Len() {
		return 0, errors.New("config search output limit exceeded")
	}
	return b.buf.Write(p)
}
