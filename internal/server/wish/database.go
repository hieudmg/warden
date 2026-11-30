package wish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	clientdb "warden/internal/client/db"
	"warden/internal/store"
	"warden/internal/wishwire"
)

func (m *Manager) serveDB(ctx context.Context, conn *callerConn, stdin io.Reader, stdout, stderr io.Writer) int {
	fields, err := readDataFrame(ctx, conn, stdin, wishwire.MaxProfileName, wishwire.MaxProfileName, clientdb.MaxSQLBytes)
	if ctx.Err() != nil {
		return 1
	}
	if err != nil || !wishwire.ValidProfile(string(fields[0])) ||
		strings.ContainsRune(string(fields[1]), 0) || strings.TrimSpace(string(fields[2])) == "" {
		fmt.Fprintln(stderr, "wish db: invalid request frame")
		return 2
	}
	bundle, err := m.resolver.ResolveDBBundleByName(ctx, string(fields[0]), string(fields[1]))
	if err != nil {
		if errors.Is(err, store.ErrValidation) {
			fmt.Fprintln(stderr, "wish db: database selection is invalid")
		} else {
			reportBundleError(stderr, "wish db", err)
		}
		return 1
	}

	var route *clientdb.HostedRoute
	if bundle.SSH != nil {
		graph, err := dialStrictGraph(ctx, *bundle.SSH)
		if err != nil {
			fmt.Fprintln(stderr, "wish db: could not connect to tunnel (check routing, credentials and host trust)")
			return 1
		}
		defer graph.Close()
		defer graph.Abort()
		tunnel := clientdb.NewBorrowedTunnelDialer(graph.Target(), net.JoinHostPort(bundle.Host, strconv.Itoa(bundle.Port)))
		defer tunnel.Close()
		route = &clientdb.HostedRoute{DialContext: tunnel.DialContext, Abort: graph.Abort}
	}
	buffer := bufio.NewWriterSize(stdout, 32<<10)
	err = m.streamDBQuery(ctx, bundle, string(fields[2]), route, func(cells []string) error {
		// Assemble no result set on the Hub and never spool DB rows to disk.
		return wishwire.WriteDBRecord(buffer, cells)
	})
	if err != nil {
		if ctx.Err() == nil {
			if errors.Is(err, clientdb.ErrHostedResultSets) {
				fmt.Fprintf(stderr, "wish db: database result exceeds %d sets\n", clientdb.MaxHostedResultSets)
			} else {
				fmt.Fprintln(stderr, "wish db: database operation failed")
			}
		}
		return 1
	}
	if err := wishwire.EndDBResult(buffer); err != nil {
		return 1
	}
	if err := buffer.Flush(); err != nil {
		return 1
	}
	return 0
}
