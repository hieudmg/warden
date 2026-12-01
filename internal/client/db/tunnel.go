// Package db implements the Hub's hosted MySQL/MariaDB execution and result formatting.
package db

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	golangssh "golang.org/x/crypto/ssh"
)

// TunnelDialer establishes SSH-tunneled connections to a database
// host:port. Each DialContext call opens a direct-tcpip channel through the
// target and returns it as a net.Conn, so no local listener, ephemeral file,
// or config is needed. It borrows, but does not own, the Hub SSH graph.
type TunnelDialer struct {
	mu     sync.Mutex
	target *golangssh.Client
	dbAddr string
}

// NewBorrowedTunnelDialer returns a dialer that borrows an established SSH
// target. Closing it disables future dials but never closes target or the
// graph that owns it.
func NewBorrowedTunnelDialer(target *golangssh.Client, dbAddr string) *TunnelDialer {
	return &TunnelDialer{target: target, dbAddr: dbAddr}
}

// DialContext returns a direct-tcpip channel through the tunnel to the
// database host:port the dialer was created for. It is compatible with the
// mysql driver's Config.DialFunc: the network and addr passed by the
// driver are ignored because the tunnel destination is fixed at
// construction time. A canceled context fails the dial immediately; the
// mysql driver additionally closes the returned connection when its own
// query context is canceled, which unblocks any in-flight read.
func (d *TunnelDialer) DialContext(ctx context.Context, _ string, _ string) (net.Conn, error) {
	d.mu.Lock()
	target := d.target
	d.mu.Unlock()
	if target == nil {
		return nil, errors.New("db tunnel is closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := target.Dial("tcp", d.dbAddr)
	if err != nil {
		return nil, fmt.Errorf("tunnel to %s: %w", d.dbAddr, err)
	}
	return conn, nil
}

// Close disables subsequent dials without closing the borrowed SSH client.
func (d *TunnelDialer) Close() error {
	d.mu.Lock()
	d.target = nil
	d.mu.Unlock()
	return nil
}
