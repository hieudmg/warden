package db

import (
	"context"
	"crypto/subtle"
	"io"
	"net"
	"strconv"
	"testing"

	golangssh "golang.org/x/crypto/ssh"

	clientssh "warden/internal/client/ssh"
	"warden/internal/model"
)

// targetNode builds an SSH node from a host:port string.
func targetNode(name, addr string) model.SSHNode {
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	return model.SSHNode{Name: name, Host: host, Port: port}
}

func sshBundle(target model.SSHNode, jumps ...model.SSHNode) model.SSHBundle {
	return model.SSHBundle{Target: target, Jumps: jumps}
}

// borrowedTunnelSSHServer supports both direct-tcpip and exec channels so a
// borrowed tunnel can be closed while its graph remains usable.
type borrowedTunnelSSHServer struct {
	addr    string
	hostKey golangssh.PublicKey
	ln      net.Listener
}

func newBorrowedTunnelSSHServer(t *testing.T, password string) *borrowedTunnelSSHServer {
	t.Helper()

	cfg := &golangssh.ServerConfig{
		PasswordCallback: func(conn golangssh.ConnMetadata, pass []byte) (*golangssh.Permissions, error) {
			if subtle.ConstantTimeCompare(pass, []byte(password)) == 1 {
				return nil, nil
			}
			return nil, errAuthFailed
		},
	}
	signer := newTestSigner(t)
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ssh listen: %v", err)
	}
	srv := &borrowedTunnelSSHServer{addr: ln.Addr().String(), hostKey: signer.PublicKey(), ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return srv
}

func (s *borrowedTunnelSSHServer) handleConn(conn net.Conn, cfg *golangssh.ServerConfig) {
	sconn, chans, reqs, err := golangssh.NewServerConn(conn, cfg)
	if err != nil {
		conn.Close()
		return
	}
	defer sconn.Close()
	go golangssh.DiscardRequests(reqs)

	for newCh := range chans {
		switch newCh.ChannelType() {
		case "session":
			ch, reqs, err := newCh.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer ch.Close()
				for req := range reqs {
					if req.Type != "exec" {
						req.Reply(false, nil)
						continue
					}
					var payload struct{ Command string }
					if err := golangssh.Unmarshal(req.Payload, &payload); err != nil {
						req.Reply(false, nil)
						return
					}
					req.Reply(true, nil)
					status := uint32(1)
					if payload.Command == "true" {
						status = 0
					}
					_, _ = ch.SendRequest("exit-status", false, golangssh.Marshal(struct{ Status uint32 }{status}))
					return
				}
			}()
		case "direct-tcpip":
			go forwardDirectTCPIP(newCh)
		default:
			newCh.Reject(golangssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

func TestBorrowedTunnelDialer(t *testing.T) {
	echo := newEchoServer(t)
	sshSrv := newBorrowedTunnelSSHServer(t, "s3cret")

	target := targetNode("dbhost", sshSrv.addr)
	target.Username = "user"
	target.Password = []byte("s3cret")
	bundle := sshBundle(target)
	graph, err := clientssh.DialGraph(context.Background(), bundle, clientssh.DialOptions{HostKeyCallback: golangssh.FixedHostKey(sshSrv.hostKey)})
	if err != nil {
		t.Fatalf("DialGraph: %v", err)
	}
	defer graph.Close()

	d := NewBorrowedTunnelDialer(graph.Target(), echo.Addr().String())
	conn, err := d.DialContext(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read through tunnel: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
	conn.Close()

	if err := d.Close(); err != nil {
		t.Fatalf("TunnelDialer.Close: %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", echo.Addr().String()); err == nil {
		t.Fatal("DialContext after Close: want error, got nil")
	}
	if err := clientssh.RunCommandOnClient(context.Background(), graph.Target(), "true", clientssh.Streams{}); err != nil {
		t.Fatalf("RunCommandOnClient after borrowed Close: %v", err)
	}
}
