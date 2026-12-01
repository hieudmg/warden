package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cliTestSSHServer is a minimal in-process SSH server for CLI tests. It
// serves exec requests rooted at a disposable directory. conns counts active
// SSH connections, including those still shutting down.
type cliTestSSHServer struct {
	addr    string
	root    string
	hostKey ssh.PublicKey
	conns   atomic.Int64
	execs   atomic.Int64
	// cp fixture controls; set before any connection is opened.
	execEnv      []string
	execThrottle time.Duration
	stallSession func(connDone <-chan struct{}) bool
	directTCPIP  func(ssh.NewChannel)
}

func newCLITestSSHServer(t *testing.T, password string, configure ...func(*cliTestSSHServer)) *cliTestSSHServer {
	t.Helper()

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if subtle.ConstantTimeCompare(pass, []byte(password)) == 1 {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		},
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &cliTestSSHServer{addr: ln.Addr().String(), root: t.TempDir(), hostKey: signer.PublicKey()}
	for _, option := range configure {
		option(s)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func() {
				defer s.conns.Add(-1)
				s.handleConn(conn, cfg)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

// handleConn accepts one SSH connection and dispatches session channels to
// handleSession. The connection counter is decremented by the caller when
// the connection fully closes.
func (s *cliTestSSHServer) handleConn(conn net.Conn, cfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		conn.Close()
		return
	}
	defer sconn.Close()
	done := make(chan struct{})
	defer close(done)
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() == "direct-tcpip" && s.directTCPIP != nil {
			go s.directTCPIP(newCh)
			continue
		}
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		if s.stallSession != nil && s.stallSession(done) {
			continue // deliberately never reply to this channel-open request
		}
		ch, reqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, reqs)
	}
}

func (s *cliTestSSHServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)

			s.execs.Add(1)
			cmd := exec.Command("sh", "-c", payload.Command)
			cmd.Dir = s.root
			cmd.Env = append(os.Environ(), s.execEnv...)
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			var input io.Reader = ch
			if s.execThrottle > 0 && strings.Contains(payload.Command, "exec rsync") {
				input = cliTestSlowReader{ch, s.execThrottle}
				cmd.Stdout = cliTestSlowWriter{ch, s.execThrottle}
			}
			// A command can exit without reading stdin. Publish that exit and
			// close the SSH channel before joining its input pump.
			status := uint32(1)
			var inputDone chan struct{}
			if childIn, err := cmd.StdinPipe(); err == nil {
				if err := cmd.Start(); err == nil {
					inputDone = make(chan struct{})
					go func() {
						defer close(inputDone)
						defer childIn.Close()
						_, _ = io.Copy(childIn, input)
					}()
					if err := cmd.Wait(); err == nil {
						status = 0
					} else if ee, ok := err.(*exec.ExitError); ok {
						status = uint32(ee.ExitCode())
					}
				}
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct {
				Status uint32
			}{Status: status}))
			ch.Close()
			if inputDone != nil {
				<-inputDone
			}
			return
		default:
			req.Reply(false, nil)
		}
	}
}

type cliTestSlowReader struct {
	io.Reader
	delay time.Duration
}

func (s cliTestSlowReader) Read(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.Reader.Read(p[:min(len(p), 4096)])
}

type cliTestSlowWriter struct {
	io.Writer
	delay time.Duration
}

func (s cliTestSlowWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.Writer.Write(p)
}
