package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/wishwire"
)

func runWish(args []string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	const usage = "usage: warden wish ssh <connection> <command>"
	if len(args) == 0 || (len(args) == 1 && isHelp(args[0])) ||
		(len(args) == 2 && args[0] == "ssh" && isHelp(args[1])) {
		fmt.Fprintln(stdout, usage)
		fmt.Fprintln(stdout, `Experimental: run one quoted command on the named target through Wish.
The Hub keeps target credentials. Only the target runs the command.
Set WARDEN_WISH_ADDR (host:port), WARDEN_WISH_CLIENT_KEY (private key file),
and WARDEN_WISH_CLIENT_KNOWN_HOSTS (verified Wish host key entries).
Separate stdout, stderr, and the remote exit status are preserved.
No shell session, forwarding, or Hub HTTP API access is used.`)
		return 0
	}
	if len(args) != 3 || args[0] != "ssh" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	request, err := wishwire.Encode(args[1], args[2])
	if err != nil {
		fmt.Fprintf(stderr, "wish ssh: %v\n", err)
		return 2
	}
	code, err := runWishExec(request, stdout, stderr, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "wish ssh: %v\n", err)
	}
	return code
}

func runWishExec(request string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) (int, error) {
	values := make([]string, 0, 3)
	for _, name := range []string{"WARDEN_WISH_ADDR", "WARDEN_WISH_CLIENT_KEY", "WARDEN_WISH_CLIENT_KNOWN_HOSTS"} {
		value, _ := lookupEnv(name)
		value = strings.TrimSpace(value)
		if value == "" {
			return 1, fmt.Errorf("%s must be set", name)
		}
		values = append(values, value)
	}
	addr, keyPath, pins := values[0], values[1], values[2]
	host, port, err := net.SplitHostPort(addr)
	n, nErr := strconv.Atoi(port)
	if err != nil || host == "" || nErr != nil || n < 1 || n > 65535 {
		return 1, fmt.Errorf("WARDEN_WISH_ADDR must be a host:port with port 1–65535")
	}
	verify, err := knownhosts.New(pins)
	if err != nil {
		return 1, fmt.Errorf("load Wish known_hosts: %w", err)
	}
	rawKey, err := os.ReadFile(keyPath)
	if err != nil {
		return 1, fmt.Errorf("read Wish client key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(rawKey)
	clear(rawKey)
	if err != nil {
		return 1, fmt.Errorf("read Wish client key: %w", err)
	}
	cfg := &ssh.ClientConfig{User: "warden", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: verify}
	deadline := time.Now().Add(15 * time.Second)
	raw, err := net.DialTimeout("tcp", addr, time.Until(deadline))
	if err != nil {
		return 1, fmt.Errorf("connect to Wish: %w", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(deadline)
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		return 1, fmt.Errorf("connect to Wish: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return 1, fmt.Errorf("open Wish session: %w", err)
	}
	defer session.Close()
	session.Stdout, session.Stderr = stdout, stderr
	if err := session.Run(request); err != nil {
		if exit, ok := err.(*ssh.ExitError); ok && exit.ExitStatus() > 0 {
			return exit.ExitStatus(), nil
		}
		return 1, fmt.Errorf("run Wish command: %w", err)
	}
	return 0, nil
}
