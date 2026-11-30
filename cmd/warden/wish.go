package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	clientssh "warden/internal/client/ssh"
	"warden/internal/wishwire"
)

func runWish(args []string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	const usage = "usage: warden wish ssh <connection> <command>"
	if len(args) == 0 || (len(args) == 1 && isHelp(args[0])) ||
		(len(args) == 2 && args[0] == "ssh" && isHelp(args[1])) {
		fmt.Fprintln(stdout, usage)
		io.WriteString(stdout, `Experimental: run one quoted command on the named target through Wish.
The Hub keeps target credentials. Only the target runs the command.
Set WARDEN_WISH_ADDR (host:port). Pin the verified Wish host key in
~/.ssh/known_hosts (%USERPROFILE%\.ssh\known_hosts on Windows).
WARDEN_WISH_CLIENT_KNOWN_HOSTS overrides the default with a single file.
A blank override is an error. Unknown or changed keys are rejected without
prompting or writing to known_hosts.
Load an enrolled key into your local OpenSSH agent (SSH_AUTH_SOCK, or the native
OpenSSH service on Windows). WARDEN_WISH_CLIENT_KEY overrides the agent with an
unencrypted private key file. Unset it to use the agent. A blank value or an
invalid key file is an error, not a fallback to the agent.
Separate stdout, stderr, and the remote exit status are preserved.
No shell session, forwarding, or Hub HTTP API access is used.
`)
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
	addr, _ := lookupEnv("WARDEN_WISH_ADDR")
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 1, fmt.Errorf("WARDEN_WISH_ADDR must be set")
	}
	host, port, err := net.SplitHostPort(addr)
	n, nErr := strconv.Atoi(port)
	if err != nil || host == "" || nErr != nil || n < 1 || n > 65535 {
		return 1, fmt.Errorf("WARDEN_WISH_ADDR must be a host:port with port 1–65535")
	}
	knownHostsPath, knownHostsSet := lookupEnv("WARDEN_WISH_CLIENT_KNOWN_HOSTS")
	if knownHostsSet {
		knownHostsPath = strings.TrimSpace(knownHostsPath)
		if knownHostsPath == "" {
			return 1, fmt.Errorf("WARDEN_WISH_CLIENT_KNOWN_HOSTS is set but blank; provide a path or unset it to use the default known_hosts file")
		}
	} else {
		knownHostsPath = clientssh.DefaultKnownHostsPath()
		if knownHostsPath == "" {
			return 1, fmt.Errorf("cannot determine Wish known_hosts path; set WARDEN_WISH_CLIENT_KNOWN_HOSTS or configure your home directory")
		}
	}
	verify, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return 1, fmt.Errorf("load Wish known_hosts: %w", err)
	}
	client, err := connectWish(addr, verify, lookupEnv)
	if err != nil {
		return 1, err
	}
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

func connectWish(addr string, verify ssh.HostKeyCallback, lookupEnv func(string) (string, bool)) (*ssh.Client, error) {
	deadline := time.Now().Add(15 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	var signers []ssh.Signer
	keyPath, keySet := lookupEnv("WARDEN_WISH_CLIENT_KEY")
	if keySet {
		keyPath = strings.TrimSpace(keyPath)
		if keyPath == "" {
			return nil, fmt.Errorf("WARDEN_WISH_CLIENT_KEY is set but blank; provide a key path or unset it to use the SSH agent")
		}
		rawKey, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read Wish client key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(rawKey)
		clear(rawKey)
		if err != nil {
			return nil, fmt.Errorf("read Wish client key: %w", err)
		}
		signers = []ssh.Signer{signer}
	} else {
		socket, _ := lookupEnv("SSH_AUTH_SOCK")
		local, err := dialWishSSHAgent(ctx, socket)
		if err != nil {
			return nil, fmt.Errorf("connect to SSH agent: %w", err)
		}
		// Keep the agent connection only for caller authentication, never the session.
		defer local.Close()
		if err := local.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set SSH agent deadline: %w", err)
		}
		signers, err = agent.NewClient(local).Signers()
		if err != nil {
			return nil, fmt.Errorf("list SSH agent keys: %w", err)
		}
		if len(signers) == 0 {
			return nil, fmt.Errorf("SSH agent has no loaded keys; load the enrolled Wish key with ssh-add")
		}
	}
	cfg := &ssh.ClientConfig{User: "warden", Auth: []ssh.AuthMethod{ssh.PublicKeys(signers...)}, HostKeyCallback: verify}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect to Wish: %w", err)
	}
	_ = raw.SetDeadline(deadline)
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("connect to Wish: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), nil
}
