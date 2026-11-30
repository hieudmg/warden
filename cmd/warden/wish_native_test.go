package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/wishwire"
)

func TestWishSSHNativeExec(t *testing.T) {
	native := requireWishNativeSSH(t)
	host, _ := wishTestKey(t)
	wrongHost, _ := wishTestKey(t)
	caller, callerPath := wishTestKey(t)
	_, otherPath := wishTestKey(t)
	// Spaces and an option-like basename must be passed as part of one path.
	key, err := os.ReadFile(callerPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	callerPath = wishTestFile(t, dir, "- caller key", key)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address, requests := startWishNativePeer(t, ln, host, caller)
	_, port, _ := net.SplitHostPort(address)
	alias := net.JoinHostPort("127.0.0.2", port)
	pin := append(wishKnownHost(alias, host), wishKnownHost(address, host)...)
	right := wishTestFile(t, dir, "verified pins with space %", pin)
	configTrust := wishTestFile(t, dir, "config trust source", pin)
	// Neither a different name in the selected file nor any other source may
	// replace a pin at the address and port specified by the caller.
	wrongPin := bytes.Join([][]byte{
		wishKnownHost(alias, wrongHost),
		wishKnownHost("another-name", host),
		wishKnownHost("127.0.0.1", host),
		wishKnownHost("127.0.0.2", host),
	}, nil)
	wrong := wishTestFile(t, dir, "wrong pins", wrongPin)
	empty := wishTestFile(t, dir, "empty pins", nil)
	home := t.TempDir()
	sshHome := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshHome, 0700); err != nil {
		t.Fatal(err)
	}
	defaultPin := wishTestFile(t, sshHome, "known_hosts", wrongPin)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("SSH_ASKPASS_REQUIRE", "never")
	t.Setenv("DISPLAY", "127.0.0.1:0")

	mux, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "mux"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	path := wishNativeSSHPath(t, native, fmt.Sprintf(`Host 127.0.0.2
  HostName 127.0.0.1
  Port 1
  User not-warden
  IdentityFile "%s"
  UserKnownHostsFile "%s"
  GlobalKnownHostsFile "%s"
  KnownHostsCommand /bin/cat "%s"
  HostKeyAlias another-name
  StrictHostKeyChecking no
  NoHostAuthenticationForLocalhost yes
  VerifyHostKeyDNS yes
  CheckHostIP yes
  UpdateHostKeys yes
  ControlMaster auto
  ControlPersist yes
  ControlPath "%s"
  RequestTTY force
  ForwardAgent yes
  ForwardX11 yes
  LocalForward 127.0.0.1:57010 127.0.0.1:1
  RemoteForward 127.0.0.1:0 127.0.0.1:1
  Tunnel yes
  ProxyCommand /bin/false
  PermitLocalCommand yes
  LocalCommand /bin/echo broken-local-command
  SessionType subsystem
  RemoteCommand not-wish
  ForkAfterAuthentication yes
`, callerPath, configTrust, configTrust, configTrust, mux.Addr()))
	// Refuse a multiplexing attempt without waiting on an actual master.
	muxed := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := mux.Accept(); err == nil {
			muxed <- struct{}{}
			conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = mux.Close()
		<-done
		select {
		case <-muxed:
			t.Error("Wish contacted a configured multiplexing socket")
		default:
		}
	})
	t.Setenv("PATH", path)

	const profile = "example with spaces"
	const command = "printf '%s\\n' \"$HOME\";\nexit 37"
	encoded, err := wishwire.Encode(profile, command)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, address, wantError string
		pins, key                *string
		noSSH, withAgent         bool
	}{
		{name: "file identity with no agent through SSH config alias", pins: &right},
		{name: "explicit identity remains additive with config", pins: &right, key: &otherPath},
		{name: "available agent is not forwarded", pins: &right, withAgent: true},
		{name: "default cannot borrow trust from config sources", wantError: "Host key verification failed"},
		{name: "wrong override cannot borrow trust", pins: &wrong, wantError: "Host key verification failed"},
		{name: "unknown override cannot use default or trust on first use", pins: &empty, wantError: "Host key verification failed"},
		{name: "blank trust override", pins: new(" \t "), wantError: "WARDEN_WISH_CLIENT_KNOWN_HOSTS is set but blank"},
		{name: "missing trust override", pins: new(filepath.Join(dir, "no trust")), wantError: "WARDEN_WISH_CLIENT_KNOWN_HOSTS"},
		{name: "missing path component cannot be normalized away", pins: new(dir + "/missing/../verified pins with space %"), wantError: "WARDEN_WISH_CLIENT_KNOWN_HOSTS"},
		{name: "blank key", pins: &right, key: new(" \t "), wantError: "WARDEN_WISH_CLIENT_KEY is set but blank"},
		{name: "missing key", pins: &right, key: new(filepath.Join(dir, "no identity")), wantError: "WARDEN_WISH_CLIENT_KEY"},
		{name: "missing ssh cannot fall back even with explicit key", address: address, pins: &right, key: &callerPath, noSSH: true, wantError: "Install OpenSSH"},
		{name: "option-like host", address: "-V:" + port, pins: &right, wantError: "WARDEN_WISH_ADDR"},
		{name: "shell metacharacters in host", address: "bad;host:" + port, pins: &right, wantError: "WARDEN_WISH_ADDR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.noSSH {
				t.Setenv("PATH", t.TempDir())
			}
			if tc.withAgent {
				t.Setenv("SSH_AUTH_SOCK", startWishSSHAgent(t, ""))
			}
			address := alias
			if tc.address != "" {
				address = tc.address
			}
			env := map[string]string{"WARDEN_WISH_ADDR": address}
			if tc.pins != nil {
				env["WARDEN_WISH_CLIENT_KNOWN_HOSTS"] = *tc.pins
			}
			if tc.key != nil {
				env["WARDEN_WISH_CLIENT_KEY"] = *tc.key
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"wish", "ssh", profile, command}, &stdout, &stderr, func(name string) (string, bool) {
				value, ok := env[name]
				return value, ok
			})
			if tc.wantError != "" {
				if code == 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.wantError) {
					t.Fatalf("exit=%d stdout=%q stderr=%q; want failure with %q", code, &stdout, &stderr, tc.wantError)
				}
				select {
				case req := <-requests:
					t.Fatalf("rejected invocation sent session request %+v", req)
				default:
				}
				return
			}
			if code != 37 || stdout.String() != "native stdout\n" || stderr.String() != "native stderr\n" {
				t.Fatalf("exit=%d stdout=%q stderr=%q; want exit 37 and separate streams", code, &stdout, &stderr)
			}
			select {
			case req := <-requests:
				if req.kind != "exec" || req.command != encoded {
					t.Fatalf("first session request %+v; want exact exec %q", req, encoded)
				}
			default:
				t.Fatal("no exec received")
			}
			select {
			case req := <-requests:
				t.Fatalf("unexpected additional request %+v", req)
			default:
			}
		})
	}
	for path, want := range map[string][]byte{right: pin, wrong: wrongPin, empty: {}, defaultPin: wrongPin} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("trust file %s modified: %q, %v", path, got, err)
		}
	}
}

func TestWishSSHNativeRequiresHostKeyExchange(t *testing.T) {
	native := requireWishNativeSSH(t)
	path := wishNativeSSHPath(t, native, "IdentityFile none\nIdentityAgent none\nGSSAPIKeyExchange yes\n", "-G")
	readGSSAPIKeyExchange := func(output string) string {
		for line := range strings.SplitSeq(output, "\n") {
			if value, ok := strings.CutPrefix(line, "gssapikeyexchange "); ok {
				return value
			}
		}
		return ""
	}
	// An unpatched OpenSSH has no such option. On builds that support it,
	// establish that the isolated config really enables it without Warden.
	probe := exec.Command(filepath.Join(path, "ssh"), "-T", "-o", "IgnoreUnknown=GSSAPIKeyExchange", "--", "127.0.0.1")
	baseline, err := probe.CombinedOutput()
	if err != nil {
		t.Fatalf("probe effective SSH config: %v\n%s", err, baseline)
	}
	want := ""
	switch option := readGSSAPIKeyExchange(string(baseline)); option {
	case "yes":
		want = "no"
	case "":
		t.Log("OpenSSH does not support GSSAPI key exchange; testing option compatibility")
	default:
		t.Fatalf("fixture should enable GSSAPI key exchange when available; got %q", option)
	}

	t.Setenv("PATH", path)
	pins := wishTestFile(t, t.TempDir(), "pins", nil)
	env := map[string]string{
		"WARDEN_WISH_ADDR":               "127.0.0.1:2222",
		"WARDEN_WISH_CLIENT_KNOWN_HOSTS": pins,
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"wish", "ssh", "example", "fixture"}, &stdout, &stderr, func(name string) (string, bool) {
		value, ok := env[name]
		return value, ok
	})
	if code != 0 {
		t.Fatalf("dump effective Wish SSH config: exit=%d stderr=%q", code, &stderr)
	}
	if got := readGSSAPIKeyExchange(stdout.String()); got != want {
		t.Fatalf("effective gssapikeyexchange = %q, want %q", got, want)
	}
}

func TestWishSSHNativeIPv6(t *testing.T) {
	native := requireWishNativeSSH(t)
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	host, _ := wishTestKey(t)
	caller, key := wishTestKey(t)
	address, _ := startWishNativePeer(t, ln, host, caller)
	rawKey, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ssh.ParseRawPrivateKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "throwaway-passphrase"
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key = wishTestFile(t, dir, "- IPv6 fixture key", pem.EncodeToMemory(encrypted))
	pins := wishTestFile(t, dir, "ipv6 pins", wishKnownHost(address, host))
	askpass := wishTestFile(t, dir, "askpass", []byte("#!/bin/sh\nprintf '%s\\n' "+passphrase+"\n"))
	if err := os.Chmod(askpass, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", wishNativeSSHPath(t, native, "IdentityFile none\nIdentityAgent none\n"))
	t.Setenv("SSH_ASKPASS", askpass)
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	env := map[string]string{
		"WARDEN_WISH_ADDR":               address,
		"WARDEN_WISH_CLIENT_KEY":         key,
		"WARDEN_WISH_CLIENT_KNOWN_HOSTS": pins,
	}
	var out, stderr bytes.Buffer
	code := run([]string{"wish", "ssh", "example", "fixture"}, &out, &stderr, func(name string) (string, bool) {
		value, ok := env[name]
		return value, ok
	})
	if code != 37 || out.String() != "native stdout\n" || stderr.String() != "native stderr\n" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, &out, &stderr)
	}
}

type wishNativeRequest struct {
	kind, command string
}

func startWishNativePeer(t *testing.T, ln net.Listener, host, caller ssh.Signer) (string, <-chan wishNativeRequest) {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	config := &ssh.ServerConfig{PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if conn.User() != "warden" || !bytes.Equal(key.Marshal(), caller.PublicKey().Marshal()) {
			return nil, fmt.Errorf("wrong fixture username or key")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	seen := make(chan wishNativeRequest, 32)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				server, channels, global, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				defer server.Close()
				go func() {
					for req := range global {
						if req.Type != "no-more-sessions@openssh.com" {
							seen <- wishNativeRequest{kind: req.Type}
						}
						_ = req.Reply(false, nil)
					}
				}()
				for channel := range channels {
					if channel.ChannelType() != "session" {
						seen <- wishNativeRequest{kind: channel.ChannelType()}
						_ = channel.Reject(ssh.UnknownChannelType, "only a session is allowed")
						continue
					}
					ch, requests, err := channel.Accept()
					if err != nil {
						return
					}
					for req := range requests {
						var payload struct{ Command string }
						isExec := req.Type == "exec" && ssh.Unmarshal(req.Payload, &payload) == nil
						seen <- wishNativeRequest{req.Type, payload.Command}
						_ = req.Reply(isExec, nil)
						if isExec {
							_, _ = io.WriteString(ch, "native stdout\n")
							_, _ = io.WriteString(ch.Stderr(), "native stderr\n")
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{37}))
							break
						}
					}
					_ = ch.Close()
				}
			}()
		}
	}()
	return ln.Addr().String(), seen
}

func requireWishNativeSSH(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("isolated native SSH test launcher requires a POSIX shell")
	}
	native, err := exec.LookPath("ssh")
	if err != nil {
		t.Skipf("native OpenSSH is unavailable: %v", err)
	}
	native, err = filepath.Abs(native)
	if err != nil {
		t.Fatal(err)
	}
	return native
}

func wishNativeSSHPath(t *testing.T, native, config string, args ...string) string {
	t.Helper()
	dir := t.TempDir()
	path := wishTestFile(t, dir, "config", []byte(config))
	shellQuote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	command := "exec " + shellQuote(native) + " -F " + shellQuote(path)
	for _, arg := range args {
		command += " " + shellQuote(arg)
	}
	launcher := wishTestFile(t, dir, "ssh", []byte("#!/bin/sh\n"+command+" \"$@\"\n"))
	if err := os.Chmod(launcher, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
