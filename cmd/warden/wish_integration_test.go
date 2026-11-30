package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"warden/internal/model"
	"warden/internal/store"
	"warden/internal/wishwire"
)

const wishFixturePassword = "fixture-target-secret"

func TestWishSSHLoopback(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	clientBin, serverBin := buildWishBinaries(ctx, t, dir)
	targetKey, _ := wishTestKey(t)
	caller, callerPath := wishTestKey(t)
	otherCaller, otherCallerPath := wishTestKey(t)
	stranger, strangerPath := wishTestKey(t)

	target, commands, holdClosed := startWishTarget(t, targetKey)
	badTarget, badCommands, _ := startWishTarget(t, targetKey)
	changedTarget, changedCommands, _ := startWishTarget(t, targetKey)
	proxyHost, proxyPort := startWishOversizedCONNECTProxy(t, target)
	masterPath := wishTestFile(t, dir, "master.key", make([]byte, 32))
	dbPath := filepath.Join(dir, "warden.db")
	s, err := store.Open(ctx, dbPath, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	for name, addr := range map[string]string{"example": target, "untrusted": badTarget, "changed": changedTarget, "oversized-proxy": target, "archived": target} {
		host, rawPort, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(rawPort)
		profile := model.SSHProfile{Name: name, Host: host, Port: port, Username: "fixture", Password: []byte(wishFixturePassword), JumpConnectionIDs: "[]"}
		if name == "oversized-proxy" {
			profile.ProxyHost, profile.ProxyPort = proxyHost, proxyPort
		}
		p, err := s.CreateSSH(ctx, profile)
		if err != nil {
			s.Close()
			t.Fatal(err)
		}
		if name == "archived" {
			if err := s.SetSSHArchived(ctx, p.ID, true); err != nil {
				s.Close()
				t.Fatal(err)
			}
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	addr := reserveWishAddress(t)
	_, port, _ := net.SplitHostPort(addr)
	httpAddr := reserveWishAddress(t)
	wrongPin := wishTestFile(t, dir, "wrong", wishKnownHost(addr, targetKey))
	unknownPin := wishTestFile(t, dir, "unknown", nil)
	// The daemon must never fall back to the service account's login keys.
	if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	wishTestFile(t, filepath.Join(dir, ".ssh"), "authorized_keys", ssh.MarshalAuthorizedKey(stranger.PublicKey()))
	wishTestFile(t, filepath.Join(dir, ".ssh"), "known_hosts", append(wishKnownHost(target, targetKey), wishKnownHost(changedTarget, caller)...))
	serverConfig := wishTestFile(t, dir, "server.json", []byte("{}"))
	serverEnv := []string{
		"HOME=" + dir, "USERPROFILE=" + dir, "WARDEN_SERVER_CONFIG=" + serverConfig,
		"WARDEN_SERVER_LISTEN_ADDR=" + httpAddr, "WARDEN_SERVER_DB_PATH=" + dbPath,
		"WARDEN_SERVER_MASTER_KEY_PATH=" + masterPath,
		"WARDEN_WISH_PORT=" + port, // Old env settings must not affect startup.
	}
	settingsURL := "http://" + httpAddr + "/api/v1/settings/wish"
	serverLog, stopServer := startWishProcess(t, ctx, serverBin, serverEnv)
	waitForWishHTTP(t, serverLog, settingsURL)
	portNum, _ := strconv.Atoi(port)
	update := func(enabled bool, port int, status int) wishSettingsResponse {
		return requestWishSettings(t, http.MethodPut, settingsURL, map[string]any{"enabled": enabled, "port": port}, status)
	}
	enroll := func(name, publicKey string, status int) wishSettingsResponse {
		return requestWishSettings(t, http.MethodPost, settingsURL+"/keys", map[string]any{"name": name, "public_key": publicKey}, status)
	}
	settings := requestWishSettings(t, http.MethodGet, settingsURL, nil, http.StatusOK)
	if settings.Enabled || settings.Listening || len(settings.Keys) != 0 {
		t.Fatalf("fresh Wish settings: %+v", settings)
	}
	assertWishNotListening(t, addr)
	update(true, portNum, http.StatusBadRequest)
	enroll("Broken", "not a public key", http.StatusBadRequest)
	enroll("Options", "command=\"ignored\" "+string(ssh.MarshalAuthorizedKey(caller.PublicKey())), http.StatusBadRequest)
	settings = enroll("First", string(ssh.MarshalAuthorizedKey(caller.PublicKey())), http.StatusCreated)
	if len(settings.Keys) != 1 || settings.Keys[0].Fingerprint != ssh.FingerprintSHA256(caller.PublicKey()) ||
		settings.Keys[0].Name != "First" {
		t.Fatalf("enrolled caller: %+v", settings.Keys)
	}
	enroll("Duplicate", string(ssh.MarshalAuthorizedKey(caller.PublicKey())), http.StatusConflict)
	enroll("Second", string(ssh.MarshalAuthorizedKey(otherCaller.PublicKey())), http.StatusCreated)
	_, httpPortRaw, _ := net.SplitHostPort(httpAddr)
	httpPort, _ := strconv.Atoi(httpPortRaw)
	update(true, httpPort, http.StatusConflict)
	settings = update(true, portNum, http.StatusOK)
	if !settings.Enabled || !settings.Listening || settings.Address != addr || len(settings.Keys) != 2 {
		t.Fatalf("enabled wish: %+v", settings)
	}
	wishHost, _, _, _, err := ssh.ParseAuthorizedKey([]byte(settings.HostPublicKey))
	if err != nil || settings.HostKeyFingerprint != ssh.FingerprintSHA256(wishHost) {
		t.Fatalf("invalid published Wish host identity: %+v (%v)", settings, err)
	}
	wishHostEntry := []byte(knownhosts.Line([]string{addr}, wishHost) + "\n")
	clientKnown := wishTestFile(t, dir, "wish", wishHostEntry)
	clientHome := t.TempDir()
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	_, occupiedRaw, _ := net.SplitHostPort(occupied.Addr().String())
	occupiedPort, _ := strconv.Atoi(occupiedRaw)
	update(true, occupiedPort, http.StatusConflict)
	if state := requestWishSettings(t, http.MethodGet, settingsURL, nil, http.StatusOK); !state.Listening || state.Port != portNum || state.Address != addr {
		t.Fatalf("bind failure replaced settings: %+v", state)
	}
	invokeWithEnv := func(t *testing.T, home, name, command string, settings ...string) (int, string, string) {
		t.Helper()
		short, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		native := requireWishNativeSSH(t)
		path := wishNativeSSHPath(t, native, "IdentityFile none\nCertificateFile none\nIdentityAgent SSH_AUTH_SOCK\n")
		env := []string{
			"HOME=" + home, "USERPROFILE=" + home, "WARDEN_WISH_ADDR=" + addr,
			"PATH=" + path, "SSH_ASKPASS_REQUIRE=never",
		}
		cmd := newWishProcess(short, clientBin, append(env, settings...), "wish", "ssh", name, command)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		status := 0
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || short.Err() != nil {
				t.Fatalf("client process: %v (%s)", err, &stderr)
			}
			status = exit.ExitCode()
		}
		return status, stdout.String(), stderr.String()
	}
	invoke := func(t *testing.T, key *string, pins, name, command string, agentSocket ...string) (int, string, string) {
		t.Helper()
		env := []string{"WARDEN_WISH_CLIENT_KNOWN_HOSTS=" + pins, "WARDEN_CLIENT_CONFIG=/must-not-be-read"}
		if key != nil {
			env = append(env, "WARDEN_WISH_CLIENT_KEY="+*key)
		}
		if len(agentSocket) != 0 {
			env = append(env, "SSH_AUTH_SOCK="+agentSocket[0])
		}
		return invokeWithEnv(t, clientHome, name, command, env...)
	}

	t.Run("Wish caller known_hosts", func(t *testing.T) {
		enrolled := startWishSSHAgent(t, callerPath)
		const command = "known_hosts trust fixture"
		for _, tc := range []struct {
			name        string
			defaultKeys []byte // nil means no default file
			override    *string
			noHome      bool
			wantError   string
		}{
			{name: "address only with trusted default", defaultKeys: wishHostEntry},
			{name: "changed default key", defaultKeys: wishKnownHost(addr, targetKey), wantError: "Host key verification failed"},
			{name: "unknown default key", defaultKeys: []byte{}, wantError: "Host key verification failed"},
			{name: "missing default file", wantError: "default Wish known_hosts"},
			{name: "home unavailable", noHome: true, wantError: "cannot determine Wish known_hosts path"},
			{name: "trusted override replaces wrong default", defaultKeys: wishKnownHost(addr, targetKey), override: &clientKnown},
			{name: "trusted override works without home", noHome: true, override: &clientKnown},
			{name: "wrong override never falls back", defaultKeys: wishHostEntry, override: &wrongPin, wantError: "Host key verification failed"},
			{name: "untrusted override never falls back", defaultKeys: wishHostEntry, override: &unknownPin, wantError: "Host key verification failed"},
			{name: "missing override never falls back", defaultKeys: wishHostEntry, override: new(filepath.Join(dir, "missing")), wantError: "WARDEN_WISH_CLIENT_KNOWN_HOSTS"},
			{name: "blank override never falls back", defaultKeys: wishHostEntry, override: new(""), wantError: "WARDEN_WISH_CLIENT_KNOWN_HOSTS is set but blank"},
			{name: "whitespace override never falls back", defaultKeys: wishHostEntry, override: new(" \t "), wantError: "WARDEN_WISH_CLIENT_KNOWN_HOSTS is set but blank"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				home := t.TempDir()
				sshDir := filepath.Join(home, ".ssh")
				defaultPath := filepath.Join(sshDir, "known_hosts")
				if tc.defaultKeys != nil {
					if err := os.Mkdir(sshDir, 0700); err != nil {
						t.Fatal(err)
					}
					wishTestFile(t, sshDir, "known_hosts", tc.defaultKeys)
				}
				if tc.noHome {
					home = ""
				}
				env := []string{"SSH_AUTH_SOCK=" + enrolled}
				if tc.override != nil {
					env = append(env, "WARDEN_WISH_CLIENT_KNOWN_HOSTS="+*tc.override)
				}
				code, stdout, stderr := invokeWithEnv(t, home, "example", command, env...)
				if tc.wantError != "" {
					wantCode := 1
					if tc.wantError == "Host key verification failed" {
						wantCode = 255
					}
					if code != wantCode || stdout != "" || !strings.Contains(stderr, tc.wantError) {
						t.Errorf("exit=%d stdout=%q stderr=%q; want exit %d and %q", code, stdout, stderr, wantCode, tc.wantError)
					}
					select {
					case got := <-commands:
						t.Errorf("rejected host trust executed target command %q", got)
					default:
					}
				} else {
					if code != 0 || stdout != "target stdout\n" || stderr != "target stderr\n" {
						t.Errorf("exit=%d stdout=%q stderr=%q; want success and separate target streams", code, stdout, stderr)
					}
					select {
					case got := <-commands:
						if got != command {
							t.Errorf("target received %q, want %q", got, command)
						}
					default:
						t.Error("target received no command")
					}
				}
				got, err := os.ReadFile(defaultPath)
				if tc.defaultKeys == nil {
					if !errors.Is(err, os.ErrNotExist) {
						t.Errorf("default known_hosts should not be created: %v", err)
					}
				} else if err != nil || !bytes.Equal(got, tc.defaultKeys) {
					t.Errorf("default known_hosts should remain unchanged: contents=%q, error=%v", got, err)
				}
			})
		}
	})

	t.Run("both authorized keys get exact command output and status", func(t *testing.T) {
		for _, tc := range []struct {
			key, command string
			status       int
		}{
			{callerPath, "cd ~/Downloads && ls -la", 0},
			{otherCallerPath, "printf '%s\\n' \"$HOME\"; exit 37", 37},
		} {
			code, stdout, stderr := invoke(t, &tc.key, clientKnown, "example", tc.command)
			if code != tc.status || stdout != "target stdout\n" || stderr != "target stderr\n" {
				t.Fatalf("exit=%d stdout=%q stderr=%q; want %d and separate target streams", code, stdout, stderr, tc.status)
			}
			select {
			case got := <-commands:
				if got != tc.command {
					t.Errorf("target received %q, want exact command %q", got, tc.command)
				}
			default:
				t.Fatal("target received no command")
			}
		}
	})
	t.Run("local SSH agent authentication", func(t *testing.T) {
		enrolled := startWishSSHAgent(t, callerPath)
		nonEnrolled := startWishSSHAgent(t, strangerPath)
		empty := startWishSSHAgent(t, "")
		unavailable := enrolled + "-missing"
		const command = "agent authentication fixture"
		blankKey, whitespaceKey := "", " \t "
		for _, tc := range []struct {
			name, socket, pins, wantError string
			status                        int
			key                           *string
		}{
			{name: "agent only with key variable absent", socket: enrolled, pins: clientKnown},
			{name: "explicit blank key never falls back", key: &blankKey, socket: enrolled, pins: clientKnown, status: 1, wantError: "WARDEN_WISH_CLIENT_KEY is set but blank"},
			{name: "explicit whitespace key never falls back", key: &whitespaceKey, socket: enrolled, pins: clientKnown, status: 1, wantError: "WARDEN_WISH_CLIENT_KEY is set but blank"},
			{name: "explicit key ignores unavailable agent", key: &callerPath, socket: unavailable, pins: clientKnown},
			{name: "agent unavailable", socket: unavailable, pins: clientKnown, status: 255, wantError: "Permission denied"},
			{name: "empty agent", socket: empty, pins: clientKnown, status: 255, wantError: "Permission denied"},
			{name: "unenrolled agent key", socket: nonEnrolled, pins: clientKnown, status: 255, wantError: "Permission denied"},
			{name: "unenrolled additional key can fall back to agent", key: &strangerPath, socket: enrolled, pins: clientKnown},
			{name: "agent still requires verified Wish host", socket: enrolled, pins: wrongPin, status: 255, wantError: "Host key verification failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := invoke(t, tc.key, tc.pins, "example", command, tc.socket)
				if tc.wantError != "" {
					if code != tc.status || stdout != "" || !strings.Contains(stderr, tc.wantError) {
						t.Errorf("exit=%d stdout=%q stderr=%q; want exit %d and %q", code, stdout, stderr, tc.status, tc.wantError)
					}
					select {
					case got := <-commands:
						t.Errorf("rejected authentication executed target command %q", got)
					default:
					}
					return
				}
				if code != 0 || stdout != "target stdout\n" || stderr != "target stderr\n" {
					t.Fatalf("exit=%d stdout=%q stderr=%q; want success and separate target streams", code, stdout, stderr)
				}
				select {
				case got := <-commands:
					if got != command {
						t.Errorf("target received %q, want %q", got, command)
					}
				default:
					t.Fatal("target received no command")
				}
			})
		}
	})
	for _, tc := range []struct {
		name, key, pins, target string
		status                  int
	}{
		{"unlisted OS login key", strangerPath, clientKnown, "example", 255},
		{"unknown Wish host key", callerPath, unknownPin, "example", 255},
		{"changed Wish host key", callerPath, wrongPin, "example", 255},
		{"unknown target host key", callerPath, clientKnown, "untrusted", 1},
		{"hosted rejects 32769 byte CONNECT head", callerPath, clientKnown, "oversized-proxy", 1},
		{"changed target host key", callerPath, clientKnown, "changed", 1},
		{"unknown profile", callerPath, clientKnown, "EXAMPLE", 1},
		{"archived profile", callerPath, clientKnown, "archived", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := invoke(t, &tc.key, tc.pins, tc.target, "cd ~/Downloads && ls -la")
			if code != tc.status || stdout != "" || stderr == "" || strings.Contains(stderr, wishFixturePassword) {
				t.Fatalf("exit=%d stdout=%q stderr=%q; want a failure without credentials", code, stdout, stderr)
			}
			for _, seen := range []<-chan string{commands, badCommands, changedCommands} {
				select {
				case got := <-seen:
					t.Errorf("rejected request executed target command %q", got)
				default:
				}
			}
		})
	}
	t.Run("only public key and exec protocol", func(t *testing.T) {
		cfg := &ssh.ClientConfig{User: "warden", HostKeyCallback: ssh.FixedHostKey(wishHost), Timeout: time.Second}
		for _, auth := range [][]ssh.AuthMethod{nil, {ssh.Password(wishFixturePassword)}} {
			cfg.Auth = auth
			cl, err := ssh.Dial("tcp", addr, cfg)
			if err == nil {
				cl.Close()
				t.Fatal("Wish accepted authentication without a key")
			}
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(caller)}
		cl, err := ssh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		if conn, err := cl.Dial("tcp", target); err == nil {
			conn.Close()
			t.Error("Wish accepted direct TCP forwarding")
		}
		if ln, err := cl.Listen("tcp", "127.0.0.1:0"); err == nil {
			ln.Close()
			t.Error("Wish accepted reverse TCP forwarding")
		}
		strictRequest, err := wishwire.Encode("example", "fixture")
		if err != nil {
			t.Fatal(err)
		}
		for name, request := range map[string]func(*ssh.Session) error{
			"shell": (*ssh.Session).Shell,
			"shell after PTY negotiation": func(s *ssh.Session) error {
				if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
					t.Fatalf("cannot negotiate test PTY metadata: %v", err)
				}
				return s.Shell()
			},
			"noninteractive wish ssh after PTY negotiation": func(s *ssh.Session) error {
				if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
					t.Fatalf("cannot negotiate test PTY metadata: %v", err)
				}
				return s.Start(strictRequest)
			},
			"wish xssh without PTY negotiation": func(s *ssh.Session) error {
				req, err := wishwire.EncodeXSSH("example")
				if err != nil {
					t.Fatal(err)
				}
				return s.Start(req)
			},
			"environment forwarding": func(s *ssh.Session) error { return s.Setenv("TEST", "value") },
			"agent forwarding": func(s *ssh.Session) error {
				ok, err := s.SendRequest("auth-agent-req@openssh.com", true, nil)
				if !ok && err == nil {
					return errors.New("agent forwarding rejected")
				}
				return err
			},
			"subsystem": func(s *ssh.Session) error { return s.RequestSubsystem("sftp") },
			"raw exec":  func(s *ssh.Session) error { return s.Run("cd ~/Downloads && ls -la") },
		} {
			ss, err := cl.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := request(ss); err == nil {
				t.Errorf("Wish accepted %s", name)
			}
			ss.Close()
		}
		select {
		case got := <-commands:
			t.Errorf("unsupported SSH request executed target command %q", got)
		default:
		}
	})

	t.Run("settings survive restart and policy closes affected connections", func(t *testing.T) {
		stopServer()
		conflictEnv := append(append([]string{}, serverEnv...), "WARDEN_SERVER_LISTEN_ADDR="+addr)
		log, stop := startWishProcess(t, ctx, serverBin, conflictEnv)
		conflictURL := "http://" + addr + "/api/v1/settings/wish"
		waitForWishHTTP(t, log, conflictURL)
		state := requestWishSettings(t, http.MethodGet, conflictURL, nil, http.StatusOK)
		if !state.Enabled || state.Listening || state.Port != portNum || !strings.Contains(state.ListenerError, "Wish cannot use the HTTP server's port") {
			t.Fatalf("startup bind conflict lost settings or reached Wish: %+v", state)
		}
		stop()

		log, stop = startWishProcess(t, ctx, serverBin, serverEnv)
		defer stop()
		waitForWishHTTP(t, log, settingsURL)
		state = requestWishSettings(t, http.MethodGet, settingsURL, nil, http.StatusOK)
		if !state.Enabled || !state.Listening || state.Port != portNum || state.HostPublicKey != settings.HostPublicKey || len(state.Keys) != 2 {
			t.Fatalf("persisted settings: %+v", state)
		}
		secondaryAddr := reserveWishAddress(t)
		dbAlias := dir + string(os.PathSeparator) + "." + string(os.PathSeparator) + "warden.db"
		if runtime.GOOS != "windows" {
			if link := filepath.Join(dir, "alias.db"); os.Symlink(dbPath, link) == nil {
				dbAlias = link
			}
		}
		secondaryEnv := append(append([]string{}, serverEnv...),
			"WARDEN_SERVER_DB_PATH="+dbAlias, "WARDEN_SERVER_LISTEN_ADDR="+secondaryAddr)
		secondaryLog, _ := startWishProcess(t, ctx, serverBin, secondaryEnv)
		secondaryBase := "http://" + secondaryAddr
		legacyURL := secondaryBase + "/api/v1/ssh-connections"
		waitForWishHTTP(t, secondaryLog, legacyURL)
		assertWishLegacyHTTP(t, legacyURL)
		assertWishLegacyWrite(t, secondaryBase+"/api/v1/groups")
		secondaryWish := secondaryBase + "/api/v1/settings/wish"
		requestWishSettings(t, http.MethodGet, secondaryWish, nil, http.StatusServiceUnavailable)
		requestWishSettings(t, http.MethodPut, secondaryWish, map[string]any{"enabled": false, "port": portNum}, http.StatusServiceUnavailable)
		requestWishSettings(t, http.MethodPost, secondaryWish+"/keys", map[string]any{
			"name": "Stranger", "public_key": string(ssh.MarshalAuthorizedKey(stranger.PublicKey())),
		}, http.StatusServiceUnavailable)
		requestWishSettings(t, http.MethodDelete, secondaryWish+"/keys?fingerprint="+url.QueryEscape(ssh.FingerprintSHA256(caller.PublicKey())),
			nil, http.StatusServiceUnavailable)

		first := dialWishCaller(t, addr, wishHost, caller)
		second := dialWishCaller(t, addr, wishHost, otherCaller)
		// Start a real two-hop command, not only an idle caller connection.
		active := holdWishTargetCommand(t, first, commands)
		defer active.Close()
		revoke := func(signer ssh.Signer, status int) wishSettingsResponse {
			return requestWishSettings(t, http.MethodDelete, settingsURL+"/keys?fingerprint="+url.QueryEscape(ssh.FingerprintSHA256(signer.PublicKey())), nil, status)
		}
		signing := make(chan struct{}, 1)
		proceed := make(chan struct{})
		finishProbe := sync.OnceFunc(func() { close(proceed) })
		defer finishProbe()
		probe := &wishProbeSigner{Signer: caller, signing: signing, proceed: proceed}
		handshake := make(chan error, 1)
		go func() {
			cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
				User: "warden", HostKeyCallback: ssh.FixedHostKey(wishHost), Timeout: time.Second,
				Auth: []ssh.AuthMethod{ssh.PublicKeys(probe)},
			})
			if cl != nil {
				cl.Close()
			}
			handshake <- err
		}()
		select {
		case <-signing:
		case err := <-handshake:
			t.Fatalf("probe failed before signing: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("key probe did not reach signing")
		}
		revoke(caller, http.StatusOK)
		finishProbe()
		select {
		case err := <-handshake:
			if err == nil {
				t.Fatal("Wish accepted a revoked key using a cached authentication probe")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("revoked authentication did not finish")
		}
		assertWishClosed(t, first)
		select {
		case <-holdClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("revocation did not close the target command session")
		}
		t.Run("revoked key rejected by native client", func(t *testing.T) {
			code, _, _ := invoke(t, &callerPath, clientKnown, "example", "cd ~/Downloads && ls -la")
			if code != 255 {
				t.Fatalf("revoked key CLI status=%d", code)
			}
		})
		session, err := second.NewSession()
		if err != nil {
			t.Fatalf("revoking first caller closed second: %v", err)
		}
		session.Close()
		revoke(otherCaller, http.StatusConflict)
		moved := reserveWishAddress(t)
		_, raw, _ := net.SplitHostPort(moved)
		movedPort, _ := strconv.Atoi(raw)
		if next := update(true, movedPort, http.StatusOK); !next.Listening || next.Address != moved || next.HostPublicKey != state.HostPublicKey {
			t.Fatalf("port replacement failed: %+v", next)
		}
		assertWishClosed(t, second)
		assertWishNotListening(t, addr)
		newConn := dialWishCaller(t, moved, wishHost, otherCaller)
		activeAfterMove := holdWishTargetCommand(t, newConn, commands)
		defer activeAfterMove.Close()
		update(false, movedPort, http.StatusOK)
		assertWishClosed(t, newConn)
		assertWishNotListening(t, moved)
		select {
		case <-holdClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("disable did not close the target command session")
		}
		revoke(otherCaller, http.StatusOK)
		update(true, portNum, http.StatusBadRequest)
		stop() // Simulated process crash (SIGKILL): the DB-file lock must release.
		requestWishSettings(t, http.MethodGet, secondaryWish, nil, http.StatusServiceUnavailable)
		takeoverEnv := append(append([]string{}, serverEnv...), "WARDEN_SERVER_DB_PATH="+dbAlias)
		takeoverLog, _ := startWishProcess(t, ctx, serverBin, takeoverEnv)
		waitForWishHTTP(t, takeoverLog, settingsURL)
		next := requestWishSettings(t, http.MethodGet, settingsURL, nil, http.StatusOK)
		if next.Enabled || len(next.Keys) != 0 || next.HostPublicKey != state.HostPublicKey {
			t.Fatalf("takeover read a stale snapshot: %+v", next)
		}
	})

	t.Run("invalid persisted identity is isolated from legacy HTTP", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			ciphertext string
		}{
			{"invalid ciphertext", "0001"},
			{"empty ciphertext", "empty"},
			{"invalid private key", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "corrupt.db")
				db, err := store.Open(ctx, path, [32]byte{})
				if err != nil {
					t.Fatal(err)
				}
				if tc.ciphertext == "" {
					err = db.SaveWishSettings(ctx, store.WishSettings{Port: portNum, HostKey: []byte("invalid host key")})
				}
				db.Close()
				if err != nil {
					t.Fatal(err)
				}
				sqlDB, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer sqlDB.Close()
				if tc.ciphertext != "" {
					sealed := []byte{0, 1}
					if tc.ciphertext == "empty" {
						sealed = []byte{}
					}
					if _, err := sqlDB.Exec("UPDATE wish_settings SET host_key=? WHERE id=1", sealed); err != nil {
						t.Fatal(err)
					}
				}
				var original, after []byte
				if err := sqlDB.QueryRow("SELECT host_key FROM wish_settings").Scan(&original); err != nil {
					t.Fatal(err)
				}
				legacyAddr := reserveWishAddress(t)
				env := append(append([]string{}, serverEnv...), "WARDEN_SERVER_DB_PATH="+path, "WARDEN_SERVER_LISTEN_ADDR="+legacyAddr)
				log, _ := startWishProcess(t, ctx, serverBin, env)
				legacyURL := "http://" + legacyAddr + "/api/v1/ssh-connections"
				waitForWishHTTP(t, log, legacyURL)
				assertWishLegacyHTTP(t, legacyURL)
				wishURL := "http://" + legacyAddr + "/api/v1/settings/wish"
				requestWishSettings(t, http.MethodGet, wishURL, nil, http.StatusServiceUnavailable)
				requestWishSettings(t, http.MethodPut, wishURL, map[string]any{"enabled": false, "port": portNum}, http.StatusServiceUnavailable)
				assertWishNotListening(t, addr)
				if err := sqlDB.QueryRow("SELECT host_key FROM wish_settings").Scan(&after); err != nil || !bytes.Equal(after, original) {
					t.Fatalf("Wish changed invalid host identity: %v", err)
				}
			})
		}
	})
}

func assertWishLegacyHTTP(t *testing.T, url string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("legacy SSH profiles HTTP status=%d", res.StatusCode)
	}
}

func assertWishLegacyWrite(t *testing.T, url string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	res, err := client.Post(url, "application/json", strings.NewReader(`{"name":"secondary-legacy-group"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("legacy group write status=%d: %s", res.StatusCode, body)
	}
}

type wishProbeSigner struct {
	ssh.Signer
	signing chan<- struct{}
	proceed <-chan struct{}
}

func (s *wishProbeSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	s.signing <- struct{}{}
	<-s.proceed
	return s.Signer.Sign(rand, data)
}

type wishSettingsResponse struct {
	Enabled            bool
	Listening          bool
	Port               int
	Address            string
	ListenerError      string `json:"listener_error"`
	HostPublicKey      string `json:"host_public_key"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	Keys               []struct{ Name, Fingerprint string }
}

func requestWishSettings(t *testing.T, method, url string, payload any, status int) wishSettingsResponse {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status {
		t.Fatalf("%s %s: status %d want %d: %s", method, url, res.StatusCode, status, raw)
	}
	var state wishSettingsResponse
	if status < 300 {
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
	}
	return state
}

func assertWishNotListening(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		conn.Close()
		t.Fatalf("Wish is listening at %s", addr)
	}
}

func dialWishCaller(t *testing.T, addr string, host ssh.PublicKey, signer ssh.Signer) *ssh.Client {
	t.Helper()
	cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "warden", HostKeyCallback: ssh.FixedHostKey(host), Timeout: time.Second,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

func assertWishClosed(t *testing.T, cl *ssh.Client) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cl.Wait() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Wish connection remained open")
	}
}

func holdWishTargetCommand(t *testing.T, cl *ssh.Client, seen <-chan string) *ssh.Session {
	t.Helper()
	ss, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	request := "warden-wish-v1 ZXhhbXBsZQ aG9sZA" // Raw base64url of "example", "hold".
	if err := ss.Start(request); err != nil {
		ss.Close()
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if got != "hold" {
			t.Fatalf("unexpected active command %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("target did not start active command")
	}
	return ss
}

func buildWishBinaries(ctx context.Context, t *testing.T, dir string) (string, string) {
	t.Helper()
	client := filepath.Join(dir, "warden.exe")
	server := filepath.Join(dir, "warden-server.exe")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", dir+string(os.PathSeparator), "./cmd/warden", "./cmd/warden-server")
	cmd.Dir = "../.."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Wish acceptance binaries: %v\n%s", err, out)
	}
	if _, err := os.Stat(client); errors.Is(err, os.ErrNotExist) {
		client = filepath.Join(dir, "warden")
		server = filepath.Join(dir, "warden-server")
	}
	return client, server
}

func newWishProcess(ctx context.Context, exe string, settings []string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, args...)
	for _, e := range os.Environ() {
		key, _, _ := strings.Cut(e, "=")
		key = strings.ToUpper(key) // Windows environment variable names are case-insensitive.
		if !strings.HasPrefix(key, "WARDEN_") && key != "SSH_AUTH_SOCK" {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, settings...)
	return cmd
}

func startWishProcess(t *testing.T, ctx context.Context, exe string, env []string) (string, func()) {
	t.Helper()
	log, err := os.CreateTemp(t.TempDir(), "server.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd := newWishProcess(ctx, exe, env, "serve")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = log.Close()
	})
	t.Cleanup(stop)
	return log.Name(), stop
}

func waitForWishHTTP(t *testing.T, log, url string) {
	t.Helper()
	cl := &http.Client{Timeout: 250 * time.Millisecond, Transport: &http.Transport{}}
	defer cl.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if res, err := cl.Get(url); err == nil {
			res.Body.Close()
			if res.Header.Get("Server") == "warden-server" {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	out, _ := os.ReadFile(log)
	t.Fatalf("server did not start HTTP: %s", out)
}

func reserveWishAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func wishTestFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func wishTestKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer, wishTestFile(t, t.TempDir(), "id", pem.EncodeToMemory(encoded))
}

func wishKnownHost(address string, signer ssh.Signer) []byte {
	return []byte(knownhosts.Line([]string{address}, signer.PublicKey()) + "\n")
}

func startWishOversizedCONNECTProxy(t *testing.T, target string) (string, int) {
	t.Helper()
	const prefix, suffix = "HTTP/1.1 200 Connection Established\r\nX-Fixture: ", "\r\n\r\n"
	head := prefix + strings.Repeat("x", 32769-len(prefix)-len(suffix)) + suffix
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect || req.Host != target {
			http.Error(w, "unexpected fixture destination", http.StatusBadRequest)
			return
		}
		upstream, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			http.Error(w, "fixture SSH unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, head); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, buffered.Reader)
			_ = upstream.(*net.TCPConn).CloseWrite()
		}()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	}))
	t.Cleanup(proxy.Close)
	addr := proxy.Listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// Serve the real OpenSSH agent protocol with fixture keys only.
func startWishSSHAgent(t *testing.T, keyPath string) string {
	t.Helper()
	keys := agent.NewKeyring()
	if keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.ParseRawPrivateKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.Add(agent.AddedKey{PrivateKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	ln := listenWishSSHAgent(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_ = agent.ServeAgent(keys, conn)
			conn.Close()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	return ln.Addr().String()
}

func startWishTarget(t *testing.T, signer ssh.Signer) (string, <-chan string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &ssh.ServerConfig{PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if conn.User() != "fixture" || string(password) != wishFixturePassword {
			return nil, errors.New("invalid fixture credentials")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	commands := make(chan string, 16)
	holdClosed := make(chan struct{}, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveWishTarget(conn, cfg, commands, holdClosed)
		}
	}()
	return ln.Addr().String(), commands, holdClosed
}

func serveWishTarget(conn net.Conn, cfg *ssh.ServerConfig, commands chan<- string, holdClosed chan<- struct{}) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	server, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "not a session")
			continue
		}
		ch, reqs, err := newChannel.Accept()
		if err != nil {
			return
		}
		for req := range reqs {
			var execRequest struct{ Command string }
			if req.Type != "exec" || ssh.Unmarshal(req.Payload, &execRequest) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			commands <- execRequest.Command
			_ = req.Reply(true, nil)
			if execRequest.Command == "hold" {
				for range reqs {
				}
				holdClosed <- struct{}{}
				break
			}
			_, _ = io.WriteString(ch, "target stdout\n")
			_, _ = io.WriteString(ch.Stderr(), "target stderr\n")
			var status uint32
			if strings.HasSuffix(execRequest.Command, "exit 37") {
				status = 37
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			break
		}
		_ = ch.Close()
	}
}
