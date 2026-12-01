package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	clientssh "warden/internal/client/ssh"
	"warden/internal/config"
	"warden/internal/wishwire"
)

func runWish(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	if len(args) > 0 && args[0] == "port-watch" {
		return runWishPortWatch(args[1:], stdout, stderr, opts, mode)
	}
	if len(args) > 0 && args[0] == "cp" {
		return runWishCP(args[1:], stdout, stderr, opts)
	}
	if len(args) > 0 && args[0] == "http" {
		return runWishHTTP(args[1:], os.Stdin, stdout, stderr, opts)
	}
	if len(args) > 0 && args[0] == "db" {
		return runWishDB(args[1:], stdout, stderr, opts, mode)
	}
	if len(args) > 0 && args[0] == "config" {
		return runWishConfig(args[1:], stdout, stderr, opts, mode)
	}
	const usage = `Usage:
  warden wish ssh <connection> <command>
  warden wish xssh [connection]
  warden wish cp [--] <source> <destination>
  warden [-n|-i] wish port-watch <active-SSH-profile> <port-ranges>
  warden [-n|-i] wish db <profile>[/database] "SQL"
  warden wish http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
  warden [-n|-i] wish config search <query>`
	if len(args) == 0 || (len(args) == 1 && isHelp(args[0])) ||
		(len(args) == 2 && (args[0] == "ssh" || args[0] == "xssh") && isHelp(args[1])) {
		fmt.Fprintln(stdout, usage)
		io.WriteString(stdout, `Experimental: use saved SSH, database, and HTTP profiles through Wish.
The Hub keeps target credentials. Every enrolled Wish key can use every
active profile, including database and HTTP writes allowed by its credentials.
Requires native OpenSSH (ssh on PATH). Use the Wish server's host:port
(bracket IPv6), not the target address or the Hub web URL.
Example client.json: {"wish_addr": "warden.example:2222"}
WARDEN_WISH_ADDR overrides wish_addr when set, without reading client.json.
Otherwise the file is selected by --config (before wish), then
WARDEN_CLIENT_CONFIG, then the default client.json.
Pin the verified Wish key for that address in ~/.ssh/known_hosts
(%USERPROFILE%\.ssh\known_hosts on Windows).
WARDEN_WISH_CLIENT_KNOWN_HOSTS overrides the default with a single file.
Unknown or changed Wish listener keys are rejected without prompting or writing.
OpenSSH uses its usual identities, SSH config, and agent if available.
WARDEN_WISH_CLIENT_KEY adds a key file with -i; other identities remain eligible.
Blank or missing override paths are errors. OpenSSH may prompt for a key passphrase.
Separate stdout, stderr, and the remote exit status are preserved.
wish ssh uses no shell session or PTY. wish xssh requires an interactive terminal
and opens a shell on the target, not the Hub. Omit the connection to pick
an active profile; Escape or Ctrl-C exits the picker. On Linux servers only
wish xssh can approve an unknown target or jump host key. It saves approvals
in ~/.warden-wish/approved_hosts, not the administrator's known_hosts.
wish db, http, config search, cp, and port-watch use no Hub shell or PTY.
wish cp needs native rsync on the caller and target, not the Hub.
wish port-watch binds selected target TCP ports on caller loopback only.
Run each with --help for details.
No Wish command forwards your agent or uses the Hub HTTP API.
`)
		return 0
	}
	if len(args) > 0 && len(args) <= 2 && args[0] == "xssh" {
		profile := ""
		if len(args) == 2 {
			profile = args[1]
			if strings.TrimSpace(profile) == "" {
				fmt.Fprintln(stderr, usage)
				return 2
			}
		}
		if mode != outputModeInteractive || !writerIsTerminal(os.Stdin) || !writerIsTerminal(stdout) {
			fmt.Fprintln(stderr, "wish xssh: requires an interactive terminal")
			return 1
		}
		request, err := wishwire.EncodeXSSH(profile)
		if err != nil {
			fmt.Fprintf(stderr, "wish xssh: %v\n", err)
			return 2
		}
		code, err := runWishOpenSSH(request, os.Stdin, stdout, stderr, opts)
		if err != nil {
			fmt.Fprintf(stderr, "wish xssh: %v\n", err)
		}
		return code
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
	code, err := runWishOpenSSH(request, nil, stdout, stderr, opts)
	if err != nil {
		fmt.Fprintf(stderr, "wish ssh: %v\n", err)
	}
	return code
}

func runWishOpenSSH(request string, stdin io.Reader, stdout, stderr io.Writer, opts config.ClientOptions) (int, error) {
	return runWishSSHProcess(context.Background(), request, stdin, stdin != nil, stdout, stderr, opts)
}

func runWishData(request string, stdin io.Reader, stdout, stderr io.Writer, opts config.ClientOptions) (int, error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runWishSSHProcess(ctx, request, stdin, false, stdout, stderr, opts)
}

func runWishSSHProcess(ctx context.Context, request string, stdin io.Reader, pty bool, stdout, stderr io.Writer, opts config.ClientOptions) (int, error) {
	native, err := wishOpenSSHCommand(opts, stdin != nil, pty)
	if err != nil {
		return 1, err
	}
	cmd := exec.CommandContext(ctx, native.path, append(native.args, native.host, request)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			return exit.ExitCode(), nil
		}
		return 1, fmt.Errorf("run OpenSSH: %w", err)
	}
	return 0, nil
}

type wishSSHCommand struct {
	path, host string
	args       []string // Ends with "--", before hostname and remote command.
}

func wishOpenSSHCommand(opts config.ClientOptions, stdin, pty bool) (wishSSHCommand, error) {
	lookupEnv := opts.LookupEnv
	const addrEnv = "WARDEN_WISH_ADDR"
	addr, overridden := lookupEnv(addrEnv)
	setting := addrEnv
	if !overridden {
		var err error
		addr, err = config.LoadWishAddr(opts)
		if err != nil {
			return wishSSHCommand{}, err
		}
		if addr == "" {
			return wishSSHCommand{}, fmt.Errorf("set wish_addr in client.json or set %s to the Wish server's host:port", addrEnv)
		}
		setting = "wish_addr"
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	n, nErr := strconv.Atoi(port)
	if err != nil || !validWishSSHHost(host) || nErr != nil || n < 1 || n > 65535 {
		return wishSSHCommand{}, fmt.Errorf("%s must be a hostname or IP address with port 1–65535 (use brackets for IPv6)", setting)
	}
	port = strconv.Itoa(n)
	// Bind trust to the supplied address, even if SSH config maps it to a
	// different HostName. An explicit label also prevents a port-22 fallback.
	pinHost := host
	if n != 22 {
		pinHost = "[" + host + "]:" + port
	}

	const trustEnv = "WARDEN_WISH_CLIENT_KNOWN_HOSTS"
	knownHostsPath, overridden := lookupEnv(trustEnv)
	trustFile := trustEnv
	if !overridden {
		knownHostsPath = clientssh.DefaultKnownHostsPath()
		if knownHostsPath == "" {
			return wishSSHCommand{}, fmt.Errorf("cannot determine Wish known_hosts path; set %s or configure your home directory", trustEnv)
		}
		trustFile = "default Wish known_hosts"
	}
	knownHostsPath, err = wishSSHFilePath(knownHostsPath, trustFile)
	if err != nil {
		return wishSSHCommand{}, err
	}
	// OpenSSH parses this -o value as a list of paths and expands tokens.
	// Quote it as one literal filename, independently of OS argument quoting.
	knownHostsValue := "\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(knownHostsPath) + "\""

	ttyArgs := []string{"-T", "-n"}
	if pty {
		ttyArgs = []string{"-tt", "-o", "StdinNull=no"}
	} else if stdin {
		ttyArgs = []string{"-T", "-o", "StdinNull=no"}
	}
	args := append(ttyArgs,
		"-x", "-a", "-S", "none",
		"-o", "ClearAllForwardings=yes",
		"-o", "Tunnel=no",
		"-o", "ProxyCommand=none", // Also takes precedence over ProxyJump.
		"-o", "PermitLocalCommand=no",
		"-o", "ForkAfterAuthentication=no",
		"-o", "SessionType=default",
		"-o", "RemoteCommand=none",
		"-o", "StrictHostKeyChecking=yes",
		// Some OpenSSH builds support GSSAPI key exchange without a host key.
		"-o", "IgnoreUnknown=GSSAPIKeyExchange",
		"-o", "GSSAPIKeyExchange=no",
		"-o", "NoHostAuthenticationForLocalhost=no",
		"-o", "CheckHostIP=no",
		"-o", "UpdateHostKeys=no",
		"-o", "VerifyHostKeyDNS=no",
		"-o", "GlobalKnownHostsFile=none",
		"-o", "KnownHostsCommand=none",
		"-o", "UserKnownHostsFile="+knownHostsValue,
		"-o", "HostKeyAlias="+pinHost,
		"-o", "PreferredAuthentications=publickey",
		"-o", "ConnectTimeout=15",
		"-l", "warden", "-p", port,
	)
	const keyEnv = "WARDEN_WISH_CLIENT_KEY"
	if path, set := lookupEnv(keyEnv); set {
		path, err := wishSSHFilePath(path, keyEnv)
		if err != nil {
			return wishSSHCommand{}, err
		}
		// -i checks the literal filename before OpenSSH's token expansion.
		if strings.Contains(path, "%") {
			return wishSSHCommand{}, fmt.Errorf("%s path must not contain %%", keyEnv)
		}
		args = append(args, "-i", path)
	}
	args = append(args, "--")

	sshName := "ssh"
	if runtime.GOOS == "windows" {
		sshName = "ssh.exe"
	}
	sshPath, err := exec.LookPath(sshName)
	if err != nil {
		return wishSSHCommand{}, fmt.Errorf("find %s on PATH: %w. Install OpenSSH and make sure %s is on PATH", sshName, err, sshName)
	}
	return wishSSHCommand{path: sshPath, host: host, args: args}, nil
}

func wishSSHFilePath(path, setting string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%s is set but blank; provide a path or unset it", setting)
	}
	if strings.ContainsAny(path, "\r\n") || strings.Contains(path, "${") {
		return "", fmt.Errorf("%s path must not contain newlines or SSH environment tokens", setting)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", setting, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s path must be a regular file", setting)
	}
	// Disarm OpenSSH's magic names without cleaning the user's path (in
	// particular, components before ".." can be meaningful to the OS).
	if path[0] == '~' || strings.EqualFold(path, "none") {
		path = "." + string(os.PathSeparator) + path
	}
	return path, nil
}

func validWishSSHHost(host string) bool {
	// Restrict inputs even when trusted local SSH config uses the hostname in
	// a Match exec command. In particular, never accept a URI or user@host.
	if strings.Contains(host, ":") {
		ip, zone, scoped := strings.Cut(host, "%")
		addr, err := netip.ParseAddr(ip)
		return err == nil && addr.Is6() && (!scoped || wishSSHHostWord(zone))
	}
	return wishSSHHostWord(host)
}

func wishSSHHostWord(s string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
