package main

import (
	"context"
	"errors"
	"flag"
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

func runSSH(args []string, stdout, stderr io.Writer, opts config.ClientOptions) int {
	const usage = "Usage: warden ssh <connection> <command>"
	if len(args) == 1 && isHelp(args[0]) {
		printHelpAudience(stdout, "Run one remote command.\nTry: warden ssh prod \"uname -a\"\n",
			"Run one remote command using an exact configured SSH connection name.\nTry: warden -n ssh prod \"uname -a\"\n")
		fmt.Fprintln(stdout, usage)
		fmt.Fprint(stdout, `Pass the complete command as one quoted argument. Remote stdout and stderr stream
separately, with the remote command's exit status. No shell session or PTY; stdin is not forwarded.
`)
		printWishSetup(stdout)
		return 0
	}
	args, positional := positionalArgs(args)
	if !positional || len(args) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	request, err := wishwire.Encode(args[0], args[1])
	if err != nil {
		fmt.Fprintf(stderr, "ssh: %v\n", err)
		return 2
	}
	code, err := runWishOpenSSH(request, nil, stdout, stderr, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ssh: %v\n", err)
	}
	return code
}

func runXSSH(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	const usage = "Usage: warden xssh [connection]"
	fs := flag.NewFlagSet("xssh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil || len(args) == 1 && isHelp(args[0]) {
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			return 2
		}
		printHelpAudience(stdout, "Open an interactive SSH shell.\nTry: warden xssh prod\n",
			"Prefer ssh for scripted execution.\n")
		fmt.Fprintln(stdout, usage)
		fmt.Fprint(stdout, `Open a shell on the target, not the Hub. An interactive terminal is required;
-n cannot be used with xssh. Omit the connection to open a picker of active
profiles. The picker returns after the target shell exits; Escape or Ctrl-C
exits the picker. On Linux servers only, xssh can prompt to approve unknown
target and jump keys in the Hub's ~/.warden-wish/approved_hosts. If only a
Warden-managed raw key disagrees, "Replace saved key" requires typing the
full new SHA256 fingerprint after verifying it through a trusted channel.
This changes shared Hub trust; approving the wrong key can expose a stored SSH password.
Manual known_hosts policy still applies and that file is never written.
Use ssh for one-shot jobs; xssh is not a headless command runner.
`)
		printWishSetup(stdout)
		return 0
	}
	profile := fs.Arg(0)
	if fs.NArg() > 1 || fs.NArg() == 1 && strings.TrimSpace(profile) == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if mode != outputModeInteractive || !writerIsTerminal(os.Stdin) || !writerIsTerminal(stdout) {
		fmt.Fprintln(stderr, "xssh: requires an interactive terminal")
		return 1
	}
	request, err := wishwire.EncodeXSSH(profile)
	if err != nil {
		fmt.Fprintf(stderr, "xssh: %v\n", err)
		return 2
	}
	code, err := runWishOpenSSH(request, os.Stdin, stdout, stderr, opts)
	if err != nil {
		fmt.Fprintf(stderr, "xssh: %v\n", err)
	}
	return code
}

func printWishSetup(w io.Writer) {
	io.WriteString(w, `
Configuration:
  Use the Hub's Wish SSH address (host:port, bracket IPv6), not a web URL.
  Example client.json: {"wish_addr": "warden.example:2222"}
  WARDEN_WISH_ADDR overrides wish_addr when set, without reading client.json.
  Otherwise file selection is --config, WARDEN_CLIENT_CONFIG, then client.json
  under the OS user config directory (e.g. ~/.config/warden or %APPDATA%\warden).
  There is no default address or HTTP fallback. upgrade uses no client config.

Authentication and host-key verification:
  Requires native OpenSSH (ssh on PATH) and a dedicated, enrolled caller key.
  OpenSSH uses its normal SSH configuration, identities, and agent if available.
  WARDEN_WISH_CLIENT_KEY adds an identity with -i without excluding other keys.
  Pin the verified listener key in ~/.ssh/known_hosts (%USERPROFILE%\.ssh\known_hosts
  on Windows) or set WARDEN_WISH_CLIENT_KNOWN_HOSTS to one file. Unknown or changed
  Wish listener keys are rejected without prompting or writing; no agent forwarding.
  Every enrolled Wish key can use every active profile, with the permissions of
  the saved credentials. Those credentials remain on the Hub.
`)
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
