package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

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
Requires native OpenSSH (ssh on PATH). Set WARDEN_WISH_ADDR (host:port).
Pin the verified Wish key for that address in ~/.ssh/known_hosts
(%USERPROFILE%\.ssh\known_hosts on Windows).
WARDEN_WISH_CLIENT_KNOWN_HOSTS overrides the default with a single file.
Unknown or changed host keys are rejected without prompting or writing.
OpenSSH uses its usual identities, SSH config, and agent if available.
WARDEN_WISH_CLIENT_KEY adds a key file with -i; other identities remain eligible.
Blank or missing override paths are errors. OpenSSH may prompt for a key passphrase.
Separate stdout, stderr, and the remote exit status are preserved.
No shell session, PTY, forwarding, or Hub HTTP API access is used.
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
	if err != nil || !validWishSSHHost(host) || nErr != nil || n < 1 || n > 65535 {
		return 1, fmt.Errorf("WARDEN_WISH_ADDR must be a hostname or IP address with port 1–65535 (use brackets for IPv6)")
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
			return 1, fmt.Errorf("cannot determine Wish known_hosts path; set %s or configure your home directory", trustEnv)
		}
		trustFile = "default Wish known_hosts"
	}
	knownHostsPath, err = wishSSHFilePath(knownHostsPath, trustFile)
	if err != nil {
		return 1, err
	}
	// OpenSSH parses this -o value as a list of paths and expands tokens.
	// Quote it as one literal filename, independently of OS argument quoting.
	knownHostsValue := "\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(knownHostsPath) + "\""

	args := []string{
		"-T", "-n", "-x", "-a", "-S", "none",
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
		"-o", "UserKnownHostsFile=" + knownHostsValue,
		"-o", "HostKeyAlias=" + pinHost,
		"-o", "PreferredAuthentications=publickey",
		"-o", "ConnectTimeout=15",
		"-l", "warden", "-p", port,
	}
	const keyEnv = "WARDEN_WISH_CLIENT_KEY"
	if path, set := lookupEnv(keyEnv); set {
		path, err := wishSSHFilePath(path, keyEnv)
		if err != nil {
			return 1, err
		}
		// -i checks the literal filename before OpenSSH's token expansion.
		if strings.Contains(path, "%") {
			return 1, fmt.Errorf("%s path must not contain %%", keyEnv)
		}
		args = append(args, "-i", path)
	}
	args = append(args, "--", host, request)

	sshName := "ssh"
	if runtime.GOOS == "windows" {
		sshName = "ssh.exe"
	}
	sshPath, err := exec.LookPath(sshName)
	if err != nil {
		return 1, fmt.Errorf("find %s on PATH: %w. Install OpenSSH and make sure %s is on PATH", sshName, err, sshName)
	}
	cmd := exec.Command(sshPath, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			return exit.ExitCode(), nil
		}
		return 1, fmt.Errorf("run OpenSSH: %w", err)
	}
	return 0, nil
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
