package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"warden/internal/config"
	"warden/internal/wishwire"
)

func runWishCP(args []string, stdout, stderr io.Writer, opts config.ClientOptions) int {
	const usage = "Usage: warden wish cp [--] <source> <destination>"
	if len(args) == 1 && isFlagHelp(args[0]) {
		fmt.Fprintln(stdout, usage)
		fmt.Fprint(stdout, `Copy files or directories between the caller and one named active SSH profile.
Write the remote operand as PROFILE:PATH. Local-to-local and remote-to-remote
are not supported. Use -- before operands that start with a dash.
Requires native OpenSSH and native rsync with --no-s support on the caller,
and native rsync on the target's PATH. The Hub needs no rsync. No fallback.
A source directory with a trailing slash copies its contents; without one,
its basename is used when the destination is an existing directory.
Existing files may be overwritten. Extra destination files are not deleted.
`)
		return 0
	}
	delimited := len(args) == 3 && args[0] == "--"
	if delimited {
		args = args[1:]
	}
	if len(args) != 2 || args[0] == "" || args[1] == "" ||
		!delimited && (strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-")) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	download := isCPRemoteSyntax(args[0])
	if download == isCPRemoteSyntax(args[1]) {
		fmt.Fprintln(stderr, "wish cp: exactly one operand must be local and one must be PROFILE:PATH")
		return 2
	}
	remoteOperand, localOperand := args[1], args[0]
	if download {
		remoteOperand, localOperand = args[0], args[1]
	}
	profile, remotePath, _ := strings.Cut(remoteOperand, ":")
	command, err := wishwire.CopyRsyncPath(profile, remotePath)
	if err != nil {
		fmt.Fprintln(stderr, "wish cp: invalid remote operand; expected a named profile and path (PROFILE:PATH)")
		return 2
	}

	rsync, err := exec.LookPath("rsync")
	if err != nil {
		fmt.Fprintln(stderr, "wish cp: native rsync is required on the caller's PATH")
		return 1
	}
	local := wishRsyncLocalOperand(localOperand)
	native, err := wishOpenSSHCommand(opts, true, false)
	if err != nil {
		fmt.Fprintf(stderr, "wish cp: %v\n", err)
		return 1
	}
	selector := wishwire.RsyncTargetPath(remotePath)
	if download {
		// Rsync uses this duplicate path for receiver-side file-list checks.
		// The separately encoded path remains literal for the Wish target.
		selector = wishRsyncDownloadSelector.Replace(selector)
	}
	// Bracket every host so a host named "rsync" and a path beginning "//"
	// cannot be read as an rsync daemon URL. Rsync strips the brackets
	// before passing the same host to OpenSSH.
	remote := "[" + native.host + "]:" + selector
	source, dest := local, remote
	if download {
		source, dest = remote, local
	}
	rsh := wishRsyncShellArgs(append([]string{native.path}, native.args...))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cmd := exec.CommandContext(ctx, rsync, "-rp", "--ignore-times", "--no-s", "--timeout="+wishwire.CopyRsyncTimeout,
		"--rsh="+rsh, "--rsync-path="+command, "--", source, dest)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = wishRsyncEnvironment(cmd.Environ())
	if runtime.GOOS != "windows" {
		// Give native rsync its normal interruption and remote-shell cleanup
		// path rather than SIGKILLing it and leaving OpenSSH unattended.
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		var exited *exec.ExitError
		if errors.As(err, &exited) && exited.ExitCode() > 0 {
			return exited.ExitCode()
		}
		fmt.Fprintf(stderr, "wish cp: run native rsync: %v\n", err)
		return 1
	}
	return 0
}

// Rsync's non-secluded receiver unescapes a backslash before these
// metacharacters. Leave existing backslashes alone; doubling a backslash
// before an ordinary character would change the requested name.
var wishRsyncDownloadSelector = strings.NewReplacer("*", `\*`, "?", `\?`, "[", `\[`, "]", `\]`)

// rsync parses --rsh into argv itself; no shell interprets this string.
// Inside its single-quoted words an embedded quote is doubled.
func wishRsyncShellArgs(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		parts[i] = "'" + strings.ReplaceAll(arg, "'", "''") + "'"
	}
	return strings.Join(parts, " ")
}

func wishRsyncEnvironment(env []string) []string {
	// Ambient rsync settings must not change the wire arguments, transport,
	// filename checks, or partial-file policy.
	out := make([]string, 0, len(env))
	for _, line := range env {
		name, _, _ := strings.Cut(line, "=")
		if !strings.HasPrefix(strings.ToUpper(name), "RSYNC_") {
			out = append(out, line)
		}
	}
	return out
}

func wishRsyncLocalOperand(name string) string {
	// Keep trailing slash and /./, and do not change the child's working
	// directory: relative OpenSSH identity and pin paths depend on it.
	if os.IsPathSeparator(name[0]) || filepath.VolumeName(name) != "" {
		return filepath.ToSlash(name)
	}
	return "./" + filepath.ToSlash(name)
}
