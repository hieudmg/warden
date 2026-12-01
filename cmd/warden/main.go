package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"warden/internal/config"
	"warden/internal/upgrade"
)

type outputMode uint8

const (
	outputModeNonInteractive outputMode = iota
	outputModeInteractive
)

var runUpgrade = upgrade.Upgrade

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.LookupEnv))
}

func run(args []string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 0 || isHelp(args[0]) {
		printUsage(stdout)
		return 0
	}

	root := flag.NewFlagSet("warden", flag.ContinueOnError)
	root.SetOutput(stderr)
	root.Usage = func() {}

	configPath := root.String("config", "", "path to client config JSON")
	var nonInteractive, interactive bool
	root.BoolVar(&nonInteractive, "n", false, "non-interactive output")
	root.BoolVar(&nonInteractive, "non-interactive", false, "non-interactive output")
	root.BoolVar(&interactive, "i", false, "interactive output")
	root.BoolVar(&interactive, "interactive", false, "interactive output")
	if err := root.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(stdout)
			return 0
		}
		return 2
	}

	rest := root.Args()
	if len(rest) == 0 || isHelp(rest[0]) {
		printUsage(stdout)
		return 0
	}

	configPathSet := flagWasSet(root, "config")
	mode, err := resolveOutputMode(nonInteractive, interactive, writerIsTerminal(stdout))
	if err != nil {
		fmt.Fprintf(stderr, "warden: %v\n", err)
		return 2
	}

	opts := config.ClientOptions{ConfigPath: *configPath, ConfigPathSet: configPathSet, LookupEnv: lookupEnv}
	switch rest[0] {
	case "ssh":
		return runSSH(rest[1:], stdout, stderr, opts)
	case "xssh":
		return runXSSH(rest[1:], stdout, stderr, opts, mode)
	case "http":
		return runHTTP(rest[1:], os.Stdin, stdout, stderr, opts)
	case "db":
		return runDB(rest[1:], stdout, stderr, opts, mode)
	case "config":
		return runConfig(rest[1:], stdout, stderr, opts, mode)
	case "cp":
		return runCP(rest[1:], stdout, stderr, opts)
	case "port-watch":
		return runPortWatch(rest[1:], stdout, stderr, opts, mode)
	case "upgrade":
		return runClientUpgrade(rest[1:], stdout, stderr, lookupEnv)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", rest[0])
		printUsage(stderr)
		return 2
	}
}

// runClientUpgrade replaces only the local executable and does not read client config.
func runClientUpgrade(args []string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 1 && isHelp(args[0]) {
		printUpgradeUsage(stdout)
		return 0
	}
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: warden upgrade")
		return 2
	}

	repo, _ := lookupEnv("WARDEN_REPO")
	releaseBaseURL, _ := lookupEnv("WARDEN_RELEASE_BASE_URL")
	result, err := runUpgrade(context.Background(), upgrade.Client, upgrade.Options{
		Repo:           repo,
		ReleaseBaseURL: releaseBaseURL,
	})
	if err != nil {
		fmt.Fprintf(stderr, "warden upgrade: %v\n", err)
		return 1
	}
	writeUpgradeResult(stdout, "warden upgrade", result)
	return 0
}

// writeUpgradeResult reports how the verified download was applied. A
// scheduled replacement is asynchronous (Windows cannot replace a running
// executable), so it must not claim the executable already changed.
func writeUpgradeResult(w io.Writer, prefix string, result upgrade.Result) {
	if result.Scheduled {
		fmt.Fprintf(w, "%s: verified %s; replacement of %s is scheduled after this process exits\n", prefix, result.Asset, result.ExecutablePath)
		if result.StatusPath != "" {
			fmt.Fprintf(w, "%s: replacement status: %s\n", prefix, result.StatusPath)
		}
		return
	}
	fmt.Fprintf(w, "%s: replaced %s with %s\n", prefix, result.ExecutablePath, result.Asset)
}

func printUpgradeUsage(w io.Writer) {
	printHelpAudience(w, `Update the installed client with: warden upgrade
For a custom release source, set WARDEN_REPO or WARDEN_RELEASE_BASE_URL.
`, `This modifies the running executable, not the server or configuration.
A scheduled replacement is not confirmation that replacement has completed.
`)
	fmt.Fprint(w, `Usage:
  warden upgrade

Downloads the latest released client binary, verifies it against the release
checksums, and replaces this executable. Client config and other files are
left untouched. Set WARDEN_REPO or
WARDEN_RELEASE_BASE_URL to upgrade from a different release source.
`)
}

// Help audience follows the output console only, never the requested command
// output mode. Shared usage and safety contracts remain visible to both audiences.
func printHelpAudience(w io.Writer, terminalGuidance, agentGuidance string) {
	if writerIsTerminal(w) {
		fmt.Fprint(w, "For terminal users:\n", terminalGuidance, "\n")
		return
	}
	fmt.Fprint(w, "For agents and scripts:\n", agentGuidance, `
For connection targets, discover with warden -n config search "query". Use exact
returned names, not displayed hosts; quote arguments containing spaces or shell syntax.
Global flags precede the command. Output is text/streams, not a JSON envelope.
Exit status: 0 success; 1 operational/configuration failure; 2 invalid usage.
SSH may return the remote exit status; cp may return a native rsync status (e.g. 23).
Check stderr and status, not stdout alone.
Help is offline; -n/-i change command output, not permissions or safety checks.

`)
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Warden client: use saved profiles through the Warden Hub's Wish SSH listener.

Usage:
  warden [global flags] <command> [arguments]
  warden <command> --help

Commands:
  config search <query>       Discover active SSH, database and HTTP profiles
  ssh <connection> <command>  Run one command on an SSH target
  xssh [connection]           Open a target shell (pick a profile if omitted)
  db <profile>[/database] "SQL"
                              Execute one MySQL/MariaDB statement
  http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
                              Send a request using a saved HTTP profile
  cp <source> <destination>   Copy files/directories using native rsync
  port-watch <active-SSH-profile> <port-ranges>
                              Watch and relay selected target TCP listeners
  upgrade                     Verify and install the latest released client binary

Global flags (before the command):
  --config <path>              Client config JSON path
  -n, --non-interactive        Plain output for agents and scripts
  -i, --interactive            Terminal-oriented output; cannot combine with -n
  -h, --help                   Show help (also available after each command)

Output mode defaults to automatic TTY detection. -n changes presentation, not
permissions or SSH host-key verification; it does not make xssh headless.
With -n, DB uses tab-separated text and config search uses bullet lists.
With -i, they use tables and trees. Neither format is JSON.
`)
	printHelpAudience(w, `Find targets: warden config search "production"
Try: warden ssh prod "uname -a" or warden db prod/app "SELECT 1"
`, `Start with warden -n config search "production"; use exact returned names,
do not guess hosts or credentials. Pass each whole remote command or SQL
statement as one quoted argument. Use ssh for one-shot commands; xssh
requires a terminal and port-watch runs until interrupted.
`)
	printWishSetup(w)
	fmt.Fprint(w, `
Exit status:
  0 success (including help and config search with no matches)
  1 operational/configuration failure; 2 invalid CLI usage
  SSH commands can return the remote command's exit status.
  cp can return a native rsync status (e.g. 23).
  Check the exit status and stderr, not just whether stdout is empty.
`)
}

func resolveOutputMode(nonInteractive, interactive, stdoutIsTTY bool) (outputMode, error) {
	if nonInteractive && interactive {
		return 0, errors.New("cannot combine --non-interactive and --interactive")
	}
	if nonInteractive {
		return outputModeNonInteractive, nil
	}
	if interactive {
		return outputModeInteractive, nil
	}
	if stdoutIsTTY {
		return outputModeInteractive, nil
	}
	return outputModeNonInteractive, nil
}

func writerIsTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	fd := int(file.Fd())
	return term.IsTerminal(fd)
}

// positionalArgs keeps misplaced flags from being sent as profiles or queries.
func positionalArgs(args []string) ([]string, bool) {
	if len(args) > 0 && args[0] == "--" {
		return args[1:], true
	}
	return args, len(args) == 0 || !strings.HasPrefix(args[0], "-")
}

func isHelp(value string) bool {
	return isFlagHelp(value) || value == "help"
}

func isFlagHelp(value string) bool {
	return value == "-h" || value == "--help"
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
