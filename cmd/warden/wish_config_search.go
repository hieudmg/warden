package main

import (
	"fmt"
	"io"

	"warden/internal/config"
	"warden/internal/wishwire"
)

const configSearchUsage = "Usage: warden [-n|-i] config search <query>"

func runConfig(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	if len(args) == 0 || (len(args) == 1 && isHelp(args[0])) ||
		(len(args) == 2 && args[0] == "search" && isFlagHelp(args[1])) {
		printConfigSearchUsage(stdout)
		return 0
	}
	query, positional := positionalArgs(args[1:])
	if args[0] != "search" || !positional || len(query) != 1 || !wishwire.ValidConfigSearchQuery(query[0]) {
		fmt.Fprintln(stderr, configSearchUsage)
		fmt.Fprintf(stderr, "Pass one non-empty query of at most %d bytes.\n", wishwire.MaxConfigSearchQuery)
		return 2
	}

	tree := byte(0)
	if mode == outputModeInteractive {
		tree = 1
	}
	frame := wishwire.Fields([]byte{tree}, []byte(query[0]))
	code, err := runWishData(wishwire.ConfigSearchExec, frame, stdout, stderr, opts)
	if err != nil {
		fmt.Fprintf(stderr, "config search: %v\n", err)
	}
	return code
}

func printConfigSearchUsage(w io.Writer) {
	printHelpAudience(w, "Find saved connections.\nTry: warden config search \"production\"\n", "Discover profiles before executing commands.\nTry: warden -n config search \"production\"\n")
	fmt.Fprintln(w, configSearchUsage)
	fmt.Fprintf(w, `Fuzzy-search active SSH, DB, and HTTP profiles through native OpenSSH and Wish.
Pass a single non-empty query (up to %d bytes). Search matches names, full hosts
and origins, and database names, not credentials. Notes are display-only.
Results show masked hosts/origins (e.g. db.*). Archived profiles are excluded. Use -n
for bullets, -i for a tree (no PTY required). No matches prints
"No matching connections." and exits successfully. Output is not JSON.
Uses the existing Wish address, enrolled caller key and pinned host key;
see warden --help. No HTTP management API or target connection is used.
`, wishwire.MaxConfigSearchQuery)
}
