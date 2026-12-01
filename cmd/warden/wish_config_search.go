package main

import (
	"fmt"
	"io"

	"warden/internal/config"
	"warden/internal/wishwire"
)

const wishConfigSearchUsage = "Usage: warden [-n|-i] wish config search <query>"

func runWishConfig(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	if len(args) == 0 || (len(args) == 1 && isHelp(args[0])) ||
		(len(args) == 2 && args[0] == "search" && isFlagHelp(args[1])) {
		printWishConfigSearchUsage(stdout)
		return 0
	}
	if len(args) != 2 || args[0] != "search" || !wishwire.ValidConfigSearchQuery(args[1]) {
		fmt.Fprintln(stderr, wishConfigSearchUsage)
		fmt.Fprintf(stderr, "Pass one non-empty query of at most %d bytes.\n", wishwire.MaxConfigSearchQuery)
		return 2
	}

	tree := byte(0)
	if mode == outputModeInteractive {
		tree = 1
	}
	frame := wishwire.Fields([]byte{tree}, []byte(args[1]))
	code, err := runWishData(wishwire.ConfigSearchExec, frame, stdout, stderr, opts)
	if err != nil {
		fmt.Fprintf(stderr, "wish config search: %v\n", err)
	}
	return code
}

func printWishConfigSearchUsage(w io.Writer) {
	fmt.Fprintln(w, wishConfigSearchUsage)
	fmt.Fprintf(w, `Fuzzy-search active SSH, DB, and HTTP profiles through native OpenSSH and Wish.
Pass a single non-empty query (up to %d bytes). Search matches names, full hosts
and origins, and database names, not credentials. Notes are display-only.
Results show masked hosts/origins; archived profiles are excluded. Use -n
for bullets, -i for a tree (no PTY required). No matches prints
"No matching connections." and exits successfully. Output is not JSON.
Uses the existing Wish address, enrolled caller key and pinned host key;
see warden wish --help. No HTTP management API or target connection is used.
`, wishwire.MaxConfigSearchQuery)
}
