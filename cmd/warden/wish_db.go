package main

import (
	"fmt"
	"io"
	"strings"

	clientdb "warden/internal/client/db"
	"warden/internal/config"
	"warden/internal/wishwire"
)

func runWishDB(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	const usage = "Usage: warden [-n|-i] wish db <profile>[/database] \"SQL\""
	if len(args) == 1 && isHelp(args[0]) {
		fmt.Fprintln(stdout, usage)
		fmt.Fprintln(stdout, "Execute SQL on the Hub using an active database profile. Without /database, use the saved default.")
		fmt.Fprintln(stdout, "Every enrolled Wish key can read and write as allowed by the saved profile.")
		return 0
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	profile, database, err := parseDBReference(args[0])
	if err != nil || !wishwire.ValidProfile(profile) || len(database) > wishwire.MaxProfileName ||
		strings.ContainsRune(database, 0) || strings.TrimSpace(args[1]) == "" || len(args[1]) > clientdb.MaxSQLBytes {
		fmt.Fprintln(stderr, "wish db: expected a profile[/database] and nonempty SQL up to 1 MiB")
		return 2
	}
	frame := wishwire.Fields([]byte(profile), []byte(database), []byte(args[1]))
	rd, wr := io.Pipe()
	type result struct {
		cols []string
		rows [][]string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		cols, rows, err := wishwire.ReadDBResult(rd, clientdb.MaxHostedColumns, clientdb.MaxHostedCell)
		_ = rd.CloseWithError(err)
		done <- result{cols, rows, err}
	}()
	code, err := runWishData(wishwire.DBExec, frame, wr, stderr, opts)
	_ = wr.Close()
	r := <-done
	if err != nil {
		fmt.Fprintf(stderr, "wish db: %v\n", err)
	}
	if code != 0 {
		return code
	}
	if r.err != nil {
		fmt.Fprintln(stderr, "wish db: incomplete database result")
		return 1
	}
	if err := clientdb.WriteResult(stdout, r.cols, r.rows, clientdb.QueryOptions{NonInteractive: mode == outputModeNonInteractive}); err != nil {
		fmt.Fprintln(stderr, "wish db: could not write database result")
		return 1
	}
	return 0
}
