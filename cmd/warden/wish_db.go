package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	clientdb "warden/internal/client/db"
	"warden/internal/config"
	"warden/internal/wishwire"
)

func runDB(args []string, stdout, stderr io.Writer, opts config.ClientOptions, mode outputMode) int {
	const usage = "Usage: warden [-n|-i] db <profile>[/database] \"SQL\""
	if len(args) == 1 && isHelp(args[0]) {
		printHelpAudience(stdout, "Query a saved database.\nTry: warden db prod/app \"SELECT 1\"\n", "Use the exact profile[/database] from config search.\nTry: warden -n db prod/app \"SELECT 1\"\n")
		fmt.Fprintln(stdout, usage)
		fmt.Fprintln(stdout, "Execute SQL on the Hub using an active database profile. Without /database, use the saved default.")
		fmt.Fprint(stdout, `Every enrolled Wish key can read and write as allowed by the saved profile.
SQL can modify data; -n does not make a query read-only. -n uses tab-separated
text with a column header; -i uses a table. Results are not JSON or a lossless
data export. NULL and control characters use display-oriented representations.
`)
		return 0
	}
	args, positional := positionalArgs(args)
	if !positional || len(args) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	profile, database, err := parseDBReference(args[0])
	if err != nil || !wishwire.ValidProfile(profile) || len(database) > wishwire.MaxProfileName ||
		strings.ContainsRune(database, 0) || strings.TrimSpace(args[1]) == "" || len(args[1]) > clientdb.MaxSQLBytes {
		fmt.Fprintln(stderr, "db: expected a profile[/database] and nonempty SQL up to 1 MiB")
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
		fmt.Fprintf(stderr, "db: %v\n", err)
	}
	if code != 0 {
		return code
	}
	if r.err != nil {
		fmt.Fprintln(stderr, "db: incomplete database result")
		return 1
	}
	if err := clientdb.WriteResult(stdout, r.cols, r.rows, clientdb.QueryOptions{NonInteractive: mode == outputModeNonInteractive}); err != nil {
		fmt.Fprintln(stderr, "db: could not write database result")
		return 1
	}
	return 0
}

func parseDBReference(raw string) (profileName, databaseName string, err error) {
	if raw == "" {
		return "", "", errors.New("database connection reference must not be empty")
	}
	if strings.Count(raw, "/") > 1 {
		return "", "", fmt.Errorf("database connection reference %q contains more than one separator", raw)
	}
	profileName, databaseName, _ = strings.Cut(raw, "/")
	if profileName == "" {
		return "", "", errors.New("database connection profile name must not be empty")
	}
	if strings.Contains(raw, "/") && databaseName == "" {
		return "", "", errors.New("database selector must not be empty")
	}
	return profileName, databaseName, nil
}
