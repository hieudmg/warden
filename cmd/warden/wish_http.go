package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"warden/internal/config"
	"warden/internal/model"
	"warden/internal/wishwire"
)

func runWishHTTP(args []string, stdin *os.File, stdout, stderr io.Writer, opts config.ClientOptions) int {
	if len(args) == 1 && isHelp(args[0]) {
		printWishHTTPUsage(stdout)
		return 0
	}
	fs := flag.NewFlagSet("wish http", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	media := fs.String("content-type", "", "upstream body media type")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printWishHTTPUsage(stdout)
			return 0
		}
		return 2
	}
	rest := fs.Args()
	if len(rest) < 3 || len(rest) > 4 || !wishwire.ValidProfile(rest[1]) {
		printWishHTTPUsage(stderr)
		return 2
	}
	req := model.HTTPProxyRequest{Method: rest[0], Path: rest[2], ContentType: *media}
	if err := model.ValidateHTTPProxyRequest(req); err != nil {
		fmt.Fprintf(stderr, "wish http: %v\n", err)
		return 2
	}
	present := len(rest) == 4
	if present {
		req.Body = []byte(rest[3])
	} else if stdin != nil && !writerIsTerminal(stdin) {
		var err error
		req.Body, err = io.ReadAll(io.LimitReader(stdin, model.HTTPMaxRequestBytes+1))
		if err != nil {
			fmt.Fprintln(stderr, "wish http: could not read stdin")
			return 1
		}
		present = len(req.Body) != 0
	}
	if len(req.Body) > model.HTTPMaxRequestBytes {
		fmt.Fprintln(stderr, "wish http: BODY exceeds 1 MiB")
		return 2
	}
	bodyPresent := byte(0)
	if present {
		bodyPresent = 1
	}
	frame := wishwire.Fields([]byte(rest[1]), []byte(req.Method), []byte(req.Path), []byte(req.ContentType), []byte{bodyPresent}, req.Body)
	code, err := runWishData(wishwire.HTTPExec, frame, stdout, stderr, opts)
	if err != nil {
		fmt.Fprintf(stderr, "wish http: %v\n", err)
	}
	return code
}

func printWishHTTPUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: warden wish http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
Send a request using a saved HTTP profile through native Wish SSH. PATH cannot
change the saved origin; redirects are not followed. BODY, including an empty
literal or "-", wins over stdin. Otherwise use piped or redirected stdin
(up to 1 MiB); an empty stream means no body. Terminal input is never read.
A supplied body defaults to application/json. Responses are limited to 2 MiB.
The upstream body is written unchanged to stdout; non-2xx statuses exit 1.
Every enrolled Wish key can read and write as allowed by the saved profile.
`)
}
