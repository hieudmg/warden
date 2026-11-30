package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/lithammer/fuzzysearch/fuzzy"
	"golang.org/x/term"

	"warden/internal/client/agent"
	"warden/internal/client/api"
	clientdb "warden/internal/client/db"
	"warden/internal/client/picker"
	"warden/internal/client/portwatch"
	clientreport "warden/internal/client/report"
	clientssh "warden/internal/client/ssh"
	"warden/internal/client/terminal"
	"warden/internal/config"
	"warden/internal/model"
	"warden/internal/upgrade"
)

type outputMode uint8

const (
	outputModeNonInteractive outputMode = iota
	outputModeInteractive
)

var (
	runAgentSSH          = agent.RunSSH
	runAgentCopy         = agent.RunCopy
	runAgentDB           = agent.RunTunneledDBWithOptions
	runAgentServe        = agent.Serve
	runDirectDB          = clientdb.RunQueryWithOptions
	runUpgrade           = upgrade.Upgrade
	runPortWatch         = portwatch.Watch
	newTerminalSession   = terminal.NewSession
	selectXSSHConnection = picker.Select
	runInteractiveXSSH   = clientssh.RunInteractive
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == agent.RsyncHelperCommand {
		os.Exit(agent.RunRsyncHelper(os.Args[2], os.Args[3]))
	}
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

	switch rest[0] {
	case "agent":
		return runAgent(rest[1:], stderr)
	case "http":
		return runHTTP(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv)
	case "wish":
		return runWish(rest[1:], stdout, stderr, config.ClientOptions{
			ConfigPath: *configPath, ConfigPathSet: configPathSet, LookupEnv: lookupEnv,
		}, mode)
	case "ssh":
		return runSSH(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv)
	case "db":
		return runDB(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv, mode)
	case "xssh":
		return runXSSH(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv, mode)
	case "report":
		return runReport(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv)
	case "config":
		return runConfig(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv, mode)
	case "cp":
		return runCP(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv)
	case "port-watch":
		return runPortWatchCommand(rest[1:], *configPath, configPathSet, stdout, stderr, lookupEnv)
	case "upgrade":
		return runClientUpgrade(rest[1:], stdout, stderr, lookupEnv)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", rest[0])
		printUsage(stderr)
		return 2
	}
}

func runSSH(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 1 && isFlagHelp(args[0]) {
		printSSHUsage(stdout)
		return 0
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: warden ssh <connection> <command>")
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}

	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	ctx := context.Background()

	conns, err := cl.ListSSH(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "ssh: %v\n", err)
		return 1
	}

	id := int64(-1)
	for _, c := range conns {
		if c.Name == args[0] {
			id = c.ID
			break
		}
	}
	if id < 0 {
		fmt.Fprintf(stderr, "ssh: connection %q not found\n", args[0])
		return 1
	}

	bundle, err := cl.GetSSHBundle(ctx, id)
	if err != nil {
		fmt.Fprintf(stderr, "ssh: %v\n", err)
		return 1
	}

	err = runAgentSSH(ctx, bundle, args[1], clientssh.Streams{Stdin: os.Stdin, Stdout: stdout, Stderr: stderr})
	if err == nil {
		return 0
	}
	var exitErr *clientssh.ExitStatusError
	if errors.As(err, &exitErr) {
		return exitErr.Status
	}
	fmt.Fprintf(stderr, "ssh: %v\n", err)
	return 1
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

func runDB(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool), mode outputMode) int {
	if len(args) == 1 && isFlagHelp(args[0]) {
		printDBUsage(stdout)
		return 0
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: warden db <connection> <sql>")
		return 2
	}
	profileName, databaseName, err := parseDBReference(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "db: %v\n", err)
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}

	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	// context.Background() is deliberate and mirrors runSSH: both CLI
	// commands are one-shot processes, the default SIGINT behavior
	// terminates them, and API calls are bounded by cfg.Timeout. A hung
	// DB query is not bounded by ctx (the driver would abort on cancel);
	// cancellation of long queries is a known limitation shared with
	// warden ssh.
	ctx := context.Background()

	conns, err := cl.ListDB(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "db: %v\n", err)
		return 1
	}

	id := int64(-1)
	for _, c := range conns {
		if c.Name == profileName {
			id = c.ID
			break
		}
	}
	if id < 0 {
		fmt.Fprintf(stderr, "db: connection %q not found\n", profileName)
		return 1
	}

	bundle, err := cl.GetDBBundle(ctx, id, databaseName)
	if err != nil {
		fmt.Fprintf(stderr, "db: %v\n", err)
		return 1
	}

	var runErr error
	options := clientdb.QueryOptions{NonInteractive: mode == outputModeNonInteractive}
	if bundle.SSH != nil {
		runErr = runAgentDB(ctx, bundle, args[1], stdout, options)
	} else {
		runErr = runDirectDB(ctx, bundle, args[1], stdout, options)
	}
	if runErr != nil {
		fmt.Fprintf(stderr, "db: %v\n", runErr)
		return 1
	}
	return 0
}

func runXSSH(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool), mode outputMode) int {
	fs := flag.NewFlagSet("xssh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printXSSHUsage(stdout)
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: warden xssh [connection]")
		return 2
	}
	name := ""
	if fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	if name == "" && mode == outputModeNonInteractive {
		fmt.Fprintln(stderr, "xssh: non-interactive mode requires a connection")
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}

	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	ctx := context.Background()

	conns, err := cl.ListSSH(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "xssh: %v\n", err)
		return 1
	}

	for {
		var sel model.SSHConnection
		if name != "" {
			found := false
			for _, c := range conns {
				if c.Name == name {
					sel = c
					found = true
					break
				}
			}
			if !found {
				fmt.Fprintf(stderr, "xssh: connection %q not found\n", name)
				return 1
			}
		} else {
			// The picker owns its terminal session: Select enters raw mode,
			// renders, and restores the terminal before returning, so no
			// picker goroutine remains to consume input meant for the SSH
			// session. A fresh terminal session is created below for the
			// interactive SSH session.
			pickerSession, err := newTerminalSession()
			if err != nil {
				fmt.Fprintf(stderr, "xssh: %v\n", err)
				return 1
			}
			sel, err = selectXSSHConnection(pickerSession, activeSSHConnections(conns))
			if err != nil {
				fmt.Fprintf(stderr, "xssh: %v\n", err)
				return 1
			}
		}

		clientssh.WriteProgress(stderr, "Fetching credentials...")
		bundle, err := cl.GetSSHBundle(ctx, sel.ID)
		if err != nil {
			fmt.Fprintf(stderr, "xssh: %v\n", err)
			return 1
		}

		term, err := newTerminalSession()
		if err != nil {
			fmt.Fprintf(stderr, "xssh: %v\n", err)
			return 1
		}

		err = runInteractiveXSSH(ctx, bundle, term)
		if name != "" {
			if err != nil {
				var exitErr *clientssh.ExitStatusError
				if errors.As(err, &exitErr) {
					return exitErr.Status
				}
				fmt.Fprintf(stderr, "xssh: %v\n", err)
				return 1
			}
			return 0
		}

		// In picker mode, ending the remote shell or losing the SSH session
		// returns to the connection menu. Escape from the picker exits xssh.
		if err != nil {
			var exitErr *clientssh.ExitStatusError
			if !errors.As(err, &exitErr) {
				fmt.Fprintf(stderr, "xssh: %v\n", err)
			}
		}
	}
}

func runReport(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 0 || isHelp(args[0]) {
		printReportUsage(stdout)
		return 0
	}
	if args[0] != "create" {
		fmt.Fprintf(stderr, "unknown report command %q\n\n", args[0])
		printReportUsage(stderr)
		return 2
	}

	return runReportCreate(args[1:], configPath, configPathSet, stdout, stderr, lookupEnv)
}

func runReportCreate(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 0 || isHelp(args[0]) {
		printReportCreateUsage(stdout)
		return 0
	}

	project := args[0]
	fs := flag.NewFlagSet("report create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}

	title := fs.String("title", "", "report title")
	summary := fs.String("summary", "", "report summary")
	agentModel := fs.String("agent-model", "", "agent model name")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printReportCreateUsage(stdout)
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "report create does not accept extra positional arguments")
		printReportCreateUsage(stderr)
		return 2
	}
	if project == "" || *title == "" || *summary == "" || *agentModel == "" {
		fmt.Fprintln(stderr, "report create requires <project>, --title, --summary, and --agent-model")
		printReportCreateUsage(stderr)
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}

	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	reportClient := clientreport.New(cl)
	ctx := context.Background()

	r, err := reportClient.CreateReport(ctx, model.ReportRequest{
		Project:    project,
		Title:      *title,
		Summary:    *summary,
		AgentModel: *agentModel,
	})
	if err != nil {
		fmt.Fprintf(stderr, "report create: %v\n", err)
		return 1
	}

	// One-line confirmation only: report id and server timestamp, never the
	// body (title/summary). The body is intentionally not echoed.
	fmt.Fprintf(stdout, "report %d created for %s at %s\n", r.ID, r.Project, r.CreatedAt.UTC().Format(time.RFC3339))
	return 0
}

func runConfig(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool), mode outputMode) int {
	if len(args) == 0 || isHelp(args[0]) {
		printConfigUsage(stdout)
		return 0
	}
	if args[0] != "search" {
		fmt.Fprintf(stderr, "unknown config command %q\n\n", args[0])
		printConfigUsage(stderr)
		return 2
	}
	if len(args) == 2 && isFlagHelp(args[1]) {
		printConfigSearchUsage(stdout)
		return 0
	}
	if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
		fmt.Fprintln(stderr, "usage: warden config search <query>")
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}

	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	ctx := context.Background()
	sshConns, err := cl.ListSSH(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "config search: %v\n", err)
		return 1
	}
	dbConns, err := cl.ListDB(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "config search: %v\n", err)
		return 1
	}

	httpConns, err := cl.ListHTTP(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "config search: %v\n", err)
		return 1
	}
	writeConfigSearchResultsForMode(stdout, args[1], sshConns, dbConns, mode, httpConns)
	return 0
}

type configSearchScore struct {
	matched        int
	normalizedTypo float64
	exact          int
	prefix         int
	originalIndex  int
}

func writeConfigSearchResultsForMode(w io.Writer, query string, sshConns []model.SSHConnection, dbConns []model.DBConnection, mode outputMode, httpConns []model.HTTPConnection) {
	if mode == outputModeNonInteractive {
		var decorated strings.Builder
		writeConfigSearchResults(&decorated, query, sshConns, dbConns, httpConns)
		for _, line := range strings.Split(strings.TrimSuffix(decorated.String(), "\n"), "\n") {
			if line == "" || line == "SSH" || line == "DB" || line == "HTTP" {
				fmt.Fprintln(w, line)
				continue
			}
			if strings.HasPrefix(line, "├── ") {
				fmt.Fprintln(w, "- "+strings.TrimPrefix(line, "├── "))
				continue
			}
			if strings.HasPrefix(line, "└── ") {
				fmt.Fprintln(w, "- "+strings.TrimPrefix(line, "└── "))
				continue
			}
			fmt.Fprintln(w, line)
		}
		return
	}
	writeConfigSearchResults(w, query, sshConns, dbConns, httpConns)
}

func activeSSHConnections(conns []model.SSHConnection) []model.SSHConnection {
	active := make([]model.SSHConnection, 0, len(conns))
	for _, conn := range conns {
		if !conn.Archived {
			active = append(active, conn)
		}
	}
	return active
}

func writeConfigSearchResults(w io.Writer, query string, sshConns []model.SSHConnection, dbConns []model.DBConnection, httpConns []model.HTTPConnection) {
	sshNames := make(map[int64]string, len(sshConns))
	type matchedSSH struct {
		connection model.SSHConnection
		score      configSearchScore
	}
	var sshMatches []matchedSSH
	for index, conn := range sshConns {
		if conn.Archived {
			continue
		}
		sshNames[conn.ID] = conn.Name
		if score, ok := scoreConfigSearch(query, conn.Name, conn.Host); ok {
			score.originalIndex = index
			sshMatches = append(sshMatches, matchedSSH{connection: conn, score: score})
		}
	}
	sort.SliceStable(sshMatches, func(i, j int) bool {
		return lessConfigSearchScore(sshMatches[i].score, sshMatches[j].score)
	})

	type matchedDatabase struct {
		connection model.DBConnection
		name       string
		score      configSearchScore
	}
	var dbMatches []matchedDatabase
	index := 0
	for _, conn := range dbConns {
		if conn.Archived {
			continue
		}
		for _, database := range conn.Databases {
			if score, ok := scoreConfigSearch(query, conn.Name, conn.Host, database.Name); ok {
				score.originalIndex = index
				dbMatches = append(dbMatches, matchedDatabase{connection: conn, name: database.Name, score: score})
			}
			index++
		}
	}
	sort.SliceStable(dbMatches, func(i, j int) bool {
		return lessConfigSearchScore(dbMatches[i].score, dbMatches[j].score)
	})

	type matchedHTTP struct {
		connection model.HTTPConnection
		score      configSearchScore
	}
	var httpMatches []matchedHTTP
	for index, conn := range httpConns {
		if conn.Archived {
			continue
		}
		if score, ok := scoreConfigSearch(query, conn.Name, conn.Origin); ok {
			score.originalIndex = index
			httpMatches = append(httpMatches, matchedHTTP{connection: conn, score: score})
		}
	}
	sort.SliceStable(httpMatches, func(i, j int) bool { return lessConfigSearchScore(httpMatches[i].score, httpMatches[j].score) })
	if len(sshMatches) == 0 && len(dbMatches) == 0 && len(httpMatches) == 0 {
		fmt.Fprintln(w, "No matching connections.")
		return
	}

	var lines []string
	if len(sshMatches) > 0 {
		lines = append(lines, "SSH")
		for i, match := range sshMatches {
			conn := match.connection
			entry := sanitizeConfigSearchField(conn.Name) + " — " + sanitizeConfigSearchField(maskSearchHost(conn.Host))
			if conn.Note != "" {
				entry += " — Note: " + sanitizeConfigSearchField(conn.Note)
			}
			lines = append(lines, treeEntry(i, len(sshMatches), entry))
		}
	}
	if len(dbMatches) > 0 {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "DB")
		for i, match := range dbMatches {
			conn := match.connection
			database := sanitizeConfigSearchField(match.name)
			entry := sanitizeConfigSearchField(conn.Name) + "/" + database + " — " + sanitizeConfigSearchField(maskSearchHost(conn.Host)) + "/" + database
			if conn.SSHConnectionID != 0 {
				sshName, ok := sshNames[conn.SSHConnectionID]
				if !ok {
					sshName = fmt.Sprintf("unavailable (id: %d)", conn.SSHConnectionID)
				}
				entry += " — SSH: " + sanitizeConfigSearchField(sshName)
			}
			if conn.Note != "" {
				entry += " — Note: " + sanitizeConfigSearchField(conn.Note)
			}
			lines = append(lines, treeEntry(i, len(dbMatches), entry))
		}
	}
	if len(httpMatches) > 0 {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "HTTP")
		for i, match := range httpMatches {
			conn := match.connection
			entry := sanitizeConfigSearchField(conn.Name) + " — " + sanitizeConfigSearchField(maskSearchOrigin(conn.Origin))
			if conn.Note != "" {
				entry += " — Note: " + sanitizeConfigSearchField(conn.Note)
			}
			lines = append(lines, treeEntry(i, len(httpMatches), entry))
		}
	}
	fmt.Fprintln(w, strings.Join(lines, "\n"))
}

func scoreConfigSearch(query string, fields ...string) (configSearchScore, bool) {
	queryWords := configSearchWords(query)
	if len(queryWords) == 0 {
		return configSearchScore{}, strings.TrimSpace(query) == ""
	}

	targetWords := make([]string, 0)
	for _, field := range fields {
		targetWords = append(targetWords, configSearchWords(field)...)
	}

	var score configSearchScore
	for _, queryWord := range queryWords {
		best, ok := bestConfigSearchWord(queryWord, targetWords)
		if !ok {
			continue
		}
		score.matched++
		score.normalizedTypo += best.normalizedTypo
		score.exact += best.exact
		score.prefix += best.prefix
	}
	return score, score.matched > 0
}

type configSearchWordScore struct {
	normalizedTypo float64
	exact          int
	prefix         int
}

func bestConfigSearchWord(queryWord string, targetWords []string) (configSearchWordScore, bool) {
	var best configSearchWordScore
	found := false
	for _, targetWord := range targetWords {
		candidate, ok := scoreConfigSearchWord(queryWord, targetWord)
		if !ok {
			continue
		}
		if !found || lessConfigSearchWordScore(candidate, best) {
			best, found = candidate, true
		}
	}
	return best, found
}

func scoreConfigSearchWord(queryWord, targetWord string) (configSearchWordScore, bool) {
	queryWord = strings.ToLower(queryWord)
	targetWord = strings.ToLower(targetWord)
	if queryWord == "" || targetWord == "" {
		return configSearchWordScore{}, false
	}

	candidate := targetWord
	prefix := false
	if len([]rune(targetWord)) > len([]rune(queryWord)) {
		prefixRunes := []rune(targetWord)[:len([]rune(queryWord))]
		prefixDistance := fuzzy.LevenshteinDistance(queryWord, string(prefixRunes))
		if prefixDistance < fuzzy.LevenshteinDistance(queryWord, targetWord) {
			candidate = string(prefixRunes)
			prefix = true
		}
	}

	distance := fuzzy.LevenshteinDistance(queryWord, candidate)
	if distance > configSearchMaxDistance(len([]rune(queryWord))) {
		return configSearchWordScore{}, false
	}
	maxLength := len([]rune(queryWord))
	if candidateLength := len([]rune(candidate)); candidateLength > maxLength {
		maxLength = candidateLength
	}
	score := configSearchWordScore{normalizedTypo: float64(distance) / float64(maxLength)}
	if distance == 0 && !prefix {
		score.exact = 1
	}
	if prefix {
		score.prefix = 1
	}
	return score, true
}

func lessConfigSearchWordScore(a, b configSearchWordScore) bool {
	if a.normalizedTypo != b.normalizedTypo {
		return a.normalizedTypo < b.normalizedTypo
	}
	if a.exact != b.exact {
		return a.exact > b.exact
	}
	return a.prefix > b.prefix
}

func lessConfigSearchScore(a, b configSearchScore) bool {
	if a.matched != b.matched {
		return a.matched > b.matched
	}
	if a.normalizedTypo != b.normalizedTypo {
		return a.normalizedTypo < b.normalizedTypo
	}
	if a.exact != b.exact {
		return a.exact > b.exact
	}
	if a.prefix != b.prefix {
		return a.prefix > b.prefix
	}
	return a.originalIndex < b.originalIndex
}

func configSearchWords(value string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.TrimSpace(value)), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

func configSearchMaxDistance(queryLength int) int {
	if queryLength <= 1 {
		return 0
	}
	maxDistance := queryLength / 3
	if maxDistance < 1 {
		return 1
	}
	return maxDistance
}

func treeEntry(index, total int, value string) string {
	if index == total-1 {
		return "└── " + value
	}
	return "├── " + value
}

// maskSearchHost is presentation-only: matching and connection operations use
// the original profile. Colons identify IPv6 literals, whose dots are not DNS separators.
func maskSearchHost(host string) string {
	if hostname, port, err := net.SplitHostPort(host); err == nil {
		return net.JoinHostPort(maskSearchHost(hostname), port)
	}
	if strings.Contains(host, ":") {
		return host
	}
	if first, _, ok := strings.Cut(host, "."); ok {
		return first + ".*"
	}
	return host
}

func maskSearchOrigin(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return origin
	}
	host := u.Hostname()
	masked := maskSearchHost(host)
	if masked == host {
		return origin
	}
	port := u.Port()
	u.Host = masked
	if port != "" {
		u.Host = net.JoinHostPort(masked, port)
	}
	return u.String()
}

func sanitizeConfigSearchField(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch r {
		case '\x1b':
			b.WriteString(`\x1b`)
		case '\r':
			b.WriteString(`\r`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if unicode.IsControl(r) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// cpEndpoint is one parsed cp operand: a local path or a remote
// connection:path pair. connection is nil for local operands.
type cpEndpoint struct {
	path       string
	connection *model.SSHConnection
}

// cpUsageError marks a malformed endpoint operand (empty connection name
// or path). runCP reports these as usage errors with exit code 2.
type cpUsageError struct{ message string }

func (e cpUsageError) Error() string { return e.message }

// parseCPEndpoint splits a cp operand into a local path or a remote
// connection:path pair. Windows drive-letter volumes (C:\... or C:/...)
// are local paths on every host: filepath.VolumeName only recognizes them
// on Windows, so the drive-letter pattern is checked explicitly as well.
// Operands without a colon are local. For remote operands the connection
// name must match a configured profile exactly.
func parseCPEndpoint(raw string, connections []model.SSHConnection) (cpEndpoint, error) {
	if filepath.VolumeName(raw) != "" || isWindowsDrivePath(raw) {
		return cpEndpoint{path: raw}, nil
	}
	idx := strings.Index(raw, ":")
	if idx < 0 {
		return cpEndpoint{path: raw}, nil
	}
	name, path := raw[:idx], raw[idx+1:]
	if name == "" {
		return cpEndpoint{}, cpUsageError{message: fmt.Sprintf("empty connection name in %q", raw)}
	}
	if path == "" {
		return cpEndpoint{}, cpUsageError{message: fmt.Sprintf("empty path in %q", raw)}
	}
	for i := range connections {
		if connections[i].Name == name {
			return cpEndpoint{path: path, connection: &connections[i]}, nil
		}
	}
	return cpEndpoint{}, fmt.Errorf("connection %q not found", name)
}

// sameCPRemoteHost reports whether two remote cp operands refer to the same
// configured host and port. Host names are compared case-insensitively and
// without resolving them, so the preflight does not perform network work.
func sameCPRemoteHost(source, destination cpEndpoint) bool {
	if source.connection == nil || destination.connection == nil {
		return false
	}
	return source.connection.Port == destination.connection.Port &&
		strings.EqualFold(source.connection.Host, destination.connection.Host)
}

// isWindowsDrivePath reports whether raw starts with a Windows drive-letter
// volume such as C:\ or C:/.
func isWindowsDrivePath(raw string) bool {
	return len(raw) >= 3 && raw[1] == ':' &&
		(raw[0] >= 'A' && raw[0] <= 'Z' || raw[0] >= 'a' && raw[0] <= 'z') &&
		(raw[2] == '\\' || raw[2] == '/')
}

// isCPRemoteSyntax identifies an operand that requires profile lookup. A
// Windows drive path is local even on a non-Windows build, while any other
// colon remains the remote connection/path separator.
func isCPRemoteSyntax(raw string) bool {
	if filepath.VolumeName(raw) != "" || isWindowsDrivePath(raw) {
		return false
	}
	return strings.Contains(raw, ":")
}

func runCP(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 1 && isFlagHelp(args[0]) {
		printCPUsage(stdout)
		return 0
	}
	backend := agent.CopySFTP
	if len(args) > 0 && strings.HasPrefix(args[0], "--backend=") {
		backend = agent.CopyBackend(strings.TrimPrefix(args[0], "--backend="))
		if backend != agent.CopySFTP && backend != agent.CopyRsync {
			fmt.Fprintln(stderr, "cp: --backend must be rsync or sftp")
			return 2
		}
		args = args[1:]
	}
	if len(args) == 3 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: warden cp [--backend=rsync|sftp] <source> <destination>")
		return 2
	}
	if !isCPRemoteSyntax(args[0]) && !isCPRemoteSyntax(args[1]) {
		fmt.Fprintln(stderr, "cp: local-to-local copies are not supported")
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}

	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	ctx := context.Background()

	conns, err := cl.ListSSH(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "cp: %v\n", err)
		return 1
	}

	source, err := parseCPEndpoint(args[0], conns)
	if err != nil {
		return reportCPParseError(stderr, err)
	}
	destination, err := parseCPEndpoint(args[1], conns)
	if err != nil {
		return reportCPParseError(stderr, err)
	}

	if sameCPRemoteHost(source, destination) {
		fmt.Fprintf(stderr, "cp: refusing to copy between remote endpoints on same host %q:%d\n", source.connection.Host, source.connection.Port)
		return 1
	}

	if source.connection == nil && destination.connection == nil {
		fmt.Fprintln(stderr, "cp: local-to-local copies are not supported")
		return 2
	}

	if backend == agent.CopyRsync && source.connection != nil && destination.connection != nil {
		fmt.Fprintln(stderr, "cp: rsync does not support remote-to-remote copies; use --backend=sftp")
		return 2
	}

	if backend == agent.CopyRsync {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
	}
	src, err := resolveAgentCPEndpoint(source, cl, ctx, backend)
	if err != nil {
		fmt.Fprintf(stderr, "cp: %v\n", err)
		return 1
	}
	dst, err := resolveAgentCPEndpoint(destination, cl, ctx, backend)
	if err != nil {
		fmt.Fprintf(stderr, "cp: %v\n", err)
		return 1
	}

	if err := runAgentCopy(ctx, agent.CopyRequest{Source: src, Destination: dst, Backend: backend}); err != nil {
		fmt.Fprintf(stderr, "cp: %v\n", err)
		return 1
	}
	return 0
}

// reportCPParseError reports an endpoint parse failure. Malformed operands
// (empty connection name or path) are usage errors with exit 2; unknown
// connection names are lookup failures with exit 1.
func reportCPParseError(stderr io.Writer, err error) int {
	var usageErr cpUsageError
	if errors.As(err, &usageErr) {
		fmt.Fprintf(stderr, "cp: %v\n", err)
		return 2
	}
	fmt.Fprintf(stderr, "cp: %v\n", err)
	return 1
}

// resolveAgentCPEndpoint converts a parsed endpoint into the serializable
// request form consumed by the local agent. Remote endpoints fetch their
// complete transport bundle; local paths are made absolute because the
// detached agent may have a different working directory.
func resolveAgentCPEndpoint(ep cpEndpoint, cl *api.Client, ctx context.Context, backend agent.CopyBackend) (agent.CopyEndpoint, error) {
	if ep.connection == nil {
		if backend == agent.CopyRsync {
			return agent.CopyEndpoint{Path: ep.path}, nil // agent client makes this absolute without cleaning
		}
		absolute, err := filepath.Abs(ep.path)
		if err != nil {
			return agent.CopyEndpoint{}, err
		}
		return agent.CopyEndpoint{Path: absolute}, nil
	}
	bundle, err := cl.GetSSHBundle(ctx, ep.connection.ID)
	if err != nil {
		return agent.CopyEndpoint{}, err
	}
	return agent.CopyEndpoint{Path: ep.path, Bundle: &bundle}, nil
}

func runPortWatchCommand(args []string, configPath string, configPathSet bool, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 1 && isFlagHelp(args[0]) {
		printPortWatchUsage(stdout)
		return 0
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: warden port-watch <ssh-connection> <port-range-list>")
		return 2
	}
	if _, err := portwatch.ParsePortRanges(args[1]); err != nil {
		fmt.Fprintf(stderr, "port-watch: %v\n", err)
		return 2
	}

	cfg, err := loadClient(configPath, configPathSet, lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "invalid client config: %v\n", err)
		return 1
	}
	cl := api.New(cfg.APIBaseURL, &http.Client{Timeout: cfg.Timeout})
	ctx := context.Background()
	connections, err := cl.ListSSH(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "port-watch: %v\n", err)
		return 1
	}
	var id int64 = -1
	for _, connection := range connections {
		if connection.Name == args[0] {
			id = connection.ID
			break
		}
	}
	if id < 0 {
		fmt.Fprintf(stderr, "port-watch: SSH connection %q not found\n", args[0])
		return 1
	}
	bundle, err := cl.GetSSHBundle(ctx, id)
	if err != nil {
		fmt.Fprintf(stderr, "port-watch: %v\n", err)
		return 1
	}

	watchCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := runPortWatch(watchCtx, bundle, args[1], stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "port-watch: %v\n", err)
		return 1
	}
	return 0
}

// runClientUpgrade replaces this executable with the latest released client
// binary. It takes no settings and never reads or writes client config, so an
// upgrade cannot lose a configured endpoint or credential.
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

// runAgent serves the hidden lifecycle command used by the client-side agent
// startup path. It deliberately does not appear in printUsage.
func runAgent(args []string, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "serve" {
		fmt.Fprintln(stderr, "usage: warden agent serve")
		return 2
	}

	runtime, err := agent.NewRuntime()
	if err != nil {
		fmt.Fprintf(stderr, "agent: %v\n", err)
		return 1
	}
	listener, err := runtime.Listen()
	if err != nil {
		fmt.Fprintf(stderr, "agent: %v\n", err)
		return 1
	}
	defer runtime.Cleanup()

	token, err := runtime.ReadToken()
	if err != nil {
		fmt.Fprintf(stderr, "agent: %v\n", err)
		return 1
	}
	pool := agent.NewDefaultPool(time.Now, 10*time.Minute)
	if err := runAgentServe(context.Background(), listener, token, pool); err != nil {
		fmt.Fprintf(stderr, "agent: %v\n", err)
		return 1
	}
	return 0
}

func printCPUsage(w io.Writer) {
	printHelpAudience(w, `Copy an upload or download using a saved SSH connection.
Try: warden cp ./release.tar prod:/srv/releases/
`, `Discover an exact SSH name before forming a connection:path operand.
Copies may overwrite files; confirm both endpoints before running.
`)
	fmt.Fprint(w, `Copy files or directories, recursively for directories.

Usage:
  warden cp [--backend=rsync|sftp] <source> <destination>

Operands are local paths or <connection>:<path>, using an exact configured SSH
connection name. Supports upload, download, and remote-to-remote copies.
Does not support local-to-local copies or remote endpoints on the same host
and SSH port. Existing destination files may be overwritten.

SFTP is the default. --backend=rsync opts in to directory uploads or downloads
using the built-in Go client and stock rsync on the remote host. Regular source
files still use SFTP; rsync failures never retry via SFTP. A directory merge
can replace a destination file with a source subdirectory. An upload can report
success despite an uncopied file if opening the source fails. A download can
replace a file with verified bytes before reporting a permission-setting error.

Examples:
  warden cp --backend=rsync ./assets prod:/srv/assets
  warden cp ./release.tar prod:/srv/releases/
  warden cp prod:/var/log/app.log ./app.log
  warden cp staging:/srv/assets prod:/srv/assets

Discover connection names with warden -n config search "production".
Global flags such as --config must go before cp.
`)
}

func printPortWatchUsage(w io.Writer) {
	printHelpAudience(w, `Watch forwarded ports in your terminal; stop with Ctrl-C.
Try: warden port-watch prod 3000,5000-5010
`, `Use an exact SSH name. This workflow is long-running and requires
remote Linux ss; arrange interruption rather than waiting for one-shot completion.
`)
	fmt.Fprint(w, `Usage:
  warden port-watch <ssh-connection> <port-range-list>

Polls remote TCP listeners in the requested ports/ranges and forwards matching
ports to the same port on 127.0.0.1 until interrupted. The target is assumed
to be Linux and must provide the remote ss utility. Runs until Ctrl-C.

An ANSI terminal shows a table with host process names when available, host
ports, and client URLs. Closed ports stay visible for the session. Use Up/Down
to scroll one row, Left/Right to jump to the top/end, and q or Ctrl-C to quit.
Redirected output uses the plain-text forwarding log.

The port list is comma-separated ports and inclusive ranges (1-65535).
This is a long-running forwarding workflow, not a one-shot command.

Example:
  warden port-watch prod 3000,5000-5010

Use an exact configured SSH connection name; discover names with config search.
Global flags such as --config must go before port-watch.
`)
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
checksums, and replaces this executable. Client config, cached credentials,
and other files are left untouched. Set WARDEN_REPO or
WARDEN_RELEASE_BASE_URL to upgrade from a different release source.
`)
}

func loadClient(configPath string, configPathSet bool, lookupEnv func(string) (string, bool)) (config.Client, error) {
	return config.LoadClient(config.ClientOptions{
		ConfigPath:    configPath,
		ConfigPathSet: configPathSet,
		LookupEnv:     lookupEnv,
	})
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
SSH may return the remote exit status. Check stderr and status, not stdout alone.
Help is offline; -n/-i change command output, not permissions or safety checks.

`)
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Warden client: use configured SSH, database and HTTP connections through Warden Hub.

Usage:
  warden [global flags] <command> [arguments]
  warden <command> --help

Commands:
  config search <query>       Discover SSH, database and HTTP connection targets
  http METHOD CONNECTION PATH [BODY]
                             Send a request using server-held HTTP credentials
  ssh <connection> <command>  Run one remote command over SSH
  wish ssh <connection> <command>
                             Run one target command through experimental Wish
  wish xssh [connection]     Open a target shell or pick a profile through Wish
  wish db <profile>[/database] "SQL"
                             Execute SQL using Hub-held credentials through Wish
  wish http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
                             Send a request using a saved HTTP profile through Wish
  db <connection> <sql>       Execute one MySQL/MariaDB statement
  xssh [connection]           Open an interactive SSH shell (picker if omitted)
  cp <source> <destination>   Copy files/directories (SFTP by default)
  report create <project> --title <title> --summary <summary> --agent-model <name>
                             Create a project report
  port-watch <ssh-connection> <port-range-list>
                             Watch and forward remote TCP listeners until interrupted
  upgrade                    Verify and install the latest released client binary

Global flags (before the command):
  --config <path>             Client config JSON path
  -n, --non-interactive       Plain output for agents and scripts
  -i, --interactive           Terminal-oriented output; cannot combine with -n
  -h, --help                  Show help (also available after each command)

Output mode defaults to automatic TTY detection. -n changes presentation, not
permissions or SSH host-key verification; it does not make xssh headless.
With -n, DB results use tab-separated text with a column header; config search
uses SSH/DB/HTTP headings and bullet lists. With -i, they use tables and trees.
Neither format is JSON. SSH streams the remote command's output unchanged.
See command help for details and examples.
The Hub HTTP timeout is not a remote command or SQL execution deadline.
Help follows the output console TTY, independently of -n/-i.

`)
	if writerIsTerminal(w) {
		fmt.Fprint(w, `For terminal users:
  Find a saved connection: warden config search "production"
  Run a command:          warden ssh prod "uname -a"
  Query a database:       warden db prod/app "SELECT 1"
  Choose an SSH shell:   warden xssh
  Replace example names with your own. See command --help for more examples.
  Configure the Hub URL below before connecting to a remote Hub.

`)
	} else {
		fmt.Fprint(w, `For agents and scripts:
  1. Discover targets: warden -n config search "production"
  2. Use the exact returned connection name or DB connection/database target;
     do not guess hosts, credentials, or connection names.
  3. Pass the entire remote command or SQL as one quoted argument:
       warden -n ssh prod "uname -a"
       warden -n db prod/app "SELECT 1"
  Use ssh for one-shot commands; xssh needs a terminal, while port-watch runs
  until interrupted.
  Examples use placeholder connection/project names; replace them with yours.

`)
	}
	if writerIsTerminal(w) {
		fmt.Fprint(w, `Configuration:
  Default file: client.json in the OS user config directory under warden
  (usually ~/.config/warden/client.json on Linux, %APPDATA%\warden\client.json
  on Windows). A missing default file is optional; an explicit path must exist.
  JSON fields: {"api_base_url":"http://127.0.0.1:8080","timeout":"30s"}
  --config takes precedence over WARDEN_CLIENT_CONFIG for file selection.
  Environment values override JSON fields; otherwise built-in defaults apply.

Environment overrides:
  WARDEN_CLIENT_CONFIG        Client config path (when --config is not supplied)
  WARDEN_CLIENT_API_BASE_URL  Hub API URL (default http://127.0.0.1:8080)
  WARDEN_CLIENT_TIMEOUT       Hub HTTP timeout as a duration (default 30s, e.g. 1m);
                             not a remote command or SQL execution deadline
  WARDEN_REPO                Upgrade release repository (owner/repo)
  WARDEN_RELEASE_BASE_URL     Upgrade release base URL

`)
	}
	fmt.Fprint(w, `Exit status:
  0 success (including help and config search with no matches)
  1 operational/configuration failure; 2 invalid CLI usage
  SSH commands can instead return the remote command's exit status.
  Check the exit status and stderr, not just whether stdout is empty.
`)
}

func printSSHUsage(w io.Writer) {
	printHelpAudience(w, `Run a command on a saved connection, or use xssh for a shell.
Try: warden ssh prod "uname -a"
`, `Discover the exact SSH name first. Quote the complete remote command
and check its exit status; remote commands can modify the target.
`)
	fmt.Fprint(w, `Run one remote command over SSH using an exact configured SSH connection name.

Usage:
  warden ssh <connection> <command>

Pass the entire remote command as one quoted argument so your local shell does
not split it or expand remote pipes/redirects. stdout and stderr stream from
the remote command; success returns 0, otherwise the remote command's exit status
is returned when available. Connection/setup errors return 1.
SSH host-key verification still applies in non-interactive mode.

Examples:
  warden -n config search "production"
  warden -n ssh prod "uname -a"
  warden --config ./client.json -n ssh prod "df -h /"

Global flags (-n, -i, --config) must go before ssh. Use xssh for a terminal shell.
`)
}

func printDBUsage(w io.Writer) {
	printHelpAudience(w, `Query a saved database; terminal output defaults to a formatted table.
Try: warden db prod/app "SELECT 1"
`, `Discover an exact connection/database target, not the displayed host.
Use -n for tab-separated output; quote SQL and check status even with empty stdout.
`)
	fmt.Fprint(w, `Execute one SQL statement on a configured MySQL/MariaDB connection.

Usage:
  warden db <connection> <sql>
  warden db <connection>/<database> <sql>

Use an exact configured DB connection name. A bare connection uses the profile's
default database, including profiles with multiple databases. Specify
<connection>/<database> to select another configured database.
Pass the entire SQL statement as one quoted argument. Discover configured targets
with config search; a host/database result is descriptive, not a connection name.

Output:
  -n: tab-separated text with a column header, not JSON. SQL NULL is printed as
      NULL; cell control characters are replaced with spaces, so this is not a
      lossless data export. Statements without a result set produce no output.
  -i: formatted table, or Query OK for statements without a result set.
  Without either flag, output mode follows stdout TTY detection.

Examples:
  warden -n config search "production"
  warden -n db prod/app "SELECT 1"
  warden -n db prod "SHOW TABLES"

Global flags (-n, -i, --config) must go before db. SQL can modify data; -n only
changes output formatting and does not make a query read-only.
`)
}

func printXSSHUsage(w io.Writer) {
	printHelpAudience(w, `Run warden xssh to choose a saved connection interactively.
After disconnecting you return to the picker; press Esc to leave.
`, `Do not use xssh as a headless command runner, even with -n.
Use warden ssh with an exact connection name and one quoted command instead.
`)
	fmt.Fprint(w, `Open an interactive SSH shell in a terminal.

Usage:
  warden xssh [connection]

With a connection, open that exact configured SSH profile directly. Without one,
show a connection picker; after disconnecting, return to the picker (Esc exits).
A terminal is required even with -n. Non-interactive output mode requires an
explicit connection and does not turn the shell into a headless command runner.
Unknown SSH host keys prompt for confirmation; existing verification is retained.
Use ssh for one-shot commands from agents and scripts.

Examples:
  warden xssh prod
  warden -i xssh

Global flags (-n, -i, --config) must go before xssh.
`)
}

func printReportUsage(w io.Writer) {
	printReportCreateUsage(w)
}

func printReportCreateUsage(w io.Writer) {
	printHelpAudience(w, `Share a project update with a title, Markdown summary and model name.
Use your existing project name in the example below.
`, `Use the exact project name; config search discovers connections, not projects.
Put the project before flags and quote each title, summary and model value.
`)
	fmt.Fprint(w, `Create a report for a project in Warden Hub.

Usage:
  warden report create <project> --title <title> --summary <summary> --agent-model <name>

The project and all three flags are required. Put the project before the flags.
Quote titles and summaries containing spaces; --summary accepts Markdown text.
Success prints a one-line confirmation with the report ID, project, and timestamp,
not the report body.

Example:
  warden report create my-project --title "Check complete" --summary "Checks passed." --agent-model "my-model"

Global flags such as --config must go before report.
`)
}

func printConfigUsage(w io.Writer) {
	printConfigSearchUsage(w)
}

func printConfigSearchUsage(w io.Writer) {
	printHelpAudience(w, `Find your saved connections; terminal output defaults to a tree.
Try: warden config search "production"
Use the returned name with ssh, db or http.
`, `Discover targets before operating. Copy the returned connection name or
connection/database target exactly; never reconstruct a host from a masked display.
`)
	fmt.Fprint(w, `Discover configured SSH, database and HTTP targets without exposing credentials.

Usage:
  warden config search <query>

Fuzzy-search active connection names, hosts, and database names, plus HTTP origins.
Pass a non-empty query as one quoted argument. Matching uses full hosts/origins;
displayed hosts hide the suffix after the first dot (db.example.com becomes db.*).
Dotless hosts and IPv6 addresses are unchanged; HTTP schemes and ports are retained.
Results include names, masked hosts/origins, and optional notes,
not credentials. Archived profiles are excluded.

SSH results show the connection name to use with ssh, xssh, cp, or port-watch.
DB results show connection/database targets to use with db; the accompanying
host/database is descriptive, not a CLI connection target.
HTTP results show connection names to use with http; origins and notes are display-only.
-n prints SSH/DB/HTTP headings and bullet lists, not JSON; -i uses a tree layout.
No matches prints "No matching connections." and still exits successfully.

Examples:
  warden -n config search "production"
  warden -n config search "app"

Global flags (-n, -i, --config) must go before config.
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
