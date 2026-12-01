package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"warden/internal/configsearch"
	"warden/internal/model"
	"warden/internal/upgrade"
)

func TestResolveOutputMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		nonInteractive bool
		interactive    bool
		stdoutIsTTY    bool
		wantMode       outputMode
		wantErr        bool
	}{
		{name: "auto tty", stdoutIsTTY: true, wantMode: outputModeInteractive},
		{name: "auto pipe", stdoutIsTTY: false, wantMode: outputModeNonInteractive},
		{name: "explicit non-interactive", nonInteractive: true, stdoutIsTTY: true, wantMode: outputModeNonInteractive},
		{name: "explicit interactive", interactive: true, stdoutIsTTY: false, wantMode: outputModeInteractive},
		{name: "conflicting flags", nonInteractive: true, interactive: true, wantErr: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			mode, err := resolveOutputMode(tc.nonInteractive, tc.interactive, tc.stdoutIsTTY)
			if tc.wantErr {
				if err == nil {
					t.Fatal("resolveOutputMode error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveOutputMode: %v", err)
			}
			if mode != tc.wantMode {
				t.Fatalf("resolveOutputMode mode = %v, want %v", mode, tc.wantMode)
			}
		})
	}
}

func TestRunRejectsConflictingOutputModes(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"-n", "-i", "db", "prod", "SELECT 1"}, &stdout, &stderr, func(string) (string, bool) {
		return "", false
	})
	if exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2; stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "cannot combine") {
		t.Fatalf("stderr = %q, want conflicting-mode error", stderr.String())
	}
}

func TestParseDBReference(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		input       string
		wantProfile string
		wantDB      string
		wantErr     bool
	}{
		{name: "profile only", input: "prod", wantProfile: "prod"},
		{name: "named database", input: "prod/audit", wantProfile: "prod", wantDB: "audit"},
		{name: "empty profile", input: "", wantErr: true},
		{name: "empty database", input: "prod/", wantErr: true},
		{name: "multiple separators", input: "prod/audit/extra", wantErr: true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			profile, database, err := parseDBReference(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseDBReference(%q) error = nil, want error", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseDBReference(%q): %v", tc.input, err)
			}
			if profile != tc.wantProfile || database != tc.wantDB {
				t.Fatalf("parseDBReference(%q) = (%q, %q), want (%q, %q)", tc.input, profile, database, tc.wantProfile, tc.wantDB)
			}
		})
	}
}

func TestRunHelpCommandsSkipArgAndConfigValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantUsage string
	}{
		{
			name:      "ssh",
			args:      []string{"ssh", "--help"},
			wantUsage: "warden ssh <connection> <command>",
		},
		{
			name:      "db",
			args:      []string{"db", "--help"},
			wantUsage: "db <profile>[/database] \"SQL\"",
		},
		{
			name:      "xssh",
			args:      []string{"xssh", "--help"},
			wantUsage: "warden xssh [connection]",
		},
		{
			name:      "config search",
			args:      []string{"config", "search", "--help"},
			wantUsage: "config search <query>",
		},
		{
			name:      "port watch",
			args:      []string{"port-watch", "--help"},
			wantUsage: "port-watch <active-SSH-profile> <port-ranges>",
		},
	}

	lookupEnv := func(string) (string, bool) {
		return "not-a-duration", true
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout bytes.Buffer
			var stderr bytes.Buffer
			exitCode := run(tc.args, &stdout, &stderr, lookupEnv)
			if exitCode != 0 {
				t.Fatalf("run(%v) exitCode = %d, want 0, stderr=%q", tc.args, exitCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.wantUsage) {
				t.Fatalf("run(%v) stdout = %q, want usage containing %q", tc.args, stdout.String(), tc.wantUsage)
			}
			if stderr.Len() != 0 {
				t.Fatalf("run(%v) stderr = %q, want empty", tc.args, stderr.String())
			}
		})
	}
}

func TestRunXSSHRejectsRemovedAcceptNewFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"xssh", "--accept-new", "prod"}, &stdout, &stderr, func(string) (string, bool) { return "", false }); exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2; stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "flag provided but not defined") {
		t.Fatalf("stderr = %q, want removed-flag error", stderr.String())
	}
}

func TestRunXSSHHelpOmitsAcceptNewFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"xssh", "--help"}, &stdout, &stderr, func(string) (string, bool) { return "", false }); exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0; stderr=%q", exitCode, stderr.String())
	}
	if strings.Contains(stdout.String(), "--accept-new") {
		t.Fatalf("xssh help = %q, must not mention removed --accept-new flag", stdout.String())
	}
}

func TestRunPortWatchRequiresRange(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"port-watch", "prod"}, &stdout, &stderr, func(string) (string, bool) { return "", false }); exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2; stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "port-watch <active-SSH-profile> <port-ranges>") {
		t.Fatalf("stderr = %q, want port-watch usage", stderr.String())
	}
}

func TestRunRejectsEmptyExplicitConfigFlag(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := run([]string{"--config=", "ssh", "prod", "uptime"}, &stdout, &stderr, emptyLookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("run() stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--config") {
		t.Fatalf("run() stderr = %q, want --config error", stderr.String())
	}
}

func emptyLookupEnv(string) (string, bool) {
	return "", false
}

func writeConfigSearchResultsForMode(w io.Writer, query string, sshConns []model.SSHConnection, dbConns []model.DBConnection, mode outputMode, httpConns []model.HTTPConnection) {
	if err := configsearch.Write(w, query, sshConns, dbConns, httpConns, mode == outputModeInteractive); err != nil {
		panic(err)
	}
}

func writeConfigSearchResults(w io.Writer, query string, sshConns []model.SSHConnection, dbConns []model.DBConnection, httpConns []model.HTTPConnection) {
	if err := configsearch.Write(w, query, sshConns, dbConns, httpConns, true); err != nil {
		panic(err)
	}
}

func TestConfigSearchMaskingPreservesControlEscaping(t *testing.T) {
	for _, mode := range []outputMode{outputModeNonInteractive, outputModeInteractive} {
		var out bytes.Buffer
		writeConfigSearchResultsForMode(&out, "",
			[]model.SSHConnection{{Name: "ssh\nname", Host: "edge.example.com", Note: "note\x1b[2J\u0085"}},
			[]model.DBConnection{{Name: "db\tname", Host: "db.example.com", Databases: []model.DatabaseInfo{{Name: "app\rname", IsDefault: true}}}}, mode,
			[]model.HTTPConnection{{Name: "http\nname", Origin: "http://localhost\x1b[2J", Note: "note\x1b[2J\u0085"}})
		for _, want := range []string{"ssh\\nname — edge.*", "db\\tname/app\\rname — db.*/app\\rname", "http\\nname — http://localhost\\x1b[2J", "note\\x1b[2J\\u0085"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("mode %d missing escaped field %q: %q", mode, want, out.String())
			}
		}
		if strings.ContainsAny(out.String(), "\x1b\r\t\u0085") {
			t.Fatalf("raw controls in output: %q", out.String())
		}
	}
}

func TestConfigSearchRejectsMalformedHostDisplay(t *testing.T) {
	for _, mode := range []outputMode{outputModeNonInteractive, outputModeInteractive} {
		for _, host := range []string{
			"db.internal.example:3306:3306", "db.internal.example:notaport", "db.internal.example:65536",
			"db.internal.example:+3306", "db.internal.example:0", "db.internal.example:", ":3306", "[db.internal.example]:3306",
			"api_v2:65536", "api_v2:8080:8080",
			"[fe80::1%lan0]:bogus", "fe80::1%lan0:bogus", "user@internal.example", "db..internal.example", "/private/path",
		} {
			t.Run(fmt.Sprintf("%d/%s", mode, host), func(t *testing.T) {
				var out bytes.Buffer
				writeConfigSearchResultsForMode(&out, "profile", nil,
					[]model.DBConnection{{Name: "profile", Host: host, Databases: []model.DatabaseInfo{{Name: "app"}}}}, mode, nil)
				prefix := "- "
				if mode == outputModeInteractive {
					prefix = "└── "
				}
				if want := "DB\n" + prefix + "profile/app — <invalid host>/app\n"; out.String() != want {
					t.Fatalf("output = %q, want %q", out.String(), want)
				}
			})
		}
	}
}

func TestConfigSearchEscapesBidiControls(t *testing.T) {
	const controls = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
	const escaped = `\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069`
	const text = "日本語 العربية فارسی\u200cمتن café"
	for _, mode := range []outputMode{outputModeNonInteractive, outputModeInteractive} {
		var out bytes.Buffer
		writeConfigSearchResultsForMode(&out, "profile",
			[]model.SSHConnection{{Name: "profile", Host: "localhost", Note: text + controls}}, nil, mode, nil)
		prefix := "- "
		if mode == outputModeInteractive {
			prefix = "└── "
		}
		if want := "SSH\n" + prefix + "profile — localhost — Note: " + text + escaped + "\n"; out.String() != want {
			t.Fatalf("mode %d: output = %q, want %q", mode, out.String(), want)
		}
	}
}

func TestConfigSearchMasksDisplayOnly(t *testing.T) {
	for _, mode := range []outputMode{outputModeNonInteractive, outputModeInteractive} {
		for _, tc := range []struct{ host, origin, maskedHost, maskedOrigin string }{
			{"db.hidden.example", "https://api.hidden.example:8443", "db.*", "https://api.*:8443"},
			{"123.456.7.89", "http://123.456.7.89:8080", "123.*", "http://123.*:8080"},
			{"localhost", "http://localhost:8080", "localhost", "http://localhost:8080"},
			{"api_v2:8080", "http://api_v2:8080", "api_v2:8080", "http://api_v2:8080"},
			{"api_v2.hidden.example:8080", "http://api_v2.hidden.example:8080", "api_v2.*:8080", "http://api_v2.*:8080"},
			{"db.example.com:3306", "https://api.example.com", "db.*:3306", "https://api.*"},
			{"[2001:db8::1]:22", "http://[2001:db8::1]", "[2001:db8::1]:22", "http://[2001:db8::1]"},
			{"2001:db8::1", "https://[2001:db8::1]:8443", "2001:db8::1", "https://[2001:db8::1]:8443"},
			{"fe80::1%eth0.1", "http://[fe80::1%25eth0.1]", "fe80::1%eth0.1", "http://[fe80::1%25eth0.1]"},
			{"[fe80::1%eth0.1]:22", "http://[fe80::1%25eth0.1]:80", "[fe80::1%eth0.1]:22", "http://[fe80::1%25eth0.1]:80"},
			{"[fe80::1]", "http://[fe80::1]", "[fe80::1]", "http://[fe80::1]"},
			{"db.hidden.example.:3306", "https://api.hidden.example.", "db.*:3306", "https://api.*"},
			{"büro.hidden.example", "https://api.hidden.example", "büro.*", "https://api.*"},
			{"::ffff:192.0.2.1", "http://[::ffff:192.0.2.1]", "::ffff:192.0.2.1", "http://[::ffff:192.0.2.1]"},
		} {
			t.Run(fmt.Sprintf("%d/%s", mode, tc.host), func(t *testing.T) {
				ssh := []model.SSHConnection{{Name: "ssh.name", Host: tc.host, Note: "unchanged.note\ntext"}}
				db := []model.DBConnection{{Name: "db.name", Host: tc.host, Note: "unchanged.note\ntext", Databases: []model.DatabaseInfo{{Name: "app.name", IsDefault: true}}}}
				httpConns := []model.HTTPConnection{{Name: "http.name", Origin: tc.origin, Note: "unchanged.note\ntext"}}
				var out bytes.Buffer
				writeConfigSearchResultsForMode(&out, "", ssh, db, mode, httpConns)
				for _, want := range []string{"ssh.name — " + tc.maskedHost, "db.name/app.name — " + tc.maskedHost + "/app.name", "http.name — " + tc.maskedOrigin, "Note: unchanged.note\\ntext"} {
					if !strings.Contains(out.String(), want) {
						t.Errorf("missing %q in %s", want, out.String())
					}
				}
				if strings.Contains(out.String(), "hidden.example") {
					t.Error("hidden host suffix leaked")
				}
				for _, query := range []string{tc.host, tc.origin, "hidden"} {
					if query == "hidden" && !strings.Contains(tc.host, "hidden") {
						continue
					}
					out.Reset()
					writeConfigSearchResultsForMode(&out, query, ssh, db, mode, httpConns)
					names := []string{"ssh.name", "db.name/app.name", "http.name"}
					if query == tc.host {
						names = names[:2]
					} else if query == tc.origin {
						names = names[2:]
					}
					for _, name := range names {
						if !strings.Contains(out.String(), name) {
							t.Errorf("full host query %q did not match %s: %s", query, name, out.String())
						}
					}
				}
				if ssh[0].Host != tc.host || db[0].Host != tc.host || httpConns[0].Origin != tc.origin {
					t.Fatal("display mutated underlying profiles")
				}
			})
		}
	}
}

func TestArchiveHidesProfilesFromSearch(t *testing.T) {
	conns := []model.SSHConnection{{Name: "active"}, {Name: "archived", Archived: true}}
	var out bytes.Buffer
	writeConfigSearchResults(&out, "archived", conns, []model.DBConnection{{Name: "old-db", Host: "db", Archived: true, Databases: []model.DatabaseInfo{{Name: "archive", IsDefault: true}}}}, nil)
	if strings.Contains(out.String(), "archived") || strings.Contains(out.String(), "old-db") {
		t.Fatalf("archived profiles in search output: %q", out.String())
	}
}

func TestWriteConfigSearchResultsRanksWordMatchesAndTypoDistance(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "prd web", []model.SSHConnection{
		{Name: "prod-web", Host: "edge.internal"},
		{Name: "staging-web", Host: "stage.internal"},
		{Name: "prod-api", Host: "api.internal"},
	}, nil, nil)

	const want = "SSH\n├── prod-web — edge.*\n├── staging-web — stage.*\n└── prod-api — api.*\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestWriteConfigSearchResultsRanksDatabaseWordsWithinDBSection(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "analytcs", nil, []model.DBConnection{
		{
			Name: "warehouse", Host: "db.internal",
			Databases: []model.DatabaseInfo{{Name: "analytics", IsDefault: true}},
		},
		{
			Name: "reporting", Host: "db.internal",
			Databases: []model.DatabaseInfo{{Name: "analysis", IsDefault: true}},
		},
	}, nil)

	const want = "DB\n├── warehouse/analytics — db.*/analytics\n└── reporting/analysis — db.*/analysis\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestWriteConfigSearchResultsDoesNotSearchNotes(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "production", []model.SSHConnection{{
		Name: "prod", Host: "edge.internal", Note: "production web",
	}}, nil, nil)

	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
}

func TestWriteConfigSearchResultsExcludesWordsBeyondTypoTolerance(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "production", []model.SSHConnection{
		{Name: "prod", Host: "edge.internal"},
	}, nil, nil)

	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
}

func TestWriteConfigSearchResultsDoesNotFuzzyMatchUnrelatedSingleCharacter(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "x", []model.SSHConnection{
		{Name: "prod", Host: "edge.internal"},
	}, nil, nil)

	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
}

func TestWriteConfigSearchResultsIgnoresPunctuationOnlyQuery(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "!!!", []model.SSHConnection{
		{Name: "prod", Host: "edge.internal"},
	}, nil, nil)

	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
}

func TestWriteConfigSearchResultsMatchesConfiguredDatabaseNames(t *testing.T) {
	dbConns := []model.DBConnection{{
		Name: "warehouse", Host: "db.internal",
		Databases: []model.DatabaseInfo{
			{Name: "orders", IsDefault: true},
			{Name: "audit", IsDefault: false},
		},
	}}

	tests := []struct {
		query string
		want  string
	}{
		{query: "orders", want: "DB\n└── warehouse/orders — db.*/orders\n"},
		{query: "AUDIT", want: "DB\n└── warehouse/audit — db.*/audit\n"},
		{query: "warehouse", want: "DB\n├── warehouse/orders — db.*/orders\n└── warehouse/audit — db.*/audit\n"},
	}
	for _, tc := range tests {
		t.Run(tc.query, func(t *testing.T) {
			var stdout bytes.Buffer
			writeConfigSearchResults(&stdout, tc.query, nil, dbConns, nil)

			if stdout.String() != tc.want {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.want)
			}
		})
	}
}

func TestWriteConfigSearchResultsIgnoresLegacyDatabaseField(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "legacy", nil, []model.DBConnection{{
		Name: "warehouse", Host: "db.internal", Database: "legacy",
		Databases: []model.DatabaseInfo{{Name: "orders", IsDefault: true}},
	}}, nil)

	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
}

func TestWriteConfigSearchResultsIgnoresLegacyDatabaseFieldWithoutCanonicalList(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "legacy", nil, []model.DBConnection{{
		Name: "warehouse", Host: "db.internal", Database: "legacy",
	}}, nil)

	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
}

func TestWriteConfigSearchResultsEscapesControlCharacters(t *testing.T) {
	var stdout bytes.Buffer
	writeConfigSearchResults(&stdout, "bad", []model.SSHConnection{{
		ID: 1, Name: "bad\nname", Host: "host", Note: "note\x1b[2J\b\u0085",
	}}, nil, nil)

	const want = "SSH\n└── bad\\nname — host — Note: note\\x1b[2J\\u0008\\u0085\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestRunClientUpgradeRejectsArguments(t *testing.T) {
	oldRunUpgrade := runUpgrade
	defer func() { runUpgrade = oldRunUpgrade }()
	called := false
	runUpgrade = func(context.Context, upgrade.Kind, upgrade.Options) (upgrade.Result, error) {
		called = true
		return upgrade.Result{}, nil
	}

	for _, args := range [][]string{
		{"upgrade", "extra"},
		{"upgrade", "client"},
	} {
		var stdout, stderr bytes.Buffer
		exitCode := run(args, &stdout, &stderr, emptyLookupEnv)
		if exitCode != 2 {
			t.Errorf("run(%v) exitCode = %d, want 2, stderr=%q", args, exitCode, stderr.String())
		}
		if !strings.Contains(stderr.String(), "usage: warden upgrade") {
			t.Errorf("run(%v) stderr = %q, want upgrade usage", args, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("run(%v) stdout = %q, want empty", args, stdout.String())
		}
	}
	if called {
		t.Fatal("runUpgrade called for invalid arguments")
	}
}

func TestRunClientUpgradeReportsSuccess(t *testing.T) {
	oldRunUpgrade := runUpgrade
	defer func() { runUpgrade = oldRunUpgrade }()

	var gotKind upgrade.Kind
	var gotOptions upgrade.Options
	runUpgrade = func(_ context.Context, kind upgrade.Kind, opts upgrade.Options) (upgrade.Result, error) {
		gotKind = kind
		gotOptions = opts
		return upgrade.Result{Asset: "warden-linux-amd64", ExecutablePath: "/usr/local/bin/warden"}, nil
	}

	// The config path is deliberately set to a file that does not exist:
	// upgrade must not read client config, and no key beyond the release
	// overrides may be requested.
	var requestedKeys []string
	lookupEnv := func(key string) (string, bool) {
		requestedKeys = append(requestedKeys, key)
		switch key {
		case "WARDEN_REPO":
			return "acme/warden", true
		case "WARDEN_RELEASE_BASE_URL":
			return "https://mirror.example/releases/latest/download", true
		case "WARDEN_CLIENT_CONFIG":
			return filepath.Join(t.TempDir(), "missing-client.json"), true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"upgrade"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	if gotKind != upgrade.Client {
		t.Fatalf("runUpgrade kind = %v, want upgrade.Client", gotKind)
	}
	if gotOptions.Repo != "acme/warden" {
		t.Errorf("runUpgrade repo = %q, want acme/warden", gotOptions.Repo)
	}
	if gotOptions.ReleaseBaseURL != "https://mirror.example/releases/latest/download" {
		t.Errorf("runUpgrade release base = %q, want env override", gotOptions.ReleaseBaseURL)
	}
	out := stdout.String()
	if !strings.Contains(out, "warden-linux-amd64") || !strings.Contains(out, "/usr/local/bin/warden") {
		t.Fatalf("stdout = %q, want asset and executable path", out)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	for _, key := range requestedKeys {
		if strings.HasPrefix(key, "WARDEN_CLIENT_") {
			t.Errorf("upgrade requested client config key %q, want none", key)
		}
	}
}

func TestRunClientUpgradeReportsScheduledReplacement(t *testing.T) {
	oldRunUpgrade := runUpgrade
	defer func() { runUpgrade = oldRunUpgrade }()

	const status = `C:\Warden [test] & 100%\.warden.exe.upgrade-1234.log`
	runUpgrade = func(_ context.Context, _ upgrade.Kind, _ upgrade.Options) (upgrade.Result, error) {
		return upgrade.Result{Asset: "warden.exe", ExecutablePath: `C:\Tools\warden.exe`, Scheduled: true, StatusPath: status}, nil
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"upgrade"}, &stdout, &stderr, emptyLookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "warden.exe") || !strings.Contains(out, "scheduled") {
		t.Fatalf("stdout = %q, want scheduled replacement message", out)
	}
	if strings.Contains(out, "replaced") {
		t.Fatalf("stdout = %q, must not claim the running executable was replaced", out)
	}
	if !strings.Contains(out, status) {
		t.Fatalf("stdout = %q, want the replacement status path %q", out, status)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunClientUpgradeReportsFailure(t *testing.T) {
	oldRunUpgrade := runUpgrade
	defer func() { runUpgrade = oldRunUpgrade }()

	runUpgrade = func(context.Context, upgrade.Kind, upgrade.Options) (upgrade.Result, error) {
		return upgrade.Result{}, errors.New("checksum mismatch for warden-linux-amd64")
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"upgrade"}, &stdout, &stderr, emptyLookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1, stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warden upgrade: checksum mismatch") {
		t.Fatalf("stderr = %q, want prefixed upgrade error", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on failure", stdout.String())
	}
}

func TestRunClientUpgradeHelp(t *testing.T) {
	for _, args := range [][]string{
		{"upgrade", "help"},
		{"upgrade", "-h"},
		{"upgrade", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		exitCode := run(args, &stdout, &stderr, emptyLookupEnv)
		if exitCode != 0 {
			t.Fatalf("run(%v) exitCode = %d, want 0, stderr=%q", args, exitCode, stderr.String())
		}
		if !strings.Contains(stdout.String(), "warden upgrade") {
			t.Fatalf("run(%v) stdout = %q, want upgrade usage", args, stdout.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("run(%v) stderr = %q, want empty", args, stderr.String())
		}
	}
}

func TestRunCPHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"cp", "--help"}, &stdout, &stderr, emptyLookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), "warden cp [--] <source> <destination>") {
		t.Fatalf("stdout = %q, want cp usage", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunCPRejectsWrongArgumentCount(t *testing.T) {
	lookupEnv := func(string) (string, bool) { return "", false }

	for _, args := range [][]string{
		{"cp"},
		{"cp", "a"},
		{"cp", "a", "b", "c"},
	} {
		var stdout, stderr bytes.Buffer
		exitCode := run(args, &stdout, &stderr, lookupEnv)
		if exitCode != 2 {
			t.Errorf("run(%v) exitCode = %d, want 2, stderr=%q", args, exitCode, stderr.String())
		}
	}
}

func TestRemovedCommandsAreNotAliases(t *testing.T) {
	for _, args := range [][]string{
		{"wish", "ssh", "--help"}, {"wish", "xssh"}, {"wish", "db"}, {"wish", "http"}, {"wish", "cp"}, {"wish", "port-watch"}, {"wish", "config", "search"},
		{"agent", "serve"}, {"__warden-rsync", "source", "dest"}, {"report", "create"}, {"reports"}, {"project"}, {"projects"},
	} {
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut, func(name string) (string, bool) {
			t.Fatalf("removed command looked up %s", name)
			return "", false
		})
		if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), fmt.Sprintf("unknown command %q", args[0])) {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, &out, &errOut)
		}
	}
}

func TestXSSHRequiresTerminalBeforeReadingConfig(t *testing.T) {
	for _, args := range [][]string{{"xssh"}, {"xssh", "prod"}, {"-i", "xssh", "prod"}, {"-n", "xssh"}} {
		var out, diag bytes.Buffer
		if code := run(args, &out, &diag, func(name string) (string, bool) {
			t.Fatalf("nonterminal xssh looked up %s", name)
			return "", false
		}); code != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "requires an interactive terminal") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, &out, &diag)
		}
	}
}

func TestHostedCommandsRejectMisplacedFlagsBeforeConnecting(t *testing.T) {
	for _, args := range [][]string{
		{"ssh", "--config", "malformed"},
		{"xssh", "--config", "malformed"},
		{"db", "--config", "SELECT 1"},
		{"http", "--config", "malformed", "GET", "service", "/"},
		{"cp", "--config", "service:remote"},
		{"port-watch", "--config", "2222"},
		{"config", "search", "-n"},
	} {
		var out, diag bytes.Buffer
		var loaded bool
		code := run(args, &out, &diag, func(name string) (string, bool) {
			loaded = true
			// A set but invalid address cannot try the network on regression.
			return "", true
		})
		if code != 2 || loaded || out.Len() != 0 || diag.Len() == 0 {
			t.Errorf("%v: code=%d looked up config=%t stdout=%q stderr=%q", args, code, loaded, &out, &diag)
		}
	}
}
