package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"

	pkgsftp "github.com/pkg/sftp"

	clientagent "warden/internal/client/agent"
	clientdb "warden/internal/client/db"
	clientssh "warden/internal/client/ssh"
	"warden/internal/client/terminal"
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

func TestRunDBSelectsNamedDatabase(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/db-connections":
			io.WriteString(w, `[{"id":10,"name":"reporting","host":"db.example","port":3306,"username":"reader","database":"main","databases":[{"name":"main","is_default":true},{"name":"audit","is_default":false}]}]`)
		case "/api/v1/transport/db/10":
			if got := r.URL.Query().Get("database"); got != "audit" {
				t.Errorf("database query = %q, want audit", got)
			}
			io.WriteString(w, `{"host":"db.example","port":3306,"username":"reader","password":"c2VjcmV0","database":"audit"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var gotBundle model.DBBundle
	oldRunDirectDB := runDirectDB
	defer func() { runDirectDB = oldRunDirectDB }()
	runDirectDB = func(_ context.Context, bundle model.DBBundle, _ string, _ io.Writer, _ clientdb.QueryOptions) error {
		gotBundle = bundle
		return nil
	}

	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"db", "reporting/audit", "SELECT 1"}, &stdout, &stderr, lookupEnv); exitCode != 0 {
		t.Fatalf("run() exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if gotBundle.Database != "audit" {
		t.Fatalf("database = %q, want audit", gotBundle.Database)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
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
			wantUsage: "warden db <connection> <sql>",
		},
		{
			name:      "xssh",
			args:      []string{"xssh", "--help"},
			wantUsage: "warden xssh [connection]",
		},
		{
			name:      "config search",
			args:      []string{"config", "search", "--help"},
			wantUsage: "warden config search <query>",
		},
		{
			name:      "port watch",
			args:      []string{"port-watch", "--help"},
			wantUsage: "warden port-watch <ssh-connection> <port-range-list>",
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

func TestRunSSHUsesAgent(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[{"id":7,"name":"prod","host":"ssh.example","port":22,"username":"user"}]`)
		case "/api/v1/transport/ssh/7":
			io.WriteString(w, `{"target":{"id":7,"name":"prod","host":"ssh.example","port":22,"username":"user","password":"c2VjcmV0"},"jumps":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	var gotBundle model.SSHBundle
	var gotCommand string
	var gotStreams clientssh.Streams
	var calls int
	oldRunAgentSSH := runAgentSSH
	defer func() { runAgentSSH = oldRunAgentSSH }()
	runAgentSSH = func(_ context.Context, bundle model.SSHBundle, command string, streams clientssh.Streams) error {
		calls++
		gotBundle = bundle
		gotCommand = command
		gotStreams = streams
		return nil
	}

	exitCode := run([]string{"ssh", "prod", "printf exact"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	if calls != 1 {
		t.Fatalf("agent calls = %d, want 1", calls)
	}
	if gotBundle.Target.ID != 7 || gotBundle.Target.Host != "ssh.example" || string(gotBundle.Target.Password) != "secret" {
		t.Fatalf("agent bundle = %+v, want resolved connection bundle", gotBundle)
	}
	if gotCommand != "printf exact" {
		t.Fatalf("agent command = %q, want exact command", gotCommand)
	}
	if gotStreams.Stdin != os.Stdin || gotStreams.Stdout != &stdout || gotStreams.Stderr != &stderr {
		t.Fatalf("agent streams = %#v, want CLI streams", gotStreams)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunPortWatchRequiresRange(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"port-watch", "prod"}, &stdout, &stderr, func(string) (string, bool) { return "", false }); exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2; stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warden port-watch <ssh-connection> <port-range-list>") {
		t.Fatalf("stderr = %q, want port-watch usage", stderr.String())
	}
}

func TestRunPortWatchUsesSavedConnection(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[{"id":17,"name":"prod","host":"ssh.example","port":22,"username":"user"}]`)
		case "/api/v1/transport/ssh/17":
			io.WriteString(w, `{"target":{"id":17,"name":"prod","host":"ssh.example","port":22,"username":"user","password":"c2VjcmV0"},"jumps":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	oldRunPortWatch := runPortWatch
	defer func() { runPortWatch = oldRunPortWatch }()
	var gotBundle model.SSHBundle
	var gotRanges string
	runPortWatch = func(_ context.Context, bundle model.SSHBundle, ranges string, _ io.Writer, _ io.Writer) error {
		gotBundle = bundle
		gotRanges = ranges
		return nil
	}
	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"port-watch", "prod", "3000,5000-6000"}, &stdout, &stderr, lookupEnv); exitCode != 0 {
		t.Fatalf("run() exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if gotBundle.Target.ID != 17 || gotBundle.Target.Host != "ssh.example" || string(gotBundle.Target.Password) != "secret" {
		t.Fatalf("bundle = %+v, want resolved saved connection", gotBundle)
	}
	if gotRanges != "3000,5000-6000" {
		t.Fatalf("ranges = %q, want exact requested range string", gotRanges)
	}
}

func TestRunCPUsesAgent(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[
				{"id":1,"name":"source","host":"source.example","port":22,"username":"user"},
				{"id":2,"name":"destination","host":"destination.example","port":22,"username":"user"}
			]`)
		case "/api/v1/transport/ssh/1":
			io.WriteString(w, `{"target":{"id":1,"name":"source","host":"source.example","port":22,"username":"user","password":"c291cmNl"},"jumps":[]}`)
		case "/api/v1/transport/ssh/2":
			io.WriteString(w, `{"target":{"id":2,"name":"destination","host":"destination.example","port":22,"username":"user","password":"ZGVzdGluYXRpb24="},"jumps":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var requests []clientagent.CopyRequest
	oldRunAgentCopy := runAgentCopy
	defer func() { runAgentCopy = oldRunAgentCopy }()
	runAgentCopy = func(_ context.Context, requestOrSource interface{}, destination ...clientagent.CopyEndpoint) error {
		if len(destination) != 0 {
			t.Fatalf("agent copy destination operands = %#v, want request form", destination)
		}
		request, ok := requestOrSource.(clientagent.CopyRequest)
		if !ok {
			t.Fatalf("agent copy request = %T, want clientagent.CopyRequest", requestOrSource)
		}
		requests = append(requests, request)
		return nil
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"cp", "relative-source", "destination:/remote/path"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("local-to-remote exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if len(requests) != 1 {
		t.Fatalf("copy requests = %d, want 1", len(requests))
	}
	request := requests[0]
	if !filepath.IsAbs(request.Source.Path) {
		t.Fatalf("local source path = %q, want absolute", request.Source.Path)
	}
	if request.Source.Bundle != nil {
		t.Fatalf("local source bundle = %#v, want nil", request.Source.Bundle)
	}
	if request.Destination.Path != "/remote/path" || request.Destination.Bundle == nil || request.Destination.Bundle.Target.ID != 2 {
		t.Fatalf("copy destination = %#v, want remote path and destination bundle", request.Destination)
	}

	exitCode = run([]string{"cp", "source:/remote/source", "destination:/remote/destination"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("remote-to-remote exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if len(requests) != 2 {
		t.Fatalf("copy requests = %d, want 2", len(requests))
	}
	request = requests[1]
	if request.Source.Path != "/remote/source" || request.Destination.Path != "/remote/destination" {
		t.Fatalf("remote paths = %q, %q, want exact paths", request.Source.Path, request.Destination.Path)
	}
	if request.Source.Bundle == nil || request.Source.Bundle.Target.ID != 1 || request.Destination.Bundle == nil || request.Destination.Bundle.Target.ID != 2 {
		t.Fatalf("remote bundles = %#v, %#v, want source and destination bundles", request.Source.Bundle, request.Destination.Bundle)
	}

	exitCode = run([]string{"cp", "source:/remote/source", "relative-destination"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("remote-to-local exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if len(requests) != 3 || !filepath.IsAbs(requests[2].Destination.Path) {
		t.Fatalf("local destination path = %q, want absolute", requests[2].Destination.Path)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunDBRoutesTunnel(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/db-connections":
			io.WriteString(w, `[
				{"id":10,"name":"direct","host":"db.example","port":3306,"username":"user","database":"main"},
				{"id":20,"name":"tunneled","host":"db.internal","port":3306,"username":"user","database":"main","ssh_connection_id":7}
			]`)
		case "/api/v1/transport/db/10":
			io.WriteString(w, `{"host":"db.example","port":3306,"username":"user","password":"ZGlyZWN0","database":"main"}`)
		case "/api/v1/transport/db/20":
			io.WriteString(w, `{"host":"db.internal","port":3306,"username":"user","password":"dHVubmVsZWQ=","database":"main","ssh":{"target":{"id":7,"name":"bastion","host":"ssh.example","port":22,"username":"user","password":"c2VjcmV0"},"jumps":[]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var directCalls, tunneledCalls int
	var gotBundle model.DBBundle
	var gotSQL string
	var gotWriter io.Writer
	var gotOptions clientdb.QueryOptions
	oldRunDirectDB := runDirectDB
	oldRunAgentDB := runAgentDB
	defer func() {
		runDirectDB = oldRunDirectDB
		runAgentDB = oldRunAgentDB
	}()
	runDirectDB = func(_ context.Context, bundle model.DBBundle, sqlText string, out io.Writer, options clientdb.QueryOptions) error {
		directCalls++
		if bundle.SSH != nil {
			t.Errorf("direct bundle SSH = %#v, want nil", bundle.SSH)
		}
		gotSQL = sqlText
		gotWriter = out
		gotOptions = options
		return nil
	}
	runAgentDB = func(_ context.Context, bundle model.DBBundle, sqlText string, out io.Writer, options clientdb.QueryOptions) error {
		tunneledCalls++
		if bundle.SSH == nil {
			t.Errorf("tunneled bundle SSH = nil, want resolved SSH bundle")
		}
		gotBundle = bundle
		gotSQL = sqlText
		gotWriter = out
		gotOptions = options
		return nil
	}

	var stdout, stderr bytes.Buffer
	if exitCode := run([]string{"db", "direct", "SELECT 1"}, &stdout, &stderr, lookupEnv); exitCode != 0 {
		t.Fatalf("direct DB exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if directCalls != 1 || tunneledCalls != 0 {
		t.Fatalf("after direct DB direct=%d tunneled=%d, want 1/0", directCalls, tunneledCalls)
	}
	if !gotOptions.NonInteractive {
		t.Fatal("automatic output mode = interactive, want non-interactive for buffered stdout")
	}
	if exitCode := run([]string{"-i", "db", "tunneled", "SELECT 2"}, &stdout, &stderr, lookupEnv); exitCode != 0 {
		t.Fatalf("tunneled DB exitCode = %d, stderr=%q", exitCode, stderr.String())
	}
	if directCalls != 1 || tunneledCalls != 1 {
		t.Fatalf("after tunneled DB direct=%d tunneled=%d, want 1/1", directCalls, tunneledCalls)
	}
	if gotBundle.Host != "db.internal" || gotBundle.SSH == nil || gotBundle.SSH.Target.ID != 7 {
		t.Fatalf("tunneled bundle = %+v, want SSH-backed DB bundle", gotBundle)
	}
	if gotSQL != "SELECT 2" || gotWriter != &stdout {
		t.Fatalf("tunneled query = %q writer=%#v, want exact query and stdout", gotSQL, gotWriter)
	}
	if gotOptions.NonInteractive {
		t.Fatal("explicit interactive output mode = non-interactive, want interactive")
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestAgentServeHidden(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("HOME", cacheDir)
	t.Setenv("XDG_CACHE_HOME", cacheDir)

	var calls int
	oldRunAgentServe := runAgentServe
	defer func() { runAgentServe = oldRunAgentServe }()
	runAgentServe = func(_ context.Context, listener net.Listener, token []byte, pool *clientagent.Pool) error {
		calls++
		if listener == nil || len(token) != clientagent.TokenBytes || pool == nil {
			t.Errorf("agent serve arguments = listener:%v token:%d pool:%v, want initialized values", listener, len(token), pool)
		}
		return nil
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"agent", "serve"}, &stdout, &stderr, func(key string) (string, bool) {
		if key == "WARDEN_CLIENT_TIMEOUT" {
			return "not-a-duration", true
		}
		return "", false
	})
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	if calls != 1 {
		t.Fatalf("agent serve calls = %d, want 1", calls)
	}
	var usage bytes.Buffer
	printUsage(&usage)
	if strings.Contains(usage.String(), "warden agent") {
		t.Fatalf("printUsage = %q, must not advertise agent command", usage.String())
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("agent serve output stdout=%q stderr=%q, want empty", stdout.String(), stderr.String())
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

func writeConfigSearchResults(w io.Writer, query string, sshConns []model.SSHConnection, dbConns []model.DBConnection, httpConns []model.HTTPConnection) {
	writeConfigSearchResultsForMode(w, query, sshConns, dbConns, outputModeInteractive, httpConns)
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

func TestRunConfigSearch(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[
				{"id":10,"name":"prod-web","host":"edge.internal","port":22,"username":"private-ssh-user","note":"production web"},
				{"id":11,"name":"bastion","host":"prod-gateway.internal","port":22,"username":"private-bastion-user"},
				{"id":12,"name":"dev-web","host":"dev.internal","port":22,"username":"private-dev-user"}
			]`)
		case "/api/v1/db-connections":
			io.WriteString(w, `[
				{"id":20,"name":"reporting","host":"prod-db.internal","port":3306,"username":"private-db-user","database":"analytics","databases":[{"name":"analytics","is_default":true}],"ssh_connection_id":10,"note":"read-only reporting"},
				{"id":21,"name":"prod-name","host":"mysql.internal","port":3306,"username":"private-mysql-user","database":"app","databases":[{"name":"app","is_default":true}]},
				{"id":22,"name":"dev-db","host":"dev-db.internal","port":3306,"username":"private-dev-db-user","database":"dev","databases":[{"name":"dev","is_default":true}]}
			]`)
		case "/api/v1/http-connections":
			io.WriteString(w, `[]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"-n", "config", "search", "PrOd"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	const want = "SSH\n- prod-web — edge.* — Note: production web\n- bastion — prod-gateway.*\n\nDB\n- reporting/analytics — prod-db.*/analytics — SSH: prod-web — Note: read-only reporting\n- prod-name/app — mysql.*/app\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	if strings.Contains(stdout.String(), "private-ssh-user") || strings.Contains(stdout.String(), "private-db-user") || strings.Contains(stdout.String(), "private-mysql-user") {
		t.Errorf("stdout = %q, must not include usernames", stdout.String())
	}
}

func TestArchiveHidesProfilesFromSearchAndPicker(t *testing.T) {
	conns := []model.SSHConnection{{Name: "active"}, {Name: "archived", Archived: true}}
	picker := activeSSHConnections(conns)
	if len(picker) != 1 || picker[0].Name != "active" {
		t.Fatalf("picker connections = %+v", picker)
	}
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

func TestRunConfigSearchNoMatches(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[]`)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"config", "search", "missing"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	if stdout.String() != "No matching connections.\n" {
		t.Errorf("stdout = %q, want no-match message", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

// TestRunSSHEndToEnd exercises the full warden ssh path: redacted list via
// the API, transport bundle retrieval, local SSH execution, and exit status
// propagation.
func TestRunSSHEndToEnd(t *testing.T) {
	srv := newCLITestSSHServer(t, "s3cret")

	home := t.TempDir()
	t.Setenv("HOME", home)
	knownHostsDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(knownHostsDir, 0700); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(knownHostsDir, "known_hosts")
	line := knownhosts.Line([]string{srv.addr}, srv.hostKey)
	if err := os.WriteFile(knownHosts, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	startCLITestAgent(t)

	host, portStr, _ := net.SplitHostPort(srv.addr)
	port, _ := strconv.Atoi(portStr)

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, fmt.Sprintf(`[{"id":1,"name":"prod","host":%q,"port":%d,"username":"user","has_password":true,"key_pair_id":0,"proxy_host":"","proxy_port":0,"proxy_username":"","has_proxy_password":false,"jump_connection_ids":"[]"}]`, host, port))
		case "/api/v1/transport/ssh/1":
			w.Header().Set("Cache-Control", "no-store")
			io.WriteString(w, fmt.Sprintf(`{"target":{"id":1,"name":"prod","host":%q,"port":%d,"username":"user","password":%q},"jumps":[]}`, host, port, base64.StdEncoding.EncodeToString([]byte("s3cret"))))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"ssh", "prod", "echo remote-out"}, &stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, stderr = %q", exitCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), "remote-out") {
		t.Fatalf("stdout = %q, want remote output", stdout.String())
	}
}

// TestRunSSHPropagatesRemoteExitStatus verifies the CLI returns the remote
// command's exit status as its own process status.
func TestRunSSHPropagatesRemoteExitStatus(t *testing.T) {
	srv := newCLITestSSHServer(t, "s3cret")

	home := t.TempDir()
	t.Setenv("HOME", home)
	knownHosts := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(knownHosts), 0700); err != nil {
		t.Fatal(err)
	}
	line := knownhosts.Line([]string{srv.addr}, srv.hostKey)
	if err := os.WriteFile(knownHosts, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	startCLITestAgent(t)

	host, portStr, _ := net.SplitHostPort(srv.addr)
	port, _ := strconv.Atoi(portStr)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, fmt.Sprintf(`[{"id":1,"name":"prod","host":%q,"port":%d,"username":"user","has_password":true,"key_pair_id":0,"proxy_host":"","proxy_port":0,"proxy_username":"","has_proxy_password":false,"jump_connection_ids":"[]"}]`, host, port))
		case "/api/v1/transport/ssh/1":
			io.WriteString(w, fmt.Sprintf(`{"target":{"id":1,"name":"prod","host":%q,"port":%d,"username":"user","password":%q},"jumps":[]}`, host, port, base64.StdEncoding.EncodeToString([]byte("s3cret"))))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"ssh", "prod", "exit 3"}, &stdout, &stderr, lookupEnv)
	if exitCode != 3 {
		t.Fatalf("run() exitCode = %d, want 3, stderr = %q", exitCode, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
}

// TestWriteInteractiveProgressUsesGreenOutput verifies progress is green.
func TestWriteInteractiveProgressUsesGreenOutput(t *testing.T) {
	var out bytes.Buffer
	clientssh.WriteProgress(&out, "Fetching credentials...")
	if got, want := out.String(), "\x1b[32mFetching credentials...\x1b[0m\r\n"; got != want {
		t.Fatalf("WriteProgress() = %q, want %q", got, want)
	}
}

// TestRunSSHUnknownConnection verifies a missing connection name fails
// cleanly before any transport is attempted.
func TestRunSSHUnknownConnection(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ssh-connections" {
			io.WriteString(w, `[]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"ssh", "nope", "uptime"}, &stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), "not found") {
		t.Fatalf("stderr = %q, want not-found message", stderr.String())
	}
}

// TestRunDBUnknownConnection verifies a missing DB connection name fails
// cleanly before any transport is attempted.
func TestRunDBUnknownConnection(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/db-connections" {
			io.WriteString(w, `[]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"db", "nope", "SELECT 1"}, &stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), "not found") {
		t.Fatalf("stderr = %q, want not-found message", stderr.String())
	}
}

// TestRunXSSHReturnsToPickerAfterSessionEnds verifies picker mode presents
// the connection menu again after both a remote shell exit and a disconnect.
func TestRunXSSHReturnsToPickerAfterSessionEnds(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[{"id":1,"name":"prod"}]`)
		case "/api/v1/transport/ssh/1":
			io.WriteString(w, `{"target":{"id":1},"jumps":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	oldNewTerminalSession := newTerminalSession
	oldSelectXSSHConnection := selectXSSHConnection
	oldRunInteractiveXSSH := runInteractiveXSSH
	t.Cleanup(func() {
		newTerminalSession = oldNewTerminalSession
		selectXSSHConnection = oldSelectXSSHConnection
		runInteractiveXSSH = oldRunInteractiveXSSH
	})

	newTerminalSession = func() (terminal.Session, error) { return nil, nil }
	pickerCalls := 0
	selectXSSHConnection = func(_ terminal.Session, conns []model.SSHConnection) (model.SSHConnection, error) {
		pickerCalls++
		if pickerCalls < 3 {
			return conns[0], nil
		}
		return model.SSHConnection{}, errors.New("selection aborted")
	}
	sessionCalls := 0
	runInteractiveXSSH = func(context.Context, model.SSHBundle, terminal.Session) error {
		sessionCalls++
		if sessionCalls == 1 {
			return &clientssh.ExitStatusError{Status: 23}
		}
		return errors.New("remote shell failed: connection reset")
	}

	var stdout, stderr bytes.Buffer
	exitCode := runXSSH(nil, "", false, &stdout, &stderr, lookupEnv, outputModeInteractive)
	if exitCode != 1 || !strings.Contains(stderr.String(), "selection aborted") || !strings.Contains(stderr.String(), "connection reset") {
		t.Fatalf("runXSSH() = %d, stderr=%q; want SSH disconnect error and picker cancellation", exitCode, stderr.String())
	}
	if pickerCalls != 3 {
		t.Fatalf("picker calls = %d, want 3 after the SSH sessions end", pickerCalls)
	}
	if sessionCalls != 2 {
		t.Fatalf("interactive session calls = %d, want 2", sessionCalls)
	}
}

// TestRunXSSHUnknownConnection verifies a missing connection name fails
// cleanly before any transport or terminal setup.
func TestRunXSSHExplicitArchivedProfileReachesTransportEndpoint(t *testing.T) {
	transportRequested := false
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[{"id":1,"name":"retired","host":"host","port":22,"username":"u","archived":true}]`)
		case "/api/v1/transport/ssh/1":
			transportRequested = true
			http.Error(w, `{"code":"not_found","message":"connection not found"}`, http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()
	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"xssh", "retired"}, &stdout, &stderr, lookupEnv); code != 1 {
		t.Fatalf("exit code = %d, stderr=%q", code, stderr.String())
	}
	if !transportRequested {
		t.Fatal("explicit archived xssh did not request server transport bundle")
	}
	if !strings.Contains(stderr.String(), "connection not found") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunXSSHUnknownConnection(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ssh-connections" {
			io.WriteString(w, `[]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"xssh", "nope"}, &stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), "not found") {
		t.Fatalf("stderr = %q, want not-found message", stderr.String())
	}
}

// TestRunXSSHRequiresInteractiveTerminal verifies xssh fails cleanly when
// stdin is not a terminal: it must never fall back to line-buffered
// interactive mode.
func TestRunXSSHRequiresInteractiveTerminal(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal; non-terminal requirement not exercisable")
	}
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[{"id":1,"name":"prod","host":"127.0.0.1","port":22,"username":"user","has_password":true,"key_pair_id":0,"proxy_host":"","proxy_port":0,"proxy_username":"","has_proxy_password":false,"jump_connection_ids":"[]"}]`)
		case "/api/v1/transport/ssh/1":
			io.WriteString(w, `{"target":{"id":1,"name":"prod","host":"127.0.0.1","port":22,"username":"user","password":"c2VjcmV0"},"jumps":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"xssh", "prod"}, &stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1, stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("stderr = %q, want interactive-terminal error", stderr.String())
	}
}

// TestRunXSSHWithoutNameRequiresInteractiveTerminal verifies xssh without
// an explicit connection reports the picker terminal creation error when
// test stdin is not interactive, instead of falling back to buffered
// input.
func TestRunXSSHWithoutNameRequiresInteractiveTerminal(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("stdin is a terminal; non-terminal requirement not exercisable")
	}
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[{"id":1,"name":"prod","host":"127.0.0.1","port":22,"username":"user","has_password":true,"key_pair_id":0,"proxy_host":"","proxy_port":0,"proxy_username":"","has_proxy_password":false,"jump_connection_ids":"[]"}]`)
		case "/api/v1/transport/ssh/1":
			t.Errorf("transport bundle requested; picker must fail before bundle fetch")
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"xssh"}, &stdout, &stderr, lookupEnv)
	if exitCode != 2 || !strings.Contains(stderr.String(), "non-interactive mode requires a connection") {
		t.Fatalf("xssh picker error = %d, %q", exitCode, stderr.String())
	}
}

// startCLITestAgent injects a real local agent server so end-to-end CLI
// tests exercise the same IPC and pooled transport used by production. The
// runtime directory is isolated per test to avoid cross-test clients.
func startCLITestAgent(t *testing.T) func() {
	t.Helper()
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("LOCALAPPDATA", cache)

	runtime, err := clientagent.NewRuntime()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := runtime.Listen()
	if err != nil {
		t.Fatal(err)
	}
	token, err := runtime.ReadToken()
	if err != nil {
		_ = runtime.Cleanup()
		t.Fatal(err)
	}
	pool := clientagent.NewDefaultPool(time.Now, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- clientagent.Serve(ctx, listener, token, pool)
	}()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			select {
			case err := <-serveDone:
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("agent serve: %v", err)
				}
			case <-time.After(time.Second):
				_ = runtime.Cleanup()
				select {
				case err := <-serveDone:
					if err != nil && !errors.Is(err, context.Canceled) {
						t.Errorf("agent serve after cleanup: %v", err)
					}
				case <-time.After(time.Second):
					t.Errorf("agent server did not stop")
				}
			}
			_ = runtime.Cleanup()
		})
	}
	t.Cleanup(stop)
	return stop
}

// cliTestSSHServer is a minimal in-process SSH server for CLI tests. It
// serves exec requests (for ssh command tests) and the sftp subsystem
// rooted at root (for cp tests). conns counts accepted SSH connections and
// returns to zero only after every connection has fully closed.
type cliTestSSHServer struct {
	addr    string
	root    string
	hostKey ssh.PublicKey
	conns   atomic.Int64
	execs   atomic.Int64
	// cp fixture controls; set before any connection is opened.
	execEnv      []string
	execThrottle time.Duration
	stallSession func(connDone <-chan struct{}) bool
	directTCPIP  func(ssh.NewChannel)
}

func newCLITestSSHServer(t *testing.T, password string, configure ...func(*cliTestSSHServer)) *cliTestSSHServer {
	t.Helper()

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if subtle.ConstantTimeCompare(pass, []byte(password)) == 1 {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		},
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &cliTestSSHServer{addr: ln.Addr().String(), root: t.TempDir(), hostKey: signer.PublicKey()}
	for _, option := range configure {
		option(s)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func() {
				defer s.conns.Add(-1)
				s.handleConn(conn, cfg)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

// handleConn accepts one SSH connection and dispatches session channels to
// handleSession. The connection counter is decremented by the caller when
// the connection fully closes.
func (s *cliTestSSHServer) handleConn(conn net.Conn, cfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		conn.Close()
		return
	}
	defer sconn.Close()
	done := make(chan struct{})
	defer close(done)
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() == "direct-tcpip" && s.directTCPIP != nil {
			go s.directTCPIP(newCh)
			continue
		}
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		if s.stallSession != nil && s.stallSession(done) {
			continue // deliberately never reply to this channel-open request
		}
		ch, reqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, reqs)
	}
}

// handleSession answers exec requests by running the command via sh and
// reporting the exit status, and answers an sftp subsystem request by
// serving the server's root directory over the channel. The channel is
// closed by the caller of the exec path and by the SFTP server when the
// session ends.
func (s *cliTestSSHServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)

			s.execs.Add(1)
			cmd := exec.Command("sh", "-c", payload.Command)
			cmd.Dir = s.root
			cmd.Env = append(os.Environ(), s.execEnv...)
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			var input io.Reader = ch
			if s.execThrottle > 0 && strings.Contains(payload.Command, "exec rsync") {
				input = cliTestSlowReader{ch, s.execThrottle}
				cmd.Stdout = cliTestSlowWriter{ch, s.execThrottle}
			}
			// A command can exit without reading stdin. Publish that exit and
			// close the SSH channel before joining its input pump.
			status := uint32(1)
			var inputDone chan struct{}
			if childIn, err := cmd.StdinPipe(); err == nil {
				if err := cmd.Start(); err == nil {
					inputDone = make(chan struct{})
					go func() {
						defer close(inputDone)
						defer childIn.Close()
						_, _ = io.Copy(childIn, input)
					}()
					if err := cmd.Wait(); err == nil {
						status = 0
					} else if ee, ok := err.(*exec.ExitError); ok {
						status = uint32(ee.ExitCode())
					}
				}
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct {
				Status uint32
			}{Status: status}))
			ch.Close()
			if inputDone != nil {
				<-inputDone
			}
			return
		case "subsystem":
			var payload struct{ Name string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || payload.Name != "sftp" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			server, err := pkgsftp.NewServer(ch, pkgsftp.WithServerWorkingDirectory(s.root))
			if err != nil {
				ch.Close()
				return
			}
			go func() {
				defer server.Close()
				_ = server.Serve()
			}()
			return
		default:
			req.Reply(false, nil)
		}
	}
}

type cliTestSlowReader struct {
	io.Reader
	delay time.Duration
}

func (s cliTestSlowReader) Read(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.Reader.Read(p[:min(len(p), 4096)])
}

type cliTestSlowWriter struct {
	io.Writer
	delay time.Duration
}

func (s cliTestSlowWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.Writer.Write(p)
}

func TestRunReportCreateRequiresAllFlags(t *testing.T) {
	lookupEnv := func(string) (string, bool) { return "", false }

	cases := [][]string{
		{"report", "create", "demo", "--title", "t", "--summary", "s"},
		{"report", "create", "demo", "--title", "t", "--agent-model", "a"},
		{"report", "create", "demo", "--summary", "s", "--agent-model", "a"},
		{"report", "create", "", "--title", "t", "--summary", "s", "--agent-model", "a"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		exitCode := run(args, &stdout, &stderr, lookupEnv)
		if exitCode != 2 {
			t.Errorf("run(%v) exitCode = %d, want 2", args, exitCode)
		}
		if !strings.Contains(stderr.String(), "report create requires") {
			t.Errorf("run(%v) stderr = %q, want missing-flags message", args, stderr.String())
		}
	}
}

func TestRunReportCreateAPIError(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"code":"validation_error","message":"title must be 1-200 bytes"}`)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"report", "create", "demo", "--title", "t", "--summary", "s", "--agent-model", "a"},
		&stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1, stderr=%q", exitCode, stderr.String())
	}
	if !strings.Contains(stderr.String(), "validation_error") {
		t.Fatalf("stderr = %q, want validation_error surfaced", stderr.String())
	}
	if strings.Contains(stderr.String(), "title must be 1-200 bytes") == false {
		t.Fatalf("stderr = %q, want server message", stderr.String())
	}
}

func TestRunReportCreateSuccess(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/reports" || r.Method != http.MethodPost {
			t.Errorf("got %s %s, want POST /api/v1/reports", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"id":11,"project":"demo","title":"t","summary":"s","agent_model":"a","created_at":"2026-08-21T10:00:00Z"}`)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"report", "create", "demo", "--title", "t", "--summary", "s", "--agent-model", "a"},
		&stdout, &stderr, lookupEnv)
	if exitCode != 0 {
		t.Fatalf("run() exitCode = %d, want 0, stderr=%q", exitCode, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "11") || !strings.Contains(out, "2026-08-21T10:00:00Z") {
		t.Fatalf("stdout = %q, want confirmation with report id and created_at", out)
	}
	if strings.Contains(out, `"summary"`) || strings.Contains(out, `"title"`) {
		t.Fatalf("stdout = %q, must not echo report body", out)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunReportCreateUnknownCommand(t *testing.T) {
	lookupEnv := func(string) (string, bool) { return "", false }

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"report", "list"}, &stdout, &stderr, lookupEnv)
	if exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2", exitCode)
	}
	if !strings.Contains(stderr.String(), "unknown report command") {
		t.Fatalf("stderr = %q, want unknown-command message", stderr.String())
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
	if !strings.Contains(stdout.String(), "warden cp [--backend=rsync|sftp] <source> <destination>") {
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

func TestRunCPRejectsLocalToLocal(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ssh-connections" {
			io.WriteString(w, `[]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"cp", "a", "b"}, &stdout, &stderr, lookupEnv)
	if exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2, stderr=%q", exitCode, stderr.String())
	}
}

func TestRunCPRejectsLocalToLocalBeforeConfigOrAPICall(t *testing.T) {
	var apiCalls atomic.Int64
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		http.Error(w, "unexpected API request", http.StatusInternalServerError)
	}))
	defer apiSrv.Close()

	var configLookups atomic.Int64
	lookupEnv := func(key string) (string, bool) {
		configLookups.Add(1)
		switch key {
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "not-a-duration", true
		default:
			return "", false
		}
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"cp", "local-source", "local-destination"}, &stdout, &stderr, lookupEnv)
	if exitCode != 2 {
		t.Fatalf("run() exitCode = %d, want 2, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "local-to-local copies are not supported") {
		t.Fatalf("stderr = %q, want local-to-local usage error", stderr.String())
	}
	if got := configLookups.Load(); got != 0 {
		t.Fatalf("config lookups: got %d, want 0", got)
	}
	if got := apiCalls.Load(); got != 0 {
		t.Fatalf("API calls: got %d, want 0", got)
	}
}

func TestRunCPRejectsSameRemoteHostBeforeTransport(t *testing.T) {
	var bundleCalls atomic.Int64
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, `[
				{"id":101,"name":"source","host":"HP-SERVER","port":22,"username":"user"},
				{"id":202,"name":"destination","host":"hp-server","port":22,"username":"user"}
			]`)
		case "/api/v1/transport/ssh/101", "/api/v1/transport/ssh/202":
			bundleCalls.Add(1)
			http.Error(w, "transport must not be requested for same-host copies", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"cp", "source:/tmp/source", "destination:/tmp/destination"}, &stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "same host") {
		t.Fatalf("stderr = %q, want same-host rejection", stderr.String())
	}
	if got := bundleCalls.Load(); got != 0 {
		t.Fatalf("transport bundle calls: got %d, want 0", got)
	}
}

func TestParseCPEndpointRecognizesWindowsVolume(t *testing.T) {
	ep, err := parseCPEndpoint(`C:\tmp\file`, nil)
	if err != nil {
		t.Fatalf("parseCPEndpoint() error = %v", err)
	}
	if ep.connection != nil {
		t.Fatalf("parseCPEndpoint() connection = %v, want nil (local)", ep.connection)
	}
	if ep.path != `C:\tmp\file` {
		t.Fatalf("parseCPEndpoint() path = %q, want %q", ep.path, `C:\tmp\file`)
	}
}

func TestRunCPRejectsUnknownConnection(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ssh-connections" {
			io.WriteString(w, `[]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiSrv.Close()

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "HOME":
			return t.TempDir(), true
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"cp", "missing:/tmp/file", "local"}, &stdout, &stderr, lookupEnv)
	if exitCode != 1 {
		t.Fatalf("run() exitCode = %d, want 1", exitCode)
	}
	if !strings.Contains(stderr.String(), `cp: connection "missing" not found`) {
		t.Fatalf("stderr = %q, want not-found message", stderr.String())
	}
}

func startCPEndToEndFixture(t *testing.T, srcSrv, dstSrv *cliTestSSHServer) (func(...string) (string, string, int), func()) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	knownHosts := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(knownHosts), 0o700); err != nil {
		t.Fatal(err)
	}
	var hosts strings.Builder
	for _, srv := range []*cliTestSSHServer{srcSrv, dstSrv} {
		hosts.WriteString(knownhosts.Line([]string{srv.addr}, srv.hostKey))
		hosts.WriteString("\n")
	}
	if err := os.WriteFile(knownHosts, []byte(hosts.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	stopAgent := startCLITestAgent(t)

	srcHost, srcPortStr, _ := net.SplitHostPort(srcSrv.addr)
	srcPort, _ := strconv.Atoi(srcPortStr)
	dstHost, dstPortStr, _ := net.SplitHostPort(dstSrv.addr)
	dstPort, _ := strconv.Atoi(dstPortStr)

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ssh-connections":
			io.WriteString(w, fmt.Sprintf(`[
				{"id":1,"name":"source","host":%q,"port":%d,"username":"user","has_password":true,"key_pair_id":0,"proxy_host":"","proxy_port":0,"proxy_username":"","has_proxy_password":false,"jump_connection_ids":"[]"},
				{"id":2,"name":"destination","host":%q,"port":%d,"username":"user","has_password":true,"key_pair_id":0,"proxy_host":"","proxy_port":0,"proxy_username":"","has_proxy_password":false,"jump_connection_ids":"[]"}
			]`, srcHost, srcPort, dstHost, dstPort))
		case "/api/v1/transport/ssh/1":
			w.Header().Set("Cache-Control", "no-store")
			io.WriteString(w, fmt.Sprintf(`{"target":{"id":1,"name":"source","host":%q,"port":%d,"username":"user","password":%q},"jumps":[]}`, srcHost, srcPort, base64.StdEncoding.EncodeToString([]byte("s3cret"))))
		case "/api/v1/transport/ssh/2":
			w.Header().Set("Cache-Control", "no-store")
			io.WriteString(w, fmt.Sprintf(`{"target":{"id":2,"name":"destination","host":%q,"port":%d,"username":"user","password":%q},"jumps":[]}`, dstHost, dstPort, base64.StdEncoding.EncodeToString([]byte("s3cret"))))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(apiSrv.Close)
	t.Setenv("WARDEN_CLIENT_API_BASE_URL", apiSrv.URL)
	t.Setenv("WARDEN_CLIENT_TIMEOUT", "10s")

	lookupEnv := func(key string) (string, bool) {
		switch key {
		case "WARDEN_CLIENT_API_BASE_URL":
			return apiSrv.URL, true
		case "WARDEN_CLIENT_TIMEOUT":
			return "10s", true
		}
		return "", false
	}

	return func(args ...string) (stdout, stderr string, exitCode int) {
		t.Helper()
		var out, errOut bytes.Buffer
		exitCode = run(args, &out, &errOut, lookupEnv)
		return out.String(), errOut.String(), exitCode
	}, stopAgent
}

// TestRunCPEndToEnd covers the unchanged default SFTP behavior in all directions.
func TestRunCPEndToEnd(t *testing.T) {
	srcSrv := newCLITestSSHServer(t, "s3cret")
	dstSrv := newCLITestSSHServer(t, "s3cret")
	runCP, stopAgent := startCPEndToEndFixture(t, srcSrv, dstSrv)

	// Local -> remote: a missing destination becomes the copied root, and
	// the copy recurses into subdirectories preserving mode bits.
	localSrc := filepath.Join(t.TempDir(), "local-src")
	if err := os.MkdirAll(filepath.Join(localSrc, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localSrc, "hello.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localSrc, "sub", "deep.txt"), []byte("deep"), 0o644); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, exitCode := runCP("cp", localSrc, "source:dest")
	if exitCode != 0 {
		t.Fatalf("local->remote exitCode = %d, stderr = %q", exitCode, stderr)
	}
	if stdout != "" {
		t.Fatalf("local->remote stdout = %q, want empty", stdout)
	}
	assertCLIRemoteFile(t, srcSrv.root, "dest/hello.txt", "hi", 0o600)
	assertCLIRemoteFile(t, srcSrv.root, "dest/sub/deep.txt", "deep", 0o644)

	// A source directory is placed beneath an existing destination
	// directory, preserving pre-existing entries.
	if err := os.MkdirAll(filepath.Join(srcSrv.root, "dest2"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(srcSrv.root, "dest2", "marker.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, exitCode = runCP("cp", localSrc, "source:dest2")
	if exitCode != 0 {
		t.Fatalf("local->remote existing-dir exitCode = %d, stderr = %q", exitCode, stderr)
	}
	if stdout != "" {
		t.Fatalf("local->remote existing-dir stdout = %q, want empty", stdout)
	}
	assertCLIRemoteFile(t, srcSrv.root, "dest2/local-src/hello.txt", "hi", 0o600)
	assertCLIRemoteFile(t, srcSrv.root, "dest2/local-src/sub/deep.txt", "deep", 0o644)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("pre-existing destination entries must be preserved: %v", err)
	}

	// A regular file source is also placed beneath an existing destination
	// directory using its basename.
	fileSrc := filepath.Join(t.TempDir(), "single-local.txt")
	if err := os.WriteFile(fileSrc, []byte("file placement"), 0o640); err != nil {
		t.Fatal(err)
	}
	fileDestDir := filepath.Join(srcSrv.root, "file-dest")
	if err := os.MkdirAll(fileDestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, exitCode = runCP("cp", "--backend=sftp", fileSrc, "source:file-dest")
	if exitCode != 0 {
		t.Fatalf("file into existing dir exitCode = %d, stderr = %q", exitCode, stderr)
	}
	if stdout != "" {
		t.Fatalf("file into existing dir stdout = %q, want empty", stdout)
	}
	assertCLIRemoteFile(t, fileDestDir, "single-local.txt", "file placement", 0o640)

	// Destination overwrite: a file copy replaces an existing remote file
	// and its mode.
	single := filepath.Join(t.TempDir(), "single.txt")
	if err := os.WriteFile(single, []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcSrv.root, "dest", "hello.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, exitCode = runCP("cp", single, "source:dest/hello.txt")
	if exitCode != 0 {
		t.Fatalf("overwrite exitCode = %d, stderr = %q", exitCode, stderr)
	}
	if stdout != "" {
		t.Fatalf("overwrite stdout = %q, want empty", stdout)
	}
	assertCLIRemoteFile(t, srcSrv.root, "dest/hello.txt", "new", 0o640)

	// Remote -> local: bytes, placement, and modes survive the return trip.
	out := filepath.Join(t.TempDir(), "out")
	stdout, stderr, exitCode = runCP("cp", "source:dest", out)
	if exitCode != 0 {
		t.Fatalf("remote->local exitCode = %d, stderr = %q", exitCode, stderr)
	}
	if stdout != "" {
		t.Fatalf("remote->local stdout = %q, want empty", stdout)
	}
	assertCLILocalFile(t, filepath.Join(out, "hello.txt"), "new", 0o640)
	assertCLILocalFile(t, filepath.Join(out, "sub", "deep.txt"), "deep", 0o644)

	// Remote -> remote: bytes relay through the local client.
	stdout, stderr, exitCode = runCP("cp", "source:dest", "destination:import")
	if exitCode != 0 {
		t.Fatalf("remote->remote exitCode = %d, stderr = %q", exitCode, stderr)
	}
	if stdout != "" {
		t.Fatalf("remote->remote stdout = %q, want empty", stdout)
	}
	assertCLIRemoteFile(t, dstSrv.root, "import/hello.txt", "new", 0o640)
	assertCLIRemoteFile(t, dstSrv.root, "import/sub/deep.txt", "deep", 0o644)

	if srcSrv.execs.Load() != 0 || dstSrv.execs.Load() != 0 {
		t.Fatal("default and explicit SFTP must not start remote shell commands")
	}
	// Stop the intentionally injected agent before checking that its pooled
	// SSH graphs have closed.
	stopAgent()
	waitForCLIConnectionsClosed(t, srcSrv)
	waitForCLIConnectionsClosed(t, dstSrv)
}

// assertCLIRemoteFile verifies content and mode of a file served by the CLI
// test SSH server's SFTP root.
func assertCLIRemoteFile(t *testing.T, root, rel, want string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat %s: %v", rel, err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Fatalf("mode of %s: got %v, want %v", rel, got, mode)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", rel, err)
	}
	if string(data) != want {
		t.Fatalf("content of %s: got %q, want %q", rel, data, want)
	}
}

// assertCLILocalFile verifies content and mode of a local file.
func assertCLILocalFile(t *testing.T, path, want string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Fatalf("mode of %s: got %v, want %v", path, got, mode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	if string(data) != want {
		t.Fatalf("content of %s: got %q, want %q", path, data, want)
	}
}

// waitForCLIConnectionsClosed waits until every accepted SSH connection on
// the server has fully closed, proving the CLI tore down its transports.
func waitForCLIConnectionsClosed(t *testing.T, srv *cliTestSSHServer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.conns.Load() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("SSH connections did not close; still %d open", srv.conns.Load())
}
