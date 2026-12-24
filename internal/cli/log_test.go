package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nocktechnologies/nocklock/internal/config"
	"github.com/nocktechnologies/nocklock/internal/fence/secrets"
	"github.com/nocktechnologies/nocklock/internal/logging"
	"github.com/spf13/cobra"
)

const (
	logTestSession   = "a46f3516-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	logTestTwinOne   = "bbbbbbbb-0000-4000-8000-000000000001"
	logTestTwinTwo   = "bbbbbbbb-0000-4000-8000-000000000002"
	logTestNoEvents  = "cccccccc-0000-4000-8000-000000000000"
	logTestKeychain  = "mach-lookup com.apple.SecurityServer"
	logTestPreflight = `preflight {"safe":false}`
)

// writeLogFixture writes a project whose config blocks *TOKEN* and a log
// holding one session with file, site, Keychain, preflight and variable rows,
// plus two sessions whose IDs share their first eight characters.
func writeLogFixture(t *testing.T) *logging.Logger {
	t.Helper()
	project, configPath := writeProjectConfig(t, `db = ".nock/events.db"`)
	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n[secrets]\nblock = [\"*TOKEN*\"]\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	withWorkingDir(t, project)
	logger, err := logging.NewLogger(resolvedAuditDB(t, project), project)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	base := time.Now().Add(-time.Hour)
	rows := []struct {
		session string
		typ     logging.EventType
		cat     string
		detail  string
		blocked bool
	}{
		{logTestSession, logging.EventSessionStart, "session", "start", false},
		{logTestSession, logging.EventSecretBlocked, "secret", "DEMO_API_TOKEN", true},
		{logTestSession, logging.EventSecretBlocked, "secret", "PWD", true},
		{logTestSession, logging.EventSecretBlocked, "secret", "GITHUB_TOKEN", true},
		{logTestSession, logging.EventSecretBlocked, "secret", "HOME", true},
		{logTestSession, logging.EventSecretBlocked, "secret", logTestPreflight, true},
		{logTestSession, logging.EventSecretBlocked, "secret", logTestKeychain, true},
		{logTestSession, logging.EventFileBlocked, "filesystem", "open /etc/shadow", true},
		{logTestSession, logging.EventNetworkBlocked, "network", "evil.example:443", true},
		{logTestSession, logging.EventFilePassed, "filesystem", "open README.md", false},
		{logTestSession, logging.EventSessionEnd, "session", "exit_code=0", false},
		{logTestTwinOne, logging.EventFileBlocked, "filesystem", "open /one", true},
		{logTestTwinTwo, logging.EventFileBlocked, "filesystem", "open /two", true},
	}
	for i, r := range rows {
		if err := logger.Log(logging.Event{Timestamp: base.Add(time.Duration(i) * time.Second), EventType: r.typ, Category: r.cat, Detail: r.detail, Blocked: r.blocked, SessionID: r.session}); err != nil {
			t.Fatal(err)
		}
	}
	return logger
}

// runLog runs the log command with args and returns its stdout.
func runLog(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := &cobra.Command{}
	addLogFlags(cmd.Flags())
	if err := cmd.Flags().Parse(args); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd.SetOut(&out)
	err := logCmd.RunE(cmd, nil)
	return out.String(), err
}

func TestLogSessionAcceptsIDStart(t *testing.T) {
	writeLogFixture(t)
	for _, mode := range [][]string{nil, {"--json"}, {"--stats"}, {"--stats", "--json"}} {
		full, err := runLog(t, append([]string{"--session", logTestSession}, mode...)...)
		if err != nil {
			t.Fatalf("%v full id: %v", mode, err)
		}
		short, err := runLog(t, append([]string{"--session", logTestSession[:8]}, mode...)...)
		if err != nil {
			t.Fatalf("%v short id: %v", mode, err)
		}
		// --stats prints its category map in map order; compare line sets.
		sorted := func(s string) string { l := strings.Split(s, "\n"); slices.Sort(l); return strings.Join(l, "\n") }
		if sorted(short) != sorted(full) {
			t.Errorf("%v: short id output differs from full id:\n--- short\n%s--- full\n%s", mode, short, full)
		}
		if strings.Contains(full, "No fence events") || strings.Contains(full, "Total events: 0") {
			t.Errorf("%v: full id matched nothing:\n%s", mode, full)
		}
	}
	// Below eight characters the value still matches exactly, as before.
	out, err := runLog(t, "--session", logTestSession[:7])
	if err != nil || !strings.Contains(out, "No fence events recorded") {
		t.Errorf("7-character id: out %q, err %v; want the exact-match empty answer", out, err)
	}
	// A full ID with no events answers as before.
	out, err = runLog(t, "--session", logTestNoEvents)
	if err != nil || !strings.Contains(out, "No fence events recorded") {
		t.Errorf("full id without events: out %q, err %v", out, err)
	}
}

func TestLogSessionUnknownAndAmbiguousIDStart(t *testing.T) {
	writeLogFixture(t)
	for _, mode := range [][]string{nil, {"--json"}, {"--stats"}} {
		out, err := runLog(t, append([]string{"--session", "deadbeef"}, mode...)...)
		if err == nil || !strings.Contains(err.Error(), "no session starts with deadbeef") || exitCode(err) != 1 || out != "" {
			t.Errorf("%v unknown: out %q, err %v (exit %d)", mode, out, err, exitCode(err))
		}
		out, err = runLog(t, append([]string{"--session", "bbbbbbbb"}, mode...)...)
		if err == nil || exitCode(err) != 1 || out != "" ||
			!strings.Contains(err.Error(), logTestTwinOne) || !strings.Contains(err.Error(), logTestTwinTwo) {
			t.Errorf("%v ambiguous: out %q, err %v (exit %d)", mode, out, err, exitCode(err))
		}
		// One more character picks one twin.
		out, err = runLog(t, append([]string{"--session", logTestTwinTwo[:len(logTestTwinTwo)-1] + "2"}, mode...)...)
		if err != nil || out == "" {
			t.Errorf("%v full twin id: out %q, err %v", mode, out, err)
		}
	}
}

func TestLogJSONUnchangedForFullID(t *testing.T) {
	logger := writeLogFixture(t)
	// The pre-change --json path: the same query, encoded the same way.
	sid := logTestSession
	b := true
	events, err := logger.Query(logging.QueryOptions{Limit: 1000, Descending: true, SessionID: &sid, Blocked: &b})
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	enc := json.NewEncoder(&want)
	enc.SetIndent("", "  ")
	if err := enc.Encode(events); err != nil {
		t.Fatal(err)
	}
	got, err := runLog(t, "--json", "--blocked", "--session", logTestSession)
	if err != nil {
		t.Fatal(err)
	}
	if got != want.String() {
		t.Errorf("--json changed:\n--- got\n%s--- want\n%s", got, want.String())
	}
	if !strings.Contains(got, `"PWD"`) {
		t.Errorf("--json lost a variable row:\n%s", got)
	}
}

func TestLogBlockedCollapsesVariableRows(t *testing.T) {
	writeLogFixture(t)
	lines := func(out string) []string {
		var rows []string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "  ") {
				rows = append(rows, l)
			}
		}
		return rows
	}
	footer := "Total: 8 event(s) across 1 session(s), 8 blocked, 0 passed\n"

	out, err := runLog(t, "--blocked", "--session", logTestSession[:8])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"  network_blocked: evil.example:443",
		"  file_blocked: open /etc/shadow",
		"  secret_blocked: " + logTestKeychain,
		"  secret_blocked: " + logTestPreflight,
		"  secret_blocked: 4 environment variables kept from the agent; on your block list: DEMO_API_TOKEN, GITHUB_TOKEN; the other 2 are not on the pass list (nocklock log --all lists them)",
	}
	if got := lines(out); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("default listing:\n%s\nwant rows:\n%s", out, strings.Join(want, "\n"))
	}
	if !strings.HasSuffix(out, footer) {
		t.Errorf("default footer changed:\n%s", out)
	}

	// --all is the listing as it was: one line per row, same footer.
	out, err = runLog(t, "--blocked", "--all", "--session", logTestSession)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{
		"  network_blocked: evil.example:443",
		"  file_blocked: open /etc/shadow",
		"  secret_blocked: " + logTestKeychain,
		"  secret_blocked: " + logTestPreflight,
		"  secret_blocked: HOME",
		"  secret_blocked: GITHUB_TOKEN",
		"  secret_blocked: PWD",
		"  secret_blocked: DEMO_API_TOKEN",
	}
	if got := lines(out); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("--all listing:\n%s\nwant rows:\n%s", out, strings.Join(want, "\n"))
	}
	if !strings.HasSuffix(out, footer) {
		t.Errorf("--all footer changed:\n%s", out)
	}
}

func TestWriteEnvBlockedLineWording(t *testing.T) {
	for _, tc := range []struct {
		names, block []string
		want         string
	}{
		{[]string{"PWD", "HOME"}, []string{"*TOKEN*"}, "2 environment variables kept from the agent; they are not on the pass list"},
		{[]string{"PWD"}, nil, "1 environment variable kept from the agent; it is not on the pass list"},
		{[]string{"GITHUB_TOKEN"}, []string{"*token*"}, "1 environment variable kept from the agent; on your block list: GITHUB_TOKEN ("},
		{[]string{"GITHUB_TOKEN", "PWD"}, []string{"*TOKEN*"}, "on your block list: GITHUB_TOKEN; the other 1 is not on the pass list"},
	} {
		fence, err := secrets.NewFence(nil, tc.block)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		writeEnvBlockedLine(&out, tc.names, fence)
		if !strings.Contains(out.String(), tc.want) || !strings.HasSuffix(out.String(), " (nocklock log --all lists them)\n") {
			t.Errorf("names %v block %v: %q, want it to contain %q", tc.names, tc.block, out.String(), tc.want)
		}
	}
}

func TestWriteRunSummary(t *testing.T) {
	logger := writeLogFixture(t)
	for i := 0; i < 2; i++ {
		if err := logger.Log(logging.Event{Timestamp: time.Now(), EventType: logging.EventFileBlocked, Category: "filesystem", Detail: fmt.Sprintf("open /extra%d", i), Blocked: true, SessionID: logTestSession}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ session, want string }{
		{logTestSession, "NockLock: this run recorded 3 blocked file accesses and 1 blocked site. See: nocklock log --blocked --session a46f3516\n"},
		{logTestTwinOne, "NockLock: this run recorded 1 blocked file access. See: nocklock log --blocked --session bbbbbbbb\n"},
		{logTestNoEvents, "NockLock: this run recorded no blocked file or site.\n"},
	} {
		var out bytes.Buffer
		writeRunSummary(&out, logger, tc.session)
		if out.String() != tc.want {
			t.Errorf("session %s: %q, want %q", tc.session, out.String(), tc.want)
		}
	}
	// An unreadable log prints nothing.
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	writeRunSummary(&out, logger, logTestSession)
	if out.Len() != 0 {
		t.Errorf("closed log printed %q, want nothing", out.String())
	}
}

func TestWrapPrintsClosingLine(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const line = "NockLock: this run recorded no blocked file or site.\n"
	for _, tc := range []struct {
		name        string
		args        []string
		failAuditOf logging.EventType
		code        int
		wantLine    bool
	}{
		{name: "child exits 0", args: []string{"--", exe, contractChildExitArg + "0"}, code: 0, wantLine: true},
		{name: "child exits 3", args: []string{"--", exe, contractChildExitArg + "3"}, code: 3, wantLine: true},
		{name: "session_end write fails", args: []string{"--", exe, contractChildExitArg + "0"}, failAuditOf: logging.EventSessionEnd, code: 2},
		{name: "never started", args: []string{"--require-enforced-egress", "--", exe, contractChildExitArg + "0"}, code: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", trustedStateRoot(t))
			projectRoot := resolvedTempDir(t)
			db := filepath.Join(projectRoot, "fresh", config.Dir, "events.db")
			if tc.failAuditOf != "" {
				installAuditWriteFailure(t, projectRoot, db, tc.failAuditOf)
			}
			writeTestConfig(t, projectRoot, fmt.Sprintf("[filesystem]\nroot = \"\"\n\n[network]\nallow_all = true\n\n[syscall]\nenforcement = \"off\"\n\n[logging]\ndb = %q\n", db))
			withWorkingDir(t, projectRoot)
			var stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetContext(context.Background())
			cmd.SetErr(&stderr)
			err := wrapCmd.RunE(cmd, tc.args)
			if got := exitCode(err); got != tc.code {
				t.Fatalf("exit %d (error %v), want %d", got, err, tc.code)
			}
			got := strings.Count(stderr.String(), "NockLock: this run recorded")
			if tc.wantLine && (got != 1 || !strings.HasSuffix(stderr.String(), line)) {
				t.Errorf("stderr does not end with the closing line once:\n%s", stderr.String())
			}
			if !tc.wantLine && got != 0 {
				t.Errorf("closing line printed for a run without session_end:\n%s", stderr.String())
			}
		})
	}
}
