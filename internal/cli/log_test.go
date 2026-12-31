package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
	logTestTwinOne   = "bbbbbbbb-1000-4000-8000-000000000001"
	logTestTwinTwo   = "bbbbbbbb-2000-4000-8000-000000000002"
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
		{logTestTwinTwo, logging.EventFilePassed, "filesystem", "open /two-passed", false},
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
	assertOtherUUIDFormsRefused(t)
}

// assertOtherUUIDFormsRefused checks that each spelling of logTestNoEvents
// that uuid.Validate accepts, other than the 36-character form wrap records,
// answers "no session starts with" and exits 1, in every output mode.
func assertOtherUUIDFormsRefused(t *testing.T) {
	t.Helper()
	forms := []string{
		"{" + logTestNoEvents + "}",
		"urn:uuid:" + logTestNoEvents,
		strings.ReplaceAll(logTestNoEvents, "-", ""),
	}
	for _, mode := range [][]string{nil, {"--json"}, {"--stats"}} {
		for _, id := range forms {
			out, err := runLog(t, append([]string{"--session", id}, mode...)...)
			if err == nil || !strings.Contains(err.Error(), "no session starts with "+id) || exitCode(err) != 1 || out != "" {
				t.Errorf("%v id %q: out %q, err %v (exit %d)", mode, id, out, err, exitCode(err))
			}
		}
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
		// A start past the shared eight characters, short of the full ID,
		// picks one twin.
		out, err = runLog(t, append([]string{"--session", logTestTwinTwo[:10]}, mode...)...)
		// The twins hold different event counts, so --stats of the wrong
		// twin fails too.
		picked := strings.Contains(out, "/two")
		if slices.Contains(mode, "--stats") {
			picked = slices.Contains(strings.Split(out, "\n"), "Total events: 2")
		}
		if err != nil || strings.Contains(out, "/one") || !picked {
			t.Errorf("%v twin start %s: out %q, err %v", mode, logTestTwinTwo[:10], out, err)
		}
	}
}

func TestLogSessionIDStartWithoutDatabase(t *testing.T) {
	project, _ := writeProjectConfig(t, `db = ".nock/events.db"`)
	withWorkingDir(t, project)
	if _, err := os.Stat(resolvedAuditDB(t, project)); !os.IsNotExist(err) {
		t.Fatalf("test setup: the event database exists or cannot be checked: %v", err)
	}
	for _, mode := range [][]string{nil, {"--json"}, {"--stats"}} {
		out, err := runLog(t, append([]string{"--session", "deadbeef"}, mode...)...)
		if err == nil || !strings.Contains(err.Error(), "no session starts with deadbeef") || exitCode(err) != 1 || out != "" {
			t.Errorf("%v unknown start: out %q, err %v (exit %d)", mode, out, err, exitCode(err))
		}
		for _, id := range []string{"", logTestSession[:7], logTestSession} {
			out, err := runLog(t, append([]string{"--session", id}, mode...)...)
			if err != nil || !strings.Contains(out, "No fence events recorded") {
				t.Errorf("%v id %q: out %q, err %v; want the empty-log answer", mode, id, out, err)
			}
		}
	}
	assertOtherUUIDFormsRefused(t)
	if _, err := os.Stat(resolvedAuditDB(t, project)); !os.IsNotExist(err) {
		t.Errorf("log created the event database: %v", err)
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
		"  secret_blocked: 4 environment variables kept from the agent; on your block list: DEMO_API_TOKEN, GITHUB_TOKEN; the other 2 are not on your block list (add --all to list them)",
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

// TestLogBlockedShowsIncompleteReportsRow: --blocked also lists the
// file_passed row that says blocked-file reports were cut off, in the text and
// with --json, filtered by --session and --since like the blocked rows. The row
// stays not blocked, so the blocked count does not change, and other
// file_passed rows stay out (the control that the filter still filters).
func TestLogBlockedShowsIncompleteReportsRow(t *testing.T) {
	logger := writeLogFixture(t)
	const oldSession = "dddddddd-0000-4000-8000-000000000000"
	for _, e := range []logging.Event{
		{Timestamp: time.Now().Add(-30 * time.Minute), EventType: logging.EventFilePassed, Category: "filesystem", Detail: logging.ReportsIncompleteDetail, SessionID: logTestTwinOne},
		{Timestamp: time.Now().Add(-48 * time.Hour), EventType: logging.EventFilePassed, Category: "filesystem", Detail: logging.ReportsIncompleteDetail, SessionID: oldSession},
	} {
		if err := logger.Log(e); err != nil {
			t.Fatal(err)
		}
	}
	cutLine := "  file_passed: " + logging.ReportsIncompleteDetail + "\n"

	out, err := runLog(t, "--blocked", "--session", logTestTwinOne)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, cutLine) || !strings.Contains(out, "  file_blocked: open /one\n") {
		t.Errorf("--blocked for a cut run does not list the cut row with the blocked row:\n%s", out)
	}
	if !strings.HasSuffix(out, "Total: 2 event(s) across 1 session(s), 1 blocked, 1 passed\n") {
		t.Errorf("the cut row changed the blocked count:\n%s", out)
	}

	out, err = runLog(t, "--blocked", "--session", logTestTwinTwo)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "file_passed:") || !strings.Contains(out, "  file_blocked: open /two\n") {
		t.Errorf("--blocked for a complete run lists a passed row or misses its blocked row:\n%s", out)
	}

	out, err = runLog(t, "--blocked", "--json", "--session", logTestTwinOne)
	if err != nil {
		t.Fatal(err)
	}
	var events []logging.Event
	if err := json.Unmarshal([]byte(out), &events); err != nil {
		t.Fatalf("--json output: %v\n%s", err, out)
	}
	var cut int
	for _, e := range events {
		if e.Detail == logging.ReportsIncompleteDetail {
			cut++
			if e.Blocked || e.EventType != logging.EventFilePassed {
				t.Errorf("cut row in --json is %s blocked=%v, want file_passed, not blocked", e.EventType, e.Blocked)
			}
		}
	}
	if cut != 1 || len(events) != 2 {
		t.Errorf("--json --blocked rows = %d with %d cut rows, want 2 with 1:\n%s", len(events), cut, out)
	}

	out, err = runLog(t, "--blocked")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out, cutLine); got != 2 {
		t.Errorf("--blocked lists %d cut rows, want 2:\n%s", got, out)
	}
	if strings.Contains(out, "open /two-passed") || strings.Contains(out, "open README.md") {
		t.Errorf("--blocked lists an ordinary passed row:\n%s", out)
	}
	out, err = runLog(t, "--blocked", "--since", "2h")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out, cutLine); got != 1 {
		t.Errorf("--blocked --since 2h lists %d cut rows, want 1 (the 48h-old one is out):\n%s", got, out)
	}
}

// fileReportDetail returns a Linux file_blocked detail as the collector
// writes it, with the given report values and an observed program.
func fileReportDetail(path, operation, reason string) string {
	quote := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	return `{"version":1,"report":{"type":"fs","action":"blocked","path":` + quote(path) +
		`,"operation":` + quote(operation) + `,"reason":` + quote(reason) +
		`,"timestamp":"t"},"connection_peer":{"credentials_status":"captured","credentials":{"pid":7,"uid":1000,"gid":1000},"executable":{"status":"observed","path":"/usr/bin/curl"}}}`
}

func TestLogFileBlockedReadsAsOneLine(t *testing.T) {
	project, _ := writeProjectConfig(t, `db = ".nock/events.db"`)
	withWorkingDir(t, project)
	logger, err := logging.NewLogger(resolvedAuditDB(t, project), project)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	full := fileReportDetail("/home/me/notes/private.txt", "open", "outside allowed directory")
	noReason := fileReportDetail("/etc/shadow", "open", "")
	bare := fileReportDetail("/srv/bare", "", "")
	escape := fileReportDetail("/tmp/a\x1b[31mb", "open", "denied")
	backspace := fileReportDetail("/tmp/real\bfake", "open", "denied")
	zeroWidth := fileReportDetail("/tmp/a\u200bb", "open", "denied")
	spaced := fileReportDetail("/srv/my notes.txt", "open", "denied")
	accented := fileReportDetail("/srv/café/résumé.txt", "open", "denied")
	byName := fileReportDetail("/srv/Notes by Kevin.txt", "open", "denied")
	undecodable := `{"version":1,"report":{"path":"/cut"`
	macOS := "file-read-data /Users/me/.ssh/id_rsa"
	legacy := "op=open path=/old reason=denied path"
	rows := []struct {
		typ    logging.EventType
		cat    string
		detail string
	}{
		{logging.EventFileBlocked, "filesystem", full},
		{logging.EventFileBlocked, "filesystem", noReason},
		{logging.EventFileBlocked, "filesystem", bare},
		{logging.EventFileBlocked, "filesystem", escape},
		{logging.EventFileBlocked, "filesystem", backspace},
		{logging.EventFileBlocked, "filesystem", zeroWidth},
		{logging.EventFileBlocked, "filesystem", spaced},
		{logging.EventFileBlocked, "filesystem", accented},
		{logging.EventFileBlocked, "filesystem", byName},
		{logging.EventFileBlocked, "filesystem", undecodable},
		{logging.EventFileBlocked, "filesystem", macOS},
		{logging.EventFileBlocked, "filesystem", legacy},
		// Only file_blocked rows are read as reports.
		{logging.EventNetworkBlocked, "network", full},
	}
	base := time.Now().Add(-time.Hour)
	for i, r := range rows {
		if err := logger.Log(logging.Event{Timestamp: base.Add(time.Duration(i) * time.Second), EventType: r.typ, Category: r.cat, Detail: r.detail, Blocked: true, SessionID: logTestSession}); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(args ...string) []string {
		t.Helper()
		out, err := runLog(t, args...)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(out, "Total: 13 event(s) across 1 session(s), 13 blocked, 0 passed\n") {
			t.Errorf("footer changed:\n%s", out)
		}
		var got []string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "  ") {
				got = append(got, l)
			}
		}
		return got
	}

	want := []string{
		"  network_blocked: " + full,
		"  file_blocked: " + legacy,
		"  file_blocked: " + macOS,
		"  file_blocked: " + undecodable,
		// A normal space, accented letters and " by " print as the one line.
		"  file_blocked: /srv/Notes by Kevin.txt (open, denied)",
		"  file_blocked: /srv/café/résumé.txt (open, denied)",
		"  file_blocked: /srv/my notes.txt (open, denied)",
		// A rune unicode.IsPrint rejects prints the raw row.
		"  file_blocked: " + zeroWidth,
		"  file_blocked: " + backspace,
		"  file_blocked: " + escape,
		"  file_blocked: /srv/bare",
		"  file_blocked: /etc/shadow (open)",
		"  file_blocked: /home/me/notes/private.txt (open, outside allowed directory)",
	}
	if got := listed("--blocked"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("listing:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// --all keeps every raw row.
	var raw []string
	for i := len(rows) - 1; i >= 0; i-- {
		raw = append(raw, "  "+string(rows[i].typ)+": "+rows[i].detail)
	}
	if got := listed("--blocked", "--all"); strings.Join(got, "\n") != strings.Join(raw, "\n") {
		t.Errorf("--all listing:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(raw, "\n"))
	}
}

func TestWriteEnvBlockedLineWording(t *testing.T) {
	for _, tc := range []struct {
		names, block []string
		noFence      bool
		want         string
	}{
		{names: []string{"PWD", "HOME"}, block: []string{"*TOKEN*"}, want: "2 environment variables kept from the agent; none is on your block list (add --all to list them)"},
		{names: []string{"PWD"}, want: "1 environment variable kept from the agent; it is not on your block list (add --all to list it)"},
		{names: []string{"GITHUB_TOKEN"}, block: []string{"*token*"}, want: "1 environment variable kept from the agent; on your block list: GITHUB_TOKEN (add --all to list it)"},
		{names: []string{"GITHUB_TOKEN", "PWD"}, block: []string{"*TOKEN*"}, want: "2 environment variables kept from the agent; on your block list: GITHUB_TOKEN; the other 1 is not on your block list (add --all to list them)"},
		{names: []string{"GITHUB_TOKEN", "PWD", "HOME"}, block: []string{"*TOKEN*"}, want: "3 environment variables kept from the agent; on your block list: GITHUB_TOKEN; the other 2 are not on your block list (add --all to list them)"},
		{names: []string{"GITHUB_TOKEN", "PWD"}, noFence: true, want: "2 environment variables kept from the agent (add --all to list them)"},
		{names: []string{"PWD"}, noFence: true, want: "1 environment variable kept from the agent (add --all to list it)"},
	} {
		var fence *secrets.Fence
		if !tc.noFence {
			var err error
			if fence, err = secrets.NewFence(nil, tc.block); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		writeEnvBlockedLine(&out, tc.names, fence)
		if want := "  secret_blocked: " + tc.want + "\n"; out.String() != want {
			t.Errorf("names %v block %v nil fence %v: %q, want %q", tc.names, tc.block, tc.noFence, out.String(), want)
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
	if err := logger.Log(logging.Event{Timestamp: time.Now(), EventType: logging.EventNetworkBlocked, Category: "network", Detail: "evil.example:443", Blocked: true, SessionID: logTestTwinTwo}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ session, want string }{
		{logTestSession, "NockLock: this run recorded 3 blocked file accesses and 1 blocked site request. See: nocklock log --blocked --session " + logTestSession + "\n"},
		{logTestTwinOne, "NockLock: this run recorded 1 blocked file access. See: nocklock log --blocked --session " + logTestTwinOne + "\n"},
		{logTestTwinTwo, "NockLock: this run recorded 1 blocked file access and 1 blocked site request. See: nocklock log --blocked --session " + logTestTwinTwo + "\n"},
		{logTestNoEvents, "NockLock: this run recorded no blocked file or site.\n"},
	} {
		var out bytes.Buffer
		writeRunSummary(&out, logger, tc.session, false)
		if out.String() != tc.want {
			t.Errorf("session %s: %q, want %q", tc.session, out.String(), tc.want)
		}
	}
	// When reports were cut off, the line must not say that nothing was blocked.
	var cut bytes.Buffer
	writeRunSummary(&cut, logger, logTestNoEvents, true)
	const cutWarning = "NockLock: warning: the run ended before every report of a blocked file was read; the record may be incomplete.\n"
	if cut.String() != cutWarning {
		t.Errorf("reports cut: %q, want %q", cut.String(), cutWarning)
	}
	// An unreadable log prints no count, but still the warning.
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	writeRunSummary(&out, logger, logTestSession, false)
	if out.Len() != 0 {
		t.Errorf("closed log printed %q, want nothing", out.String())
	}
	writeRunSummary(&out, logger, logTestSession, true)
	if out.String() != cutWarning {
		t.Errorf("closed log, reports cut: %q, want %q", out.String(), cutWarning)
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

// A stderr whose reader closes while the child runs must not let SIGPIPE from
// the closing line replace the child's exit code. It runs in a subprocess: the
// signal kills the process.
func TestWrapClosingLineKeepsExitCodeOnClosedStderr(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", trustedStateRoot(t))
	projectRoot := resolvedTempDir(t)
	db := filepath.Join(projectRoot, "fresh", config.Dir, "events.db")
	writeTestConfig(t, projectRoot, fmt.Sprintf("[filesystem]\nroot = \"\"\n\n[network]\nallow_all = true\n\n[syscall]\nenforcement = \"off\"\n\n[logging]\ndb = %q\n", db))
	started := filepath.Join(projectRoot, "started")
	release := filepath.Join(projectRoot, "release")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// The child signals that it runs, then waits until the reader is gone. The
	// loop is bounded so the shell ends by itself (exit 9) if the test stops early.
	script := `: > "$0"; i=0; while [ ! -e "$1" ]; do i=$((i+1)); [ "$i" -gt 3000 ] && exit 9; sleep 0.01; done; exit 3`
	cmd := exec.Command(exe, contractExecuteArg, "wrap", "--", "/bin/sh", "-c", script, started, release)
	cmd.Dir = projectRoot
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal("child did not start")
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var exitErr *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("wrap returned %v, want exit status 3", err)
	}
}
