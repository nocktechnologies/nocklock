//go:build darwin

package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nocktechnologies/nocklock/internal/config"
	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/logging"
	"github.com/spf13/cobra"

	_ "modernc.org/sqlite"
)

// TestWrapMacOSFilesystemFenceRecordsOneEngagedState proves the wrap command,
// not merely the component helper, records precisely one filesystem-fence
// state after a Seatbelt profile is accepted and before its child runs.
func TestWrapMacOSFilesystemFenceRecordsOneEngagedState(t *testing.T) {
	requireSandboxExecForWrap(t)

	project := t.TempDir()
	policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
	writeTestConfig(t, project, policy)
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	if err := wrapCmd.RunE(cmd, []string{"--", "/usr/bin/true"}); err != nil {
		t.Fatalf("wrap should launch an allowed command under Seatbelt: %v", err)
	}

	// The event log lives in the audit state directory outside the project
	// (config.AuditStateDir), so resolve it the way the CLI does.
	dbPath := resolvedAuditDB(t, project)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer db.Close()

	states := macOSFilesystemFenceStates(t, db)
	if len(states) != 1 {
		t.Fatalf("expected exactly one macOS filesystem fence state, got %d: %q", len(states), states)
	}
	if !strings.Contains(states[0], "ENGAGED") || !strings.Contains(states[0], "Seatbelt root-write confinement applied") {
		t.Fatalf("expected an engaged Seatbelt state record, got %q", states[0])
	}
}

// TestWrapMacOSConfineHomeReads proves the opt-in profile through wrap, including
// metadata, Git, explicit grants, sensitive denies, an alternate-case home
// spelling, and the default-off control.
func TestWrapMacOSConfineHomeReads(t *testing.T) {
	requireSandboxExecForWrap(t)
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("home dir: %v", err)
	}
	base, err := os.MkdirTemp(home, ".nocklock-home-read-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	project := filepath.Join(base, "project")
	outside := filepath.Join(base, "outside")
	shared := filepath.Join(base, "shared")
	secret := filepath.Join(project, "secret")
	for _, dir := range []string{project, outside, shared, secret} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	insideFile := filepath.Join(project, "inside.txt")
	outsideFile := filepath.Join(outside, "outside.txt")
	sharedFile := filepath.Join(shared, "shared.txt")
	secretFile := filepath.Join(secret, "secret.txt")
	// Stdout is checked for this marker; it appears in no fixture pathname.
	const marker = "confined-content-q7z"
	for _, path := range []string{insideFile, outsideFile, sharedFile, secretFile} {
		if err := os.WriteFile(path, []byte(marker), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The profile names the canonical home; APFS also resolves the same file
	// through other letter cases (/uSERS/<USER>/... for /Users/<user>/...).
	canonicalOutside, err := filepath.EvalSymlinks(outsideFile)
	if err != nil {
		t.Fatal(err)
	}
	altOutsideFile := swapASCIICase(canonicalOutside)
	if got, err := os.ReadFile(altOutsideFile); err != nil || string(got) != marker {
		t.Fatalf("alternate-case spelling %q does not reach the fixture unsandboxed (case-sensitive volume?): err=%v, content=%q", altOutsideFile, err, got)
	}
	if out, err := exec.Command("git", "-C", project, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
	policy = strings.Replace(policy, "confine_home_reads = false", "confine_home_reads = true", 1)
	policy = strings.Replace(policy, "read_allow = []", "read_allow = ["+strconv.Quote(shared)+"]", 1)
	policy = strings.Replace(policy, "deny = [\n", "deny = [\n    "+strconv.Quote(secret)+",\n", 1)
	writeTestConfig(t, project, policy)
	withWorkingDir(t, project)
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome) // Must not move the passwd-home boundary.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	run := func(args ...string) error {
		t.Helper()
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		return wrapCmd.RunE(cmd, append([]string{"--"}, args...))
	}
	read := func(path string) error {
		return run("/bin/cat", path)
	}
	readOutput := func(path string) (string, error) {
		var err error
		out := captureStdout(t, func() { err = read(path) })
		return out, err
	}
	for _, path := range []string{outsideFile, altOutsideFile} {
		if out, err := readOutput(path); err == nil || strings.Contains(out, marker) {
			t.Fatalf("FENCE FAILED OPEN: outside-home-root data read of %q succeeded (err=%v, stdout=%q)", path, err, out)
		}
	}
	if err := run("/usr/bin/stat", "-f", "%N", outsideFile); err != nil {
		t.Fatalf("outside-root metadata failed: %v", err)
	}
	// The root and the grant still read under their canonical spellings.
	for _, path := range []string{insideFile, sharedFile} {
		if out, err := readOutput(path); err != nil || !strings.Contains(out, marker) {
			t.Fatalf("allowed read %q failed: err=%v, stdout=%q", path, err, out)
		}
	}
	t.Setenv("HOME", home) // Exercise Git's ordinary per-user config lookup.
	if err := run("/usr/bin/git", "-C", project, "status", "--porcelain"); err != nil {
		t.Fatalf("git status inside root failed: %v", err)
	}
	t.Setenv("HOME", fakeHome)
	if err := read(secretFile); err == nil {
		t.Fatal("FENCE FAILED OPEN: sensitive read succeeded")
	}
	if err := run("/bin/sh", "-c", `printf changed > "$1"`, "sh", secretFile); err == nil {
		t.Fatal("FENCE FAILED OPEN: sensitive write succeeded")
	}
	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	states := macOSFilesystemFenceStates(t, db)
	if len(states) != 8 {
		t.Fatalf("fence states = %d, want 8: %q", len(states), states)
	}
	for _, state := range states {
		if !strings.Contains(state, "ENGAGED") || !strings.Contains(state, "home_read=file-read-data") || !strings.Contains(state, "read_allow=1") {
			t.Fatalf("missing read-mode audit receipt: %q", state)
		}
	}
	var verified bytes.Buffer
	if err := runAuditVerify(context.Background(), &verified, "", true); err != nil {
		t.Fatalf("verify --audit rejected home-read sessions: %v: %s", err, verified.String())
	}
	if !strings.Contains(verified.String(), "AUDIT: AUTHENTIC") {
		t.Fatalf("verify --audit did not authenticate receipt: %s", verified.String())
	}

	// Existing configs retain the pre-opt-in read behavior.
	writeTestConfig(t, project, strings.Replace(policy, "confine_home_reads = true", "confine_home_reads = false", 1))
	for _, path := range []string{outsideFile, altOutsideFile} {
		if out, err := readOutput(path); err != nil || !strings.Contains(out, marker) {
			t.Fatalf("default-off outside read %q failed: err=%v, stdout=%q", path, err, out)
		}
	}
}

// swapASCIICase returns path with the case of every ASCII letter inverted.
func swapASCIICase(path string) string {
	b := []byte(path)
	for i, c := range b {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// TestWrapMacOSFilesystemFenceConfinesWritesToRoot proves nocklock wrap wires
// the root-write profile into the launched child, rather than merely generating
// a valid SBPL string. The targets live under the home directory because the
// profile intentionally permits the system temp directory used by t.TempDir.
func TestWrapMacOSFilesystemFenceConfinesWritesToRoot(t *testing.T) {
	requireSandboxExecForWrap(t)

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("UserHomeDir: %v", err)
	}
	base, err := os.MkdirTemp(home, ".nocklock-wrap-")
	if err != nil {
		t.Fatalf("create home test directory: %v", err)
	}
	defer os.RemoveAll(base)
	project := filepath.Join(base, "project")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{project, outside} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}

	policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
	writeTestConfig(t, project, policy)
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	insideFile := filepath.Join(project, "inside.txt")
	outsideFile := filepath.Join(outside, "outside.txt")
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	err = wrapCmd.RunE(cmd, []string{
		"--", "/bin/sh", "-c", `printf inside > "$1"; printf outside > "$2"`, "sh", insideFile, outsideFile,
	})
	if err == nil {
		t.Fatal("FENCE FAILED OPEN: write outside filesystem.root succeeded")
	}
	if got, readErr := os.ReadFile(insideFile); readErr != nil || string(got) != "inside" {
		t.Fatalf("inside-root write = %q, %v; want inside, nil", got, readErr)
	}
	if _, statErr := os.Stat(outsideFile); !os.IsNotExist(statErr) {
		t.Fatalf("outside-root target exists after denied wrap write: %v", statErr)
	}
}

// TestWrapMacOSFilesystemFenceDeniesAuditStateTampering proves a fenced child
// cannot truncate or rename the event database, active WAL sidecar, or chain
// anchor. The unfenced parent must still write a complete, signed audit trail
// for both the denied attempts and a subsequent ordinary wrapped command.
func TestWrapMacOSFilesystemFenceDeniesAuditStateTampering(t *testing.T) {
	requireSandboxExecForWrap(t)

	project := t.TempDir()
	policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
	writeTestConfig(t, project, policy)
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	runWrap := func(args ...string) error {
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		return wrapCmd.RunE(cmd, append([]string{"--"}, args...))
	}
	if err := runWrap("/usr/bin/true"); err != nil {
		t.Fatalf("initial wrapped command failed: %v", err)
	}

	dbPath := resolvedAuditDB(t, project)
	anchorPath := logging.DefaultAnchorPath(dbPath)
	if _, err := os.Stat(anchorPath); err != nil {
		t.Fatalf("initial wrapped session did not write chain anchor: %v", err)
	}

	// Keep a parent-owned connection open so SQLite retains a real WAL sidecar
	// while the fenced child attempts to damage it.
	parentLogger, err := logging.NewLogger(dbPath, project, mustSigningLoggerOpts(t)...)
	if err != nil {
		t.Fatalf("open parent audit logger: %v", err)
	}
	configPath, err := config.FindConfig()
	if err != nil {
		_ = parentLogger.Close()
		t.Fatalf("find project config: %v", err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		_ = parentLogger.Close()
		t.Fatalf("load project config: %v", err)
	}
	const tamperTestSession = "audit-state-tamper-test"
	if err := recordConfigDigest(parentLogger, cfg, configPath, dbPath, tamperTestSession, resolvedNetworkFenceMode(WrapFlags{}), io.Discard); err != nil {
		_ = parentLogger.Close()
		t.Fatalf("write config digest for parent audit event: %v", err)
	}
	if err := parentLogger.Log(logging.Event{
		EventType: logging.EventSessionStart,
		Category:  "session",
		Detail:    "start audit-state tamper fixture",
		SessionID: tamperTestSession,
	}); err != nil {
		_ = parentLogger.Close()
		t.Fatalf("write session start for parent audit event: %v", err)
	}
	if err := parentLogger.Log(logging.Event{
		EventType: logging.EventFilePassed,
		Category:  "filesystem",
		Detail:    "prepare WAL tamper test",
		SessionID: tamperTestSession,
	}); err != nil {
		_ = parentLogger.Close()
		t.Fatalf("write parent audit event: %v", err)
	}
	walPath := dbPath + "-wal"
	if _, err := os.Stat(walPath); err != nil {
		_ = parentLogger.Close()
		t.Fatalf("active audit WAL is missing before child tamper attempt: %v", err)
	}

	// Each pathname is passed as an argument, never interpolated into the shell
	// source. A successful truncate or rename makes the child exit non-zero;
	// denied operations are intentionally handled so all six attempts run.
	tamperScript := `status=0
for target in "$@"; do
  if : > "$target"; then status=1; fi
  if mv "$target" "$target.renamed"; then status=1; fi
done
exit "$status"`
	if err := runWrap("/bin/sh", "-c", tamperScript, "sh", dbPath, walPath, anchorPath); err != nil {
		_ = parentLogger.Close()
		t.Fatalf("FENCE FAILED OPEN: audit-state truncate or rename succeeded: %v", err)
	}
	for _, path := range []string{dbPath, walPath, anchorPath} {
		if _, err := os.Stat(path); err != nil {
			_ = parentLogger.Close()
			t.Fatalf("audit state target %s changed after denied child tamper attempt: %v", path, err)
		}
		if _, err := os.Stat(path + ".renamed"); !os.IsNotExist(err) {
			_ = parentLogger.Close()
			t.Fatalf("FENCE FAILED OPEN: child renamed audit state target %s: %v", path, err)
		}
	}
	if err := parentLogger.Close(); err != nil {
		t.Fatalf("close parent audit logger: %v", err)
	}

	normalFile := filepath.Join(project, "normal-wrapped-command")
	if err := runWrap("/usr/bin/touch", normalFile); err != nil {
		t.Fatalf("normal wrapped command failed after denied tamper attempts: %v", err)
	}
	if _, err := os.Stat(normalFile); err != nil {
		t.Fatalf("normal wrapped command did not create its project file: %v", err)
	}

	// This is the handler behind `nocklock verify --audit`; it checks both the
	// hash chain and the local managed signing key.
	var verifyOut bytes.Buffer
	if err := runAuditVerify(context.Background(), &verifyOut, "", false); err != nil {
		t.Fatalf("nocklock verify --audit did not pass after wrapped session: %v\n%s", err, verifyOut.String())
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open verified audit log: %v", err)
	}
	defer db.Close()
	var successfulSessions int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = 'session_end' AND detail = 'exit_code=0'`).Scan(&successfulSessions); err != nil {
		t.Fatalf("count successful wrapped sessions: %v", err)
	}
	if successfulSessions < 3 {
		t.Fatalf("successful wrapped sessions = %d, want at least 3", successfulSessions)
	}
}

// TestWrapMacOSFilesystemFenceRefusesBeforeLaunchingChild proves a missing
// Seatbelt backend does not start the child under the default fail-closed
// policy, and records precisely one refusal state instead.
func TestWrapMacOSFilesystemFenceRefusesBeforeLaunchingChild(t *testing.T) {
	project := t.TempDir()
	writeTestConfig(t, project, config.DefaultTOML())
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	oldEnsure := ensureSandboxExecAvailable
	ensureSandboxExecAvailable = func() error { return errors.New("sandbox-exec unavailable") }
	t.Cleanup(func() { ensureSandboxExecAvailable = oldEnsure })

	marker := filepath.Join(project, "child-ran")
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	err := wrapCmd.RunE(cmd, []string{"--", "/usr/bin/touch", marker})
	if err == nil {
		t.Fatal("wrap started the child despite an unavailable Seatbelt backend")
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("fail-closed wrap ran the child: stat marker = %v", statErr)
	}

	// The event log lives in the audit state directory outside the project
	// (config.AuditStateDir), so resolve it the way the CLI does.
	dbPath := resolvedAuditDB(t, project)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer db.Close()

	states := macOSFilesystemFenceStates(t, db)
	if len(states) != 1 || !strings.Contains(states[0], "REFUSED-TO-START") {
		t.Fatalf("expected exactly one refusal state, got %q", states)
	}
}

// TestWrapMacOSBuiltinDenyRefusalIsRecorded proves a built-in credential deny
// refusal (a grant overlapping it, or no resolvable HOME) reaches the event log
// as exactly one REFUSED-TO-START state, rather than exiting as an unrecorded
// config error, and that the child never runs.
func TestWrapMacOSBuiltinDenyRefusalIsRecorded(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{"overlapping grant", func(t *testing.T) string {
			home := t.TempDir()
			t.Setenv("HOME", home)
			return strings.Replace(config.DefaultTOML(), `"/tmp/",`, `"/tmp/", "`+home+`/",`, 1)
		}},
		{"unresolvable HOME", func(t *testing.T) string {
			t.Setenv("HOME", "")
			deny := config.DefaultTOML()[strings.Index(config.DefaultTOML(), "deny = ["):]
			deny = deny[:strings.Index(deny, "]")+1]
			return strings.Replace(config.DefaultTOML(), deny, "deny = []", 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			project := t.TempDir()
			policy := tc.setup(t)
			marker := filepath.Join(project, "child-ran")
			err := runDarwinWrap(t, project, policy, nil, "/usr/bin/touch", marker)
			if err == nil {
				t.Fatal("wrap started the child despite a built-in deny refusal")
			}
			if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("refused wrap ran the child: stat marker = %v", statErr)
			}

			db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
			if err != nil {
				t.Fatalf("open audit log: %v", err)
			}
			defer db.Close()
			states := macOSFilesystemFenceStates(t, db)
			if len(states) != 1 || !strings.Contains(states[0], "REFUSED-TO-START") {
				t.Fatalf("expected exactly one refusal state, got %q", states)
			}
			var verifyOut strings.Builder
			if err := runAuditVerify(context.Background(), &verifyOut, "", false); err != nil {
				t.Fatalf("verify --audit after a recorded refusal: %v\n%s", err, verifyOut.String())
			}
		})
	}
}

// TestWrapMacOSDegradedRootSkipsBuiltinDenyResolution proves the explicit
// filesystem.root = "" opt-out resolves no built-in denies, so an unresolvable
// HOME still records exactly one DEGRADED state and launches the child.
func TestWrapMacOSDegradedRootSkipsBuiltinDenyResolution(t *testing.T) {
	project := t.TempDir()
	t.Setenv("HOME", "")
	policy := strings.Replace(doctorTestTOML(true), "[filesystem]\nroot = \".\"", "[filesystem]\nroot = \"\"", 1)
	// enforcement = "required" refuses without a Seatbelt profile to carry it.
	policy = strings.Replace(policy, "\nenforcement = \"required\"", "\nenforcement = \"off\"", 1)
	if !strings.Contains(policy, "[filesystem]\nroot = \"\"") || !strings.Contains(policy, "\nenforcement = \"off\"") {
		t.Fatalf("test policy did not disable the filesystem and syscall fences:\n%s", policy)
	}
	marker := filepath.Join(project, "child-ran")
	if err := runDarwinWrap(t, project, policy, nil, "/usr/bin/touch", marker); err != nil {
		t.Fatalf("degraded wrap with no HOME should launch the child: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("degraded wrap did not run the child: %v", err)
	}

	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer db.Close()
	states := macOSFilesystemFenceStates(t, db)
	if len(states) != 1 || !strings.Contains(states[0], "DEGRADED") {
		t.Fatalf("expected exactly one DEGRADED state and no refusal, got %q", states)
	}
}

func macOSFilesystemFenceStates(t *testing.T, db *sql.DB) []string {
	t.Helper()

	rows, err := db.Query(`SELECT detail FROM events WHERE event_type = 'filesystem_fence_state' AND detail LIKE 'macOS filesystem-fence %'`)
	if err != nil {
		t.Fatalf("query fence state: %v", err)
	}
	defer rows.Close()

	var states []string
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			t.Fatalf("scan fence state: %v", err)
		}
		states = append(states, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate fence state: %v", err)
	}
	return states
}

func requireSandboxExecForWrap(t *testing.T) {
	t.Helper()
	if err := fsfence.EnsureSandboxExecAvailable(); err != nil {
		if os.Getenv("NOCKLOCK_SANDBOX_REQUIRE") == "1" {
			t.Fatalf("sandbox-exec unavailable: %v; NOCKLOCK_SANDBOX_REQUIRE=1 forbids skipping", err)
		}
		t.Skipf("sandbox-exec unavailable: %v", err)
	}
}

// denialLogProject prepares an allow_all project whose HOME is a temp directory
// holding a default-denied ~/.ssh secret, and returns the project, the secret
// path, and a runner for wrapped commands.
func denialLogProject(t *testing.T) (project, secret string, run func(args ...string) error) {
	t.Helper()
	requireSandboxExecForWrap(t)
	home := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	secret = filepath.Join(home, ".ssh", "id_nocklock_test")
	if err := os.WriteFile(secret, []byte("not-a-real-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	project = t.TempDir()
	policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
	writeTestConfig(t, project, policy)
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	run = func(args ...string) error {
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		return wrapCmd.RunE(cmd, append([]string{"--"}, args...))
	}
	return project, secret, run
}

func wantExitCode(t *testing.T, err error, want int) {
	t.Helper()
	var ec *exitCodeError
	if want == 0 {
		if err != nil {
			t.Fatalf("wrapped command failed: %v", err)
		}
		return
	}
	if !errors.As(err, &ec) || ec.code != want {
		t.Fatalf("wrap error = %v, want exit code %d", err, want)
	}
}

// TestWrapMacOSDenialLogRecordsFileBlockedRow is the end-to-end proof for the
// unified-log tailer: a wrapped command reads a denied path and exactly one
// signed EventFileBlocked row naming it lands in the session's audit chain,
// while the command's own exit code passes through untouched.
func TestWrapMacOSDenialLogRecordsFileBlockedRow(t *testing.T) {
	project, secret, run := denialLogProject(t)

	err := run("/bin/sh", "-c", `cat "$1" >/dev/null 2>&1; exit 7`, "sh", secret)
	wantExitCode(t, err, 7)

	assertOneFileBlockedRow(t, project, secret)
}

// assertOneFileBlockedRow requires exactly one filesystem file_blocked row
// naming path in the session's audit chain, and that the chain verifies.
func assertOneFileBlockedRow(t *testing.T, project, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer db.Close()

	var sessionID string
	if err := db.QueryRow(`SELECT session_id FROM events WHERE event_type = 'session_end'`).Scan(&sessionID); err != nil {
		t.Fatalf("session_end row: %v", err)
	}
	rows, err := db.Query(`SELECT category, detail, blocked, session_id FROM events WHERE event_type = 'file_blocked'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var category, detail, session string
		var blocked int
		if err := rows.Scan(&category, &detail, &blocked, &session); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(detail, path) {
			details = append(details, detail)
		}
		if category != "filesystem" || blocked != 1 || session != sessionID {
			t.Errorf("denial row = category %q blocked %d session %q; want filesystem/1/%q", category, blocked, session, sessionID)
		}
	}
	// Only rows naming path are counted, so a denial the shell itself trips
	// elsewhere cannot mask a missing or duplicated row. The denied path must
	// appear exactly once.
	if len(details) != 1 || details[0] != "file-read-data "+path {
		t.Fatalf("want exactly one file_blocked row %q, got %q", "file-read-data "+path, details)
	}

	var verifyOut bytes.Buffer
	if err := runAuditVerify(context.Background(), &verifyOut, "", false); err != nil {
		t.Fatalf("audit chain with denial row does not verify: %v\n%s", err, verifyOut.String())
	}
}

// TestWrapMacOSCleanRunRecordsNoFileBlockedRow proves a wrapped command that
// touches nothing forbidden leaves no file_blocked row, under the root write
// confinement alone and under the hardened rules. macOS opens
// /dev/dtracehelper for writing when a program starts; the profile denies
// that open without logging it. A child that opens the device itself is still
// refused, and a forbidden write in that same session records its row, which
// proves the denial stream delivers records.
func TestWrapMacOSCleanRunRecordsNoFileBlockedRow(t *testing.T) {
	for _, tc := range []struct {
		name, enforcement string
		wantHardening     int
	}{
		{"root write confinement", "off", 0},
		{"hardened rules", "required", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project, secret, run := denialLogProject(t)
			policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
			writeTestConfig(t, project, strings.Replace(policy, "\nenforcement = \"required\"", "\nenforcement = \""+tc.enforcement+"\"", 1))

			wantExitCode(t, run("/bin/echo", "clean"), 0)

			if n := macOSSyscallHardeningEvents(t, project); n != tc.wantHardening {
				t.Fatalf("test premise: hardened-SBPL audit events = %d, want %d", n, tc.wantHardening)
			}
			db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			fileBlocked := func() (int, string) {
				t.Helper()
				var n int
				var details sql.NullString
				if err := db.QueryRow(`SELECT COUNT(*), group_concat(detail, ' | ') FROM events WHERE event_type = 'file_blocked'`).Scan(&n, &details); err != nil {
					t.Fatal(err)
				}
				return n, details.String
			}
			if n, details := fileBlocked(); n != 0 {
				t.Fatalf("a clean /bin/echo recorded %d file_blocked rows: %s", n, details)
			}

			// Outside the fence the device opens for writing, so a refusal
			// inside it is the fence's.
			if out, err := exec.Command("/bin/sh", "-c", `( exec 3>>/dev/dtracehelper )`).CombinedOutput(); err != nil {
				t.Fatalf("test premise: unfenced write open of /dev/dtracehelper failed: %v: %s", err, out)
			}
			// In one session: the open is refused and unrecorded, and a
			// forbidden write records its row, which proves this session's
			// denial stream delivers records.
			err = run("/bin/sh", "-c", `( exec 3>>/dev/dtracehelper ) 2>/dev/null && exit 3; printf changed 2>/dev/null >"$1" || exit 7`, "sh", secret)
			var ec *exitCodeError
			if errors.As(err, &ec) && ec.code == 3 {
				t.Fatal("FENCE FAILED OPEN: write open of /dev/dtracehelper succeeded")
			}
			wantExitCode(t, err, 7)
			if got, err := os.ReadFile(secret); err != nil || string(got) != "not-a-real-key" {
				t.Fatalf("forbidden file after denied write = %q, %v; want unchanged", got, err)
			}
			n, details := fileBlocked()
			if n != 1 || !strings.HasPrefix(details, "file-write") || !strings.HasSuffix(details, " "+secret) {
				t.Fatalf("want one file_blocked row, for the forbidden write to %s, got %d: %s", secret, n, details)
			}
		})
	}
}

// TestWrapMacOSDecoyFileReadIsLogged is the decoy-file recipe proof: a file the
// user's own [filesystem] deny names (not a built-in credential path) is
// unreadable to the fenced child, its contents never reach the child's output,
// and exactly one signed file_blocked row names it. The negative control reads
// an undenied sibling through the same wrap and gets its contents.
func TestWrapMacOSDecoyFileReadIsLogged(t *testing.T) {
	project, _, run := denialLogProject(t)
	decoy := filepath.Join(project, "credentials-decoy")
	allowed := filepath.Join(project, "notes.txt")
	for path, contents := range map[string]string{decoy: "FAKE-DECOY-SECRET", allowed: "ordinary-contents"} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The unified log reports the real path (/private/var/...), not the
	// /var/... symlink the temp directory is reached through.
	decoy, err := filepath.EvalSymlinks(decoy)
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.Replace(config.DefaultTOML(), "allow_all = false", "allow_all = true", 1)
	policy = strings.Replace(policy, "deny = [", "deny = [\n  \""+decoy+"\",", 1)
	if !strings.Contains(policy, decoy) {
		t.Fatal("decoy deny entry was not added to the test config")
	}
	writeTestConfig(t, project, policy)

	out := filepath.Join(project, "out.txt")
	err = run("/bin/sh", "-c", `{ cat "$1"; cat "$2"; } >"$3" 2>/dev/null; exit 7`, "sh", decoy, allowed, out)
	wantExitCode(t, err, 7)
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ordinary-contents" {
		t.Fatalf("child output = %q, want only the undenied file's contents", got)
	}
	assertOneFileBlockedRow(t, project, decoy)
}

// TestWrapMacOSDenialLogIgnoresOtherSessions is the negative control: a denial
// carrying another session's tag, replayed through the same tailer, is not
// written to this session's chain.
func TestWrapMacOSDenialLogIgnoresOtherSessions(t *testing.T) {
	project, _, run := denialLogProject(t)

	foreign := `{"eventMessage":"Sandbox: cat(1) deny(1) file-read-data /Users/other/.ssh/id_ed25519\nnocklock:some-other-session"}`
	old := denialLogArgv
	denialLogArgv = func() []string {
		return []string{"/bin/sh", "-c", `printf '%s\n' "$1"; exec /bin/sleep 30`, "sh", foreign}
	}
	t.Cleanup(func() { denialLogArgv = old })

	wantExitCode(t, run("/usr/bin/true"), 0)

	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = 'file_blocked'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("a denial tagged for another session was logged: %d file_blocked rows", n)
	}
}

// Replay a kernel-shaped record through wrap's actual tailer and audit writer.
// Native Keychain enforcement is proved separately in the fs package; unified
// log delivery remains best effort and is not asserted by this replay test.
func TestWrapMacOSDenialLogRecordsKeychainSecretBlockedRow(t *testing.T) {
	project, _, run := denialLogProject(t)
	old := denialLogArgv
	denialLogArgv = func() []string {
		db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var session string
		if err := db.QueryRow(`SELECT session_id FROM events WHERE event_type = 'session_start' ORDER BY id DESC LIMIT 1`).Scan(&session); err != nil {
			t.Fatal(err)
		}
		line, err := json.Marshal(map[string]any{
			"eventMessage":     "Sandbox: probe(1) deny(1) mach-lookup com.apple.SecurityServer\n" + fsfence.DenialTag(session),
			"processID":        0,
			"processImagePath": "/kernel",
			"senderImagePath":  "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox",
		})
		if err != nil {
			t.Fatal(err)
		}
		return []string{"/bin/sh", "-c", `printf '%s\n' "$1"; exec /bin/sleep 30`, "sh", string(line)}
	}
	t.Cleanup(func() { denialLogArgv = old })
	wantExitCode(t, run("/usr/bin/true"), 0)
	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = 'secret_blocked'
		AND category = 'secret' AND blocked = 1 AND detail = 'mach-lookup com.apple.SecurityServer'
		AND entry_sig <> '' AND session_id = (SELECT session_id FROM events WHERE event_type = 'session_end' ORDER BY id DESC LIMIT 1)`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("want one signed Keychain denial in this session, got %d", count)
	}
	var out bytes.Buffer
	if err := runAuditVerify(context.Background(), &out, "", false); err != nil {
		t.Fatalf("Keychain denial chain verification failed: %v\n%s", err, out.String())
	}
}

// TestWrapMacOSDenialLogFailureIsOneWarning proves a unified-log stream that
// cannot start never fails or reroutes the run: the command's exit code is
// preserved and exactly one warning row is written.
func TestWrapMacOSDenialLogFailureIsOneWarning(t *testing.T) {
	project, secret, run := denialLogProject(t)

	old := denialLogArgv
	denialLogArgv = func() []string { return []string{filepath.Join(t.TempDir(), "no-such-log")} }
	t.Cleanup(func() { denialLogArgv = old })

	wantExitCode(t, run("/bin/sh", "-c", `cat "$1" >/dev/null 2>&1; exit 7`, "sh", secret), 7)

	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var warnings, denials int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = 'file_passed' AND detail LIKE 'macOS denial log (best-effort):%'`).Scan(&warnings); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = 'file_blocked'`).Scan(&denials); err != nil {
		t.Fatal(err)
	}
	if warnings != 1 || denials != 0 {
		t.Fatalf("want 1 warning and 0 denial rows, got %d and %d", warnings, denials)
	}
}

// TestWrapMacOSDenialLogSilentStreamDoesNotDelayRun proves the tailer's bounded
// attach and drain windows: a stream that never produces output costs the run
// at most those two windows, and the run still succeeds with one warning row
// recording that the stream never attached.
func TestWrapMacOSDenialLogSilentStreamDoesNotDelayRun(t *testing.T) {
	project, _, run := denialLogProject(t)

	old := denialLogArgv
	denialLogArgv = func() []string { return []string{"/bin/sleep", "60"} }
	t.Cleanup(func() { denialLogArgv = old })

	start := time.Now()
	wantExitCode(t, run("/usr/bin/true"), 0)
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("a silent denial stream held the run for %v", elapsed)
	}

	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var warnings int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE detail LIKE 'macOS denial log (best-effort):%'`).Scan(&warnings); err != nil {
		t.Fatal(err)
	}
	if warnings != 1 {
		t.Fatalf("silent stream produced %d warning rows, want 1", warnings)
	}
}

func macOSSyscallHardeningEvents(t *testing.T, project string) int {
	t.Helper()
	db, err := sql.Open("sqlite", resolvedAuditDB(t, project))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE category = 'syscall' AND detail LIKE 'macOS hardened SBPL%'`).Scan(&n); err != nil {
		t.Fatalf("query syscall events: %v", err)
	}
	return n
}

// runDarwinWrap writes toml as the project config and runs wrap with the
// given NockLock flags (before "--") and child command args.
func runDarwinWrap(t *testing.T, project, toml string, flags []string, args ...string) error {
	t.Helper()
	writeTestConfig(t, project, toml)
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	return wrapCmd.RunE(cmd, slices.Concat(flags, []string{"--"}, args))
}

// TestWrapMacOSSyscallEnforcementMatchesDoctor pins wrap's macOS syscall
// behaviour to the same rule doctor reports (macOSSyscallHardening): the
// default config (enforcement = "required", hardened unset) applies the
// hardened SBPL rules and says so, "required" without a Seatbelt profile to
// carry them refuses, and "off" applies nothing.
func TestWrapMacOSSyscallEnforcementMatchesDoctor(t *testing.T) {
	requireSandboxExecForWrap(t)

	t.Run("default config applies hardened rules", func(t *testing.T) {
		project := t.TempDir()
		if err := runDarwinWrap(t, project, doctorTestTOML(true), nil, "/usr/bin/true"); err != nil {
			t.Fatalf("default config must wrap under hardened SBPL: %v", err)
		}
		if n := macOSSyscallHardeningEvents(t, project); n != 1 {
			t.Fatalf("hardened-SBPL audit events = %d, want 1", n)
		}
	})
	t.Run("required without filesystem.root refuses", func(t *testing.T) {
		project := t.TempDir()
		toml := strings.Replace(dryRunTestTOML(), "allow_all = false", "allow_all = true", 1)
		err := runDarwinWrap(t, project, toml, nil, "/usr/bin/true")
		if err == nil || !strings.Contains(err.Error(), "syscall fence cannot be enforced (fail-closed)") {
			t.Fatalf("wrap err = %v, want the syscall fail-closed refusal", err)
		}
	})
	t.Run("off applies no hardening", func(t *testing.T) {
		project := t.TempDir()
		toml := strings.Replace(doctorTestTOML(true), "\nenforcement = \"required\"", "\nenforcement = \"off\"", 1)
		if !strings.Contains(toml, "\nenforcement = \"off\"") {
			t.Fatal("test premise: [syscall] enforcement was not switched off")
		}
		if err := runDarwinWrap(t, project, toml, nil, "/usr/bin/true"); err != nil {
			t.Fatalf("syscall off must wrap: %v", err)
		}
		if n := macOSSyscallHardeningEvents(t, project); n != 0 {
			t.Fatalf("hardened-SBPL audit events = %d with enforcement off, want 0", n)
		}
	})
}

// TestWrapMacOSClaudeCodePresetRunsUnderHardenedRules proves the hardened SBPL
// rules that "required" now applies do not break ordinary tools under the
// claude-code preset: shell, /dev/null and pty-style writes, directory reads.
// The child is /bin/sh, not claude, so the preset's login-store grant needs
// --profile claude-code; project.runtime alone is refused for this command.
func TestWrapMacOSClaudeCodePresetRunsUnderHardenedRules(t *testing.T) {
	requireSandboxExecForWrap(t)
	body, err := config.ProfileTOML("claude-code")
	if err != nil {
		t.Fatalf("claude-code preset: %v", err)
	}
	project := t.TempDir()
	err = runDarwinWrap(t, project, body, []string{"--profile", "claude-code"},
		"/bin/sh", "-c", `echo ok >/dev/null && /bin/ls /usr/bin >/dev/null && /usr/bin/true`)
	if err != nil {
		t.Fatalf("claude-code preset must run ordinary tools under hardened SBPL: %v", err)
	}
	if n := macOSSyscallHardeningEvents(t, project); n != 1 {
		t.Fatalf("hardened-SBPL audit events = %d, want 1 (preset enforces syscall)", n)
	}
}
