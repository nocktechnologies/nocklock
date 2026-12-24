package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nocktechnologies/nocklock/internal/config"
	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/fence/fs/landlock"
	"github.com/nocktechnologies/nocklock/internal/logging"
	"github.com/spf13/cobra"
)

// TestRemoveEnvVars covers the removeEnvVars helper used to clear NO_PROXY.
func TestRemoveEnvVarsRemovesMatchingKeys(t *testing.T) {
	env := []string{
		"HOME=/home/user",
		"NO_PROXY=localhost",
		"no_proxy=127.0.0.1",
		"PATH=/usr/bin",
	}
	result := removeEnvVars(env, "NO_PROXY", "no_proxy")

	for _, entry := range result {
		if strings.HasPrefix(entry, "NO_PROXY=") || strings.HasPrefix(entry, "no_proxy=") {
			t.Errorf("removeEnvVars left %q in result", entry)
		}
	}
	if len(result) != 2 {
		t.Errorf("expected 2 remaining entries, got %d: %v", len(result), result)
	}
}

func TestRemoveEnvVarsPreservesOtherVars(t *testing.T) {
	env := []string{"HOME=/home/user", "PATH=/usr/bin", "TERM=xterm"}
	result := removeEnvVars(env, "NO_PROXY")
	if len(result) != len(env) {
		t.Errorf("expected %d entries unchanged, got %d", len(env), len(result))
	}
}

func TestRemoveEnvVarsEmptyInput(t *testing.T) {
	result := removeEnvVars(nil, "NO_PROXY")
	if len(result) != 0 {
		t.Errorf("expected empty result, got %v", result)
	}
}

func TestRemoveEnvVarsNoKeysSpecified(t *testing.T) {
	env := []string{"A=1", "B=2"}
	result := removeEnvVars(env)
	if len(result) != 2 {
		t.Errorf("expected 2 entries with no keys to remove, got %d", len(result))
	}
}

func TestRemoveEnvVarsExactKeyWithoutEquals(t *testing.T) {
	// An env entry without "=" is unusual but should match on bare key.
	env := []string{"WEIRD_ENTRY", "NORMAL=value"}
	result := removeEnvVars(env, "WEIRD_ENTRY")
	if len(result) != 1 || result[0] != "NORMAL=value" {
		t.Errorf("expected only NORMAL=value, got %v", result)
	}
}

func TestValidateUnixProxySocketPathRejectsLongPath(t *testing.T) {
	path := "/" + strings.Repeat("a", 108)

	if err := validateUnixProxySocketPath(path); err == nil ||
		!strings.Contains(err.Error(), "sockaddr_un.sun_path") {
		t.Fatalf("validateUnixProxySocketPath() error = %v, want sockaddr_un.sun_path limit", err)
	}
}

// fsAllowedEntries returns every NOCKLOCK_FS_ALLOWED=... entry in env, in order.
func fsAllowedEntries(env []string) []string {
	var out []string
	for _, e := range env {
		if strings.HasPrefix(e, fsfence.EnvFSAllowed+"=") {
			out = append(out, e)
		}
	}
	return out
}

// TestMergeFSFenceEnvStripsInheritedFSAllowed is the N8185 regression test.
//
// The userspace filesystem fence reads its policy from a SINGLE env var,
// NOCKLOCK_FS_ALLOWED, via glibc getenv() in the LD_PRELOAD interposer. glibc
// getenv() returns the FIRST matching entry in the child environment block.
// childEnv is built from secrets.Filter(os.Environ()), so an attacker who sets
// NOCKLOCK_FS_ALLOWED in the parent environment lands an entry that sits EARLIER
// in childEnv than the fence's own value — and therefore wins, forging an
// allow-all (root=/ rw) policy and silently neutering the fence.
//
// mergeFSFenceEnv must strip any inherited NOCKLOCK_FS_ALLOWED before appending
// the fence's own, so exactly ONE entry remains and it is the fence's.
func TestMergeFSFenceEnvStripsInheritedFSAllowed(t *testing.T) {
	const attacker = "/=rw" // forged allow-all the attacker tries to inject
	const fenceVal = "/srv/project=ro;sock=/tmp/fence.sock"

	childEnv := []string{
		"HOME=/home/agent",
		fsfence.EnvFSAllowed + "=" + attacker, // inherited / attacker-controlled
		"PATH=/usr/bin",
	}
	fenceEnv := []string{
		fsfence.EnvLDPreload + "=/usr/local/lib/nocklock/libfence_fs.so",
		fsfence.EnvFSAllowed + "=" + fenceVal,
	}

	merged := mergeFSFenceEnv(childEnv, fenceEnv)

	got := fsAllowedEntries(merged)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 %s entry after merge, got %d: %v",
			fsfence.EnvFSAllowed, len(got), got)
	}
	want := fsfence.EnvFSAllowed + "=" + fenceVal
	if got[0] != want {
		t.Fatalf("effective %s = %q, want the fence's value %q (inherited attacker value not stripped)",
			fsfence.EnvFSAllowed, got[0], want)
	}
	for _, e := range merged {
		if e == fsfence.EnvFSAllowed+"="+attacker {
			t.Fatalf("inherited attacker %s=%s survived the merge: %v",
				fsfence.EnvFSAllowed, attacker, merged)
		}
	}
}

// TestMergeFSFenceEnvMergesInheritedLDPreload guards the LD_PRELOAD merge
// behavior the fix must preserve: a legitimately inherited LD_PRELOAD is kept
// but the fence library is loaded FIRST (prepended), and there is still exactly
// one LD_PRELOAD entry.
func TestMergeFSFenceEnvMergesInheritedLDPreload(t *testing.T) {
	const fenceLib = "/usr/local/lib/nocklock/libfence_fs.so"
	const inherited = "/opt/other/libthing.so"

	childEnv := []string{
		"HOME=/home/agent",
		fsfence.EnvLDPreload + "=" + inherited,
	}
	fenceEnv := []string{
		fsfence.EnvLDPreload + "=" + fenceLib,
		fsfence.EnvFSAllowed + "=/srv=ro",
	}

	merged := mergeFSFenceEnv(childEnv, fenceEnv)

	var ld []string
	for _, e := range merged {
		if strings.HasPrefix(e, fsfence.EnvLDPreload+"=") {
			ld = append(ld, e)
		}
	}
	if len(ld) != 1 {
		t.Fatalf("expected exactly 1 %s entry, got %d: %v", fsfence.EnvLDPreload, len(ld), ld)
	}
	want := fsfence.EnvLDPreload + "=" + fenceLib + ":" + inherited
	if ld[0] != want {
		t.Fatalf("merged %s = %q, want %q (fence lib must load first, inherited preserved)",
			fsfence.EnvLDPreload, ld[0], want)
	}
}

// TestMergeFSFenceEnvNoInheritedValues confirms the common, clean case: with no
// inherited fence vars the fence's LD_PRELOAD and FS_ALLOWED are simply added.
func TestMergeFSFenceEnvNoInheritedValues(t *testing.T) {
	childEnv := []string{"HOME=/home/agent", "PATH=/usr/bin"}
	fenceEnv := []string{
		fsfence.EnvLDPreload + "=/usr/local/lib/nocklock/libfence_fs.so",
		fsfence.EnvFSAllowed + "=/srv=ro",
	}

	merged := mergeFSFenceEnv(childEnv, fenceEnv)

	if entries := fsAllowedEntries(merged); len(entries) != 1 {
		t.Fatalf("expected 1 %s entry, got %v", fsfence.EnvFSAllowed, entries)
	}
	var ldCount int
	for _, e := range merged {
		if strings.HasPrefix(e, fsfence.EnvLDPreload+"=") {
			ldCount++
		}
	}
	if ldCount != 1 {
		t.Fatalf("expected 1 %s entry, got %d", fsfence.EnvLDPreload, ldCount)
	}
}

func TestWrapDryRunValidatesConfigWithoutCommand(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", trustedStateRoot(t))
	dir := t.TempDir()
	writeTestConfig(t, dir, dryRunTestTOML())
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--dry-run"})
	if err != nil {
		t.Fatalf("dry run should validate config without a child command: %v", err)
	}
}

// TestWrapRefusesUntrustedConfig turns the escape hatch off (the package
// TestMain sets it on for the other tests) and proves wrap refuses a config
// whose directory chain is world-writable before it starts the child. The test
// makes the project root world-writable itself rather than relying on the
// permissions of the temp directory it sits in.
func TestWrapRefusesUntrustedConfig(t *testing.T) {
	t.Setenv(config.AllowUntrustedConfigEnv, "")
	t.Setenv("XDG_STATE_HOME", trustedStateRoot(t))
	dir := t.TempDir()
	writeTestConfig(t, dir, dryRunTestTOML())
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatalf("chmod project root: %v", err)
	}
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--dry-run"})
	if err == nil {
		t.Fatal("wrap should refuse a config under a world-writable directory, but returned nil")
	}
	// Assert the shared refusal prefix, not which component fired: depending on
	// the host, the temp directory above the project may be refused first.
	if !strings.Contains(err.Error(), "refusing to use the config file") {
		t.Fatalf("expected a config trust refusal, got: %v", err)
	}
}

// The audit trail is the product's core promise ("every fence decision is
// recorded"), so a logger that cannot open must FAIL CLOSED — the agent does not
// start — rather than silently continue unrecorded. Same posture as the network
// fence (the removed --allow-unfenced).
func TestWrapFailsClosedWhenEventLogCannotOpen(t *testing.T) {
	dir := t.TempDir()
	// Put a regular FILE where the audit state directory needs to be, so the
	// MkdirAll behind it fails and the event log cannot be opened — a portable
	// way to force an unopenable log without relying on permission bits. The log
	// now lives outside the project (config.AuditStateDir), so blocking the
	// state root is what makes it unopenable.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", blocker)
	writeTestConfig(t, dir, dryRunTestTOML())
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--", "true"})
	if err == nil {
		t.Fatal("wrap should fail closed when the event log cannot open, but returned nil")
	}
	if !strings.Contains(err.Error(), "event log") || !strings.Contains(err.Error(), "audit trail is required") {
		t.Fatalf("expected a fail-closed audit-log error, got: %v", err)
	}
}

// TestLinuxEnforcementModePreferredFailsClosed verifies empty/preferred/required
// all resolve to required, while off remains off.
func TestLinuxEnforcementModePreferredFailsClosed(t *testing.T) {
	for _, raw := range []string{"", "preferred", "required"} {
		if got := linuxEnforcementMode(raw); got != linuxEnforcementRequired {
			t.Fatalf("linuxEnforcementMode(%q) = %q, want required", raw, got)
		}
	}
	if got := linuxEnforcementMode("off"); got != linuxEnforcementOff {
		t.Fatalf("linuxEnforcementMode(off) = %q, want off", got)
	}
}

const wrapChildMarkerArg = "nocklock-test-child-marker="

// TestWrapChildLaunchMarker is invoked as a child by the wrap audit-path tests.
func TestWrapChildLaunchMarker(t *testing.T) {
	for _, arg := range os.Args {
		if marker, ok := strings.CutPrefix(arg, wrapChildMarkerArg); ok {
			if err := os.WriteFile(marker, []byte("launched"), 0o600); err != nil {
				t.Fatalf("write child launch marker: %v", err)
			}
			return
		}
	}
}

func TestWrapRefusesProjectRootAuditDBBeforeLaunchingChild(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	dbPath := filepath.Join(projectRoot, "events.db")
	marker, err := runWrapWithAuditDB(t, projectRoot, dbPath)
	if err == nil || !strings.Contains(err.Error(), "logging.db resolves to the project root") {
		t.Fatalf("wrap error = %v, want a project-root logging.db refusal", err)
	}
	if !strings.Contains(err.Error(), `[logging] db = ".nock/events.db"`) ||
		!strings.Contains(err.Error(), `[logging] db = "events.db"`) {
		t.Fatalf("refusal does not name both logging.db fixes: %v", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("child launch marker exists or could not be checked (%v); wrap must refuse before launching the child", statErr)
	}
}

func TestWrapRefusesSymlinkedProjectRootAuditDBBeforeLaunchingChild(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	dbPath := filepath.Join(projectRoot, "events.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatalf("create root audit DB: %v", err)
	}
	if err := os.Symlink(".", filepath.Join(projectRoot, "logs")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	auditDir, err := filepath.EvalSymlinks(filepath.Join(projectRoot, "logs"))
	if err != nil {
		t.Fatalf("resolve symlinked audit directory: %v", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(projectRoot)
	if err != nil {
		t.Fatalf("resolve project root: %v", err)
	}
	if filepath.Clean(auditDir) != filepath.Clean(resolvedRoot) {
		t.Fatalf("symlinked audit directory resolves to %q, want project root %q", auditDir, resolvedRoot)
	}

	marker, err := runWrapWithAuditDB(t, projectRoot, filepath.Join("logs", "events.db"))
	if err == nil || !strings.Contains(err.Error(), "logging.db resolves to the project root") {
		t.Fatalf("wrap error = %v, want a project-root logging.db refusal", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("child launch marker exists or could not be checked (%v); wrap must refuse before launching the child", statErr)
	}
	assertRootAuditRefusalLogged(t, dbPath)
}

func TestWrapDryRunRefusesSymlinkedProjectRootAuditDB(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	alias := filepath.Join(projectRoot, "logs")
	if err := os.Symlink(".", alias); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(alias, "events.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	marker, err := runWrapWithAuditDB(t, projectRoot, "logs/events.db", "--dry-run")
	if err == nil || !strings.Contains(err.Error(), "refusing to start: logging.db resolves to the project root") {
		t.Fatalf("dry-run error = %v, want root-level refusal", err)
	}
	for _, path := range []string{marker, logging.DefaultAnchorPath(db)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("dry-run created %s or stat failed: %v", path, err)
		}
	}
	if contents, readErr := os.ReadFile(db); readErr != nil || len(contents) != 0 {
		t.Fatalf("dry-run changed audit DB: %v", readErr)
	}
	_, realErr := runWrapWithAuditDB(t, projectRoot, "logs/events.db")
	if realErr == nil || realErr.Error() != err.Error() {
		t.Fatalf("real refusal = %v, dry-run refusal = %v", realErr, err)
	}
}

func TestWrapRefusesUnresolvableAuditDirectory(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		t.Run(fmt.Sprintf("dry-run=%v", dryRun), func(t *testing.T) {
			projectRoot := resolvedTempDir(t)
			loop := filepath.Join(projectRoot, "loop")
			if err := os.Symlink("loop", loop); err != nil {
				t.Fatal(err)
			}
			var flags []string
			if dryRun {
				flags = append(flags, "--dry-run")
			}
			marker, err := runWrapWithAuditDB(t, projectRoot, filepath.Join(loop, "events.db"), flags...)
			if err == nil || !strings.Contains(err.Error(), "could not resolve the event log location") {
				t.Fatalf("wrap error = %v, want event-log location refusal for symlink loop", err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("child launched or stat failed: %v", err)
			}
		})
	}
}

func TestWrapRefusesDanglingAuditDirectoryBeforeOpeningLog(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	dangling := filepath.Join(projectRoot, "dangling")
	if err := os.Symlink("missing", dangling); err != nil {
		t.Fatal(err)
	}
	marker, err := runWrapWithAuditDB(t, projectRoot, filepath.Join(dangling, "events.db"))
	if err == nil || !strings.Contains(err.Error(), "refusing to start: cannot resolve logging.db directory") {
		t.Fatalf("wrap error = %v, want audit-directory resolution refusal before logger initialization", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child launched or stat failed: %v", err)
	}
}

func TestWrapAcceptsMissingAuditDirectory(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	db := filepath.Join(projectRoot, "fresh", ".nock", "events.db")
	if _, err := os.Stat(filepath.Dir(db)); !os.IsNotExist(err) {
		t.Fatalf("fixture directory must not exist: %v", err)
	}
	marker, err := runWrapWithAuditDB(t, projectRoot, db)
	assertWrapChildLaunched(t, marker, err)
	if _, err := os.Stat(db); err != nil {
		t.Fatalf("audit DB not created: %v", err)
	}
}

func TestWrapRootAuditRefusalVerifies(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	alias := filepath.Join(projectRoot, "logs")
	if err := os.Symlink(".", alias); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(alias, "events.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := runWrapWithAuditDB(t, projectRoot, "logs/events.db")
	if err == nil || !strings.Contains(err.Error(), "logging.db resolves to the project root") {
		t.Fatalf("expected refusal: %v", err)
	}
	assertRootAuditRefusalLogged(t, db)
	logger, err := logging.NewLogger(db, projectRoot)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := logger.Query(logging.QueryOptions{})
	logger.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].EventType != logging.EventFileBlocked {
		t.Fatalf("expected refusal-only session: %+v", rows)
	}
	var out bytes.Buffer
	if err := runAuditVerify(context.Background(), &out, "", false); err != nil {
		t.Fatalf("verify --audit failed: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runVerifyAgainstAnchor(context.Background(), &out, logging.DefaultAnchorPath(db), ""); err != nil {
		t.Fatalf("anchor verification failed: %v\n%s", err, out.String())
	}
}

func TestWrapAcceptsAuditDBInProjectNockDirectory(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	nockDir := filepath.Join(projectRoot, config.Dir)
	if err := os.MkdirAll(nockDir, 0o700); err != nil {
		t.Fatalf("create .nock directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nockDir, "events.db"), nil, 0o600); err != nil {
		t.Fatalf("create .nock audit DB: %v", err)
	}
	marker, err := runWrapWithAuditDB(t, projectRoot, filepath.Join(config.Dir, "events.db"))
	assertWrapChildLaunched(t, marker, err)
}

func TestWrapAcceptsAuditDBInStateDirectory(t *testing.T) {
	projectRoot := resolvedTempDir(t)
	marker, err := runWrapWithAuditDB(t, projectRoot, "events.db")
	if err != nil {
		t.Fatalf("wrap rejected state-directory audit DB: %v", err)
	}
	assertChildMarker(t, marker)
	configPath := filepath.Join(projectRoot, config.Dir, config.File)
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	dbPath, _, err := config.ResolveDBPath(cfg, configPath)
	if err != nil {
		t.Fatalf("resolve state-directory audit DB: %v", err)
	}
	stateRoot := os.Getenv("XDG_STATE_HOME")
	if rel, err := filepath.Rel(stateRoot, dbPath); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		t.Fatalf("audit DB %q is outside configured state root %q", dbPath, stateRoot)
	}
}

func runWrapWithAuditDB(t *testing.T, projectRoot, db string, flags ...string) (string, error) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", trustedStateRoot(t))
	child, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	marker := filepath.Join(t.TempDir(), "child-launched")
	err = runWrapCommand(t, projectRoot, db, append(flags,
		"--", child, "-test.run=^TestWrapChildLaunchMarker$", wrapChildMarkerArg+marker,
	)...)
	return marker, err
}

// runWrapCommand runs wrap with args in projectRoot under a config with the
// filesystem and syscall fences off, all egress allowed, and the audit log at
// db.
func runWrapCommand(t *testing.T, projectRoot, db string, args ...string) error {
	t.Helper()
	contents := fmt.Sprintf(`[filesystem]
root = ""

[network]
allow_all = true

[syscall]
enforcement = "off"

[logging]
db = %q
`, db)
	writeTestConfig(t, projectRoot, contents)
	withWorkingDir(t, projectRoot)
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	return wrapCmd.RunE(cmd, args)
}

func assertWrapChildLaunched(t *testing.T, marker string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("wrap rejected an accepted audit DB location: %v", err)
	}
	assertChildMarker(t, marker)
}

func assertChildMarker(t *testing.T, marker string) {
	t.Helper()
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read child launch marker: %v", err)
	}
	if string(data) != "launched" {
		t.Fatalf("child launch marker = %q, want %q", data, "launched")
	}
}

func assertRootAuditRefusalLogged(t *testing.T, dbPath string) {
	t.Helper()
	logger, err := logging.NewLogger(dbPath, filepath.Dir(dbPath))
	if err != nil {
		t.Fatalf("open root audit log: %v", err)
	}
	defer logger.Close()
	rows, err := logger.Query(logging.QueryOptions{})
	if err != nil {
		t.Fatalf("read root audit log: %v", err)
	}
	for _, row := range rows {
		if row.EventType == logging.EventFileBlocked && row.Blocked && strings.Contains(row.Detail, "refused root-level logging.db") {
			if _, err := os.Stat(logging.DefaultAnchorPath(dbPath)); err != nil {
				t.Fatalf("root audit refusal has no chain anchor: %v", err)
			}
			return
		}
	}
	t.Fatalf("root audit log has no blocked refusal event: %+v", rows)
}

func TestFindTrustedLibFenceFSRejectsProjectRelativeLibrary(t *testing.T) {
	projectRoot := t.TempDir()
	projectLib := filepath.Join(projectRoot, "internal", "fence", "fs", "interposer", "libfence_fs.so")
	if err := os.MkdirAll(filepath.Dir(projectLib), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projectLib, []byte("not a trusted shared library"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := findTrustedLibFenceFS(
		filepath.Join(t.TempDir(), "nocklock"),
		projectRoot,
		[]string{projectLib},
		func(path string, projectDirs []string) (string, error) {
			// Emulate the trust walk: a visited in-project path is the sentinel the
			// resolver skips on. This pins findTrustedLibFenceFS's sentinel handling;
			// the walk's own per-hop refusal is covered by
			// TestResolverRefusesProjectOwnedLibraryPaths.
			if visitedPathWithinProject(path, projectDirs) {
				return "", errTrustedPathWithinProject
			}
			if path == projectLib {
				return path, nil
			}
			return "", os.ErrNotExist
		},
	)
	if err == nil {
		t.Fatalf("expected project-relative libfence_fs.so to be rejected, got %q", got)
	}
	if got != "" {
		t.Fatalf("project-relative libfence_fs.so must never be selected for LD_PRELOAD, got %q", got)
	}
}

func TestFindTrustedLibFenceFSVersionedReleaseIgnoresFixedFallbacks(t *testing.T) {
	fixed := map[string]bool{
		"/usr/local/lib/nocklock/libfence_fs.so": true,
		"/usr/lib/nocklock/libfence_fs.so":       true,
	}
	var inspected []string
	inspect := func(path string, _ []string) (string, error) {
		inspected = append(inspected, path)
		if fixed[path] {
			return path, nil
		}
		return "", os.ErrNotExist
	}
	release := "/usr/local/lib/nocklock/releases/nocklock-candidate-abc-linux-amd64/nocklock"
	got, err := findTrustedLibFenceFS(release, "/project", nil, inspect)
	if err == nil || got != "" {
		t.Fatalf("release layout selected a fixed-path fallback %q (err=%v)", got, err)
	}
	if !strings.Contains(err.Error(), "trusted filesystem fence library not found") {
		t.Fatalf("release layout refused for another reason: %v", err)
	}
	for _, path := range inspected {
		if fixed[path] {
			t.Fatalf("release layout inspected fixed fallback %q", path)
		}
	}
	if len(inspected) != 1 || inspected[0] != filepath.Join(filepath.Dir(release), "libfence_fs.so") {
		t.Fatalf("release layout must inspect only the adjacent library, inspected %v", inspected)
	}

	inspected = nil
	got, err = findTrustedLibFenceFS("/usr/local/bin/nocklock", "/project", nil, inspect)
	if err != nil || got != "/usr/local/lib/nocklock/libfence_fs.so" {
		t.Fatalf("non-release layout must keep the fixed fallback, got %q err=%v", got, err)
	}
}

func TestFindTrustedLibFenceFSFailsClosedWhenNoTrustedLibraryExists(t *testing.T) {
	got, err := findTrustedLibFenceFS(
		filepath.Join(t.TempDir(), "nocklock"),
		t.TempDir(),
		nil,
		func(path string, projectDirs []string) (string, error) {
			// Apply the moved project-containment rule before the path match, as
			// the sibling stub above does, so this fake stays faithful to the
			// resolver's contract (a project-owned candidate is skipped like a
			// missing one). No candidate here is in-project, so the guard is a
			// no-op and the resolver still fails closed.
			if visitedPathWithinProject(path, projectDirs) {
				return "", errTrustedPathWithinProject
			}
			return "", os.ErrNotExist
		},
	)
	if err == nil {
		t.Fatalf("expected fail-closed error when no trusted libfence_fs.so exists, got %q", got)
	}
	if got != "" {
		t.Fatalf("expected no path when resolver fails closed, got %q", got)
	}
	if !strings.Contains(err.Error(), "trusted filesystem fence library not found") {
		t.Fatalf("expected actionable trusted-library error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "/usr/local/lib/nocklock/libfence_fs.so") ||
		!strings.Contains(err.Error(), "/usr/lib/nocklock/libfence_fs.so") ||
		!strings.Contains(err.Error(), "next to the nocklock binary") {
		t.Fatalf("expected error to list accepted install locations, got: %v", err)
	}
}

func TestFindTrustedLibFenceFSSelectsInstalledPath(t *testing.T) {
	installed := filepath.Join(t.TempDir(), "libfence_fs.so")
	got, err := findTrustedLibFenceFS(
		filepath.Join(t.TempDir(), "nocklock"),
		t.TempDir(),
		[]string{installed},
		func(path string, projectDirs []string) (string, error) {
			// Apply the moved project-containment rule before the path match, as
			// the sibling stub above does; the installed path sits outside the
			// (separate) project directory, so the rule is a no-op here.
			if visitedPathWithinProject(path, projectDirs) {
				return "", errTrustedPathWithinProject
			}
			if path == installed {
				return path, nil
			}
			return "", os.ErrNotExist
		},
	)
	if err != nil {
		t.Fatalf("expected installed trusted path to be selected: %v", err)
	}
	if got != installed {
		t.Fatalf("got %q, want %q", got, installed)
	}
}

func TestFindTrustedLibFenceFSAcceptsSystemPathFromRootWorkingDir(t *testing.T) {
	systemLib := filepath.Join(string(os.PathSeparator), "usr", "lib", "nocklock", "libfence_fs.so")
	got, err := findTrustedLibFenceFS(
		filepath.Join(t.TempDir(), "nocklock"),
		string(os.PathSeparator),
		nil,
		func(path string, projectDirs []string) (string, error) {
			// Apply the moved project-containment rule before the path match, as
			// the sibling stub above does. With cwd "/", projectDirs is ["/"]; the
			// rule must still accept a /usr/lib system path because
			// lexicalPathIsWithinDir treats "/" as non-containing. If that root
			// special case ever regressed, this stub would refuse the system path
			// and the test below would fail instead of passing silently.
			if visitedPathWithinProject(path, projectDirs) {
				return "", errTrustedPathWithinProject
			}
			if path == systemLib {
				return path, nil
			}
			return "", os.ErrNotExist
		},
	)
	if err != nil {
		t.Fatalf("expected system libfence_fs.so to be accepted when cwd is filesystem root: %v", err)
	}
	if got != systemLib {
		t.Fatalf("got %q, want %q", got, systemLib)
	}
}

// TestVisitedPathWithinProjectTreatsRootCwdAsNonContaining pins the root special
// case directly, independent of any resolver stub. When the working directory is
// the filesystem root, projectDirs is ["/"]; lexicalPathIsWithinDir must treat
// "/" as non-containing, so a system library at /usr/lib/nocklock is NOT inside
// the "project". Without this, a change to how lexicalPathIsWithinDir handles "/"
// would make every launch from / treat every candidate as project-owned and
// refuse to start — silently, because the resolver stubs would still match on
// path. The second assertion is the negative control: a genuinely in-project path
// against a real project dir must still be reported as inside.
func TestVisitedPathWithinProjectTreatsRootCwdAsNonContaining(t *testing.T) {
	const systemLib = "/usr/lib/nocklock/libfence_fs.so"
	if visitedPathWithinProject(systemLib, []string{"/"}) {
		t.Fatalf("visitedPathWithinProject(%q, [\"/\"]) = true; a system path must not count as inside the project when cwd is the filesystem root, or every launch from / would refuse silently", systemLib)
	}

	// Negative control: a path genuinely inside a real (non-root) project dir must
	// still be reported as inside, so a visitedPathWithinProject that returned
	// false for everything cannot pass this test.
	projectRoot := t.TempDir()
	inProject := filepath.Join(projectRoot, "internal", "fence", "fs", "interposer", "libfence_fs.so")
	if !visitedPathWithinProject(inProject, []string{projectRoot}) {
		t.Fatalf("visitedPathWithinProject(%q, [%q]) = false; a project-owned path must be reported as inside the project", inProject, projectRoot)
	}
}

// ld.so splits LD_PRELOAD on spaces and colons and expands $ORIGIN, $LIB and
// $PLATFORM in it, so a library path holding a space, a colon or a dollar sign
// is refused at once, without trying the next location; a clean path is still
// selected.
func TestFindTrustedLibFenceFSRefusesSpaceColonOrDollarInPath(t *testing.T) {
	for _, tc := range []struct {
		name, dir string
		refuse    bool
	}{
		{"space", "/home/user/some folder", true},
		{"colon", "/home/user/some:folder", true},
		{"dollar", "/home/user/$LIB", true},
		{"clean", "/home/user/some-folder", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adjacent := filepath.Join(tc.dir, "libfence_fs.so")
			var inspected []string
			got, err := findTrustedLibFenceFS(filepath.Join(tc.dir, "nocklock"), "/project", nil, func(path string, _ []string) (string, error) {
				inspected = append(inspected, path)
				return path, nil
			})
			if !tc.refuse {
				if err != nil || got != adjacent {
					t.Fatalf("clean path: got %q err=%v, want %q", got, err, adjacent)
				}
				return
			}
			if err == nil || got != "" {
				t.Fatalf("path %q was accepted as %q (err=%v)", adjacent, got, err)
			}
			want := fmt.Sprintf("filesystem fence library path %q contains a space, a colon or a dollar sign, which the Linux loader cannot use; move nocklock and libfence_fs.so to a folder without them", adjacent)
			if err.Error() != want {
				t.Fatalf("error = %q, want %q", err, want)
			}
			if len(inspected) != 1 {
				t.Fatalf("refusal must not try the next location, inspected %v", inspected)
			}
		})
	}
}

func TestFindTrustedLibFenceFSSurfacesStatErrors(t *testing.T) {
	statErr := os.ErrPermission
	got, err := findTrustedLibFenceFS(
		"",
		t.TempDir(),
		[]string{filepath.Join(t.TempDir(), "libfence_fs.so")},
		func(path string, projectDirs []string) (string, error) {
			// Apply the moved project-containment rule before returning the stat
			// error, as the sibling stub above does; the candidate sits outside the
			// (separate) project directory, so the rule is a no-op and the stat
			// error is still surfaced.
			if visitedPathWithinProject(path, projectDirs) {
				return "", errTrustedPathWithinProject
			}
			return "", statErr
		},
	)
	if err == nil {
		t.Fatalf("expected stat error to fail closed, got %q", got)
	}
	if got != "" {
		t.Fatalf("expected no path when stat fails, got %q", got)
	}
	if !strings.Contains(err.Error(), "cannot inspect trusted filesystem fence library candidate") ||
		!strings.Contains(err.Error(), statErr.Error()) {
		t.Fatalf("expected actionable stat error, got: %v", err)
	}
}

func TestWrapDryRunRejectsMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	writeTestConfig(t, dir, "[network]\nallow_all = \"sometimes\"\n")
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--dry-run"})
	if err == nil {
		t.Fatal("expected dry run to reject malformed config")
	}
	if !strings.Contains(err.Error(), "failed to load config") {
		t.Fatalf("expected config load error, got: %v", err)
	}
}

func TestWrapDryRunPrintsAllowPrivateRangesFlag(t *testing.T) {
	dir := t.TempDir()
	writeTestConfig(t, dir, dryRunTestTOML())
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	var runErr error
	stdout := captureStdout(t, func() {
		runErr = wrapCmd.RunE(cmd, []string{"--dry-run", "--allow-private-ranges"})
	})
	if runErr != nil {
		t.Fatalf("dry run should accept allow-private-ranges flag: %v", runErr)
	}
	if !strings.Contains(stdout, "private_ranges=allowed") {
		t.Fatalf("dry run policy should show private ranges allowed, got:\n%s", stdout)
	}
}

func TestWrapProfileListPrintsEmbeddedProfiles(t *testing.T) {
	cmd := &cobra.Command{}
	var runErr error
	stdout := captureStdout(t, func() {
		runErr = wrapCmd.RunE(cmd, []string{"--profile", "list"})
	})
	if runErr != nil {
		t.Fatalf("profile list should not require config or command: %v", runErr)
	}
	for _, want := range []string{"NockLock profiles:", "claude-code", "codex"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("profile list missing %q:\n%s", want, stdout)
		}
	}
}

func TestWrapDryRunProfileUsesEmbeddedBaseWithoutConfig(t *testing.T) {
	dir := t.TempDir()
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	var runErr error
	stdout := captureStdout(t, func() {
		runErr = wrapCmd.RunE(cmd, []string{"--profile", "codex", "--dry-run"})
	})
	if runtime.GOOS == "darwin" {
		// macOS has a real Seatbelt denylist backend, so dry-run validates and
		// prints its policy without trying to execute sandbox-exec.
	}
	if runErr != nil {
		t.Fatalf("dry run profile should not require project config: %v", runErr)
	}
	if !strings.Contains(stdout, "Profile: codex") || !strings.Contains(stdout, "api.openai.com") {
		t.Fatalf("dry run did not show codex profile policy:\n%s", stdout)
	}
}

func TestWrapProfileUnknownFailsClosed(t *testing.T) {
	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--profile", "missing", "--dry-run"})
	if err == nil {
		t.Fatal("expected unknown profile to fail")
	}
	if !strings.Contains(err.Error(), `unknown profile "missing"`) {
		t.Fatalf("expected clear unknown profile error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "valid profiles: [aider claude-code codex gemini-cli goose opencode]") {
		t.Fatalf("expected valid profile names in error, got: %v", err)
	}
}

func TestEffectiveWrapConfigPreservesAllowPrivateRanges(t *testing.T) {
	cfg := config.DefaultConfig()

	effective := effectiveWrapConfig(&cfg, WrapFlags{AllowPrivateRanges: true})
	if !effective.Network.AllowPrivateRanges {
		t.Fatal("expected allow-private-ranges CLI flag to be reflected in effective config")
	}

	cfg.Network.AllowPrivateRanges = true
	effective = effectiveWrapConfig(&cfg, WrapFlags{})
	if !effective.Network.AllowPrivateRanges {
		t.Fatal("expected config allow_private_ranges to be preserved in effective config")
	}

	effective = effectiveWrapConfig(&cfg, WrapFlags{RequireEnforcedEgress: true})
	if !effective.Network.RequireEnforced {
		t.Fatal("expected require-enforced-egress CLI flag to be reflected in effective config")
	}

	cfg.Network.RequireEnforced = true
	effective = effectiveWrapConfig(&cfg, WrapFlags{})
	if !effective.Network.RequireEnforced {
		t.Fatal("expected config require_enforced to be preserved in effective config")
	}
}

func TestComposeChildArgvAddsPrefixesWithoutDroppingPriorShim(t *testing.T) {
	got := composeChildArgv(
		[]string{"agent", "--task"},
		[]string{"nocklock", "__landlock-exec"},
		[]string{"sandbox-exec", "-f", "profile.sb"},
	)
	want := []string{"sandbox-exec", "-f", "profile.sb", "nocklock", "__landlock-exec", "agent", "--task"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("composeChildArgv = %q, want %q", got, want)
	}
}

func TestValidateWrapRuntimeConfigRejectsUnsupportedFilesystemFence(t *testing.T) {
	if fsfence.IsSupported() {
		t.Skip("filesystem fence is supported on this platform")
	}

	cfg := config.DefaultConfig()
	err := validateWrapRuntimeConfig(&cfg)
	if err == nil {
		t.Fatal("expected configured filesystem fence to fail closed on unsupported platform")
	}
	if !strings.Contains(err.Error(), "filesystem fence configured but not supported on "+runtime.GOOS) {
		t.Fatalf("expected unsupported filesystem fence error, got: %v", err)
	}
}

// TestWrapDryRunUsesMacOSSeatbeltConfig verifies macOS dry-run accepts the
// configured Seatbelt root-write-confinement profile.
func TestWrapDryRunUsesMacOSSeatbeltConfig(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt path only applies on darwin")
	}

	dir := t.TempDir()
	writeTestConfig(t, dir, config.DefaultTOML())
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--dry-run"})
	if err != nil {
		t.Fatalf("expected macOS Seatbelt dry run to accept the configured fence: %v", err)
	}
}

func TestWrapDryRunRequiresConfig(t *testing.T) {
	dir := t.TempDir()
	withWorkingDir(t, dir)

	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--dry-run"})
	if err == nil {
		t.Fatal("expected dry run to fail without config")
	}
	if !strings.Contains(err.Error(), "no NockLock config found") {
		t.Fatalf("expected missing config error, got: %v", err)
	}
}

func dryRunTestTOML() string {
	return strings.Replace(config.DefaultTOML(), "[filesystem]\nroot = \".\"", "[filesystem]\nroot = \"\"", 1)
}

func TestWrapForwardRequiresOperatorPinnedURL(t *testing.T) {
	project := t.TempDir()
	writeTestConfig(t, project, config.DefaultTOML()+"\n[audit.forward]\nenabled = true\nurl = \"https://approved.example\"\napi_key_env = \"NOCKLOCK_FORWARD_KEY\"\n")
	withWorkingDir(t, project)
	stateHome := t.TempDir()
	if err := os.Chmod(stateHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("NOCKLOCK_FORWARD_URL", "https://different.example")
	t.Setenv("NOCKLOCK_FORWARD_KEY", "operator-test-key")
	marker := filepath.Join(project, "launched")
	cmd := &cobra.Command{}
	err := wrapCmd.RunE(cmd, []string{"--", "/usr/bin/touch", marker})
	if err == nil || !strings.Contains(err.Error(), "NOCKLOCK_FORWARD_URL") {
		t.Fatalf("unpinned URL error = %v", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("child launched with unpinned URL: %v", statErr)
	}
	// Dry run checks policy without requiring operator credentials or doing HTTP.
	t.Setenv("NOCKLOCK_FORWARD_URL", "")
	t.Setenv("NOCKLOCK_FORWARD_KEY", "")
	if err := wrapCmd.RunE(&cobra.Command{}, []string{"--dry-run"}); err != nil {
		t.Fatalf("dry run required delivery credentials: %v", err)
	}
}

func TestWrapRejectsRemovedMacOSAllowUnfencedKeyBeforeLaunch(t *testing.T) {
	project := t.TempDir()
	writeTestConfig(t, project, strings.Replace(config.DefaultTOML(), "[filesystem]\n", "[filesystem]\nmacos_allow_unfenced = true\n", 1))
	withWorkingDir(t, project)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	marker := filepath.Join(project, "child-ran")
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	err := wrapCmd.RunE(cmd, []string{"--", "/usr/bin/touch", marker})
	if err == nil || !strings.Contains(err.Error(), "macos_allow_unfenced was removed in v0.6.0") {
		t.Fatalf("wrap error = %v, want removed-key config error", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("wrap launched the child despite the removed key: stat = %v", statErr)
	}
}

func writeTestConfig(t *testing.T, dir, contents string) {
	t.Helper()
	nockDir := filepath.Join(dir, config.Dir)
	if err := os.MkdirAll(nockDir, 0o755); err != nil {
		t.Fatalf("create config dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nockDir, config.File), []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

// withWorkingDir uses os.Chdir, which mutates global process state for every
// goroutine. t.Cleanup restores the previous cwd after the test, but tests that
// call withWorkingDir must not call t.Parallel(); use a subprocess-style helper
// if cwd-sensitive assertions need parallel execution.
func withWorkingDir(t *testing.T, dir string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("get cwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	})
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	defer r.Close()
	os.Stdout = w
	defer func() {
		os.Stdout = orig
	}()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	return string(out)
}

// TestLandlockProcSelfAllowPathsStaysNarrow pins the accepted #10764 limitation
// (ADR-005): the in-code self-proc grant covers ONLY the directly wrapped
// child's own curated files (Landlock is inode-bound), and it must NOT be
// widened to reach grandchildren. Every widening that would reach them — the
// /proc/self or /proc/<pid> directory, or the broad "/proc/" tree — re-opens the
// /proc/<pid>/environ leak #115 removed. This asserts one read-only literal
// "/proc/self/<file>" entry per fsfence.SelfProcFiles() and nothing else.
func TestLandlockProcSelfAllowPathsStaysNarrow(t *testing.T) {
	files := fsfence.SelfProcFiles()
	got := landlockProcSelfAllowPaths()
	if len(got) != len(files) {
		t.Fatalf("landlockProcSelfAllowPaths() returned %d entries, want exactly %d (one per SelfProcFiles, #10764/#115): %+v", len(got), len(files), got)
	}
	for i, f := range files {
		if want := "/proc/self/" + f; got[i].Path != want {
			t.Errorf("grant[%d] path = %q, want the literal file %q (a directory or resolved path re-opens the #115 leak or binds the wrapper's pid)", i, got[i].Path, want)
		}
		if got[i].Access != landlock.AccessReadOnly {
			t.Errorf("grant[%d] access = %q, want %q: the child never writes its own procfs", i, got[i].Access, landlock.AccessReadOnly)
		}
	}
}

func TestResolveAuditDirectory(t *testing.T) {
	root := resolvedTempDir(t)
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(alias, "fresh", ".nock")
	got, err := resolveAuditDirectory(missing)
	if err != nil || got != filepath.Join(root, "fresh", ".nock") {
		t.Fatalf("resolve missing suffix = %q, %v", got, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("resolution created directory: %v", err)
	}
	for _, name := range []string{"dangling", "loop"} {
		target := "absent"
		if name == "loop" {
			target = name
		}
		path := filepath.Join(root, name)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveAuditDirectory(filepath.Join(path, "fresh")); err == nil {
			t.Fatalf("accepted %s symlink", name)
		}
	}
	denied := filepath.Join(root, "denied")
	if err := os.Mkdir(denied, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(denied, 0o700) })
	if os.Geteuid() != 0 {
		if _, err := resolveAuditDirectory(filepath.Join(denied, "fresh")); !os.IsPermission(err) {
			t.Fatalf("permission-denied ancestor: %v", err)
		}
	}
}
