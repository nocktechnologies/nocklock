package fs

import (
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nocktechnologies/nocklock/internal/config"
)

func TestClaudeCodePresetConfinedHomeCacheProfile(t *testing.T) {
	account, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", account.HomeDir)
	cfg, err := config.LoadProfile("claude-code")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Filesystem.Root = t.TempDir()
	cfg.Filesystem.ConfineHomeReads = true
	if len(cfg.Filesystem.AllowRW) != 0 {
		t.Fatalf("cross-platform preset must not grant a macOS cache path: %v", cfg.Filesystem.AllowRW)
	}
	fc, err := ProcessEffectiveConfig(cfg, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if !fc.ClaudeCodeCache {
		t.Fatal("macOS confined Claude Code preset did not enable its cache")
	}
	profile, _, err := GenerateEffectiveProfile(fc, false, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := canonicalizeForProfile(filepath.Join(account.HomeDir, "Library", "Caches"))
	if err != nil {
		t.Fatal(err)
	}
	readStart := strings.Index(profile, "(allow file-read-data\n")
	writeStart := strings.Index(profile, "(allow file-write*\n")
	if readStart < 0 || writeStart < 0 || !strings.Contains(profile, "(deny file-read-data (subpath "+sbplString(fc.HomeReadRoot)+")") || !strings.Contains(profile, "(deny file-write*") {
		t.Fatalf("missing home read or write grant in profile:\n%s", profile)
	}
	readEnd := strings.Index(profile[readStart:], "\n)\n") + readStart
	writeEnd := strings.Index(profile[writeStart:], "    (literal \"/dev/null\")") + writeStart
	if readEnd < readStart || writeEnd < writeStart {
		t.Fatalf("missing home read or write grant in profile:\n%s", profile)
	}
	readGrants, writeGrants := profile[readStart:readEnd], profile[writeStart:writeEnd]
	for _, grants := range []string{readGrants, writeGrants} {
		if !strings.Contains(grants, "(subpath "+sbplString(filepath.Join(cache, "claude-cli-nodejs"))+")") {
			t.Fatalf("Claude Code cache is not granted for both read and write:\n%s", profile)
		}
		for _, path := range []string{fc.HomeReadRoot, filepath.Join(fc.HomeReadRoot, "Library"), cache, filepath.Join(cache, "unlisted-app")} {
			if strings.Contains(grants, "(subpath "+sbplString(path)+")") {
				t.Fatalf("unlisted cache path %q was granted:\n%s", path, profile)
			}
		}
	}
	linux, err := ProcessEffectiveConfig(cfg, "linux")
	if err != nil || linux.ClaudeCodeCache {
		t.Fatalf("Linux preset cache grant = %v, %v; want disabled", linux, err)
	}
	cfg.Filesystem.ConfineHomeReads = false
	unconfined, err := ProcessEffectiveConfig(cfg, "darwin")
	if err != nil || unconfined.ClaudeCodeCache {
		t.Fatalf("unconfined macOS preset cache grant = %v, %v; want disabled", unconfined, err)
	}
	cfg.Filesystem.ConfineHomeReads = true
	cfg.ProfileName = "codex"
	cfg.Filesystem.Allow = nil // Claude Code's own login store is not available to another preset.
	otherRoot, err := os.MkdirTemp("/tmp", "nocklock-other-preset-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(otherRoot)
	cfg.Filesystem.Root = otherRoot
	otherPreset, err := ProcessEffectiveConfig(cfg, "darwin")
	if err != nil || otherPreset.ClaudeCodeCache {
		t.Fatalf("other macOS preset cache grant = %v, %v; want disabled", otherPreset, err)
	}
}

func TestClaudeCodeRuntimeConfinedHomeCacheProfile(t *testing.T) {
	account, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", account.HomeDir)
	cache, err := canonicalizeForProfile(filepath.Join(account.HomeDir, "Library", "Caches", "claude-cli-nodejs"))
	if err != nil {
		t.Fatal(err)
	}
	grant := "(subpath " + sbplString(cache) + ")"
	for _, tc := range []struct {
		name, profile, command string
		wantGrants             int
	}{
		{name: "profile route", profile: "claude-code", command: "/bin/sh", wantGrants: 2},
		{name: "wrapped claude route", command: "/usr/local/bin/claude", wantGrants: 2},
		{name: "other command", command: "/bin/sh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Project.Runtime = "claude-code"
			cfg.ProfileName = tc.profile
			cfg.CommandRuntime = config.RuntimeForCommand(tc.command)
			root, err := os.MkdirTemp("/tmp", "nocklock-claude-cache-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(root) })
			cfg.Filesystem.Root = root
			cfg.Filesystem.ConfineHomeReads = true
			fc, err := ProcessEffectiveConfig(&cfg, "darwin")
			if err != nil {
				t.Fatal(err)
			}
			if fc.ClaudeCodeCache != (tc.wantGrants != 0) {
				t.Fatalf("Claude Code cache enabled = %v, want %v", fc.ClaudeCodeCache, tc.wantGrants != 0)
			}
			profile, _, err := GenerateEffectiveProfile(fc, false, "", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(profile, grant); got != tc.wantGrants {
				t.Fatalf("Claude Code cache read/write grants = %d, want %d", got, tc.wantGrants)
			}
		})
	}
}

func TestClaudeCodeCacheGrantBeforeDirectoryExists(t *testing.T) {
	home := t.TempDir()
	home, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(home, "Library", "Caches")
	if err := os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(cache, "claude-cli-nodejs")
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("cache folder must start absent: %v", err)
	}
	_, paths, err := developerToolCachePaths(home, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(paths, target) {
		t.Fatalf("missing first-run cache grant %q in %v", target, paths)
	}
	_, paths, err = developerToolCachePaths(home, false)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(paths, target) {
		t.Fatalf("Claude Code cache granted without the preset: %v", paths)
	}
}

func TestGenerateProfile_EmptyErrors(t *testing.T) {
	if _, err := GenerateProfile(nil); err == nil {
		t.Fatal("expected error for empty path list (a no-op fence is a footgun), got nil")
	}
	if _, err := GenerateProfile([]string{"", "   "}); err == nil {
		t.Fatal("expected error when all paths are blank, got nil")
	}
}

func TestGenerateProfile_Structure(t *testing.T) {
	dir := t.TempDir() // a real, existing dir so canonicalization succeeds
	prof, err := GenerateProfile([]string{dir})
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	for _, want := range []string{
		"(version 1)",
		"(allow default)",
		"(deny file-read* file-write*",
		"(subpath ",
	} {
		if !strings.Contains(prof, want) {
			t.Errorf("profile missing %q:\n%s", want, prof)
		}
	}
	// Must NOT use (deny default) — that SIGABRTs every process (proven).
	if strings.Contains(prof, "(deny default)") {
		t.Errorf("profile must not use (deny default) — it SIGABRTs processes:\n%s", prof)
	}
}

func TestGenerateProfile_PlainHasNoHardeningRules(t *testing.T) {
	dir := t.TempDir()
	prof, err := GenerateProfile([]string{dir})
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	for _, mustNotHave := range []string{"mach-priv-host-port", "iokit-open", "system-socket"} {
		if strings.Contains(prof, mustNotHave) {
			t.Errorf("non-hardened profile must NOT contain %q (opt-in only):\n%s", mustNotHave, prof)
		}
	}
}

func TestGenerateHardenedProfile_AddsDenialsWithoutDenyDefault(t *testing.T) {
	dir := t.TempDir()
	prof, err := GenerateHardenedProfile([]string{dir})
	if err != nil {
		t.Fatalf("GenerateHardenedProfile: %v", err)
	}
	// Still allow-default based (deny-default SIGABRTs every macOS process).
	if !strings.Contains(prof, "(allow default)") {
		t.Errorf("hardened profile must keep (allow default):\n%s", prof)
	}
	if strings.Contains(prof, "(deny default)") {
		t.Errorf("hardened profile must NOT flip to (deny default) — it SIGABRTs:\n%s", prof)
	}
	// The additive syscall-surface denials must be present.
	for _, want := range []string{
		"(deny mach-priv-host-port)",
		"(deny iokit-open)",
		"(deny system-socket)",
		"(deny file-write*\n    (subpath \"/dev\")",
	} {
		if !strings.Contains(prof, want) {
			t.Errorf("hardened profile missing %q:\n%s", want, prof)
		}
	}
	// The path denylist from the base profile must still be there.
	if !strings.Contains(prof, "(deny file-read* file-write*") {
		t.Errorf("hardened profile must still carry the path denylist:\n%s", prof)
	}
}

// TestGenerateProfile_DTraceHelperDeniedWithoutLog proves the startup open of
// /dev/dtracehelper stays denied but unlogged wherever a logged write deny
// would catch it, that no rule allows the device, and that a profile with
// neither write confinement nor hardening leaves the device alone.
func TestGenerateProfile_DTraceHelperDeniedWithoutLog(t *testing.T) {
	const noLogDeny = `(deny file-write* file-write-data (literal "/dev/dtracehelper") (with no-log))` + "\n"
	const (
		rootDeny      = "(deny file-write*)\n"
		devDeny       = "(deny file-write*\n    (subpath \"/dev\"))\n"
		taggedRoot    = `(deny file-write* (with message "nocklock:s"))` + "\n"
		taggedDevDeny = "(deny file-write*\n    (subpath \"/dev\") (with message \"nocklock:s\"))\n"
	)
	sensitive := t.TempDir()
	root := t.TempDir()
	for _, tc := range []struct {
		name     string
		generate func() (string, error)
		want     int
		// logged lists the logged write denies the profile must hold, each
		// ahead of the no-log deny.
		logged []string
	}{
		{"plain", func() (string, error) { return GenerateProfile([]string{sensitive}) }, 0, nil},
		{"hardened", func() (string, error) { return GenerateHardenedProfile([]string{sensitive}) }, 1, []string{devDeny}},
		{"root write confinement", func() (string, error) {
			p, _, err := GenerateWriteConfinementProfile([]string{sensitive}, root, "read-write", false)
			return p, err
		}, 1, []string{rootDeny}},
		{"root write confinement and hardened, tagged", func() (string, error) {
			p, _, err := GenerateTaggedWriteConfinementProfile([]string{sensitive}, root, "read-write", true, "nocklock:s", 0)
			return p, err
		}, 1, []string{taggedRoot, taggedDevDeny}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prof, err := tc.generate()
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(prof, noLogDeny); got != tc.want {
				t.Fatalf("no-log /dev/dtracehelper deny appears %d times, want %d:\n%s", got, tc.want, prof)
			}
			// The deny is the only rule that names the device: no allow does.
			if got := strings.Count(prof, `"/dev/dtracehelper"`); got != tc.want {
				t.Fatalf("/dev/dtracehelper is named by %d rules, want only the no-log deny:\n%s", got, prof)
			}
			if tc.want == 0 {
				return
			}
			// Later rules win: each logged write deny must stand before the no-log deny.
			deny := strings.Index(prof, noLogDeny)
			for _, logged := range tc.logged {
				i := strings.LastIndex(prof, logged)
				if i < 0 {
					t.Errorf("profile is missing logged write deny %q:\n%s", logged, prof)
				} else if i > deny {
					t.Errorf("logged write deny %q follows the no-log deny:\n%s", logged, prof)
				}
			}
			// No other (deny file-write* rule may follow the no-log deny.
			if last := strings.LastIndex(prof, "(deny file-write*"); last != deny {
				t.Errorf("a (deny file-write* rule follows the no-log deny:\n%s", prof)
			}
		})
	}
}

func TestGenerateHardenedProfile_EmptyErrors(t *testing.T) {
	if _, err := GenerateHardenedProfile(nil); err == nil {
		t.Fatal("expected error for empty path list, got nil")
	}
}

func TestGenerateProfile_DeterministicAndDeduped(t *testing.T) {
	a := t.TempDir()
	b := t.TempDir()
	p1, err := GenerateProfile([]string{a, b, a}) // duplicate a
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	p2, err := GenerateProfile([]string{b, a}) // different order, no dup
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	if p1 != p2 {
		t.Errorf("profile not deterministic/deduped:\n--- p1 ---\n%s\n--- p2 ---\n%s", p1, p2)
	}
	if n := strings.Count(p1, "(subpath "); n != 2 {
		t.Errorf("expected 2 deduped subpath rules, got %d", n)
	}
}

func TestGenerateProfileAndCountReportsDistinctCanonicalPaths(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	_, count, err := GenerateProfileAndCount([]string{a, b, a}, false)
	if err != nil {
		t.Fatalf("GenerateProfileAndCount: %v", err)
	}
	if count != 2 {
		t.Fatalf("sensitive path count = %d, want 2 distinct canonical paths", count)
	}
}

func TestGenerateEffectiveProfileConfinesHomeReadsAfterGrants(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "project")
	cacheDir := filepath.Join(home, "Library", "Caches")
	grant := filepath.Join(cacheDir, "shared")
	allowPath := filepath.Join(cacheDir, "cache")
	allowRWPath := filepath.Join(cacheDir, "agent")
	secret := filepath.Join(root, "secret")
	for _, path := range []string{root, grant, allowPath, allowRWPath, secret} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	gitConfig := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(gitConfig, []byte("[user]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fc := &FenceConfig{Root: root, Mode: "read-write", DenyPaths: []string{secret}, DenyPrefixes: []string{filepath.Join(root, "credential-")}, HomeReadRoot: home, ReadAllowPaths: []string{grant}, AllowPaths: []string{allowPath}, AllowRWPaths: []string{allowRWPath}}
	profile, _, err := GenerateEffectiveProfile(fc, false, "test-tag", 0)
	if err != nil {
		t.Fatal(err)
	}
	deny := strings.Index(profile, "(deny file-read-data")
	allow := strings.Index(profile, "(allow file-read-data")
	sensitive := strings.LastIndex(profile, "(deny file-read* file-write*\n")
	if deny < 0 || allow < deny || sensitive < allow {
		t.Fatalf("home-read and sensitive rule order is wrong:\n%s", profile)
	}
	if exact := strings.LastIndex(profile, "(deny file-read-data\n"); exact < sensitive {
		t.Fatalf("exact sensitive data-read deny must follow the root grant and broad deny:\n%s", profile)
	}
	readBlock := profile[allow:sensitive]
	for _, path := range []string{root, grant, allowPath, allowRWPath} {
		canonical, err := canonicalizeForProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(readBlock, "(subpath "+sbplString(canonical)+")") {
			t.Fatalf("missing home-read grant for %q in profile:\n%s", canonical, profile)
		}
	}
	canonicalCache, err := canonicalizeForProfile(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readBlock, "(subpath "+sbplString(canonicalCache)+")") {
		t.Fatalf("whole cache directory is readable in profile:\n%s", profile)
	}
	writeStart := strings.Index(profile, "(allow file-write*\n")
	writeEnd := strings.Index(profile[writeStart:], "    (literal \"/dev/null\")") + writeStart
	writeBlock := profile[writeStart:writeEnd]
	if strings.Contains(writeBlock, "(subpath "+sbplString(canonicalCache)+")") {
		t.Fatalf("whole cache directory is writable in profile:\n%s", profile)
	}
	canonicalAllowRW, err := canonicalizeForProfile(allowRWPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(writeBlock, "(subpath "+sbplString(canonicalAllowRW)+")") {
		t.Fatalf("missing allow_rw cache write grant for %q in profile:\n%s", canonicalAllowRW, profile)
	}
	for _, path := range []string{grant, allowPath} {
		canonical, err := canonicalizeForProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(writeBlock, "(subpath "+sbplString(canonical)+")") {
			t.Fatalf("read-only cache path %q is writable in profile:\n%s", canonical, profile)
		}
	}
	for _, name := range []string{"go-build", "pip", "pnpm", "Yarn", "node-gyp", "ms-playwright", "deno", "typescript", "Homebrew"} {
		path := filepath.Join(canonicalCache, name)
		if !strings.Contains(readBlock, "(subpath "+sbplString(path)+")") {
			t.Fatalf("missing built-in cache read grant for %q in profile:\n%s", path, profile)
		}
		if !strings.Contains(writeBlock, "(subpath "+sbplString(path)+")") {
			t.Fatalf("missing built-in cache write grant for %q in profile:\n%s", path, profile)
		}
	}
	if strings.Contains(readBlock, "(subpath "+sbplString(filepath.Join(canonicalCache, "unlisted-app"))+")") {
		t.Fatalf("unlisted app cache is readable in profile:\n%s", profile)
	}
	if strings.Contains(writeBlock, "(subpath "+sbplString(filepath.Join(canonicalCache, "unlisted-app"))+")") {
		t.Fatalf("unlisted app cache is writable in profile:\n%s", profile)
	}
	canonicalGitConfig, err := canonicalizeForProfile(gitConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, "(literal "+sbplString(canonicalGitConfig)+")") || strings.Contains(profile, "(subpath "+sbplString(canonicalGitConfig)+")") {
		t.Fatalf("home Git config must have only a literal read grant:\n%s", profile)
	}
	for _, pattern := range []string{
		"^" + caseFoldPattern(secret) + "(/|$)",
		"^" + caseFoldPattern(fc.DenyPrefixes[0]) + ".*",
	} {
		if !strings.Contains(profile, "(deny file-read-data (regex #"+sbplString(pattern)+")") {
			t.Fatalf("missing exact data-read deny for %q:\n%s", pattern, profile)
		}
	}
	fc.HomeReadRoot = ""
	profile, _, err = GenerateEffectiveProfile(fc, false, "", 0)
	if err != nil || strings.Contains(profile, "(deny file-read-data") {
		t.Fatalf("default-off profile unexpectedly confines reads: %v\n%s", err, profile)
	}
}

func TestGenerateEffectiveProfileRejectsDirectoryGitConfig(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "project")
	secret := filepath.Join(root, "secret")
	for _, path := range []string{root, secret} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	fc := &FenceConfig{Root: root, Mode: "read-write", DenyPaths: []string{secret}, HomeReadRoot: home}
	for _, path := range []string{home, root} {
		if err := os.Symlink(path, filepath.Join(home, ".gitconfig")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := GenerateEffectiveProfile(fc, false, "", 0); err == nil {
			t.Fatalf("directory Git config pointing to %q must refuse", path)
		}
		if err := os.Remove(filepath.Join(home, ".gitconfig")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := GenerateEffectiveProfile(fc, false, "", 0); err != nil {
		t.Fatalf("missing Git config must remain optional: %v", err)
	}
}

func TestGenerateEffectiveProfileRejectsDanglingCacheSymlink(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "project")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "Library"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "missing"), filepath.Join(home, "Library", "Caches")); err != nil {
		t.Fatal(err)
	}
	_, _, err := GenerateEffectiveProfile(&FenceConfig{
		Root: root, Mode: "read-write", DenyPaths: []string{filepath.Join(home, "secret")}, HomeReadRoot: home,
	}, false, "", 0)
	if err == nil {
		t.Fatal("dangling user cache symlink did not refuse the home-read profile")
	}
}

// TestGenerateWriteConfinementProfile_EmitsRootAndRuntimeAllows proves the
// Phase 2 profile keeps allow-default for process startup while adding the
// deny-all-writes then narrow-allow shape. The sensitive deny is deliberately
// emitted after the grants so a sensitive child of root remains blocked.
func TestGenerateWriteConfinementProfile_EmitsRootAndRuntimeAllows(t *testing.T) {
	root := t.TempDir()
	sensitive := filepath.Join(root, "private-key")
	if err := os.Mkdir(sensitive, 0700); err != nil {
		t.Fatal(err)
	}

	profile, count, err := GenerateWriteConfinementProfile(
		[]string{sensitive}, root, "read-write", false,
	)
	if err != nil {
		t.Fatalf("GenerateWriteConfinementProfile: %v", err)
	}
	if count != 1 {
		t.Fatalf("sensitive path count = %d, want 1", count)
	}
	if strings.Contains(profile, "(deny default)") {
		t.Fatalf("write-confinement profile must not use deny-default:\n%s", profile)
	}

	denyWrites := strings.Index(profile, "(deny file-write*)")
	allowWrites := strings.Index(profile, "(allow file-write*")
	sensitiveDeny := strings.Index(profile, "(deny file-read* file-write*")
	if denyWrites < 0 || allowWrites < 0 || sensitiveDeny < 0 || !(denyWrites < allowWrites && allowWrites < sensitiveDeny) {
		t.Fatalf("write and sensitive policy ordering is wrong:\n%s", profile)
	}

	cacheDir, err := os.UserCacheDir()
	if err != nil {
		t.Fatalf("UserCacheDir: %v", err)
	}
	for _, path := range []string{root, os.TempDir(), cacheDir, "/private/tmp"} {
		canonical, err := canonicalizeForProfile(path)
		if err != nil {
			t.Fatalf("canonicalize %q: %v", path, err)
		}
		want := "(subpath " + sbplString(canonical) + ")"
		if !strings.Contains(profile, want) {
			t.Errorf("profile missing canonical write allow %s:\n%s", want, profile)
		}
	}
	for _, want := range []string{
		`(literal "/dev/null")`,
		`(literal "/dev/tty")`,
		`(regex #"^/dev/tty.*$")`,
		`(literal "/dev/fd")`,
		`(regex #"^/dev/fd/")`,
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile missing runtime write allow %q:\n%s", want, profile)
		}
	}

	canonicalSensitive, err := canonicalizeForProfile(sensitive)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, "(subpath "+sbplString(canonicalSensitive)+")") {
		t.Errorf("profile lost the Phase 1 sensitive read/write deny for %q:\n%s", canonicalSensitive, profile)
	}
}

func TestGenerateWriteConfinementProfile_ReadOnlyOmitsRootWriteAllow(t *testing.T) {
	root := t.TempDir()
	sensitive := t.TempDir()

	profile, _, err := GenerateWriteConfinementProfile(
		[]string{sensitive}, root, "read-only", false,
	)
	if err != nil {
		t.Fatalf("GenerateWriteConfinementProfile: %v", err)
	}
	canonicalRoot, err := canonicalizeForProfile(root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(profile, "    (subpath "+sbplString(canonicalRoot)+")\n") {
		t.Errorf("read-only profile must not grant writes to root %q:\n%s", canonicalRoot, profile)
	}
}

func TestGenerateWriteConfinementProfile_DoesNotGrantAuditState(t *testing.T) {
	root := t.TempDir()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	// Do not use t.TempDir: the write-confinement profile necessarily allows
	// the runtime temp directory, so a test state directory there would not
	// prove that an ordinary audit state path is absent from the write grant.
	auditState := filepath.Join(home, ".nocklock-audit-state-test")

	profile, _, err := GenerateWriteConfinementProfile([]string{auditState}, root, "read-write", false)
	if err != nil {
		t.Fatalf("GenerateWriteConfinementProfile: %v", err)
	}
	canonicalState, err := canonicalizeForProfile(auditState)
	if err != nil {
		t.Fatalf("canonicalize audit state: %v", err)
	}
	allowStart := strings.Index(profile, "(allow file-write*")
	denyStart := strings.Index(profile, ";; Sensitive paths")
	if allowStart < 0 || denyStart < 0 || allowStart >= denyStart {
		t.Fatalf("profile lacks a write-allow section before the sensitive deny:\n%s", profile)
	}
	writeAllow := profile[allowStart:denyStart]
	if strings.Contains(writeAllow, sbplString(canonicalState)) {
		t.Fatalf("write confinement grants the audit state directory %q:\n%s", canonicalState, profile)
	}
	if !strings.Contains(profile, "(subpath "+sbplString(canonicalState)+")") {
		t.Fatalf("profile must explicitly deny the sensitive audit state directory %q:\n%s", canonicalState, profile)
	}
}

func TestGenerateWriteConfinementProfile_CanonicalizesRoot(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real-root")
	if err := os.Mkdir(realRoot, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "root-link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	profile, _, err := GenerateWriteConfinementProfile([]string{t.TempDir()}, link, "read-write", false)
	if err != nil {
		t.Fatalf("GenerateWriteConfinementProfile: %v", err)
	}
	canonicalRoot, err := filepath.EvalSymlinks(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, "(subpath "+sbplString(canonicalRoot)+")") {
		t.Errorf("profile missing canonical root %q:\n%s", canonicalRoot, profile)
	}
	if canonicalRoot != link && strings.Contains(profile, "(subpath "+sbplString(link)+")") {
		t.Errorf("profile contains non-canonical root symlink %q:\n%s", link, profile)
	}
}

// TestCanonicalize_ResolvesSymlink is the FAIL-OPEN regression test. macOS
// matches sandbox rules against the canonical path, so a rule built from a
// symlinked path silently never matches and the fence fails open (this exact
// bug — /tmp vs /private/tmp — was observed in the design spike). Here we build
// our own symlink so the test is meaningful on any OS, and assert the emitted
// rule contains the RESOLVED target, never the symlink path.
func TestCanonicalize_ResolvesSymlink(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "real-secrets")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link-secrets")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}

	prof, err := GenerateProfile([]string{link})
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	if !strings.Contains(prof, sbplString(resolvedTarget)) {
		t.Errorf("profile must contain the RESOLVED target %q, not the symlink — else it fails open:\n%s", resolvedTarget, prof)
	}
	if strings.Contains(prof, sbplString(link)) {
		t.Errorf("profile contains the un-resolved symlink path %q — FAIL-OPEN bug:\n%s", link, prof)
	}
}

// TestCanonicalize_NonexistentPathResolvesPrefix verifies a sensitive path that
// does not exist yet (e.g. ~/.aws on a fresh machine) still canonicalizes its
// existing symlinked prefix, so the deny rule will match if the path is created.
func TestCanonicalize_NonexistentPathResolvesPrefix(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "real")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	resolvedTarget, _ := filepath.EvalSymlinks(target)

	// Reference a not-yet-existing child under the symlinked dir.
	got, err := canonicalizeForProfile(filepath.Join(link, "nope", "creds"))
	if err != nil {
		t.Fatalf("canonicalizeForProfile: %v", err)
	}
	want := filepath.Join(resolvedTarget, "nope", "creds")
	if got != want {
		t.Errorf("non-existent path prefix not resolved: got %q want %q", got, want)
	}
}

// TestGenerateProfile_TableEmitsRulePerPath is the table-driven proof that a
// config of N sensitive paths yields exactly N canonical (subpath "…") deny
// rules — one per path, each carrying the RESOLVED path (acceptance: "given a
// config with N sensitive paths, the generated profile contains a correct
// (deny … (subpath "<canonical>")) for each").
func TestGenerateProfile_TableEmitsRulePerPath(t *testing.T) {
	const n = 4
	inputs := make([]string, 0, n)
	wantCanonical := make([]string, 0, n)
	for i := 0; i < n; i++ {
		d := t.TempDir() // each is a distinct real dir, so nothing dedups away
		resolved, err := filepath.EvalSymlinks(d)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, d)
		wantCanonical = append(wantCanonical, resolved)
	}

	prof, err := GenerateProfile(inputs)
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	for _, c := range wantCanonical {
		want := "(subpath " + sbplString(c) + ")"
		if !strings.Contains(prof, want) {
			t.Errorf("profile missing per-path rule %s:\n%s", want, prof)
		}
	}
	if got := strings.Count(prof, "(subpath "); got != n {
		t.Errorf("expected exactly %d (subpath …) rules, got %d:\n%s", n, got, prof)
	}
}

// TestGenerateProfile_PreambleOrdering asserts the spec's validated preamble
// ORDER (acceptance: profile "ALWAYS begins with the (version 1)(allow default)
// preamble"). The spec's working shape puts these on separate lines with
// comments between (see the design spec), so this checks order — (version 1)
// first, (allow default) before the first (deny …) — not byte-contiguity, and
// re-asserts (deny default) is absent.
func TestGenerateProfile_PreambleOrdering(t *testing.T) {
	prof, err := GenerateProfile([]string{t.TempDir()})
	if err != nil {
		t.Fatalf("GenerateProfile: %v", err)
	}
	if !strings.HasPrefix(prof, "(version 1)") {
		t.Errorf("profile must start with (version 1):\n%s", prof)
	}
	allowIdx := strings.Index(prof, "(allow default)")
	denyIdx := strings.Index(prof, "(deny ")
	if allowIdx < 0 {
		t.Fatalf("profile missing (allow default):\n%s", prof)
	}
	if denyIdx < 0 {
		t.Fatalf("profile missing a (deny …) rule:\n%s", prof)
	}
	if allowIdx > denyIdx {
		t.Errorf("(allow default) must precede the first (deny …) [allow@%d deny@%d]:\n%s", allowIdx, denyIdx, prof)
	}
	if strings.Contains(prof, "(deny default)") {
		t.Errorf("profile must never contain (deny default) — it SIGABRTs:\n%s", prof)
	}
}

// TestGenerateProfile_UnresolvablePathFailsClosed is the fail-CLOSED negative
// control (acceptance: "non-canonicalizable path → error, no rule emitted"). A
// path that cannot be resolved must make GenerateProfile ERROR and emit NO
// profile, never silently drop the rule (which would leave the sensitive path
// unfenced — fail open). We force the unresolvable case by removing the working
// directory so filepath.Abs of a relative path fails.
func TestGenerateProfile_UnresolvablePathFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp) // restored on cleanup, before tmp's own removal cleanup runs
	if err := os.Remove(tmp); err != nil {
		t.Skipf("cannot remove cwd to simulate an unresolvable path: %v", err)
	}
	// With the cwd gone, os.Getwd fails, so filepath.Abs of a relative path
	// fails and the path cannot be canonicalized.
	if _, err := canonicalizeForProfile("relative/secret"); err == nil {
		t.Skip("filepath.Abs unexpectedly succeeded with a removed cwd; cannot exercise the fail-closed path here")
	}

	prof, err := GenerateProfile([]string{"relative/secret"})
	if err == nil {
		t.Fatalf("expected a fail-closed error for an unresolvable path, got a profile:\n%s", prof)
	}
	if prof != "" {
		t.Errorf("fail-closed must emit NO profile (no partial rule), got:\n%s", prof)
	}
}

func TestSbplString_Escaping(t *testing.T) {
	cases := map[string]string{
		`/a/b`:    `"/a/b"`,
		`/a b/c`:  `"/a b/c"`,
		`/a"q`:    `"/a\"q"`,
		`/a\back`: `"/a\\back"`,
	}
	for in, want := range cases {
		if got := sbplString(in); got != want {
			t.Errorf("sbplString(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestGenerateTaggedWriteConfinementProfile_TagsEveryFileDeny proves the session
// tag rides on every file-deny rule (the sensitive read/write deny, the base
// write deny, ancestor unlink deny, and hardened /dev deny) and the Keychain
// service rule. An empty tag leaves the profile identical to the untagged generator.
func TestGenerateTaggedWriteConfinementProfile_TagsFileAndKeychainDenials(t *testing.T) {
	root := t.TempDir()
	secret := t.TempDir()
	const tag = `nocklock:sess"1`

	profile, _, err := GenerateTaggedWriteConfinementProfile([]string{secret}, root, "read-write", true, tag, 0)
	if err != nil {
		t.Fatalf("GenerateTaggedWriteConfinementProfile: %v", err)
	}
	modifier := `(with message "nocklock:sess\"1")`
	if got := strings.Count(profile, modifier); got != 5 {
		t.Errorf("expected the tag on 4 file-deny rules and the Keychain rule, got %d:\n%s", got, profile)
	}
	if !strings.Contains(profile, "    (global-name \"com.apple.SecurityServer\")\n    "+modifier+"\n)") {
		t.Errorf("Keychain rule must carry its tag after the service filters:\n%s", profile)
	}
	if !strings.Contains(profile, "(deny file-write* "+modifier+")") {
		t.Errorf("base write deny is untagged:\n%s", profile)
	}
	if strings.Contains(profile, "(deny mach-priv-host-port "+modifier) {
		t.Errorf("unhandled privileged-host denials must stay untagged:\n%s", profile)
	}
	for _, trustService := range []string{"com.apple.trustd", "com.apple.ocspd", "com.apple.securityd", "com.apple.security.keychaind", "com.apple.secd", "com.apple.security.agent"} {
		if strings.Contains(profile, trustService) {
			t.Errorf("unproven service %s must stay outside the SecurityServer denylist", trustService)
		}
	}

	plain, plainCount, err := GenerateWriteConfinementProfile([]string{secret}, root, "read-write", true)
	if err != nil {
		t.Fatalf("GenerateWriteConfinementProfile: %v", err)
	}
	untagged, untaggedCount, err := GenerateTaggedWriteConfinementProfile([]string{secret}, root, "read-write", true, "", 0)
	if err != nil {
		t.Fatalf("GenerateTaggedWriteConfinementProfile(empty tag): %v", err)
	}
	if plain != untagged || plainCount != untaggedCount {
		t.Errorf("empty tag changed the profile:\n%s\nvs\n%s", plain, untagged)
	}
}

// TestGenerateTaggedWriteConfinementProfile_NetworkFloor pins the kernel
// network floor: deny network-outbound, then allow only the exact loopback
// proxy port, with no Unix-socket allow of any kind (mDNSResponder included).
func TestGenerateTaggedWriteConfinementProfile_NetworkFloor(t *testing.T) {
	root := t.TempDir()
	secret := t.TempDir()

	profile, _, err := GenerateTaggedWriteConfinementProfile([]string{secret}, root, "read-write", false, "nocklock:s1", 43127)
	if err != nil {
		t.Fatalf("GenerateTaggedWriteConfinementProfile: %v", err)
	}
	deny := `(deny network-outbound (with message "nocklock:s1"))`
	allow := `(allow network-outbound (remote tcp "localhost:43127"))`
	di, ai := strings.Index(profile, deny), strings.Index(profile, allow)
	if di < 0 || ai < 0 {
		t.Fatalf("floor rules missing (deny at %d, allow at %d):\n%s", di, ai, profile)
	}
	if di > ai {
		t.Errorf("allow precedes deny; the later rule wins in SBPL so the floor would be void:\n%s", profile)
	}
	if got := strings.Count(profile, "network-outbound"); got != 2 {
		t.Errorf("want exactly the deny and one allow, got %d network-outbound mentions:\n%s", got, profile)
	}
	for _, banned := range []string{"unix-socket", `(remote ip`, `(remote udp`, `(remote tcp "*`, "network*"} {
		if strings.Contains(profile, banned) {
			t.Errorf("floor must not contain %q:\n%s", banned, profile)
		}
	}

	mach := `(deny mach-lookup (with message "nocklock:s1")
    (global-name "com.apple.mDNSResponder")
    (global-name "com.apple.mDNSResponderHelper"))`
	if !strings.Contains(profile, mach) {
		t.Errorf("floor must deny the resolver's Mach services:\n%s", profile)
	}

	// Negative control: without a proxy port the profile has no network rule.
	open, _, err := GenerateTaggedWriteConfinementProfile([]string{secret}, root, "read-write", false, "nocklock:s1", 0)
	if err != nil {
		t.Fatalf("GenerateTaggedWriteConfinementProfile(no floor): %v", err)
	}
	if strings.Contains(open, "network") {
		t.Errorf("port 0 must leave the network unrestricted:\n%s", open)
	}
}

func TestGenerateTaggedWriteConfinementProfile_NetworkFloorRejectsBadPort(t *testing.T) {
	for _, port := range []int{-1, 65536} {
		if _, _, err := GenerateTaggedWriteConfinementProfile([]string{t.TempDir()}, t.TempDir(), "read-write", false, "", port); err == nil {
			t.Errorf("port %d: want an error (fail closed), got nil", port)
		}
	}
}
