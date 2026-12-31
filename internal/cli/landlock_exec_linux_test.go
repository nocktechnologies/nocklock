//go:build linux

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nocktechnologies/nocklock/internal/config"
	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/fence/fs/landlock"
)

// TestLandlockExecExplainsUngrantedProgram runs the real shim under Landlock
// against a program laid out as the Claude Code installer does it: a link in
// ~/.local/bin to a versioned file in ~/.local/share. The refusal must name the
// filesystem.allow entry to add, and adding exactly that entry must work.
func TestLandlockExecExplainsUngrantedProgram(t *testing.T) {
	abi, err := landlock.DetectABI()
	if err != nil || abi == 0 {
		t.Skipf("Landlock unavailable: abi=%d err=%v", abi, err)
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	versions := filepath.Join(home, ".local", "share", "agent", "versions")
	target := filepath.Join(versions, "1.0")
	link := filepath.Join(home, ".local", "bin", "agent")
	interpreted := filepath.Join(versions, "interpreted")
	inHome := filepath.Join(home, "tool")
	// A #! line splits at a space, so the interpreters live in folders whose
	// path has none, whatever TMPDIR is. interpreter is never granted; noExec
	// (below) sits in grantedInterp, which the interpreter subtests do grant.
	interpRoot, err := os.MkdirTemp("/tmp", "nocklock-interp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(interpRoot) })
	if interpRoot, err = filepath.EvalSymlinks(interpRoot); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(interpRoot, " \t\n") {
		t.Fatalf("interpreter folder %q must have no whitespace", interpRoot)
	}
	grantedInterp := filepath.Join(interpRoot, "granted")
	interpreter := filepath.Join(interpRoot, "ungranted", "sh")
	for _, dir := range []string{versions, filepath.Dir(link), filepath.Dir(interpreter), grantedInterp} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		target:      "#!/bin/sh\necho agent ran\n",
		inHome:      "#!/bin/sh\necho tool ran\n",
		interpreter: "#!/bin/sh\n",
		interpreted: "#!" + interpreter + "\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, program string, extraAllow ...string) (string, error) {
		t.Helper()
		allow := append([]string{"/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"}, extraAllow...)
		spec, err := landlock.RulesFromConfig(&fsfence.FenceConfig{Root: t.TempDir(), Mode: "read-write", AllowPaths: allow}, nil, abi)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := landlock.MarshalSpec(spec)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], contractExecuteArg, "__landlock-exec", "--", program)
		cmd.Env = append(removeEnvVars(os.Environ(), "HOME", syscallPolicyEnv), "HOME="+home, landlockRulesEnv+"="+raw)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	for _, tc := range []struct {
		name, program, entry, want string
	}{
		{name: "link", program: link, entry: versions + "/", want: "agent ran"},
		{name: "file directly in home", program: inHome, entry: inHome, want: "tool ran"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := run(t, tc.program)
			if err == nil {
				t.Fatalf("program outside the fence ran:\n%s", out)
			}
			if !strings.Contains(out, "cannot start "+strconv.Quote(tc.program)) || !strings.Contains(out, "add "+strconv.Quote(tc.entry)+" to filesystem.allow") {
				t.Errorf("refusal does not name the program and the entry %q to add:\n%s", tc.entry, out)
			}
			if strings.Contains(out, "Usage:") {
				t.Errorf("refusal prints the hidden shim's usage:\n%s", out)
			}
			if out, err := run(t, tc.program, tc.entry); err != nil || !strings.Contains(out, tc.want) {
				t.Errorf("program did not run with the suggested entry: %v\n%s", err, out)
			}
		})
	}

	// The fence allows the program, so the refusal is about another file it
	// needs. The text must name every cause that gets here, not only the fence.
	noExec := filepath.Join(grantedInterp, "interpreter-without-x")
	if err := os.WriteFile(noExec, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	needsNoExec := filepath.Join(versions, "needs-interpreter-without-x")
	newline := filepath.Join(versions, "new\nline")
	for path, body := range map[string]string{needsNoExec: "#!" + noExec + "\n", newline: "#!" + interpreter + "\n"} {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	newlineLink := filepath.Join(home, ".local", "bin", "newline")
	if err := os.Symlink(newline, newlineLink); err != nil {
		t.Fatal(err)
	}
	newlineName := strconv.Quote(newlineLink) + " (a link to " + strconv.Quote(newline) + ")"
	for _, tc := range []struct{ name, program, want string }{
		{"ungranted interpreter", interpreted, strconv.Quote(interpreted)},
		{"interpreter without execute permission", needsNoExec, strconv.Quote(needsNoExec)},
		{"link to a name with a newline", newlineLink, newlineName},
	} {
		t.Run("granted program, "+tc.name, func(t *testing.T) {
			out, err := run(t, tc.program, versions, grantedInterp)
			if err == nil || strings.Contains(out, "does not allow that file") {
				t.Fatalf("want a refusal that does not blame the program's own path: %v\n%s", err, out)
			}
			for _, want := range []string{"cannot start " + tc.want + ": ", "first line (#!)", "loader", "filesystem.allow", "executable", "noexec"} {
				if !strings.Contains(out, want) {
					t.Errorf("refusal does not contain %q:\n%s", want, out)
				}
			}
		})
	}
	t.Run("ungranted link to a name with a newline", func(t *testing.T) {
		out, err := run(t, newlineLink)
		if err == nil || !strings.Contains(out, "cannot start "+newlineName+": ") {
			t.Errorf("want both names quoted: %v\n%s", err, out)
		}
	})
}

// TestWrapOwnConfigPresetSuggestsOnlyAcceptedAllowEntries runs wrap end to end (the
// name matches the CI job that has a built binary). A program below
// a built-in or user deny gets no filesystem.allow entry, because wrap refuses
// that entry at startup (the control). A program beside a denied folder gets the
// file, not the folder, and that entry works.
func TestWrapOwnConfigPresetSuggestsOnlyAcceptedAllowEntries(t *testing.T) {
	requirePresetUnprivileged(t)
	bin := nocklockBinary(t)
	requireInterposerBeside(t, bin)

	// Outside /tmp: the opencode preset grants /tmp, which would cover the fixture.
	base, err := os.MkdirTemp(mustGetwd(t), "preset-allow-entry-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	home, repo := filepath.Join(base, "home"), filepath.Join(base, "project")
	state := filepath.Join(home, ".local", "state")
	builtin := filepath.Join(home, ".config", "agent", "tool")
	denied := filepath.Join(home, "private", "bin", "tool")
	beside := filepath.Join(home, ".local", "tool") // the audit state is below ~/.local
	plain := filepath.Join(home, "bin", "tool")
	for _, dir := range []string{repo, state} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, program := range []string{builtin, denied, beside, plain} {
		if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(program, []byte("#!/bin/sh\necho CHILD_STARTED\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", state)

	wrap := func(t *testing.T, program, entry string, flags ...string) (string, error) {
		t.Helper()
		allow := `"/usr/", "/bin/", "/lib/", "/lib64/", "/etc/"`
		if entry != "" {
			allow += ", " + strconv.Quote(entry)
		}
		writeTestConfig(t, repo, `[project]
name = "allow-entry"
[filesystem]
root = "."
linux_enforcement = "required"
allow = [`+allow+`]
deny = ["~/private"]
`)
		cmd := exec.Command(bin, append(append([]string{"wrap"}, flags...), "--", program)...)
		cmd.Dir = repo
		cmd.Env = os.Environ()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	for _, tc := range []struct {
		name, program, deny string
		flags               []string
	}{
		{name: "built-in deny", program: builtin, deny: filepath.Join(home, ".config")},
		{name: "built-in deny, own-config profile", program: builtin, deny: filepath.Join(home, ".config"), flags: []string{"--profile", "opencode"}},
		{name: "user deny", program: denied, deny: filepath.Join(home, "private")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := wrap(t, tc.program, "", tc.flags...)
			if err == nil || strings.Contains(out, "CHILD_STARTED") {
				t.Fatalf("denied program ran: %v\n%s", err, out)
			}
			if strings.Contains(out, "to filesystem.allow") || !strings.Contains(out, "always blocks "+strconv.Quote(tc.deny)) {
				t.Errorf("want no allow entry and the denied folder %q named:\n%s", tc.deny, out)
			}
			for _, entry := range []string{filepath.Dir(tc.program) + "/", tc.program} {
				if out, err := wrap(t, tc.program, entry); err == nil || !strings.Contains(out, "overlaps") {
					t.Errorf("control: wrap accepted the entry %q: %v\n%s", entry, err, out)
				}
			}
		})
	}

	for _, tc := range []struct{ name, program, entry string }{
		{"folder holds a denied path", beside, beside},
		{"relative path is not called a link", "../home/bin/tool", filepath.Dir(plain) + "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := wrap(t, tc.program, "")
			if err == nil || !strings.Contains(out, "add "+strconv.Quote(tc.entry)+" to filesystem.allow") || strings.Contains(out, "a link to") {
				t.Errorf("want the entry %q and no link: %v\n%s", tc.entry, err, out)
			}
			if out, err := wrap(t, tc.program, tc.entry); err != nil || !strings.Contains(out, "CHILD_STARTED") {
				t.Errorf("program did not run with the suggested entry: %v\n%s", err, out)
			}
		})
	}
}

// TestWrapOwnConfigPresetNewAllowListReplacesDefault runs wrap end to end (the
// name matches the CI job that has a built binary). A config without
// filesystem.allow runs on the default list. A program in the home folder is
// refused, and the message warns that a new allow list replaces the default.
// With the suggested entry alone the next start stops at the loader; with the
// list a new init config writes plus that entry, the program runs.
func TestWrapOwnConfigPresetNewAllowListReplacesDefault(t *testing.T) {
	requirePresetUnprivileged(t)
	bin := nocklockBinary(t)
	requireInterposerBeside(t, bin)

	base, err := os.MkdirTemp(mustGetwd(t), "preset-replace-default-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	home, repo := filepath.Join(base, "home"), filepath.Join(base, "project")
	state := filepath.Join(home, ".local", "state")
	program := filepath.Join(home, "bin", "echo")
	for _, dir := range []string{repo, state, filepath.Dir(program)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyExecutable(t, "/bin/echo", program)
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", state)

	// The list a new `nocklock init` config writes, read from the same text.
	text := config.DefaultTOML()
	start := strings.Index(text, "allow = [")
	end := start + strings.Index(text[start:], "\n]")
	if start < 0 || end < start {
		t.Fatal("cannot find filesystem.allow in the default config text")
	}
	defaultList := text[start+len("allow = [") : end]

	wrap := func(t *testing.T, allowLine string) (string, error) {
		t.Helper()
		writeTestConfig(t, repo, "[project]\nname = \"replace-default\"\n[filesystem]\nroot = \".\"\nlinux_enforcement = \"required\"\n"+allowLine)
		cmd := exec.Command(bin, "wrap", "--", program, "ECHO_OK")
		cmd.Dir = repo
		cmd.Env = os.Environ()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	entry := filepath.Dir(program) + "/"
	out, err := wrap(t, "")
	if err == nil || strings.Contains(out, "ECHO_OK") {
		t.Fatalf("program in the home folder ran on the default list: %v\n%s", err, out)
	}
	if !strings.Contains(out, "add "+strconv.Quote(entry)+" to filesystem.allow") || !strings.Contains(out, "adding one replaces the default list") {
		t.Errorf("want the entry %q and the warning about the default list:\n%s", entry, out)
	}
	// Only the suggested entry: the loader and system folders are gone.
	out, err = wrap(t, "allow = ["+strconv.Quote(entry)+"]\n")
	if err == nil || !strings.Contains(out, "needs its loader") {
		t.Errorf("want a refusal at the loader with only the suggested entry: %v\n%s", err, out)
	}
	full := "allow = [" + defaultList + "\n    " + strconv.Quote(entry) + ",\n]\n"
	if out, err := wrap(t, full); err != nil || !strings.Contains(out, "ECHO_OK") {
		t.Errorf("program did not run with the default list plus the entry: %v\n%s", err, out)
	}
}
