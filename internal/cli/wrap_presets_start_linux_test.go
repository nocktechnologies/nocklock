//go:build linux

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestWrapOwnConfigPresetsStartCommands runs /bin/echo, /bin/sh, git status and node
// through wrap under all six runtime presets, in a home folder whose project and
// nocklock binary sit below no allowed folder. (The name matches the CI job that
// has a built binary.) A file in the home folder stays denied, and so does a
// file in /etc that the preset does not name, through the interposer and through
// Landlock alone (env -u LD_PRELOAD).
func TestWrapOwnConfigPresetsStartCommands(t *testing.T) {
	requirePresetUnprivileged(t)
	bin := nocklockBinary(t)
	requireInterposerBeside(t, bin)
	node, err := filepath.EvalSymlinks(requireNode(t))
	if err != nil {
		t.Fatalf("resolve node: %v", err)
	}

	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("resolve home: %v", err)
	}
	if strings.ContainsAny(realHome, " :$") {
		t.Skipf("home path %q holds a space, a colon or a dollar sign; the library trust check refuses such a library path, so the fixture cannot live under it", realHome)
	}
	home, err := os.MkdirTemp(realHome, ".nocklock-presets-")
	if err != nil {
		t.Fatalf("mkdir fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	tools, state := filepath.Join(home, "tools"), filepath.Join(home, ".local", "state")
	for _, dir := range []string{tools, state} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	staged := filepath.Join(tools, "nocklock")
	copyExecutable(t, bin, staged)
	copyExecutable(t, filepath.Join(filepath.Dir(bin), "libfence_fs.so"), filepath.Join(tools, "libfence_fs.so"))
	private := filepath.Join(home, "private.txt")
	if err := os.WriteFile(private, []byte("private\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", private, err)
	}
	const unnamedEtc = "/etc/hostname"
	if _, err := os.ReadFile(unnamedEtc); err != nil {
		t.Fatalf("control file %s is not readable outside the fence: %v", unnamedEtc, err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", state)

	for _, tc := range []struct {
		preset  string
		profile bool // starts only with --profile, not from an init config
		tools   bool // may open /etc/gitconfig and /etc/ssl/openssl.cnf, for git and node
		allEtc  bool
	}{
		{preset: "claude-code", tools: true, allEtc: true},
		{preset: "codex", tools: true},
		{preset: "gemini-cli", tools: true},
		{preset: "aider", tools: true},
		{preset: "opencode", profile: true},
		{preset: "goose", profile: true},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			repo := filepath.Join(home, "work", tc.preset)
			if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
				t.Fatalf("git init: %v\n%s", err, out)
			}
			run := func(args ...string) (string, error) {
				cmd := exec.Command(staged, args...)
				cmd.Dir = repo
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			wrap := []string{"wrap", "--"}
			if tc.profile {
				wrap = []string{"wrap", "--profile", tc.preset, "--"}
			} else if out, err := run("init", "--runtime", tc.preset); err != nil {
				t.Fatalf("init: %v\n%s", err, out)
			}

			allowed := map[string][]string{
				"ECHO_OK":  {"/bin/echo", "ECHO_OK"},
				"SHELL_OK": {"/bin/sh", "-c", "echo SHELL_OK"},
			}
			if tc.tools {
				allowed["No commits yet"] = []string{"git", "status"}
				if strings.HasPrefix(node, "/usr/") {
					allowed["NODE_OK"] = []string{node, "-e", "console.log('NODE_OK')"}
				} else {
					t.Logf("node case not run: %s is outside the system folders", node)
				}
			}
			for want, args := range allowed {
				if out, err := run(append(slices.Clone(wrap), args...)...); err != nil || !strings.Contains(out, want) || strings.Contains(out, "cannot be preloaded") {
					t.Errorf("%v: want %q, got %v\n%s", args, want, err, out)
				}
			}
			denied := []string{private}
			if !tc.allEtc {
				denied = append(denied, unnamedEtc)
			}
			for _, path := range denied {
				for _, read := range [][]string{{"cat", path}, {"env", "-u", "LD_PRELOAD", "cat", path}} {
					if out, err := run(append(slices.Clone(wrap), read...)...); err == nil || !strings.Contains(out, "cat: "+path+": Permission denied") {
						t.Errorf("%v: want the read denied, got %v\n%s", read, err, out)
					}
				}
			}
		})
	}
}
