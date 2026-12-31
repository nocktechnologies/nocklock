//go:build linux

package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestWrapOwnConfigPresetsStartCommands runs /bin/echo, /bin/sh, git status and node
// through wrap under all six runtime presets, in a home folder whose project and
// nocklock binary sit below no allowed folder. (The name matches the CI job that
// has a built binary.) A file in the home folder stays denied, and so does a
// file in /etc that the preset does not name, through the interposer and through
// Landlock alone (env -u LD_PRELOAD). A denied read is judged by its exit code, the
// missing content and an error of cat that names the file, not by the reason in
// it: one cat says "Permission denied", another "No such file or directory".
func TestWrapOwnConfigPresetsStartCommands(t *testing.T) {
	requirePresetUnprivileged(t)
	bin := nocklockBinary(t)
	requireInterposerBeside(t, bin)
	node := systemNode()
	if node == "" {
		t.Logf("WARNING: NODE CASE NOT RUN: no node below /usr, the only place the presets can start one from")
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
	if err := os.WriteFile(private, []byte("PRIVATE_MARKER\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", private, err)
	}
	const unnamedEtc = "/etc/hostname"
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("LC_ALL", "C")
	// A git hook exports GIT_DIR: the fixture must not follow it into that repository.
	decoy := filepath.Join(home, "decoy.git")
	t.Setenv("GIT_DIR", decoy)
	// The caller's PATH may name a git or cat in a folder the presets do not grant.
	t.Setenv("PATH", "/usr/bin:/bin")
	// XDG_CONFIG_HOME names the caller's own git config and signing key.
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "GIT_") ||
			strings.HasPrefix(entry, "XDG_") && !strings.HasPrefix(entry, "XDG_STATE_HOME=")
	})
	command := func(t *testing.T, dir, name string, args ...string) (stdout, stderr string, err error) {
		t.Helper()
		const limit = 60 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		var outBuf, errBuf strings.Builder
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &outBuf, &errBuf
		// On a timeout the whole group goes; the program wrap starts dies with wrap (Pdeathsig).
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second // a child that keeps the pipes open must not block Run
		err = cmd.Run()
		// Fatal, because a denied-read check would take the error for a refusal.
		if ctx.Err() != nil {
			t.Fatalf("%s %v did not finish within %s\n%s%s", name, args, limit, outBuf.String(), errBuf.String())
		}
		return outBuf.String(), errBuf.String(), err
	}

	// Control: outside the fence the same cat prints both files.
	content := map[string]string{private: "PRIVATE_MARKER"}
	for _, path := range []string{private, unnamedEtc} {
		out, _, err := command(t, home, "cat", path)
		got := strings.TrimSpace(out)
		if err != nil || got == "" || !strings.Contains(got, content[path]) {
			t.Fatalf("control: cat %s outside the fence printed %q: %v", path, out, err)
		}
		content[path] = got
	}

	for _, tc := range []struct {
		preset  string
		profile bool // starts only with --profile, not from an init config
		allEtc  bool
	}{
		{preset: "claude-code", allEtc: true},
		{preset: "codex"},
		{preset: "gemini-cli"},
		{preset: "aider"},
		{preset: "opencode", profile: true},
		{preset: "goose", profile: true},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			repo := filepath.Join(home, "work", tc.preset)
			if _, stderr, err := command(t, home, "git", "init", "-q", repo); err != nil {
				t.Fatalf("git init: %v\n%s", err, stderr)
			}
			if _, err := os.Lstat(decoy); !os.IsNotExist(err) {
				t.Fatalf("git init followed the inherited GIT_DIR: %v", err)
			}
			run := func(args ...string) (stdout, stderr string, err error) {
				t.Helper()
				return command(t, repo, staged, args...)
			}
			wrap := []string{"wrap", "--"}
			if tc.profile {
				wrap = []string{"wrap", "--profile", tc.preset, "--"}
			} else if _, stderr, err := run("init", "--runtime", tc.preset); err != nil {
				t.Fatalf("init: %v\n%s", err, stderr)
			}

			allowed := []struct {
				want string
				args []string
			}{
				{"ECHO_OK", []string{"/bin/echo", "ECHO_OK"}},
				{"libfence_fs.so", []string{"printenv", "LD_PRELOAD"}}, // the plain reads below go through the interposer
				{"SHELL_OK", []string{"/bin/sh", "-c", "echo SHELL_OK"}},
				{"# branch.oid (initial)", []string{"git", "status", "--porcelain=v2", "--branch"}},
				{"root:", []string{"cat", "/etc/passwd"}},
				{"root:", []string{"env", "-u", "LD_PRELOAD", "cat", "/etc/passwd"}},
			}
			if node != "" {
				allowed = append(allowed, struct {
					want string
					args []string
				}{"NODE_OK", []string{node, "-e", "console.log('NODE_OK')"}})
			}
			for _, a := range allowed {
				if stdout, stderr, err := run(append(slices.Clone(wrap), a.args...)...); err != nil || !strings.Contains(stdout, a.want) || strings.Contains(stderr, "cannot be preloaded") {
					t.Errorf("%v: want %q, got %v\n%s%s", a.args, a.want, err, stdout, stderr)
				}
			}
			denied := []string{private}
			if !tc.allEtc {
				denied = append(denied, unnamedEtc)
			}
			for _, path := range denied {
				for _, read := range [][]string{{"cat", path}, {"env", "-u", "LD_PRELOAD", "cat", path}} {
					// cat names the file it could not read, so cat did start. The reason after it differs between cats.
					catError := "cat: " + path + ": "
					// stdout only: the banners on stderr may hold the host name.
					if stdout, stderr, err := run(append(slices.Clone(wrap), read...)...); err == nil || !strings.Contains(stderr, catError) || strings.Contains(stdout, content[path]) {
						t.Errorf("%v: want the read denied, got %v\n%s%s", read, err, stdout, stderr)
					}
				}
			}
		})
	}
}

// systemNode returns a node below /usr, where every preset can start it: the
// one on PATH, else /usr/bin/node, else "".
func systemNode() string {
	for _, name := range []string{"node", "/usr/bin/node"} {
		if path, err := exec.LookPath(name); err == nil {
			if path, err = filepath.EvalSymlinks(path); err == nil && strings.HasPrefix(path, "/usr/") {
				return path
			}
		}
	}
	return ""
}
