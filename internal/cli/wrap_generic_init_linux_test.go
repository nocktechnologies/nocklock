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

// TestWrapOwnConfigPresetGenericInitRunsGitAndNode runs git status and node
// through wrap with the config that plain init writes. (The name matches the CI
// job that has a built binary.) A file in the home folder and a file in /etc
// that the config does not name stay denied, through the interposer and through
// Landlock alone (env -u LD_PRELOAD). A config without filesystem.allow keeps
// the run-time default, which does not grant /etc/gitconfig.
func TestWrapOwnConfigPresetGenericInitRunsGitAndNode(t *testing.T) {
	requirePresetUnprivileged(t)
	bin := nocklockBinary(t)
	requireInterposerBeside(t, bin)

	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("resolve home: %v", err)
	}
	if strings.ContainsAny(realHome, " :$") {
		t.Skipf("home path %q holds a space, a colon or a dollar sign; the library trust check refuses such a library path, so the fixture cannot live under it", realHome)
	}
	home, err := os.MkdirTemp(realHome, ".nocklock-generic-")
	if err != nil {
		t.Fatalf("mkdir fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	tools, state := filepath.Join(home, "tools"), filepath.Join(home, ".local", "state")
	repo, bare := filepath.Join(home, "work", "generic"), filepath.Join(home, "work", "no-allow")
	for _, dir := range []string{tools, state, repo, bare} {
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
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("LC_ALL", "C")
	// A git hook exports GIT_DIR and the like, and XDG_CONFIG_HOME names the
	// caller's own git config and signing key; the fixture must not follow them.
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "GIT_") ||
			strings.HasPrefix(entry, "XDG_") && !strings.HasPrefix(entry, "XDG_STATE_HOME=")
	})

	run := func(dir, name string, args ...string) (stdout, stderr string, err error) {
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
	for _, dir := range []string{repo, bare} {
		if _, stderr, err := run(dir, "git", "init", "-q"); err != nil {
			t.Fatalf("git init: %v\n%s", err, stderr)
		}
	}
	if _, stderr, err := run(repo, staged, "init"); err != nil {
		t.Fatalf("nocklock init: %v\n%s", err, stderr)
	}
	writeTestConfig(t, bare, "[project]\nname = \"no-allow\"\n")

	gitStatus := []string{"wrap", "--", "git", "status", "--porcelain=v2", "--branch"}
	allowed := map[string][]string{
		"# branch.oid (initial)": gitStatus,
		"root:":                  {"wrap", "--", "env", "-u", "LD_PRELOAD", "cat", "/etc/passwd"},
	}
	node := ""
	for _, name := range []string{"node", "/usr/bin/node"} {
		if path, err := exec.LookPath(name); err == nil && node == "" {
			if path, err = filepath.EvalSymlinks(path); err == nil && strings.HasPrefix(path, "/usr/") {
				node = path
			}
		}
	}
	if node == "" {
		t.Logf("WARNING: NODE CASE NOT RUN: no node below /usr, the only place this config can start one from")
	} else {
		allowed["NODE_OK"] = []string{"wrap", "--", node, "-e", "console.log('NODE_OK')"}
	}
	for want, args := range allowed {
		if stdout, stderr, err := run(repo, staged, args...); err != nil || !strings.Contains(stdout, want) || strings.Contains(stderr, "cannot be preloaded") {
			t.Errorf("%v: want %q, got %v\n%s%s", args, want, err, stdout, stderr)
		}
	}

	for _, path := range []string{private, "/etc/hostname"} {
		content, stderr, err := run(repo, "cat", path)
		if content = strings.TrimSpace(content); err != nil || content == "" {
			t.Fatalf("control: cat %s outside the fence: %v\n%s", path, err, stderr)
		}
		for _, read := range [][]string{{"cat", path}, {"env", "-u", "LD_PRELOAD", "cat", path}} {
			// cat's own words, so that a program which never started does not count as a refusal.
			refusal := "cat: " + path + ": Permission denied"
			// stdout only: the banners on stderr may hold the host name.
			if stdout, stderr, err := run(repo, staged, append([]string{"wrap", "--"}, read...)...); err == nil || !strings.Contains(stderr, refusal) || strings.Contains(stdout, content) {
				t.Errorf("%v: want the read denied, got %v\n%s%s", read, err, stdout, stderr)
			}
		}
	}

	if stdout, stderr, err := run(bare, staged, "wrap", "--", "/bin/echo", "ECHO_OK"); err != nil || !strings.Contains(stdout, "ECHO_OK") {
		t.Errorf("config without filesystem.allow does not start a command: %v\n%s%s", err, stdout, stderr)
	}
	if stdout, stderr, err := run(bare, staged, gitStatus...); err == nil || !strings.Contains(stderr, "/etc/gitconfig") {
		t.Errorf("config without filesystem.allow: want git refused at /etc/gitconfig, got %v\n%s%s", err, stdout, stderr)
	}
}
