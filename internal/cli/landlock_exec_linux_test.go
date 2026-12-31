//go:build linux

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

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
	interpreter := filepath.Join(home, "runtime", "sh")
	for _, dir := range []string{versions, filepath.Dir(link), filepath.Dir(interpreter)} {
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
			if !strings.Contains(out, "cannot start "+tc.program) || !strings.Contains(out, "add "+strconv.Quote(tc.entry)+" to filesystem.allow") {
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

	t.Run("granted script, ungranted interpreter", func(t *testing.T) {
		out, err := run(t, interpreted, versions)
		if err == nil || !strings.Contains(out, "first line (#!)") || strings.Contains(out, "does not allow that file") {
			t.Errorf("refusal does not point at the interpreter: %v\n%s", err, out)
		}
	})
}
