//go:build linux

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWrapRefusesFenceLibraryOfAnotherVersion runs real nocklock builds with
// real libraries built with another version, without a version and with the
// same version ("dev" for a plain go build), beside the binary. A release build (9.9.9) refuses the first
// two before the program starts (the file it would write is not there) and
// starts with the third; a plain go build starts with all three and warns for
// the first two. doctor judges each pair the same way.
//
// It builds the interposer, so it needs gcc and a private directory under the
// real home for each binary pair (the trust check refuses /tmp).
func TestWrapRefusesFenceLibraryOfAnotherVersion(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skipf("gcc unavailable for the filesystem interposer: %v", err)
	}
	trustedHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// The working folder of a test is its package folder; runtime.Caller gives
	// no real path under go test -trimpath.
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	buildDir, err := os.MkdirTemp(trustedHome, ".nocklock-libversion-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(buildDir) })

	builds := map[string]string{} // nocklock kind -> binary
	for kind, ldflags := range map[string][]string{
		"release": {"-ldflags", "-X github.com/nocktechnologies/nocklock/internal/version.Version=9.9.9"},
		"dev":     nil,
	} {
		bin := filepath.Join(buildDir, "nocklock-"+kind)
		cmd := exec.Command("go", append(append([]string{"build"}, ldflags...), "-o", bin, "./cmd/nocklock")...)
		cmd.Dir = moduleRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build nocklock (%s): %v\n%s", kind, err, out)
		}
		builds[kind] = bin
	}
	libs := map[string]string{} // library kind -> built library
	for kind, define := range map[string]string{
		"other": `-DNOCKLOCK_VERSION="9.9.8"`,
		"none":  "",
		"9.9.9": `-DNOCKLOCK_VERSION="9.9.9"`,
		"dev":   `-DNOCKLOCK_VERSION="dev"`,
	} {
		lib := filepath.Join(buildDir, "libfence_fs-"+kind+".so")
		args := []string{"-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", "-o", lib}
		if define != "" {
			args = append(args, define)
		}
		args = append(args, filepath.Join(moduleRoot, "internal", "fence", "fs", "interposer", "libfence_fs.c"), "-ldl", "-lpthread")
		if out, err := exec.Command("gcc", args...).CombinedOutput(); err != nil {
			t.Fatalf("build interposer (%s): %v\n%s", kind, err, out)
		}
		libs[kind] = lib
	}

	for _, tc := range []struct {
		nocklock, lib string
		start, warn   bool
	}{
		{"release", "other", false, false},
		{"release", "none", false, false},
		{"release", "9.9.9", true, false},
		{"dev", "other", true, true},
		{"dev", "none", true, true},
		{"dev", "dev", true, false}, // a plain go build is version "dev"
	} {
		t.Run(tc.nocklock+"/"+tc.lib, func(t *testing.T) {
			pairDir, err := os.MkdirTemp(buildDir, "pair-")
			if err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(pairDir, "nocklock")
			lib := filepath.Join(pairDir, "libfence_fs.so")
			copyExecutable(t, builds[tc.nocklock], bin)
			copyExecutable(t, libs[tc.lib], lib)
			wantNamed := !tc.start || tc.warn

			home := isolatedTestHome(t)
			project := filepath.Join(home, "project")
			if err := os.Mkdir(project, 0o700); err != nil {
				t.Fatal(err)
			}
			writeTestConfig(t, project, "[filesystem]\nroot = \".\"\nlinux_enforcement = \"off\"\n\n[network]\nallow_all = true\n\n[syscall]\nenforcement = \"off\"\n")
			env := []string{
				"PATH=/usr/bin:/bin",
				"HOME=" + home,
				"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
				"XDG_STATE_HOME=" + trustedStateRoot(t),
				"XDG_RUNTIME_DIR=/tmp",
				"NOCKLOCK_ALLOW_UNTRUSTED_CONFIG=1",
			}
			started := filepath.Join(project, "started")

			wrap := exec.Command(bin, "wrap", "--", "/bin/sh", "-c", `echo yes > "$1"`, "sh", started)
			wrap.Dir, wrap.Env = project, env
			out, err := wrap.CombinedOutput()
			_, statErr := os.Stat(started)
			if gotStart := statErr == nil; gotStart != tc.start {
				t.Fatalf("program started = %v, want %v; wrap err %v\n%s", gotStart, tc.start, err, out)
			}
			var exitErr *exec.ExitError
			switch {
			case tc.start && err != nil:
				t.Fatalf("wrap failed: %v\n%s", err, out)
			case !tc.start && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1):
				t.Fatalf("wrap exit = %v, want 1 as for a missing library\n%s", err, out)
			}
			named := strings.Contains(string(out), "filesystem fence library "+lib) &&
				strings.Contains(string(out), "replace it with the libfence_fs.so that came with this nocklock")
			if named != wantNamed {
				t.Errorf("sentence printed = %v, want %v\n%s", named, wantNamed, out)
			}
			if gotWarn := strings.Contains(string(out), "NockLock: warning: filesystem fence library"); gotWarn != tc.warn {
				t.Errorf("warning printed = %v, want %v\n%s", gotWarn, tc.warn, out)
			}

			doctor := exec.Command(bin, "doctor", "--json")
			doctor.Dir, doctor.Env = project, env
			doctorOut, _ := doctor.Output() // exit reflects the whole host; the filesystem check is what is judged
			var report doctorReport
			if err := json.Unmarshal(doctorOut, &report); err != nil {
				t.Fatalf("doctor --json: %v\n%s", err, doctorOut)
			}
			var fsCheck *doctorCheck
			for i := range report.Checks {
				if report.Checks[i].Name == "filesystem" {
					fsCheck = &report.Checks[i]
				}
			}
			if fsCheck == nil {
				t.Fatalf("doctor has no filesystem check:\n%s", doctorOut)
			}
			critical := fsCheck.Severity == doctorCritical
			if critical == tc.start {
				t.Errorf("doctor filesystem critical = %v, want %v: %+v", critical, !tc.start, *fsCheck)
			}
			if mentions := strings.Contains(fsCheck.Message, lib); mentions != wantNamed {
				t.Errorf("doctor names the library = %v, want %v: %+v", mentions, wantNamed, *fsCheck)
			}
		})
	}
}
