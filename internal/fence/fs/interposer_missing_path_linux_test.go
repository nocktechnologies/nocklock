//go:build linux

package fs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const missingPathProbeSource = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Runs one call on one path and prints its errno name, or "ok". */
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *op = argv[1], *p = argv[2];
    char buf[64];
    int rc = -2;
    errno = 0;
    if (!strcmp(op, "open")) rc = open(p, O_RDONLY);
    else if (!strcmp(op, "create")) rc = open(p, O_WRONLY | O_CREAT, 0600);
    else if (!strcmp(op, "openat")) {
        int d = open(".", O_RDONLY | O_DIRECTORY);
        rc = openat(d, p, O_RDONLY);
    }
    else if (!strcmp(op, "opendirectory")) rc = open(p, O_RDONLY | O_DIRECTORY);
    else if (!strcmp(op, "opendirectory64")) rc = open64(p, O_RDONLY | O_DIRECTORY);
    else if (!strcmp(op, "opendirectoryat")) rc = openat(AT_FDCWD, p, O_RDONLY | O_DIRECTORY);
    else if (!strcmp(op, "opendirectoryat64")) rc = openat64(AT_FDCWD, p, O_RDONLY | O_DIRECTORY);
    else if (!strcmp(op, "tmpfile")) rc = open(p, O_RDWR | O_TMPFILE, 0600);
    else if (!strcmp(op, "tmpfile-readonly")) rc = open(p, O_RDONLY | O_TMPFILE, 0600);
    else if (!strcmp(op, "fopen")) rc = fopen(p, "r") ? 0 : -1;
    else if (!strcmp(op, "access")) rc = access(p, F_OK);
    else if (!strcmp(op, "readlink")) rc = (int)readlink(p, buf, sizeof(buf));
    else if (!strcmp(op, "unlink")) rc = unlink(p);
    else if (!strcmp(op, "rename")) rc = rename("file", p);
    else if (!strcmp(op, "chdir")) rc = chdir(p);
    else if (!strcmp(op, "mkdir")) rc = mkdir(p, 0700);
    else if (!strcmp(op, "mkdirat")) rc = mkdirat(AT_FDCWD, p, 0700);
    if (rc == -2) return 2;
    if (rc >= 0) fputs("ok", stdout);
    else if (errno == ENOENT) fputs("ENOENT", stdout);
    else if (errno == EACCES) fputs("EACCES", stdout);
    else printf("errno=%d", errno);
    return 0;
}
`

// TestInterposerMissingParent pins the answer for a path whose parent does not
// exist: ENOENT and no event where the policy allows the operation, and the
// unchanged EACCES with an event everywhere else, so the answer says nothing
// about files outside the fence.
func TestInterposerMissingParent(t *testing.T) {
	h := newAckHarness(t, 0)
	root := filepath.Join(h.dir, "project")
	readOnly := filepath.Join(h.dir, "readonly")
	outside := filepath.Join(h.dir, "outside")
	for _, dir := range []string{root, readOnly, outside, filepath.Join(root, "denied"), filepath.Join(readOnly, "dir")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"to-outside": outside, "dangling": filepath.Join(outside, "gone")} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(h.dir, "missing.c")
	bin := filepath.Join(h.dir, "missing")
	if err := os.WriteFile(src, []byte(missingPathProbeSource), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("gcc", "-Wall", "-Wextra", "-Werror", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v\n%s", err, out)
	}
	cfg := &FenceConfig{
		Root:       root,
		Mode:       "read-write",
		AllowPaths: []string{readOnly},
		DenyPaths:  []string{filepath.Join(root, "denied"), filepath.Join(root, "denied-missing")},
		// The listener counts an event before it acknowledges it, so a probe that
		// waits for the ack cannot exit with its event still uncounted.
		WaitForAck: true,
	}

	for _, tc := range []struct{ op, path, want string }{
		{"open", "no/file", "ENOENT"},
		{"open", filepath.Join(root, "no", "deeper", "file"), "ENOENT"},
		{"create", "no/file", "ENOENT"},
		{"openat", "no/file", "ENOENT"},
		{"fopen", "no/file", "ENOENT"},
		{"access", "no/file", "ENOENT"},
		{"readlink", "no/file", "ENOENT"},
		{"unlink", "no/file", "ENOENT"},
		{"rename", "no/file", "ENOENT"},
		{"chdir", "no/dir", "ENOENT"},
		{"mkdir", "no/dir", "ENOENT"},
		{"open", filepath.Join(readOnly, "no", "file"), "ENOENT"},
		// O_TMPFILE contains the O_DIRECTORY bit; a directory read is no write.
		{"opendirectory", filepath.Join(readOnly, "dir"), "ok"},
		{"opendirectory64", filepath.Join(readOnly, "dir"), "ok"},
		{"opendirectoryat", filepath.Join(readOnly, "dir"), "ok"},
		{"opendirectoryat64", filepath.Join(readOnly, "dir"), "ok"},
		{"opendirectory", filepath.Join(readOnly, "no", "dir"), "ENOENT"},
		{"opendirectory64", filepath.Join(readOnly, "no", "dir"), "ENOENT"},
		{"opendirectoryat", filepath.Join(readOnly, "no", "dir"), "ENOENT"},
		{"opendirectoryat64", filepath.Join(readOnly, "no", "dir"), "ENOENT"},
		{"tmpfile", ".", "ok"},
		{"mkdir", "made/", "ok"},
		{"mkdirat", "made-at/", "ok"},

		{"open", filepath.Join(outside, "no", "file"), "EACCES"},
		{"access", filepath.Join(outside, "no", "file"), "EACCES"},
		{"open", "../outside/no/file", "EACCES"},
		{"open", "to-outside/no/file", "EACCES"},
		{"open", "dangling/file", "EACCES"},
		{"open", "dangling/no/file", "EACCES"},
		{"open", "no/../../outside/file", "EACCES"},
		{"open", "denied/no/file", "EACCES"},
		{"open", "denied-missing/no/file", "EACCES"},
		{"open", ".//denied-missing//no/file", "EACCES"},
		{"create", filepath.Join(readOnly, "no", "file"), "EACCES"},
		{"tmpfile", filepath.Join(readOnly, "dir"), "EACCES"},
		{"tmpfile-readonly", filepath.Join(readOnly, "dir"), "EACCES"},
		{"opendirectory", outside, "EACCES"},
		{"mkdir", filepath.Join(outside, "made") + "/", "EACCES"},
		{"mkdir", "to-outside/made/", "EACCES"},
		{"mkdir", "dangling/", "EACCES"},
		{"mkdirat", "dangling/", "EACCES"},
	} {
		t.Run(tc.op+" "+filepath.Base(filepath.Dir(tc.path))+" "+tc.want, func(t *testing.T) {
			if tc.op == "tmpfile" && tc.want == "ok" {
				// Not every file system has O_TMPFILE; ask this one without the fence.
				control := exec.Command(bin, tc.op, tc.path)
				control.Dir = root
				out, err := control.CombinedOutput()
				if err != nil {
					t.Fatalf("control without the fence: %v\n%s", err, out)
				}
				switch string(out) {
				case "ENOENT", fmt.Sprintf("errno=%d", syscall.EOPNOTSUPP), fmt.Sprintf("errno=%d", syscall.EISDIR):
					t.Skipf("the file system of %s does not support O_TMPFILE: %s", root, out)
				}
			}
			before := h.reports.Load()
			cmd := exec.Command(bin, tc.op, tc.path)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), EnvLDPreload+"="+h.so, EnvFSAllowed+"="+cfg.Serialize(h.sock))
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != tc.want {
				t.Fatalf("%s %q = %q (%v), want %q", tc.op, tc.path, out, err, tc.want)
			}
			wantReports := int32(0)
			if tc.want == "EACCES" {
				wantReports = 1
			}
			// On a stalled machine the ack wait can time out before the count.
			deadline := time.Now().Add(2 * time.Second)
			for h.reports.Load()-before < wantReports && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := h.reports.Load() - before; got != wantReports {
				t.Errorf("%s %q sent %d blocked events, want %d", tc.op, tc.path, got, wantReports)
			}
		})
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("outside folder changed: %v %v", entries, err)
	}
}

// TestInterposerGitCreatesRepositoryAndCommits runs the everyday Git commands
// that depend on ENOENT for a missing parent inside the project.
func TestInterposerGitCreatesRepositoryAndCommits(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	h := newAckHarness(t, 0)
	root := filepath.Join(h.dir, "project")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &FenceConfig{Root: root, Mode: "read-write", AllowPaths: []string{"/usr", "/bin", "/lib", "/lib64", "/etc"}}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "file"},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "one"},
		{"cat-file", "-e", "HEAD:file"},
	} {
		cmd := exec.Command(git, args...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + h.dir, EnvLDPreload + "=" + h.so, EnvFSAllowed + "=" + cfg.Serialize(h.sock)}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}
