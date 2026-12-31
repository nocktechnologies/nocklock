//go:build integration

package integration_test

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nocktechnologies/nocklock/internal/config"

	_ "modernc.org/sqlite"
)

// nocklockBin is the path to the compiled nocklock binary, set in TestMain.
var nocklockBin string
var statProbeBin string
var fenceLibPath string
var preloadClearWriteProbeBin string
var metadataMutatorProbeBin string

// TestMain builds the nocklock binary (and the filesystem fence interposer on
// Linux) once, then runs the integration suite. Cleanup happens after all tests.
func TestMain(m *testing.M) {
	// Build binary to a temp location.
	tmp, err := os.MkdirTemp("", "nocklock-integration-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp dir: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state")); err != nil {
		fmt.Fprintf(os.Stderr, "failed to isolate audit state: %v\n", err)
		os.RemoveAll(tmp)
		os.Exit(1)
	}
	binPath := filepath.Join(tmp, "nocklock")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/nocklock")
	build.Dir = projectRoot()
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build nocklock: %v\n", err)
		os.RemoveAll(tmp)
		os.Exit(1)
	}
	nocklockBin = binPath

	// On Linux, build the filesystem fence interposer and place it next to
	// the binary so that findLibFenceFS() can locate it.
	if runtime.GOOS == "linux" {
		// VERSION=dev matches the plain go build above, so wrap sees a matched pair.
		// TARGET builds into tmp, so the library make build-all left in the
		// checkout is not replaced by a dev one.
		soDst := filepath.Join(tmp, "libfence_fs.so")
		interposerCmd := exec.Command("make", "-C", filepath.Join("internal", "fence", "fs", "interposer"), "build", "VERSION=dev", "TARGET="+soDst)
		interposerCmd.Dir = projectRoot()
		if out, err := interposerCmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to build filesystem interposer: %v\n%s\n", err, out)
			os.RemoveAll(tmp)
			os.Exit(1)
		}
		fenceLibPath = soDst

		statProbePath := filepath.Join(tmp, "statprobe")
		if err := buildStatProbe(tmp, statProbePath); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to build stat probe helper: %v\n", err)
			os.RemoveAll(tmp)
			os.Exit(1)
		}
		statProbeBin = statProbePath

		metadataMutatorProbePath := filepath.Join(tmp, "metadata-mutator-probe")
		if err := buildMetadataMutatorProbe(tmp, metadataMutatorProbePath); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to build metadata mutator probe helper: %v\n", err)
			os.RemoveAll(tmp)
			os.Exit(1)
		}
		metadataMutatorProbeBin = metadataMutatorProbePath

		preloadClearWriteProbePath := filepath.Join(tmp, "preload-clear-write")
		if err := buildPreloadClearWriteProbe(tmp, preloadClearWriteProbePath); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to build LD_PRELOAD clear/write probe helper: %v\n", err)
			os.RemoveAll(tmp)
			os.Exit(1)
		}
		preloadClearWriteProbeBin = preloadClearWriteProbePath
	}

	code := m.Run()
	os.RemoveAll(tmp)
	os.Exit(code)
}

// projectRoot returns the absolute path to the project root (parent of integration/).
func projectRoot() string {
	// This file lives in integration/; go up one level.
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(file))
}

// copyFile copies the file at src to dst, preserving permissions.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode())
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

func buildMetadataMutatorProbe(dir, binPath string) error {
	sourcePath := filepath.Join(dir, "metadata_mutator_probe.c")
	source := `#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: metadata-mutator-probe <mode> <path>\n");
        return 2;
    }

    const char *mode = argv[1];
    const char *path = argv[2];
    int rc = -1;

    if (strcmp(mode, "fchmod") == 0 || strcmp(mode, "fchown") == 0 || strcmp(mode, "futimens") == 0) {
        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            printf("OPEN_ERRNO=%d:%s\n", errno, strerror(errno));
            return 12;
        }
        if (strcmp(mode, "fchmod") == 0) {
            rc = fchmod(fd, 0600);
        } else if (strcmp(mode, "fchown") == 0) {
            rc = fchown(fd, getuid(), getgid());
        } else {
            struct timespec ts[2];
            ts[0].tv_sec = 1;
            ts[0].tv_nsec = 0;
            ts[1].tv_sec = 1;
            ts[1].tv_nsec = 0;
            rc = futimens(fd, ts);
        }
        close(fd);
    } else if (strcmp(mode, "fchmodat") == 0 || strcmp(mode, "fchownat") == 0 || strcmp(mode, "utimensat") == 0) {
        if (strcmp(mode, "fchmodat") == 0) {
            rc = fchmodat(AT_FDCWD, path, 0600, 0);
        } else if (strcmp(mode, "fchownat") == 0) {
            rc = fchownat(AT_FDCWD, path, getuid(), getgid(), 0);
        } else {
            struct timespec ts[2];
            ts[0].tv_sec = 1;
            ts[0].tv_nsec = 0;
            ts[1].tv_sec = 1;
            ts[1].tv_nsec = 0;
            rc = utimensat(AT_FDCWD, path, ts, 0);
        }
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (rc == 0) {
        puts("MUTATED");
        return 0;
    }
    if (errno == EACCES || errno == EPERM) {
        puts("DENIED");
        return 10;
    }

    printf("ERRNO=%d:%s\n", errno, strerror(errno));
    return 12;
}
`
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("gcc", "-Wall", "-Wextra", "-Werror", "-O2", "-o", binPath, sourcePath)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

func buildStatProbe(dir, binPath string) error {
	sourcePath := filepath.Join(dir, "statprobe.c")
	source := `#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: statprobe <stat|lstat|fstat|fstatat|stat64|lstat64|fstat64|statx> <path>\n");
        return 2;
    }

    const char *mode = argv[1];
    const char *path = argv[2];
    int rc = -1;

    if (strcmp(mode, "stat") == 0) {
        struct stat st;
        rc = stat(path, &st);
    } else if (strcmp(mode, "lstat") == 0) {
        struct stat st;
        rc = lstat(path, &st);
    } else if (strcmp(mode, "fstat") == 0) {
        struct stat st;
        rc = fstat(3, &st);
    } else if (strcmp(mode, "fstatat") == 0) {
        struct stat st;
        rc = fstatat(AT_FDCWD, path, &st, 0);
    } else if (strcmp(mode, "stat64") == 0) {
#ifdef __linux__
        struct stat64 st;
        rc = stat64(path, &st);
#else
        puts("UNSUPPORTED");
        return 77;
#endif
    } else if (strcmp(mode, "lstat64") == 0) {
#ifdef __linux__
        struct stat64 st;
        rc = lstat64(path, &st);
#else
        puts("UNSUPPORTED");
        return 77;
#endif
    } else if (strcmp(mode, "fstat64") == 0) {
#ifdef __linux__
        struct stat64 st;
        rc = fstat64(3, &st);
#else
        puts("UNSUPPORTED");
        return 77;
#endif
    } else if (strcmp(mode, "statx") == 0) {
#ifdef STATX_BASIC_STATS
        struct statx sx;
        rc = statx(AT_FDCWD, path, 0, STATX_BASIC_STATS, &sx);
#else
        puts("UNSUPPORTED");
        return 77;
#endif
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (rc == 0) {
        puts("EXISTS");
        return 0;
    }
    if (errno == ENOENT) {
        puts("ENOENT");
        return 10;
    }
    if (errno == EACCES) {
        puts("EACCES");
        return 11;
    }

    printf("ERRNO=%d:%s\n", errno, strerror(errno));
    return 12;
}

`
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("gcc", "-Wall", "-Wextra", "-Werror", "-O2", "-o", binPath, sourcePath)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

func buildPreloadClearWriteProbe(dir, binPath string) error {
	sourcePath := filepath.Join(dir, "preload_clear_write.go")
	source := `package main

import (
	"fmt"
	"os"
)

// With one argument it writes the file at <path>. Otherwise the arguments are
// <mode> <path> pairs, run in order until one fails: "create" makes a new
// file, "open-write" opens an existing file for writing, "remove" deletes it.
func main() {
	if n := len(os.Args); n < 2 || (n > 2 && n%2 == 0) {
		fmt.Fprintln(os.Stderr, "usage: preload-clear-write <path> | preload-clear-write <mode> <path> [<mode> <path>...]")
		os.Exit(2)
	}
	if err := os.Unsetenv("LD_PRELOAD"); err != nil {
		fmt.Fprintf(os.Stderr, "unset LD_PRELOAD: %v\n", err)
		os.Exit(3)
	}
	if len(os.Args) == 2 {
		if err := os.WriteFile(os.Args[1], []byte("escaped\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
			os.Exit(10)
		}
		fmt.Println("write succeeded")
		return
	}
	for i := 1; i < len(os.Args); i += 2 {
		mode, path := os.Args[i], os.Args[i+1]
		var err error
		switch mode {
		case "create", "open-write":
			flags := os.O_WRONLY
			if mode == "create" {
				flags |= os.O_CREATE | os.O_EXCL
			}
			var f *os.File
			if f, err = os.OpenFile(path, flags, 0o644); err == nil {
				err = f.Close()
			}
		case "remove":
			err = os.Remove(path)
		default:
			fmt.Fprintf(os.Stderr, "unknown mode %q\n", mode)
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s failed: %v\n", mode, err)
			os.Exit(10)
		}
		fmt.Printf("%s %s succeeded\n", mode, path)
	}
}
`
	if err := os.WriteFile(sourcePath, []byte(source), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("go", "build", "-o", binPath, sourcePath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build failed: %w\n%s", err, out)
	}
	return nil
}

// testConfig returns a minimal but valid config.toml for integration tests.
// The filesystem fence root is set to "" so it is skipped on non-Linux.
func testConfig() string {
	return `[project]
name = "integration-test"
root = "."

[filesystem]
root = ""
mode = "read-write"
allow = ["~/.claude/", "/tmp/"]
deny = ["~/.ssh/", "~/.aws/", "~/.gnupg/"]

[network]
allow = ["github.com", "api.github.com", "api.anthropic.com"]
allow_all = false

[syscall]
enforcement = "off"

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = ["AWS_*", "STRIPE_*", "*_SECRET*", "*_PASSWORD*", "*_TOKEN*"]

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`
}

// setupTestDir creates a temp directory with .nock/config.toml already written.
// Returns the temp dir path. The caller should defer os.RemoveAll(dir).
func setupTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	nockDir := filepath.Join(dir, ".nock")
	if err := os.MkdirAll(nockDir, 0o755); err != nil {
		t.Fatalf("failed to create .nock dir: %v", err)
	}
	configPath := filepath.Join(nockDir, "config.toml")
	if err := os.WriteFile(configPath, []byte(testConfig()), 0o600); err != nil {
		t.Fatalf("failed to write config.toml: %v", err)
	}
	return dir
}

// setupTestDirWithConfig creates a temp directory with a custom config.toml.
func setupTestDirWithConfig(t *testing.T, config string) string {
	t.Helper()
	dir := t.TempDir()

	nockDir := filepath.Join(dir, ".nock")
	if err := os.MkdirAll(nockDir, 0o755); err != nil {
		t.Fatalf("failed to create .nock dir: %v", err)
	}
	configPath := filepath.Join(nockDir, "config.toml")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("failed to write config.toml: %v", err)
	}
	return dir
}

func auditDBPath(t *testing.T, dir string) string {
	t.Helper()
	t.Setenv("NOCKLOCK_ALLOW_UNTRUSTED_CONFIG", "1")
	configPath := filepath.Join(dir, config.Dir, config.File)
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("load integration config: %v", err)
	}
	dbPath, _, err := config.ResolveDBPath(cfg, configPath)
	if err != nil {
		t.Fatalf("resolve integration audit database: %v", err)
	}
	return dbPath
}

// runNocklock executes the nocklock binary with the given args in the given directory.
// env is appended to the inherited environment. Returns stdout, stderr, and exit code.
func runNocklock(t *testing.T, dir string, env []string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(nocklockBin, args...)
	cmd.Dir = dir
	// Integration projects live under a world-writable t.TempDir(), which the
	// config trust walk refuses; accept the known-safe test layout. The walk is
	// covered by unprivileged unit tests in internal/config and internal/cli.
	cmd.Env = append(os.Environ(), "NOCKLOCK_ALLOW_UNTRUSTED_CONFIG=1")
	cmd.Env = append(cmd.Env, env...)

	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	exitCode = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("failed to run nocklock: %v", err)
		}
	}

	return outBuf.String(), errBuf.String(), exitCode
}

func runStatProbeWithPreload(t *testing.T, dir string, inherited *os.File, mode, path string) (stdout, stderr string, exitCode int) {
	t.Helper()

	envConfig := strings.Join([]string{
		dir,
		"rw",
		"",
	}, "\x1f")

	cmd := exec.Command(statProbeBin, mode, path)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"LD_PRELOAD="+fenceLibPath,
		"NOCKLOCK_FS_ALLOWED="+envConfig,
	)
	if inherited != nil {
		cmd.ExtraFiles = []*os.File{inherited}
	}

	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	exitCode = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("failed to run stat probe: %v", err)
		}
	}

	return outBuf.String(), errBuf.String(), exitCode
}

// ---------------------------------------------------------------------------
// Test 1: Basic passthrough
// ---------------------------------------------------------------------------

// TestWrapPassthrough verifies that nocklock wrap passes child stdout through
// unchanged and exits with code 0.
func TestWrapPassthrough(t *testing.T) {
	dir := setupTestDir(t)
	stdout, _, exitCode := runNocklock(t, dir, nil, "wrap", "--", "echo", "hello")

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
	if !strings.Contains(stdout, "hello") {
		t.Errorf("expected stdout to contain %q, got %q", "hello", stdout)
	}
}

// ---------------------------------------------------------------------------
// Test 2: nocklock init creates config
// ---------------------------------------------------------------------------

// TestInitCreatesConfig verifies that nocklock init creates .nock/config.toml
// containing all six expected TOML sections.
func TestInitCreatesConfig(t *testing.T) {
	dir := t.TempDir()

	_, _, exitCode := runNocklock(t, dir, nil, "init")
	if exitCode != 0 {
		t.Fatalf("nocklock init failed with exit code %d", exitCode)
	}

	configPath := filepath.Join(dir, ".nock", "config.toml")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("config file not created: %v", err)
	}

	content := string(data)
	for _, section := range []string{"[project]", "[filesystem]", "[network]", "[syscall]", "[secrets]", "[logging]"} {
		if !strings.Contains(content, section) {
			t.Errorf("config missing expected section %q", section)
		}
	}
}

// ---------------------------------------------------------------------------
// Test 3: Secret fence blocks sensitive vars
// ---------------------------------------------------------------------------

// TestSecretFenceBlocks verifies that the secret fence strips AWS_SECRET_ACCESS_KEY
// from the child process environment.
func TestSecretFenceBlocks(t *testing.T) {
	dir := setupTestDir(t)
	env := []string{"AWS_SECRET_ACCESS_KEY=supersecret"}

	stdout, _, exitCode := runNocklock(t, dir, env, "wrap", "--", "printenv", "AWS_SECRET_ACCESS_KEY")

	// printenv returns exit code 1 when the variable is not set.
	// The secret fence should have stripped it, so we expect empty output and non-zero exit.
	if strings.Contains(stdout, "supersecret") {
		t.Errorf("AWS_SECRET_ACCESS_KEY should have been blocked, but output was %q", stdout)
	}
	if exitCode == 0 {
		t.Errorf("expected non-zero exit code (printenv should fail for blocked var), got 0")
	}
}

// ---------------------------------------------------------------------------
// Test 4: Secret fence allows pass-listed vars
// ---------------------------------------------------------------------------

// TestSecretFenceAllows verifies that variables on the pass-list (PATH) are
// forwarded to the child process unchanged.
func TestSecretFenceAllows(t *testing.T) {
	dir := setupTestDir(t)

	stdout, _, exitCode := runNocklock(t, dir, nil, "wrap", "--", "printenv", "PATH")

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
	realPath := os.Getenv("PATH")
	if realPath == "" {
		t.Skip("PATH is not set in test environment")
	}
	if !strings.Contains(stdout, realPath) {
		t.Errorf("expected stdout to contain real PATH value, got %q", stdout)
	}
}

// ---------------------------------------------------------------------------
// Test 5: Secret fence blocks multiple sensitive vars
// ---------------------------------------------------------------------------

// TestSecretFenceMultipleBlocked verifies that all sensitive variables matching
// block-list patterns are stripped from the child environment.
func TestSecretFenceMultipleBlocked(t *testing.T) {
	dir := setupTestDir(t)
	env := []string{
		"STRIPE_SECRET=stripesecretvalue",
		"DB_PASSWORD=dbpassword123",
		"MY_SECRET_KEY=mysecret456",
	}

	stdout, _, _ := runNocklock(t, dir, env, "wrap", "--", "env")

	for _, blocked := range []string{"STRIPE_SECRET=", "DB_PASSWORD=", "MY_SECRET_KEY="} {
		blocked := blocked // capture
		t.Run(blocked, func(t *testing.T) {
			if strings.Contains(stdout, blocked) {
				t.Errorf("blocked var %q leaked into output", blocked)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Test 6: Network fence blocks unknown domains
// ---------------------------------------------------------------------------

// TestNetworkFenceBlocksUnknownDomain verifies that the network fence proxy
// returns HTTP 403 for domains not on the allowlist (httpbin.org).
func TestNetworkFenceBlocksUnknownDomain(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}

	dir := setupTestDir(t)

	stdout, stderr, exitCode := runNocklock(t, dir, nil,
		"wrap", "--",
		"curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://httpbin.org/get",
	)

	if exitCode != 0 {
		t.Fatalf("curl itself failed (exit %d), can't verify fence: stderr=%s", exitCode, stderr)
	}

	// The proxy should return 403 for domains not in the allowlist.
	if !strings.Contains(stdout, "403") {
		t.Errorf("expected HTTP 403 for blocked domain, got stdout=%q stderr=%q", stdout, stderr)
	}
}

// ---------------------------------------------------------------------------
// Test 7: Network fence allows github.com
// ---------------------------------------------------------------------------

// TestNetworkFenceAllowsGithub verifies that the network fence permits requests
// to github.com (on the allowlist). Requires INTEGRATION_NETWORK=1.
func TestNetworkFenceAllowsGithub(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	if os.Getenv("INTEGRATION_NETWORK") == "" {
		t.Skip("skipping: set INTEGRATION_NETWORK=1 to enable tests requiring live internet")
	}

	dir := setupTestDir(t)

	stdout, stderr, exitCode := runNocklock(t, dir, nil,
		"wrap", "--",
		"curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "https://github.com",
	)

	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d; stderr=%q", exitCode, stderr)
	}

	// Accept any 2xx or 3xx response from github.com.
	code := strings.TrimSpace(stdout)
	if len(code) != 3 || (code[0] != '2' && code[0] != '3') {
		t.Errorf("expected 2xx/3xx status from github.com, got %q (stderr=%q)", stdout, stderr)
	}
}

// ---------------------------------------------------------------------------
// Test 8: Event logging records secret_blocked events
// ---------------------------------------------------------------------------

// TestEventLogging verifies that fence events are written to the resolved audit DB
// and that secret_blocked events include the variable name.
func TestEventLogging(t *testing.T) {
	dir := setupTestDir(t)
	env := []string{"AWS_SECRET_ACCESS_KEY=supersecret"}

	_, stderr, code := runNocklock(t, dir, env, "wrap", "--", "printenv", "AWS_SECRET_ACCESS_KEY")
	if code != 0 {
		t.Logf("nocklock exited %d, stderr: %s", code, stderr)
	}

	dbPath := auditDBPath(t, dir)
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		t.Fatalf("events.db was not created at %s", dbPath)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open events.db: %v", err)
	}
	defer db.Close()

	// Check that at least one secret_blocked event was logged.
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM events WHERE event_type = 'secret_blocked'").Scan(&count)
	if err != nil {
		t.Fatalf("failed to query events: %v", err)
	}
	if count == 0 {
		t.Errorf("expected at least one secret_blocked event, got 0")
	}

	// Verify the blocked event references AWS_SECRET_ACCESS_KEY.
	var detail string
	err = db.QueryRow("SELECT detail FROM events WHERE event_type = 'secret_blocked' AND detail LIKE '%AWS_SECRET_ACCESS_KEY%' LIMIT 1").Scan(&detail)
	if err != nil {
		t.Errorf("expected a secret_blocked event for AWS_SECRET_ACCESS_KEY, query failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Test 9: Filesystem fence blocks (Linux only)
// ---------------------------------------------------------------------------

// TestFilesystemFenceBlocks verifies that the LD_PRELOAD filesystem fence
// returns EACCES for files in a deny-listed directory. Linux only.
func TestFilesystemFenceBlocks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("filesystem fence is Linux-only")
	}

	// Create a readable file OUTSIDE the allowed directory to use as the deny target.
	sensitiveDir := t.TempDir()
	sensitiveFile := filepath.Join(sensitiveDir, "sensitive.txt")
	if err := os.WriteFile(sensitiveFile, []byte("secret-content"), 0o644); err != nil {
		t.Fatalf("failed to create sensitive file: %v", err)
	}

	// Use a config with filesystem fence enabled, denying the sensitive dir.
	config := fmt.Sprintf(`[project]
name = "integration-test-fs"
root = "."

[filesystem]
root = "."
mode = "read-write"
linux_enforcement = "off"
allow = []
deny = [%q]

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`, sensitiveDir)

	dir := setupTestDirWithConfig(t, config)

	_, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", "cat", sensitiveFile)

	if exitCode == 0 {
		t.Errorf("expected non-zero exit code when reading denied file, got 0")
	}
	_ = stderr
}

// TestFilesystemFenceStatFamilyReturnsENOENT verifies denied stat-style probes
// do not reveal that restricted files exist. Linux only.
func TestFilesystemFenceStatFamilyReturnsENOENT(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("filesystem fence is Linux-only")
	}
	if statProbeBin == "" {
		t.Fatal("stat probe helper was not built")
	}

	sensitiveDir := t.TempDir()
	sensitiveFile := filepath.Join(sensitiveDir, "sensitive.txt")
	if err := os.WriteFile(sensitiveFile, []byte("secret-content"), 0o644); err != nil {
		t.Fatalf("failed to create sensitive file: %v", err)
	}

	config := fmt.Sprintf(`[project]
name = "integration-test-fs-stat"
root = "."

[filesystem]
root = "."
mode = "read-write"
linux_enforcement = "off"
allow = ["/tmp/"]
deny = [%q]

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`, sensitiveDir)

	dir := setupTestDirWithConfig(t, config)

	for _, mode := range []string{"stat", "lstat", "fstatat", "stat64", "lstat64", "statx"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", statProbeBin, mode, sensitiveFile)
			if mode == "statx" && exitCode == 77 && strings.Contains(stdout, "UNSUPPORTED") {
				t.Skip("statx is not available on this libc")
			}
			if exitCode != 10 || !strings.Contains(stdout, "ENOENT") {
				t.Fatalf("expected denied %s to return ENOENT (exit 10), got exit=%d stdout=%q stderr=%q",
					mode, exitCode, stdout, stderr)
			}
			if strings.Contains(stdout, "EACCES") || strings.Contains(stderr, "Permission denied") {
				t.Fatalf("denied %s leaked permission error: stdout=%q stderr=%q", mode, stdout, stderr)
			}
		})
	}

	allowedFile := filepath.Join(dir, "allowed.txt")
	if err := os.WriteFile(allowedFile, []byte("allowed-content"), 0o644); err != nil {
		t.Fatalf("failed to create allowed file: %v", err)
	}
	for _, mode := range []string{"stat", "lstat", "fstatat", "stat64", "lstat64", "statx"} {
		mode := mode
		t.Run(mode+"_allowed", func(t *testing.T) {
			stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", statProbeBin, mode, allowedFile)
			if mode == "statx" && exitCode == 77 && strings.Contains(stdout, "UNSUPPORTED") {
				t.Skip("statx is not available on this libc")
			}
			if exitCode != 0 || !strings.Contains(stdout, "EXISTS") {
				t.Fatalf("expected allowed %s to succeed, got exit=%d stdout=%q stderr=%q",
					mode, exitCode, stdout, stderr)
			}
		})
	}
}

func TestFilesystemFenceFstatFamilyReturnsENOENTForInheritedDeniedFD(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("filesystem fence is Linux-only")
	}
	if statProbeBin == "" || fenceLibPath == "" {
		t.Fatal("stat probe helper or fence library was not built")
	}

	allowedDir := t.TempDir()
	sensitiveDir := t.TempDir()
	sensitiveFile := filepath.Join(sensitiveDir, "sensitive.txt")
	if err := os.WriteFile(sensitiveFile, []byte("secret-content"), 0o644); err != nil {
		t.Fatalf("failed to create sensitive file: %v", err)
	}

	inherited, err := os.Open(sensitiveFile)
	if err != nil {
		t.Fatalf("open sensitive file before interposer preload: %v", err)
	}
	defer inherited.Close()

	for _, mode := range []string{"fstat", "fstat64"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			stdout, stderr, exitCode := runStatProbeWithPreload(t, allowedDir, inherited, mode, sensitiveFile)
			if exitCode == 77 && strings.Contains(stdout, "UNSUPPORTED") {
				t.Skip(mode + " is not available on this libc")
			}
			if exitCode != 10 || !strings.Contains(stdout, "ENOENT") {
				t.Fatalf("expected denied %s to return ENOENT (exit 10), got exit=%d stdout=%q stderr=%q",
					mode, exitCode, stdout, stderr)
			}
		})
	}
}

func TestFilesystemFenceDeniesMetadataMutatorsOnReadOnlyPaths(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("filesystem fence is Linux-only")
	}
	if metadataMutatorProbeBin == "" {
		t.Fatal("metadata mutator probe helper was not built")
	}

	modes := []string{"fchmod", "fchmodat", "fchown", "fchownat", "futimens", "utimensat"}

	t.Run("read_only_root", func(t *testing.T) {
		config := `[project]
name = "integration-test-fs-metadata-root"
root = "."

[filesystem]
root = "."
mode = "read-only"
linux_enforcement = "off"
allow = []
deny = []

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`
		dir := setupTestDirWithConfig(t, config)
		target := filepath.Join(dir, "readonly-root-target.txt")
		if err := os.WriteFile(target, []byte("content"), 0o644); err != nil {
			t.Fatalf("write target: %v", err)
		}
		helper := filepath.Join(dir, "metadata-mutator-probe")
		if err := copyFile(metadataMutatorProbeBin, helper); err != nil {
			t.Fatalf("copy metadata mutator probe into fenced root: %v", err)
		}

		for _, mode := range modes {
			mode := mode
			t.Run(mode, func(t *testing.T) {
				stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, mode, target)
				if exitCode != 10 || !strings.Contains(stdout, "DENIED") {
					t.Fatalf("expected %s denied on read-only root, got exit=%d stdout=%q stderr=%q",
						mode, exitCode, stdout, stderr)
				}
			})
		}
	})

	t.Run("read_only_allow_list", func(t *testing.T) {
		allowedDir := t.TempDir()
		target := filepath.Join(allowedDir, "allow-list-target.txt")
		if err := os.WriteFile(target, []byte("content"), 0o644); err != nil {
			t.Fatalf("write allow-list target: %v", err)
		}

		config := fmt.Sprintf(`[project]
name = "integration-test-fs-metadata-allow"
root = "."

[filesystem]
root = "."
mode = "read-write"
linux_enforcement = "off"
allow = [%q]
deny = []

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`, allowedDir)
		dir := setupTestDirWithConfig(t, config)
		helper := filepath.Join(dir, "metadata-mutator-probe")
		if err := copyFile(metadataMutatorProbeBin, helper); err != nil {
			t.Fatalf("copy metadata mutator probe into fenced root: %v", err)
		}

		for _, mode := range modes {
			mode := mode
			t.Run(mode, func(t *testing.T) {
				stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, mode, target)
				if exitCode != 10 || !strings.Contains(stdout, "DENIED") {
					t.Fatalf("expected %s denied on read-only allow-list path, got exit=%d stdout=%q stderr=%q",
						mode, exitCode, stdout, stderr)
				}
			})
		}
	})
}

func TestFilesystemFenceReadOnlyRootHonorsAllowRWPrecedence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("filesystem fence is Linux-only")
	}

	config := `[project]
name = "integration-test-read-only-root-allow-rw"
root = "."

[filesystem]
root = "."
mode = "read-only"
linux_enforcement = "off"
allow = []
allow_rw = ["state"]
deny = ["state/protected"]

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`
	dir := setupTestDirWithConfig(t, config)
	writable := filepath.Join(dir, "state")
	denied := filepath.Join(writable, "protected")
	if err := os.MkdirAll(denied, 0o755); err != nil {
		t.Fatal(err)
	}

	allowedFile := filepath.Join(writable, "allowed.txt")
	_, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", "/bin/sh", "-c", "printf ok > \"$1\"", "sh", allowedFile)
	if exitCode != 0 {
		t.Fatalf("allow_rw descendant of read-only root was not writable: exit=%d stderr=%q", exitCode, stderr)
	}

	for name, target := range map[string]string{
		"read_only_sibling": filepath.Join(dir, "blocked.txt"),
		"deny_wins":         filepath.Join(denied, "blocked.txt"),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, code := runNocklock(t, dir, nil, "wrap", "--", "/bin/sh", "-c", "printf blocked > \"$1\"", "sh", target)
			if code == 0 {
				t.Fatalf("write to %q unexpectedly succeeded", target)
			}
			if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("blocked write left %q behind: %v", target, err)
			}
		})
	}
}

func TestLandlockBlocksWriteAfterChildClearsLDPreload(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Landlock filesystem fence is Linux-only")
	}
	if preloadClearWriteProbeBin == "" {
		t.Fatal("LD_PRELOAD clear/write probe helper was not built")
	}

	sensitiveDir := t.TempDir()
	sensitiveFile := filepath.Join(sensitiveDir, "escaped.txt")

	config := `[project]
name = "integration-test-landlock"
root = "."

[filesystem]
root = "."
mode = "read-write"
linux_enforcement = "required"
allow = []
deny = []

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/events.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`

	dir := setupTestDirWithConfig(t, config)
	helper := filepath.Join(dir, "preload-clear-write")
	if err := copyFile(preloadClearWriteProbeBin, helper); err != nil {
		t.Fatalf("copy static helper into fenced root: %v", err)
	}

	stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, sensitiveFile)
	if exitCode == 0 {
		t.Fatalf("expected Landlock to deny write outside root after LD_PRELOAD clear, got success stdout=%q stderr=%q", stdout, stderr)
	}
	if strings.Contains(stderr, "requires Linux Landlock") || strings.Contains(stderr, "Landlock unavailable") {
		t.Skipf("kernel does not expose Landlock in this environment: %s", stderr)
	}
	if _, err := os.Stat(sensitiveFile); err == nil {
		t.Fatalf("sensitive file was created despite Landlock denial")
	} else if !os.IsNotExist(err) {
		t.Fatalf("unexpected stat error for sensitive file: %v", err)
	}
	if !strings.Contains(stderr, "permission denied") && !strings.Contains(strings.ToLower(stderr), "operation not permitted") {
		t.Fatalf("expected kernel denial in stderr, got exit=%d stdout=%q stderr=%q", exitCode, stdout, stderr)
	}
}

// landlockAuditConfig is a required-Landlock project whose fence root is the
// project itself, so the child may write anywhere in its project. A fresh
// project keeps its event log in the audit state directory outside that root:
// ResolveDBPath keeps only the file name of the relative logging.db.
const landlockAuditConfig = `[project]
name = "integration-test-landlock-audit"
root = "."

[filesystem]
root = "."
mode = "read-write"
linux_enforcement = "required"
allow = []
deny = []

[network]
allow = []
allow_all = true

[secrets]
pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]
block = []

[logging]
db = ".nock/audit.db"
level = "info"

[cloud]
enabled = false
api_key = ""
endpoint = "https://cc.nocktechnologies.io/api/fence/events/"
`

// setupLandlockAuditProject writes landlockAuditConfig into a new project,
// copies the static LD_PRELOAD-clearing helper into it and runs one wrap so the
// event log exists. It returns the project directory, the helper path and the
// event log's path in the state folder.
func setupLandlockAuditProject(t *testing.T) (dir, helper, logPath string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Landlock filesystem fence is Linux-only")
	}
	if preloadClearWriteProbeBin == "" {
		t.Fatal("LD_PRELOAD clear/write probe helper was not built")
	}
	dir = setupTestDirWithConfig(t, landlockAuditConfig)
	helper = filepath.Join(dir, "preload-clear-write")
	if err := copyFile(preloadClearWriteProbeBin, helper); err != nil {
		t.Fatalf("copy static helper into fenced root: %v", err)
	}
	firstRun := filepath.Join(dir, "first-run.txt")
	_, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, "create", firstRun)
	skipWithoutLandlock(t, stderr)
	if exitCode != 0 {
		t.Fatalf("control: the first wrap exited %d, stderr: %s", exitCode, stderr)
	}
	if _, err := os.Stat(firstRun); err != nil {
		t.Fatalf("control: the first wrap's program did not write in its project: %v", err)
	}
	return dir, helper, stateAuditDBPath(t, dir)
}

func skipWithoutLandlock(t *testing.T, stderr string) {
	t.Helper()
	if strings.Contains(stderr, "requires Linux Landlock") || strings.Contains(stderr, "Landlock unavailable") {
		t.Skipf("kernel does not expose Landlock in this environment: %s", stderr)
	}
}

// stateAuditDBPath resolves the project's event log the way wrap does and
// requires it to exist inside the suite's XDG_STATE_HOME.
func stateAuditDBPath(t *testing.T, dir string) string {
	t.Helper()
	logPath := auditDBPath(t, dir)
	stateHome, err := filepath.EvalSymlinks(os.Getenv("XDG_STATE_HOME"))
	if err != nil {
		t.Fatalf("resolve XDG_STATE_HOME: %v", err)
	}
	if !strings.HasPrefix(logPath, stateHome+string(filepath.Separator)) {
		t.Fatalf("event log %s is not in the state folder %s", logPath, stateHome)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("event log missing after a wrap: %v", err)
	}
	return logPath
}

// auditRows returns every event row of the log at path as "id:entry_hash".
func auditRows(t *testing.T, path string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT id, entry_hash FROM events ORDER BY id")
	if err != nil {
		t.Fatalf("query event log: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id int64
		var hash string
		if err := rows.Scan(&id, &hash); err != nil {
			t.Fatalf("scan event row: %v", err)
		}
		out = append(out, fmt.Sprintf("%d:%s", id, hash))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read event rows: %v", err)
	}
	return out
}

func dirNames(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	names := make(map[string]bool, len(entries))
	for _, e := range entries {
		names[e.Name()] = true
	}
	return names
}

// TestLandlockBlocksAuditDirWriteAfterChildClearsLDPreload proves that a child
// that clears LD_PRELOAD still cannot open, add beside or remove the project's
// real event log in the state folder, while it can write in its own project.
func TestLandlockBlocksAuditDirWriteAfterChildClearsLDPreload(t *testing.T) {
	dir, helper, logPath := setupLandlockAuditProject(t)
	stateDir := filepath.Dir(logPath)

	for _, try := range []struct {
		name, mode, target string
	}{
		{"open-log-for-writing", "open-write", logPath},
		{"create-beside-log", "create", filepath.Join(stateDir, "landlock-bypass.txt")},
		{"remove-log", "remove", logPath},
	} {
		t.Run(try.name, func(t *testing.T) {
			rowsBefore := auditRows(t, logPath)
			if len(rowsBefore) == 0 {
				t.Fatal("event log has no rows before the try")
			}
			namesBefore := dirNames(t, stateDir)
			control := filepath.Join(dir, "control-"+try.name+".txt")

			stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, "create", control, try.mode, try.target)
			// setupLandlockAuditProject already proved Landlock works here; a Landlock failure now is red, not a skip.
			if _, err := os.Stat(control); err != nil {
				t.Fatalf("control: the child could not write in its own project (exit=%d stderr=%q): %v", exitCode, stderr, err)
			}
			if exitCode == 0 {
				t.Fatalf("expected Landlock to deny %s %s after LD_PRELOAD clear, got success stdout=%q stderr=%q", try.mode, try.target, stdout, stderr)
			}
			if !strings.Contains(stderr, "permission denied") {
				t.Fatalf("expected kernel denial in stderr, got exit=%d stdout=%q stderr=%q", exitCode, stdout, stderr)
			}
			if _, err := os.Stat(logPath); err != nil {
				t.Fatalf("event log gone after the try: %v", err)
			}
			rowsAfter := auditRows(t, logPath)
			if len(rowsAfter) < len(rowsBefore) || !slices.Equal(rowsAfter[:len(rowsBefore)], rowsBefore) {
				t.Fatalf("event log lost rows it had before the try: before %v, after %v", rowsBefore, rowsAfter)
			}
			for name := range dirNames(t, stateDir) {
				if !namesBefore[name] {
					t.Fatalf("new file %s appeared beside the event log", filepath.Join(stateDir, name))
				}
			}
		})
	}
}

// TestLandlockSecondAuditLogStopsNextWrap proves that a child may create
// .nock/events.db in its project, and that the next wrap then refuses to start
// because two event logs exist, naming both.
func TestLandlockSecondAuditLogStopsNextWrap(t *testing.T) {
	dir, helper, logPath := setupLandlockAuditProject(t)

	secondLog := filepath.Join(dir, ".nock", "events.db")
	if _, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, "create", secondLog); exitCode != 0 {
		t.Fatalf("the child could not create %s in its project: exit %d, stderr: %s", secondLog, exitCode, stderr)
	}
	secondLog, err := filepath.EvalSymlinks(secondLog)
	if err != nil {
		t.Fatalf("second log missing after the child created it: %v", err)
	}

	started := filepath.Join(dir, "started.txt")
	stdout, stderr, exitCode := runNocklock(t, dir, nil, "wrap", "--", helper, "create", started)
	if exitCode != 1 {
		t.Fatalf("expected exit 1 with two event logs, got %d stdout=%q stderr=%q", exitCode, stdout, stderr)
	}
	for _, path := range []string{logPath, secondLog} {
		if !strings.Contains(stderr, path) {
			t.Fatalf("refusal does not name %s: %s", path, stderr)
		}
	}
	if _, err := os.Stat(started); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the program started despite two event logs: stat %s: %v", started, err)
	}
}

// ---------------------------------------------------------------------------
// Test 10: Exit code passthrough
// ---------------------------------------------------------------------------

// TestWrapExitCodePassthrough verifies that nocklock wrap forwards the child's
// exit code exactly, including non-zero values.
func TestWrapExitCodePassthrough(t *testing.T) {
	dir := setupTestDir(t)

	_, _, exitCode := runNocklock(t, dir, nil, "wrap", "--", "sh", "-c", "exit 42")

	if exitCode != 42 {
		t.Errorf("expected exit code 42, got %d", exitCode)
	}
}

// ---------------------------------------------------------------------------
// N10647: wrap exports the run's session id to the child
// ---------------------------------------------------------------------------

// TestWrapExportsSessionIDMatchingAuditDB drives the REAL binary and verifies the
// child sees NOCKLOCK_SESSION_ID equal to the session id recorded in events.db,
// and that an inherited (stale/spoofed) value is overwritten, not passed through.
func TestWrapExportsSessionIDMatchingAuditDB(t *testing.T) {
	// Pass the var through the secret allowlist so an inherited value would reach
	// the child if wrap did not overwrite it.
	cfg := strings.Replace(testConfig(),
		`pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM"]`,
		`pass = ["HOME", "PATH", "SHELL", "USER", "LANG", "TERM", "NOCKLOCK_SESSION_ID"]`, 1)
	dir := setupTestDirWithConfig(t, cfg)

	stdout, stderr, code := runNocklock(t, dir, []string{"NOCKLOCK_SESSION_ID=stale"},
		"wrap", "--", "/bin/sh", "-c", `printf %s "$NOCKLOCK_SESSION_ID"`) // absolute: the landlock shim execs argv[0] without a PATH lookup
	if code != 0 {
		t.Fatalf("wrap exited %d, stderr: %s", code, stderr)
	}

	db, err := sql.Open("sqlite", auditDBPath(t, dir))
	if err != nil {
		t.Fatalf("failed to open events.db: %v", err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT DISTINCT session_id FROM events")
	if err != nil {
		t.Fatalf("failed to query session ids: %v", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan: %v", err)
		}
		ids = append(ids, id)
	}
	if len(ids) != 1 {
		t.Fatalf("expected exactly one session id in events.db, got %v", ids)
	}
	if stdout == "stale" {
		t.Fatalf("inherited NOCKLOCK_SESSION_ID=stale survived into the child")
	}
	if stdout != ids[0] {
		t.Fatalf("child NOCKLOCK_SESSION_ID = %q, events.db session id = %q; they must be equal", stdout, ids[0])
	}
}
