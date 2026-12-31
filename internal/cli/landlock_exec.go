package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/fence/fs/landlock"
	"github.com/nocktechnologies/nocklock/internal/fence/syscallfence"
	"github.com/spf13/cobra"
)

// The hidden __landlock-exec shim is the single fail-closed re-exec point on
// Linux. It applies, in order, the kernel fences that MUST be set on the thread
// that will execve, then execs the child:
//
//	1. Landlock restrict_self  (filesystem) — also sets NO_NEW_PRIVS first
//	2. syscallfence.Apply      (seccomp-BPF, syscall surface)
//	3. execve
//
// HEADLINE PROPERTY — all-or-nothing: it NEVER execs on a partial apply. If any
// stage fails, the shim returns an error and the child is never started. The
// fences only ever tighten the process (NO_NEW_PRIVS, a Landlock ruleset, a
// seccomp filter), so a failure between stages leaves a MORE-restricted, never a
// less-restricted, process — and we refuse to exec it regardless.
//
// Ordering note: Landlock is applied before seccomp on purpose. Landlock's
// restrict_self needs NO_NEW_PRIVS but does not need any syscall the seccomp
// baseline denies, so doing FS first avoids a chicken-and-egg where the seccomp
// filter could interfere with the Landlock setup syscalls.

const (
	landlockRulesEnv = "NOCKLOCK_LANDLOCK_RULES"
	syscallPolicyEnv = "NOCKLOCK_SYSCALL_POLICY"
)

var landlockExecCmd = &cobra.Command{
	Use:                "__landlock-exec -- <command> [args...]",
	Hidden:             true,
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Pin this goroutine to its OS thread for the whole shim. Landlock's
		// restrict_self is per-THREAD (unlike seccomp's TSYNC, which syncs the
		// filter to every thread); if the Go runtime migrated this goroutine to a
		// different OS thread between restrict_self and execve, the child would
		// execve on an UN-restricted task — a silent FS-fence fail-open. Locking
		// (and never unlocking, since the goroutine ends in execve) guarantees
		// restrict_self and execve run on the same task. No UnlockOSThread: execve
		// replaces the process image, so the locked thread is never returned.
		runtime.LockOSThread()
		// The user ran wrap, not this shim, so its usage text would only confuse.
		cmd.SilenceUsage = true

		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 0 {
			return fmt.Errorf("missing command after --")
		}

		// Stage 1: Landlock (filesystem). Optional — the shim is also used when
		// only the syscall fence is active, so an absent rules env means "no FS
		// fence", not an error.
		var granted []landlock.PathRule
		if raw := os.Getenv(landlockRulesEnv); raw != "" {
			spec, err := landlock.UnmarshalSpec(raw)
			if err != nil {
				return fmt.Errorf("invalid Landlock rules: %w", err)
			}
			granted = spec.Paths
			if err := landlock.Apply(spec); err != nil {
				return fmt.Errorf("failed to apply Landlock rules: %w", err)
			}
			if spec.HandledAccessFS&landlock.RightResolveUnix != 0 && spec.Scoped&landlock.ScopeAbstractUnixSocket != 0 {
				fmt.Fprintln(os.Stderr, "NockLock: Linux Unix-socket isolation active — external pathname and abstract sockets are blocked; only the proxy and filesystem event sockets are allowed")
			}
		}

		// Stage 2: syscall fence (seccomp-BPF). Also optional. Apply itself sets
		// NO_NEW_PRIVS first and is all-or-nothing internally.
		if raw := os.Getenv(syscallPolicyEnv); raw != "" {
			var policy syscallfence.Policy
			if err := json.Unmarshal([]byte(raw), &policy); err != nil {
				return fmt.Errorf("invalid syscall policy: %w", err)
			}
			if err := applySyscallFence(policy); err != nil {
				return err
			}
		}

		// Stage 3: execve. Strip the shim's control env so the child does not see
		// the serialized rules/policy, and grant the child its own /proc/<pid> to
		// the userspace interposer (see allowSelfProcFS).
		childEnv := removeEnvVars(os.Environ(), landlockRulesEnv, syscallPolicyEnv)
		childEnv = allowSelfProcFS(childEnv)
		return explainExecFailure(args[0], landlock.Exec(args, childEnv), granted, fenceDenyPaths())
	},
}

// explainExecFailure names the program execve refused and, when the Landlock
// rules do not cover it, the filesystem.allow entry that would. The common case
// is an agent installed under the home folder, such as a ~/.local/bin symlink
// into ~/.local/share. Landlock checks the file a symlink leads to, not the
// link, so only the resolved path matters. granted is empty when no Landlock
// rules were applied. wrap refuses to start on an entry that overlaps a path in
// denied, so none is suggested.
func explainExecFailure(program string, err error, granted []landlock.PathRule, denied []string) error {
	if err == nil {
		return nil
	}
	// Quoted, so that a control character in a file name cannot forge a line.
	failure := fmt.Errorf("cannot start %q: %w", program, err)
	if len(granted) == 0 || !errors.Is(err, fs.ErrPermission) {
		return failure
	}
	// Landlock does not restrict symlink lookups, so this works inside the fence.
	target, resolveErr := filepath.EvalSymlinks(program)
	if resolveErr != nil {
		return failure
	}
	if target != filepath.Clean(program) {
		failure = fmt.Errorf("cannot start %q (a link to %q): %w", program, target, err)
	}
	for _, rule := range granted {
		if rule.Rights&landlock.RightExecute != 0 && (rule.Path == "/" || lexicalPathIsWithinDir(target, rule.Path)) {
			// wrap has checked that the program itself is executable, so the
			// refusal is most likely about the interpreter or the ELF loader.
			return fmt.Errorf("%w. The filesystem fence allows this file, so the refusal is about something else, usually another file it needs.\nfix: a script needs the program on its first line (#!), a binary needs its loader (often in /lib64). Check that filesystem.allow covers that file, that it is executable, and that its disk is not mounted noexec", failure)
		}
	}
	for _, deny := range denied {
		if landlock.DeniedByConfig(target, []string{deny}) {
			return fmt.Errorf("%w. The filesystem fence always blocks %q (a built-in deny or a filesystem.deny entry), and wrap refuses a filesystem.allow entry for anything in it.\nfix: install the program in a folder outside it", failure, deny)
		}
	}
	entry, ok := tomlString(allowEntryFor(target, denied))
	if !ok {
		return fmt.Errorf("%w. The filesystem fence does not allow that file.\nfix: its name is not valid UTF-8, so it cannot be written in .nock/config.toml. Move or rename the program, then run wrap again", failure)
	}
	return fmt.Errorf("%w. The filesystem fence does not allow that file.\nfix: to let the agent read and run it, add %s to filesystem.allow in .nock/config.toml, then run wrap again. If the file has no allow line, adding one replaces the default list: copy the full list from a new config first. An entry you add there does not widen a --profile preset", failure, entry)
}

// tomlString returns s as a TOML basic string, quotes included, that is safe to
// paste into a config file and to print on a terminal: every control and other
// non-printable rune is escaped. ok is false when s is not valid UTF-8, which
// TOML cannot express.
func tomlString(s string) (quoted string, ok bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08X`, r)
		default:
			fmt.Fprintf(&b, `\u%04X`, r)
		}
	}
	b.WriteByte('"')
	return b.String(), true
}

// allowEntryFor returns the filesystem.allow entry to suggest for a program: its
// folder, so that an update which renames the file still runs, or only the file
// when the folder holds the user's home and would expose everything in it, or
// holds a denied path and would be refused.
func allowEntryFor(target string, denied []string) string {
	dir := filepath.Dir(target)
	home, err := os.UserHomeDir()
	if dir == "/" || err != nil || pathIsWithinDir(home, dir) || landlock.DeniedByConfig(dir, denied) {
		return target
	}
	return dir + "/"
}

// fenceDenyPaths returns the denies wrap checks filesystem.allow entries against:
// the resolved list wrap already hands the interposer, plus the built-in denies,
// because an own-config profile leaves ~/.config out of that list.
func fenceDenyPaths() []string {
	var denied []string
	if policy, err := fsfence.ParseSerialized(os.Getenv(fsfence.EnvFSAllowed)); err == nil {
		denied = policy.DenyPaths
	}
	for _, path := range fsfence.DefaultSensitivePaths() {
		denied = append(denied, resolvePathBestEffort(path))
	}
	return denied
}

func ensureLandlockExecPrefix(prefix []string) ([]string, error) {
	if len(prefix) > 0 {
		return prefix, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("cannot resolve nocklock executable for Landlock shim: %w", err)
	}
	return []string{exe, "__landlock-exec", "--"}, nil
}

// applySyscallFence installs the syscall fence, honouring the policy Mode for
// fail-closed vs fail-open behaviour when the kernel lacks seccomp support. It
// NEVER returns nil after a partial apply: syscallfence.Apply is all-or-nothing,
// so any error here aborts the exec.
func applySyscallFence(policy syscallfence.Policy) error {
	if policy.IsZero() {
		return nil
	}
	if !syscallfence.Supported() {
		switch policy.Mode {
		case syscallfence.ModeRequired:
			return fmt.Errorf("syscall fence requires seccomp-BPF, but this kernel does not support it")
		default:
			// preferred: warn and continue unfenced-at-the-syscall-layer.
			fmt.Fprintln(os.Stderr, "NockLock: warning: seccomp-BPF unavailable; syscall fence not enforced")
			return nil
		}
	}
	if err := syscallfence.Apply(policy); err != nil {
		// A supported kernel that still refuses the filter is always fatal,
		// regardless of Mode — we will not exec a child we failed to fence.
		return fmt.Errorf("failed to apply syscall fence: %w", err)
	}
	return nil
}

// allowSelfProcFS grants the LD_PRELOAD filesystem interposer read access to
// THIS process's own fsfence.SelfProcFiles under /proc/<pid>, so Node's
// process.memoryUsage() and reads of /proc/self/status are not blocked by the
// userspace fence. It is the interposer companion to landlockProcSelfAllowPaths
// (wrap.go); both grant exactly the same file list.
//
// The shim IS the child — unix.Exec (below) execve's in place and preserves the
// pid — so os.Getpid() is the child's real pid. The concrete pid is required,
// not "/proc/self": the interposer realpaths accessed paths, so /proc/self/stat
// arrives as /proc/<pid>/stat and only a concrete /proc/<pid>/<file> entry
// matches. The interposer's prefix match is component-boundary aware, so
// /proc/<pid> never matches a sibling sharing a numeric prefix — no other
// process is exposed.
//
// Only the specific files are granted, never the /proc/<pid> directory: a
// directory-wide allow entry would also make environ, cmdline, mem, maps and
// fd match the interposer's allow check — the same-UID leak #115 removed,
// reachable one level down through any descendant that inherits this fence's
// posture. See landlockProcSelfAllowPaths for the Landlock-side rationale,
// which is the actual kernel backstop even if this userspace list were ever
// wider.
//
// This runs only in the __landlock-exec shim, which wrap inserts whenever
// Landlock or the syscall fence is active — always so for the hardened presets
// that need this. A pure userspace-only fs fence has no shim and does not reach
// here; that degraded posture is out of scope. No-op when NOCKLOCK_FS_ALLOWED is
// unset or empty.
func allowSelfProcFS(env []string) []string {
	pid := os.Getpid()
	for i, entry := range env {
		name, val, ok := strings.Cut(entry, "=")
		if !ok || name != fsfence.EnvFSAllowed || val == "" {
			continue
		}
		for _, f := range fsfence.SelfProcFiles() {
			val = fsfence.AppendSerializedAllow(val, fmt.Sprintf("/proc/%d/%s", pid, f))
		}
		env[i] = fsfence.EnvFSAllowed + "=" + val
		break
	}
	return env
}

func init() {
	rootCmd.AddCommand(landlockExecCmd)
}
