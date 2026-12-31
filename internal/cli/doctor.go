package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nocktechnologies/nocklock/internal/config"
	fsfence "github.com/nocktechnologies/nocklock/internal/fence/fs"
	"github.com/nocktechnologies/nocklock/internal/fence/fs/landlock"
	"github.com/nocktechnologies/nocklock/internal/fence/syscallfence"
	"github.com/nocktechnologies/nocklock/internal/logging"
	"github.com/spf13/cobra"
)

type doctorSeverity string

const (
	doctorOK       doctorSeverity = "ok"
	doctorWarning  doctorSeverity = "warning"
	doctorCritical doctorSeverity = "critical"
	doctorInfo     doctorSeverity = "info"
)

type doctorVerdict string

const (
	doctorVerdictProtected   doctorVerdict = "PROTECTED"
	doctorVerdictPartial     doctorVerdict = "PARTIAL"
	doctorVerdictUnprotected doctorVerdict = "UNPROTECTED"
	doctorVerdictGapsFound   doctorVerdict = "GAPS FOUND"
)

// Doctor exit codes: the documented automation contract (README, --help).
const (
	doctorExitProtected   = 0
	doctorExitGapsFound   = 2
	doctorExitPartial     = 3
	doctorExitUnprotected = 4
)

// doctorExitCode maps a verdict to its process exit code.
func doctorExitCode(v doctorVerdict) int {
	switch v {
	case doctorVerdictProtected:
		return doctorExitProtected
	case doctorVerdictPartial:
		return doctorExitPartial
	case doctorVerdictUnprotected:
		return doctorExitUnprotected
	default:
		return doctorExitGapsFound
	}
}

// doctorPosture is how far one boundary is engaged. "enabled" means configured
// but its backend is missing (a GAPS FOUND condition).
type doctorPosture string

const (
	postureEnforced doctorPosture = "enforced"
	postureAdvisory doctorPosture = "advisory"
	postureDisabled doctorPosture = "disabled"
	// postureUnavailable: the fence cannot enforce on this host or config
	// (egress UNREACHABLE); never counts toward PROTECTED.
	postureUnavailable doctorPosture = "unavailable"
	postureEnabled     doctorPosture = "enabled"
)

type doctorBoundary struct {
	Name    string        `json:"name"`
	Posture doctorPosture `json:"posture"`
}

type doctorCheck struct {
	Group    string         `json:"group"`
	Name     string         `json:"name"`
	Severity doctorSeverity `json:"severity"`
	Status   string         `json:"status"`
	Message  string         `json:"message"`
	Fix      string         `json:"fix,omitempty"`
}

type doctorActivity struct {
	Last24hBlocked int `json:"last24h_blocked"`
	AllTimeBlocked int `json:"all_time_blocked"`
}

type doctorSigningKey struct {
	Directory string        `json:"directory"`
	Posture   doctorPosture `json:"posture"`
}

type doctorReport struct {
	Verdict doctorVerdict `json:"verdict"`
	// Boundaries is the per-boundary posture behind the verdict; EgressLevel is
	// the effective proxy-mode network egress level (omitted if config did not load).
	Boundaries  []doctorBoundary  `json:"boundaries,omitempty"`
	EgressLevel egressLevel       `json:"egress_level,omitempty"`
	Checks      []doctorCheck     `json:"checks"`
	Gaps        []doctorCheck     `json:"gaps,omitempty"`
	Activity    doctorActivity    `json:"activity"`
	SigningKey  *doctorSigningKey `json:"signing_key,omitempty"`
}

type doctorCapabilities struct {
	goos           string
	fsBackend      func() error
	landlockABI    func() (int, error)
	syscallBackend func() bool
	networkBackend func() error
	sandboxExec    func() error
	egressHelper   func() egressHelperState
	// deputies returns the host view for the deputy scan; nil skips the scan.
	deputies func(goos string) deputyHost
	// gitConfigExec lists repo git config that runs a program; nil skips it.
	gitConfigExec func(dir string) []doctorCheck
	// personalEmail finds personal email the agent can read; nil skips it.
	personalEmail func(cfg *config.Config) doctorCheck
	now           func() time.Time
}

var currentDoctorCapabilities = doctorCapabilities{
	goos:           runtime.GOOS,
	fsBackend:      filesystemInterposerAvailable,
	landlockABI:    landlock.DetectABI,
	syscallBackend: syscallfence.Supported,
	networkBackend: localProxyBackendAvailable,
	sandboxExec:    fsfence.EnsureSandboxExecAvailable,
	egressHelper:   defaultEgressHelperState,
	deputies:       defaultDeputyHost,
	gitConfigExec:  gitConfigExecDoctorChecks,
	personalEmail:  personalEmailDoctorCheck,
	now:            time.Now,
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check whether NockLock fences are enforced",
	Long: `Check whether each fence is enforced on this host.

Exit codes:
  0  PROTECTED    every boundary enforced
  2  GAPS FOUND   a boundary is configured but its backend is missing,
                  egress is UNREACHABLE (wrap
                  refuses to start), or the config is missing or unparseable
  3  PARTIAL      some boundary is disabled or advisory (listed by name),
                  or a deputy the fence does not block is reachable
  4  UNPROTECTED  no boundary is enforced`,
	RunE: func(cmd *cobra.Command, args []string) error {
		asJSON, _ := cmd.Flags().GetBool("json")
		report := runDoctor(currentDoctorCapabilities)
		if asJSON {
			if err := renderDoctorJSON(cmd.OutOrStdout(), report); err != nil {
				return err
			}
		} else {
			renderDoctorHuman(cmd.OutOrStdout(), report)
		}
		if code := doctorExitCode(report.Verdict); code != doctorExitProtected {
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			return &exitCodeError{code: code}
		}
		return nil
	},
}

func init() {
	doctorCmd.Flags().Bool("json", false, "emit structured JSON output")
	rootCmd.AddCommand(doctorCmd)
}

func runDoctor(caps doctorCapabilities) doctorReport {
	var checks []doctorCheck
	configPath, err := config.FindConfig()
	if err != nil {
		msg := "Config missing. Run 'nocklock init' first."
		if !errors.Is(err, os.ErrNotExist) {
			msg = fmt.Sprintf("Config lookup failed: %v", err)
		}
		checks = append(checks, doctorCheck{
			Group:    "Config",
			Name:     "config",
			Severity: doctorCritical,
			Status:   "missing",
			Message:  msg,
			Fix:      "run nocklock init",
		})
		return finishDoctorReport(checks, nil, doctorActivity{})
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		checks = append(checks, doctorCheck{
			Group:    "Config",
			Name:     "config",
			Severity: doctorCritical,
			Status:   "parse-error",
			Message:  fmt.Sprintf("Config failed to load: %v", err),
			Fix:      "fix .nock/config.toml and rerun nocklock doctor",
		})
		return finishDoctorReport(checks, nil, doctorActivity{})
	}
	// Doctor has no wrapped command; it judges the run project.runtime names,
	// wrap -- <that agent>. wrap binds the login store to the real command.
	cfg.CommandRuntime = cfg.Project.Runtime

	checks = append(checks, doctorCheck{
		Group:    "Config",
		Name:     "config",
		Severity: doctorOK,
		Status:   "loaded",
		Message:  fmt.Sprintf("Config loaded from %s", configPath),
	})

	if check, ok := auditStateUnavailableCheck(cfg, configPath); ok {
		checks = append(checks, check)
	}
	checks = append(checks, filesystemDoctorCheck(cfg, caps))
	keyCheck, signingKey := signingKeyDoctorCheck(cfg, configPath, caps)
	checks = append(checks, keyCheck)
	checks = append(checks, unixSocketDoctorCheck(cfg, caps))
	checks = append(checks, syscallDoctorCheck(cfg, caps))
	checks = append(checks, networkDoctorCheck(cfg, caps))
	checks = append(checks, secretDoctorCheck(cfg))
	checks = append(checks, projectDotEnvDoctorCheck(cfg))
	if caps.personalEmail != nil {
		checks = append(checks, caps.personalEmail(cfg))
	}
	checks = append(checks, egressHelperDoctorCheck(caps))
	checks = append(checks, sanityDoctorChecks(cfg, configPath, caps)...)
	projectRoot := filepath.Dir(filepath.Dir(configPath))
	if caps.gitConfigExec != nil {
		// Scan the repo doctor runs in, which may sit below the project root.
		dir, err := os.Getwd()
		if err != nil {
			dir = projectRoot
		}
		checks = append(checks, caps.gitConfigExec(dir)...)
	}
	if caps.deputies != nil {
		host := caps.deputies(caps.goos)
		host.projectRoot = projectRoot
		checks = append(checks, deputyDoctorChecks(cfg, caps, checks, host)...)
	}

	activity := doctorActivityCheck(cfg, configPath, caps.now())
	checks = append(checks, doctorCheck{
		Group:    "Activity",
		Name:     "recent-enforcement",
		Severity: doctorInfo,
		Status:   "observed",
		Message:  activityMessage(activity),
	})

	level := doctorEgressLevel(cfg, caps)
	report := finishDoctorReport(checks, doctorBoundaries(cfg, caps.goos, level, checks), activity)
	// A reachable deputy the fence does not block is a partial posture, never
	// a gap: it cannot raise the verdict above PARTIAL, nor lower a worse one.
	if report.Verdict == doctorVerdictProtected && (reachableDeputies(checks) > 0 || projectDotEnvWarning(checks)) {
		report.Verdict = doctorVerdictPartial
	}
	report.EgressLevel = level
	report.SigningKey = signingKey
	return report
}

// signingKeyDoctorCheck checks the effective child policy for the managed key.
// The deny set comes from withManagedSigningKeyDeny, the same helper wrap uses,
// so doctor adds nothing wrap does not.
func signingKeyDoctorCheck(cfg *config.Config, configPath string, caps doctorCapabilities) (doctorCheck, *doctorSigningKey) {
	deny, keyDir, err := withManagedSigningKeyDeny(cfg.Filesystem.Deny)
	if err != nil {
		return doctorCriticalCheck("Fences", "signing-key", "unresolved", fmt.Sprintf("Cannot resolve managed signing key: %v", err), "set HOME or XDG_CONFIG_HOME to a usable directory"), nil
	}
	if cfg.Filesystem.Root == "" {
		check := doctorCheck{Group: "Fences", Name: "signing-key", Severity: doctorInfo, Status: "not-enforced", Message: fmt.Sprintf("Managed signing key directory %s has no filesystem fence.", keyDir)}
		return check, &doctorSigningKey{Directory: keyDir, Posture: doctorCheckPosture(check)}
	}
	fsConfig := cfg.Filesystem
	fsConfig.Deny = deny
	effective := *cfg
	effective.Filesystem = fsConfig
	resolved, err := fsfence.ProcessEffectiveConfig(&effective, caps.goos)
	if err != nil {
		check := doctorCriticalCheck("Fences", "signing-key", "unresolved", fmt.Sprintf("Cannot resolve managed signing key directory %s: %v", keyDir, err), "fix the signing key path and filesystem config")
		// A refusal the config earns without the key deny (such as a grant over
		// a built-in credential deny) is the filesystem row's cause, not the key's.
		if _, fsErr := fsfence.ProcessEffectiveConfig(cfg, caps.goos); fsErr != nil {
			check = doctorCriticalCheck("Fences", "signing-key", "will-refuse", fmt.Sprintf("Managed signing key directory %s is not judged: wrap refuses the filesystem config: %v", keyDir, fsErr), "fix the filesystem fence refusal; the signing key needs no separate change")
		}
		return check, &doctorSigningKey{Directory: keyDir, Posture: doctorCheckPosture(check)}
	}
	if dbPath, _, err := config.ResolveDBPath(cfg, configPath); err == nil {
		if auditDir := filepath.Dir(dbPath); pathIsWithinDir(auditDir, resolved.Root) {
			resolved.ProtectedRootSubdir = auditDir
		}
	}
	check := signingKeyFenceCheck(keyDir, resolved, cfg.Filesystem.LinuxEnforcement, caps)
	return check, &doctorSigningKey{Directory: keyDir, Posture: doctorCheckPosture(check)}
}

// signingKeyFenceCheck judges the policy actually passed to Seatbelt or Landlock.
// keyDir is resolved independently of fsConfig; the key is protected only if
// that directory appears among fsConfig.DenyPaths (compared by canonical path),
// so an empty or foreign deny list is a gap, never a pass.
func signingKeyFenceCheck(keyDir string, fsConfig *fsfence.FenceConfig, linuxEnforcement string, caps doctorCapabilities) doctorCheck {
	gap := func(status, detail, fix string) doctorCheck {
		return doctorCriticalCheck("Fences", "signing-key", status, fmt.Sprintf("Managed signing key directory %s: %s", keyDir, detail), fix)
	}
	if caps.goos == "linux" && linuxEnforcementMode(linuxEnforcement) == linuxEnforcementOff {
		return doctorCheck{Group: "Fences", Name: "signing-key", Severity: doctorWarning, Status: "advisory", Message: fmt.Sprintf("Managed signing key directory %s has only the userspace filesystem fence.", keyDir)}
	}
	if fsConfig == nil || !denyPathsContain(fsConfig.DenyPaths, keyDir) {
		return gap("readable", "outside the effective filesystem deny paths", "add the resolved signing key directory to the effective filesystem deny paths")
	}
	switch caps.goos {
	case "darwin":
		return doctorOKCheck("Fences", "signing-key", "denied", fmt.Sprintf("Managed signing key directory %s is denied by Seatbelt.", keyDir))
	case "linux":
		// Wrap refuses to start when Landlock is unavailable and enforcement is
		// not "off" (wrap.go: linuxEnforcementMode maps "preferred" to
		// "required"; the abi == 0 branch returns an error for required), so an
		// unavailable probe is a critical will-refuse here for both "required"
		// and "preferred".
		if caps.landlockABI == nil {
			return gap("unavailable", "Landlock is unavailable", "run on a Landlock-capable Linux kernel")
		}
		abi, detectErr := caps.landlockABI()
		if detectErr != nil || abi == 0 {
			return gap("unavailable", "Landlock is unavailable", "run on a Landlock-capable Linux kernel")
		}
		// Rules are built from the key directory's deny alone: other deny
		// overlaps are the filesystem row's finding, not the key's.
		keyPolicy := *fsConfig
		keyPolicy.DenyPaths = []string{keyDir}
		spec, err := landlock.RulesFromConfig(&keyPolicy, nil, abi)
		if err != nil {
			return gap("will-refuse", fmt.Sprintf("wrap cannot build its Landlock rules: %v", err), "resolve the reported Landlock rule error; move XDG_CONFIG_HOME outside filesystem grants if it overlaps one")
		}
		keyFile := filepath.Join(keyDir, logging.SigningKeyFileName)
		for _, rule := range spec.Paths {
			if rule.Rights&landlock.RightReadFile != 0 && (rule.Path == string(os.PathSeparator) || pathIsWithinDir(keyFile, rule.Path)) {
				return gap("readable", fmt.Sprintf("Landlock grants read access through %s", rule.Path), "move XDG_CONFIG_HOME outside every Landlock grant")
			}
		}
		return doctorOKCheck("Fences", "signing-key", "denied", fmt.Sprintf("Managed signing key directory %s is outside every Landlock read grant.", keyDir))
	default:
		return gap("unavailable", "no supported filesystem backend", "run NockLock on macOS or Linux")
	}
}

// denyPathsContain reports whether dir is one of the deny paths, by canonical
// path. Both sides resolve the way ProcessConfig and the signer do (nearest
// existing ancestor), so a key directory that does not exist yet still matches.
func denyPathsContain(denyPaths []string, dir string) bool {
	canonical := func(p string) string {
		if resolved, err := resolveAuditDirectory(p); err == nil {
			return resolved
		}
		return filepath.Clean(p)
	}
	want := canonical(dir)
	return slices.ContainsFunc(denyPaths, func(deny string) bool { return canonical(deny) == want })
}

func unixSocketDoctorCheck(cfg *config.Config, caps doctorCapabilities) doctorCheck {
	level := doctorEgressLevel(cfg, caps)
	if err := strictUnixSocketIsolationModeError(caps.goos, level, cfg.Network.RequireUnixSocketIsolation); err != nil {
		return doctorCriticalCheck(
			"Fences", "unix-sockets", "will-refuse",
			fmt.Sprintf("Wrap will refuse: %v.", err),
			"run on Linux with CONFINED egress and Landlock ABI v9 or later, or set network.require_unix_socket_isolation = false to allow reachable Unix sockets",
		)
	}
	if caps.goos != "linux" {
		return doctorCheck{
			Group:    "Fences",
			Name:     "unix-sockets",
			Severity: doctorInfo,
			Status:   "not-applicable",
			Message:  "Landlock Unix-socket isolation is Linux-only.",
		}
	}
	if level != egressLevelConfined {
		if cfg.Network.AllowAll {
			return doctorCheck{
				Group:    "Fences",
				Name:     "unix-sockets",
				Severity: doctorInfo,
				Status:   "not-applicable",
				Message:  "Network egress is disabled as a fence by network.allow_all = true.",
			}
		}
		return doctorCheck{
			Group:    "Fences",
			Name:     "unix-sockets",
			Severity: doctorInfo,
			Status:   "not-applicable",
			Message:  fmt.Sprintf("Unix-socket isolation applies only to Linux CONFINED proxy egress; configured egress is %s.", level),
		}
	}
	abi := 0
	var detectErr error
	if caps.landlockABI == nil {
		detectErr = errors.New("Landlock ABI probe is unavailable")
	} else {
		abi, detectErr = caps.landlockABI()
	}
	status, _ := unixSocketBoundaryStatus(abi, detectErr)
	if status == "unavailable" {
		if cfg.Network.RequireUnixSocketIsolation {
			_, _, refusalErr := confinedUnixSocketPolicy(abi, detectErr, true)
			return doctorCriticalCheck(
				"Fences", "unix-sockets", "will-refuse",
				fmt.Sprintf("Wrap will refuse: %v.", refusalErr),
				"run on Linux with Landlock ABI v9 or later, or set network.require_unix_socket_isolation = false to allow reachable Unix sockets",
			)
		}
		return doctorCheck{
			Group:    "Fences",
			Name:     "unix-sockets",
			Severity: doctorWarning,
			Status:   "unavailable",
			Message:  unixSocketBoundaryMessage(abi, detectErr),
			Fix:      "use a Linux kernel with Landlock ABI v9 or later to enforce isolation, or set network.require_unix_socket_isolation = true to make wrap refuse below ABI 9",
		}
	}
	return doctorOKCheck("Fences", "unix-sockets", "enforceable",
		unixSocketBoundaryMessage(abi, detectErr)+" Wrap allows only its exact proxy and filesystem event sockets.")
}

// sandboxExecErr reports why sandbox-exec is unusable; a nil probe counts as
// unavailable so a partially built capability set fails closed.
func sandboxExecErr(caps doctorCapabilities) error {
	if caps.sandboxExec == nil {
		return errors.New("sandbox-exec probe not configured")
	}
	return caps.sandboxExec()
}

// filesystemInterposerAvailable finds the library wrap would load and judges
// its version the way wrap does; another version is a
// *fenceLibraryVersionError.
func filesystemInterposerAvailable() error {
	libPath, err := findLibFenceFS()
	if err != nil {
		return err
	}
	if verr := checkFenceLibraryVersion(libPath); verr != nil {
		return verr
	}
	return nil
}

func filesystemBackendErr(caps doctorCapabilities) error {
	if caps.fsBackend == nil {
		return errors.New("filesystem backend probe not configured")
	}
	return caps.fsBackend()
}

func filesystemDoctorCheck(cfg *config.Config, caps doctorCapabilities) doctorCheck {
	if caps.goos == "darwin" && cfg.Filesystem.ConfineHomeReads && cfg.Filesystem.Root == "" {
		return doctorCriticalCheck("Fences", "filesystem", "will-refuse", "filesystem.confine_home_reads requires filesystem.root on macOS", "set filesystem.root to confine home reads")
	}
	if cfg.Filesystem.Root == "" {
		return doctorCheck{
			Group:    "Fences",
			Name:     "filesystem",
			Severity: doctorInfo,
			Status:   "not-configured",
			Message:  "Filesystem fence is not configured.",
		}
	}

	if _, err := fsfence.ProcessEffectiveConfig(cfg, caps.goos); err != nil {
		return doctorCriticalCheck("Fences", "filesystem", "will-refuse", err.Error(), "narrow the filesystem grants so built-in credential denies remain protected")
	}

	switch caps.goos {
	case "darwin":
		if err := sandboxExecErr(caps); err != nil {
			return doctorCriticalCheck("Fences", "filesystem", "configured-but-backend-missing",
				fmt.Sprintf("Filesystem fence configured, but macOS Seatbelt is unavailable: %v", err),
				"install or restore sandbox-exec; wrap will otherwise refuse to start")
		}
		if cfg.Filesystem.ConfineHomeReads {
			return doctorOKCheck("Fences", "filesystem", "enforceable", "Filesystem fence enforceable with macOS Seatbelt root-write confinement, opt-in home data-read confinement, and sensitive-path denies.")
		}
		return doctorOKCheck("Fences", "filesystem", "enforceable", "Filesystem fence enforceable with macOS Seatbelt root-write confinement and sensitive-path denies; home data-read confinement is off.")
	case "linux":
		err := filesystemBackendErr(caps)
		var versionErr *fenceLibraryVersionError
		if errors.As(err, &versionErr) {
			if versionErr.refuse {
				return doctorCriticalCheck("Fences", "filesystem", "configured-but-backend-missing",
					"Filesystem fence is not protected: "+versionErr.problem+".",
					"install the libfence_fs.so that came with this nocklock at the path named; wrap will otherwise refuse to start")
			}
			// A development build: name it, but do not turn red for it.
			check := linuxFilesystemDoctorCheck(cfg, caps)
			check.Message += " Note: " + versionErr.problem + "."
			return check
		}
		if err != nil {
			return doctorCriticalCheck("Fences", "filesystem", "configured-but-backend-missing",
				fmt.Sprintf("Filesystem fence configured, but userspace backend is unavailable: %v", err),
				"install the filesystem fence library with safe ownership and no group/world-writable file or ancestors (for example, run chmod g-w on a group-writable /usr/local/lib); wrap will otherwise refuse to start")
		}
		return linuxFilesystemDoctorCheck(cfg, caps)
	default:
		return doctorCriticalCheck("Fences", "filesystem", "backend-unavailable-on-this-platform",
			fmt.Sprintf("Filesystem fence configured, but %s has no supported backend.", caps.goos),
			"run NockLock on macOS or Linux for filesystem enforcement")
	}
}

// linuxFilesystemDoctorCheck is the Linux filesystem verdict once the
// userspace backend is present.
func linuxFilesystemDoctorCheck(cfg *config.Config, caps doctorCapabilities) doctorCheck {
	if linuxEnforcementMode(cfg.Filesystem.LinuxEnforcement) == linuxEnforcementOff {
		return doctorOKCheck("Fences", "filesystem", "enforceable", "Filesystem fence userspace backend is available; Landlock enforcement is off by config.")
	}
	abi, err := caps.landlockABI()
	if err != nil {
		return doctorCriticalCheck("Fences", "filesystem", "configured-but-backend-missing",
			fmt.Sprintf("Filesystem fence configured, but Landlock detection failed: %v", err),
			"run on a Landlock-capable Linux kernel or set filesystem.linux_enforcement only if intentionally accepted")
	}
	if abi == 0 {
		return doctorCriticalCheck("Fences", "filesystem", "configured-but-backend-missing",
			"Filesystem fence configured, but Linux Landlock is unavailable on this kernel.",
			"run on a Landlock-capable Linux kernel or set filesystem.linux_enforcement only if intentionally accepted")
	}
	return doctorOKCheck("Fences", "filesystem", "enforceable", fmt.Sprintf("Filesystem fence enforceable with Linux Landlock ABI v%d.", abi))
}

func syscallDoctorCheck(cfg *config.Config, caps doctorCapabilities) doctorCheck {
	if syscallEnforcementMode(cfg.Syscall.Enforcement) == syscallfence.ModeOff {
		return doctorCheck{
			Group:    "Fences",
			Name:     "syscall",
			Severity: doctorInfo,
			Status:   "not-configured",
			Message:  "Syscall fence is off by config.",
		}
	}

	switch caps.goos {
	case "linux":
		if !caps.syscallBackend() {
			return doctorCriticalCheck("Fences", "syscall", "configured-but-backend-missing",
				"Syscall fence configured, but seccomp-BPF is unavailable on this kernel.",
				"run on a seccomp-capable Linux kernel or set syscall.enforcement = \"off\" if intentionally disabled")
		}
		return doctorOKCheck("Fences", "syscall", "enforceable", "Syscall fence enforceable with Linux seccomp-BPF.")
	case "darwin":
		hardened, err := macOSSyscallHardening(cfg)
		if err != nil {
			return doctorCriticalCheck("Fences", "syscall", "configured-but-backend-missing",
				fmt.Sprintf("Syscall fence configured, but %v.", err),
				"set filesystem.root or set syscall.enforcement = \"off\" if intentionally disabled")
		}
		if err := sandboxExecErr(caps); err != nil {
			return doctorCriticalCheck("Fences", "syscall", "configured-but-backend-missing",
				fmt.Sprintf("Syscall fence configured, but macOS Seatbelt backend is unavailable: %v", err),
				"install or restore sandbox-exec support before wrapping agents")
		}
		if !hardened {
			return doctorCheck{
				Group:    "Fences",
				Name:     "syscall",
				Severity: doctorWarning,
				Status:   "not-applied",
				Message:  "Syscall fence is preferred but filesystem.root is empty, so no macOS Seatbelt profile carries the hardened rules.",
				Fix:      "set filesystem.root to apply the hardened SBPL rules",
			}
		}
		return doctorOKCheck("Fences", "syscall", "enforceable", "Syscall hardening enforceable with the hardened macOS SBPL rules.")
	default:
		return doctorCriticalCheck("Fences", "syscall", "backend-unavailable-on-this-platform",
			fmt.Sprintf("Syscall fence configured, but %s has no supported backend.", caps.goos),
			"run NockLock on Linux for seccomp or macOS with hardened SBPL")
	}
}

func networkDoctorCheck(cfg *config.Config, caps doctorCapabilities) doctorCheck {
	if cfg.Network.AllowAll {
		return doctorCheck{
			Group:    "Fences",
			Name:     "network",
			Severity: doctorInfo,
			Status:   "disabled",
			Message:  "Network fence is disabled by allow_all = true.",
		}
	}
	if err := caps.networkBackend(); err != nil {
		return doctorCriticalCheck("Fences", "network", "configured-but-backend-missing",
			fmt.Sprintf("Network fence configured, but proxy backend is unavailable: %v", err),
			"fix local proxy startup before wrapping agents")
	}
	return doctorOKCheck("Fences", "network", "enforceable", "Network fence proxy backend is available.")
}

// egressHelperState captures the host facts the egress-helper doctor check
// needs: whether the privileged helper exists at the fixed netnsHelperPath, is a
// regular root-owned executable, and is reachable through passwordless sudo.
type egressHelperState struct {
	exists      bool
	regular     bool
	rootOwned   bool
	executable  bool
	securePerms bool
	sudoOK      bool
}

// defaultEgressHelperState is the production probe: it stats the helper at the
// single-sourced netnsHelperPath and, only if that looks installed, runs the
// non-mutating `sudo -n <helper> check` (bounded by a short context timeout, and
// never interactive — sudo -n fails immediately without a NOPASSWD grant).
func defaultEgressHelperState() egressHelperState {
	st := egressHelperState{}
	fi, err := os.Lstat(netnsHelperPath)
	if err != nil {
		return st
	}
	st.exists = true
	st.regular = fi.Mode().IsRegular()
	st.executable = fi.Mode().Perm()&0o111 != 0
	st.securePerms = fi.Mode().Perm()&0o022 == 0
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.rootOwned = sys.Uid == 0
	}
	if !st.regular || !st.rootOwned || !st.executable {
		return st
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st.sudoOK = netnsHelperPreflight(ctx) == nil
	return st
}

// egressHelperDoctorCheck reports whether the privileged Linux network-egress
// helper is installed and reachable. It is a warning (not critical) when the
// helper is absent or unreachable: the netns egress fence still fails closed at
// runtime, so this is host-install ergonomics, not a live gap.
func egressHelperDoctorCheck(caps doctorCapabilities) doctorCheck {
	if caps.goos != "linux" {
		return doctorCheck{
			Group:    "Egress Helper",
			Name:     "egress-helper",
			Severity: doctorInfo,
			Status:   "not-applicable",
			Message:  "The privileged network-egress helper is Linux-only.",
		}
	}

	probe := caps.egressHelper
	if probe == nil {
		probe = func() egressHelperState { return egressHelperState{} }
	}
	st := probe()

	if st.exists && st.regular && st.rootOwned && st.executable && st.securePerms && st.sudoOK {
		return doctorOKCheck("Egress Helper", "egress-helper", "installed",
			fmt.Sprintf("Privileged egress helper installed at %s (regular, root-owned, executable) and reachable via passwordless sudo.", netnsHelperPath))
	}

	var status, reason string
	switch {
	case !st.exists:
		status, reason = "missing", fmt.Sprintf("it is not installed at %s", netnsHelperPath)
	case !st.regular:
		status, reason = "not-regular", fmt.Sprintf("%s is not a regular file", netnsHelperPath)
	case !st.rootOwned:
		status, reason = "not-root-owned", fmt.Sprintf("%s is not owned by root", netnsHelperPath)
	case !st.executable:
		status, reason = "not-executable", fmt.Sprintf("%s is not executable", netnsHelperPath)
	case !st.securePerms:
		status, reason = "insecure-perms", fmt.Sprintf("%s is writable by group or other", netnsHelperPath)
	default:
		status, reason = "sudo-unreachable", fmt.Sprintf("passwordless sudo to `%s check` is not available (missing NOPASSWD sudoers grant)", netnsHelperPath)
	}

	return doctorCheck{
		Group:    "Egress Helper",
		Name:     "egress-helper",
		Severity: doctorWarning,
		Status:   status,
		Message:  fmt.Sprintf("Privileged network-egress helper is not ready: %s. The netns egress fence will fail closed at runtime until it is installed.", reason),
		Fix:      "install it with `sudo make install-egress-helper` (or `sudo NOCKLOCK_EGRESS_USER=<user> scripts/install-egress-helper.sh`) and add the NOPASSWD sudoers grant; see README ## Installation",
	}
}

func secretDoctorCheck(cfg *config.Config) doctorCheck {
	if len(cfg.Secrets.Block) == 0 {
		return doctorCheck{
			Group:    "Fences",
			Name:     "secrets",
			Severity: doctorWarning,
			Status:   "permissive",
			Message:  "Secret fence is enforceable, but no secret patterns are blocked.",
			Fix:      "add patterns under secrets.block",
		}
	}
	return doctorOKCheck("Fences", "secrets", "enforceable", fmt.Sprintf("Secret fence enforceable with %d blocked pattern(s).", len(cfg.Secrets.Block)))
}

func sanityDoctorChecks(cfg *config.Config, configPath string, caps doctorCapabilities) []doctorCheck {
	var checks []doctorCheck
	if check, ok := auditLogInsideFenceRootCheck(cfg); ok {
		checks = append(checks, check)
	}
	if check, ok := auditStateInsideGrantCheck(cfg, configPath); ok {
		checks = append(checks, check)
	}
	if cfg.Network.AllowAll {
		checks = append(checks, doctorCheck{
			Group:    "Sanity",
			Name:     "network-allow-all",
			Severity: doctorWarning,
			Status:   "warning",
			Message:  "Network fence is OFF — the agent can reach any host. Set network.allow and drop allow_all to fence it.",
			Fix:      "set network.allow and allow_all = false",
		})
	}
	if len(cfg.Network.Allow) > 0 {
		level := doctorEgressLevel(cfg, caps)
		if level == egressLevelAdvisory {
			fix := "use --net-fence=netns on Linux, or enable Linux syscall enforcement and the filesystem interposer for CONFINED proxy mode"
			if caps.goos != "linux" {
				fix = "on macOS set filesystem.root and make sandbox-exec available for the SEATBELT floor, or run on Linux with --net-fence=netns"
			}
			checks = append(checks, doctorCheck{
				Group:    "Sanity",
				Name:     "network-egress-advisory",
				Severity: doctorWarning,
				Status:   "advisory",
				Message:  fmt.Sprintf("Network allowlist has %d domain(s), but effective egress is ADVISORY: clients that ignore HTTP_PROXY can reach any host.", len(cfg.Network.Allow)),
				Fix:      fix,
			})
		}
	}

	// Linux proxy mode with the syscall fence relies on the LD_PRELOAD interposer
	// to bridge the advertised loopback proxy address onto a Unix socket. If the
	// filesystem interposer is disabled entirely, the child is still narrowed to
	// unix-only sockets but has no bridge to the userspace proxy, so the allowlist
	// becomes unreachable.
	if caps.goos == "linux" &&
		!cfg.Network.AllowAll &&
		len(cfg.Network.Allow) > 0 &&
		cfg.Filesystem.Root == "" &&
		syscallEnforcementMode(cfg.Syscall.Enforcement) != syscallfence.ModeOff {
		checks = append(checks, doctorCheck{
			Group:    "Sanity",
			Name:     "network-proxy-bridge-requires-filesystem-interposer",
			Severity: doctorWarning,
			Status:   "warning",
			Message: fmt.Sprintf(
				"Network allowlist cannot be reached on Linux because the syscall fence restricts proxy-mode children to unix-domain sockets, but filesystem.root is empty so the LD_PRELOAD proxy bridge is disabled; your %d allowed domain(s) are not selectively reachable.",
				len(cfg.Network.Allow)),
			Fix: "enable the Linux filesystem interposer with filesystem.root, use --net-fence=netns, or set [syscall] enforcement = \"off\" if you accept the proxy as a userspace boundary",
		})
	}
	if len(cfg.Secrets.Block) == 0 {
		checks = append(checks, doctorCheck{
			Group:    "Sanity",
			Name:     "secret-patterns",
			Severity: doctorWarning,
			Status:   "warning",
			Message:  "No secret patterns blocked.",
			Fix:      "add patterns under secrets.block",
		})
	}
	if cfg.Filesystem.Root != "" && len(cfg.Filesystem.Deny) == 0 && hasBroadFilesystemAllow(cfg) {
		checks = append(checks, doctorCheck{
			Group:    "Sanity",
			Name:     "filesystem-permissive",
			Severity: doctorInfo,
			Status:   "permissive",
			Message:  "Filesystem fence has a root but no deny paths and a broad allow rule; this is permissive.",
		})
	}
	if len(checks) == 0 {
		checks = append(checks, doctorOKCheck("Sanity", "config-sanity", "ok", "No obvious permissive config issues found."))
	}
	return checks
}

// doctorEgressLevel is the effective egress level of proxy-mode wrap on this
// host. Doctor cannot see a per-run --net-fence=netns, so KERNEL is not
// reported here.
func doctorEgressLevel(cfg *config.Config, caps doctorCapabilities) egressLevel {
	syscallActive := caps.goos == "linux" &&
		syscallEnforcementMode(cfg.Syscall.Enforcement) != syscallfence.ModeOff &&
		caps.syscallBackend != nil && caps.syscallBackend()
	fsInterposer := caps.goos == "linux" && cfg.Filesystem.Root != ""
	// wrap applies the floor only when sandbox-exec is usable.
	seatbeltFloor := caps.goos == "darwin" && cfg.Filesystem.Root != "" && sandboxExecErr(caps) == nil
	return effectiveEgressLevel(caps.goos, "proxy", cfg.Network.AllowAll, syscallActive, fsInterposer, seatbeltFloor)
}

// doctorBoundaries derives each boundary's posture from the fence checks; a
// network fence below the required egress level reads as advisory, or
// unavailable when egress is UNREACHABLE.
func doctorBoundaries(cfg *config.Config, goos string, level egressLevel, checks []doctorCheck) []doctorBoundary {
	byName := map[string]doctorCheck{}
	for _, c := range checks {
		if c.Group == "Fences" {
			byName[c.Name] = c
		}
	}
	posture := func(name string) doctorPosture {
		return doctorCheckPosture(byName[name])
	}
	fs, net := posture("filesystem"), posture("network")
	if fs == postureEnforced && goos == "linux" && linuxEnforcementMode(cfg.Filesystem.LinuxEnforcement) == linuxEnforcementOff {
		fs = postureAdvisory // Landlock off by config: userspace interposer only
	}
	if net == postureEnforced && !egressLevelMeetsRequirement(level) {
		net = postureAdvisory
		if level == egressLevelUnreachable {
			net = postureUnavailable
		}
	}
	boundaries := []doctorBoundary{
		{"filesystem", fs},
		{"signing-key", posture("signing-key")},
		{"syscall", posture("syscall")},
		{"network", net},
		{"secrets", posture("secrets")},
	}
	if goos == "linux" {
		unixSockets := posture("unix-sockets")
		if byName["unix-sockets"].Status == "unavailable" {
			// Wrap continues with reachable sockets in non-strict mode, so this is
			// a partial posture rather than a blocking UNREACHABLE egress boundary.
			unixSockets = postureAdvisory
		}
		boundaries = append(boundaries, doctorBoundary{"unix-sockets", unixSockets})
	}
	return boundaries
}

func doctorCheckPosture(c doctorCheck) doctorPosture {
	switch {
	case c.Severity == doctorCritical:
		return postureEnabled
	case c.Severity == doctorOK:
		return postureEnforced
	case c.Status == "advisory" || c.Status == "not-applied":
		return postureAdvisory
	default:
		return postureDisabled
	}
}

func doctorActivityCheck(cfg *config.Config, configPath string, now time.Time) doctorActivity {
	dbPath, projectRoot, err := config.ResolveDBPath(cfg, configPath)
	if err != nil {
		return doctorActivity{}
	}
	if _, err := os.Stat(dbPath); err != nil {
		return doctorActivity{}
	}
	logger, err := logging.NewLogger(dbPath, projectRoot)
	if err != nil {
		return doctorActivity{}
	}
	defer logger.Close()

	blocked := true
	since := now.Add(-24 * time.Hour)
	recent, err := logger.Query(logging.QueryOptions{Blocked: &blocked, Since: &since, Limit: 10000})
	if err != nil {
		recent = nil
	}
	stats, err := logger.Stats("")
	allTime := 0
	if err == nil {
		allTime = stats.BlockedCount
	}
	return doctorActivity{Last24hBlocked: len(recent), AllTimeBlocked: allTime}
}

func finishDoctorReport(checks []doctorCheck, boundaries []doctorBoundary, activity doctorActivity) doctorReport {
	gaps := make([]doctorCheck, 0)
	for _, check := range checks {
		if check.Severity == doctorCritical {
			gaps = append(gaps, check)
		}
	}
	enforced, unavailable := 0, false
	for _, b := range boundaries {
		switch b.Posture {
		case postureEnforced:
			enforced++
		case postureUnavailable:
			unavailable = true // wrap refuses to start: blocking
		}
	}
	verdict := doctorVerdictProtected
	switch {
	case len(gaps) > 0 || unavailable:
		verdict = doctorVerdictGapsFound
	case enforced == 0 && len(boundaries) > 0:
		verdict = doctorVerdictUnprotected
	case enforced < len(boundaries):
		verdict = doctorVerdictPartial
	}
	return doctorReport{
		Verdict:    verdict,
		Boundaries: boundaries,
		Checks:     checks,
		Gaps:       gaps,
		Activity:   activity,
	}
}

func renderDoctorJSON(w io.Writer, report doctorReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func renderDoctorHuman(w io.Writer, report doctorReport) {
	currentGroup := ""
	for _, check := range report.Checks {
		if check.Group != currentGroup {
			if currentGroup != "" {
				fmt.Fprintln(w)
			}
			currentGroup = check.Group
			fmt.Fprintf(w, "%s\n", check.Group)
		}
		fmt.Fprintf(w, "%s %s [%s]: %s\n", doctorSymbol(check.Severity), check.Name, check.Status, check.Message)
	}
	fmt.Fprintf(w, "\nVERDICT: %s\n", report.Verdict)
	if report.Verdict == doctorVerdictPartial || report.Verdict == doctorVerdictUnprotected {
		for _, b := range report.Boundaries {
			if b.Posture != postureEnforced {
				fmt.Fprintf(w, "- %s: %s\n", b.Name, b.Posture)
				for _, check := range report.Checks {
					if check.Group == "Fences" && check.Name == b.Name && check.Fix != "" {
						fmt.Fprintf(w, "  Option: %s.\n", strings.TrimSuffix(check.Fix, "."))
					}
				}
			}
		}
		if n := reachableDeputies(report.Checks); n > 0 {
			fmt.Fprintf(w, "- deputies: %d reachable and not blocked by the fence (listed under Deputies)\n", n)
		}
	}
	if len(report.Gaps) > 0 {
		fmt.Fprintln(w, "Gaps:")
		for _, gap := range report.Gaps {
			fix := gap.Fix
			if fix == "" {
				fix = "fix the reported backend/configuration issue"
			}
			fmt.Fprintf(w, "- %s: %s Fix: %s.\n", gap.Name, gap.Message, strings.TrimSuffix(fix, "."))
		}
	}
}

func doctorSymbol(severity doctorSeverity) string {
	switch severity {
	case doctorOK:
		return "✓"
	case doctorWarning:
		return "⚠"
	case doctorCritical:
		return "✗"
	default:
		return "ℹ"
	}
}

// auditStateInsideGrantCheck warns when the audit state directory
// falls inside a path the fence GRANTS. Landlock is allow-only, so the deny
// that protects the audit trail cannot be enforced inside a granted tree, and
// RulesFromConfig aborts the whole wrap with an overlap error that names the
// offending grant but explains neither the audit log nor $XDG_STATE_HOME.
//
// It happens for real: every shipped preset grants /tmp read-only, so a
// container or CI step whose HOME or XDG_STATE_HOME sits under /tmp lands the
// audit state inside a grant and wrap refuses to start. Naming the cause here
// turns an opaque abort into a fixable one.
func auditStateInsideGrantCheck(cfg *config.Config, configPath string) (doctorCheck, bool) {
	// Same derivation ResolveDBPath uses: the project root is the parent of the
	// .nock directory holding the config.
	stateDir, err := config.AuditStateDir(filepath.Dir(filepath.Dir(configPath)))
	if err != nil {
		return doctorCheck{}, false
	}
	grants := append([]string{cfg.Filesystem.Root}, cfg.Filesystem.Allow...)
	grants = append(grants, cfg.Filesystem.AllowRW...)
	for _, grant := range grants {
		if strings.TrimSpace(grant) == "" {
			continue
		}
		expanded, err := fsfence.ExpandTilde(grant)
		if err != nil {
			continue
		}
		abs, err := filepath.Abs(expanded)
		if err != nil {
			continue
		}
		if !pathIsWithinDir(stateDir, abs) {
			continue
		}
		// A WARNING, not a CRITICAL. The condition is real and wrap will refuse
		// to start on it, but it comes from the environment ($XDG_STATE_HOME or
		// $HOME landing under a granted path) rather than from a mistake in the
		// config being audited, and wrap reports it precisely at the moment it
		// matters. Flipping doctor's whole verdict would turn every run inside a
		// sandbox whose state directory sits under a granted /tmp red.
		return doctorCheck{
			Group:    "Sanity",
			Name:     "audit-state-granted",
			Severity: doctorWarning,
			Status:   "warning",
			Message: fmt.Sprintf(
				"The audit state directory (%s) is inside the granted path %q, so the fenced agent could reach its own audit trail. 'nocklock wrap' fails closed rather than allow it.",
				stateDir, grant),
			Fix: "set XDG_STATE_HOME to a directory outside every filesystem.allow/allow_rw entry and outside filesystem.root",
		}, true
	}
	return doctorCheck{}, false
}

// auditStateUnavailableCheck reports a CRITICAL when the event log's location
// cannot be resolved at all — an unusable audit state directory, or two
// competing event logs for one project. doctorActivityCheck deliberately
// stays quiet about every failure (it reports activity, not health), so without
// this the operator would see an empty activity summary and no reason for it,
// while `wrap` refuses to start for a cause doctor never named.
func auditStateUnavailableCheck(cfg *config.Config, configPath string) (doctorCheck, bool) {
	if _, _, err := config.ResolveDBPath(cfg, configPath); err != nil {
		return doctorCriticalCheck(
			"Config", "audit-state", "unavailable",
			fmt.Sprintf("The event log location cannot be resolved: %v", err),
			"fix the audit state directory, then rerun nocklock doctor",
		), true
	}
	return doctorCheck{}, false
}

// auditLogInsideFenceRootCheck warns when an ABSOLUTE logging.db points back
// inside filesystem.root. A relative logging.db resolves into the audit state
// directory outside the project (config.ResolveDBPath), which is what keeps the
// event log out of the fenced child's reach; an absolute path is honored
// verbatim, so an operator can aim it at a directory the fence grants.
//
// That is not a cosmetic preference. Landlock grants the fence root as one
// hierarchy so the child can create and remove entries in its own project, and
// no rule can carve a protected hole out of a granted tree — an event log
// under filesystem.root is therefore writable and deletable by the very agent
// it records. It also makes the log's own deny path unenforceable, so
// 'nocklock wrap' fails closed rather than running with a forgeable audit
// trail. Warn here so the failure is explained before it is hit.
func auditLogInsideFenceRootCheck(cfg *config.Config) (doctorCheck, bool) {
	db := strings.TrimSpace(cfg.Logging.DB)
	if db == "" || !filepath.IsAbs(db) || strings.TrimSpace(cfg.Filesystem.Root) == "" {
		return doctorCheck{}, false
	}
	root, err := fsfence.ExpandTilde(cfg.Filesystem.Root)
	if err != nil {
		return doctorCheck{}, false
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return doctorCheck{}, false
	}
	if !pathIsWithinDir(db, root) {
		return doctorCheck{}, false
	}
	root = resolvePathBestEffort(root)
	db = resolvePathBestEffort(db)
	return doctorCheck{
		Group:    "Sanity",
		Name:     "audit-log-inside-root",
		Severity: doctorWarning,
		Status:   "warning",
		Message: fmt.Sprintf(
			"logging.db (%s) is inside filesystem.root (%s), so the fenced agent can modify or delete its own audit trail. Landlock grants the root as one hierarchy and cannot exclude a path beneath it.",
			db, root),
		Fix: "remove the absolute logging.db so the event log goes to NockLock's audit state directory outside the project",
	}, true
}

func doctorOKCheck(group, name, status, message string) doctorCheck {
	return doctorCheck{Group: group, Name: name, Severity: doctorOK, Status: status, Message: message}
}

func doctorCriticalCheck(group, name, status, message, fix string) doctorCheck {
	return doctorCheck{Group: group, Name: name, Severity: doctorCritical, Status: status, Message: message, Fix: fix}
}

func hasBroadFilesystemAllow(cfg *config.Config) bool {
	allows := append([]string(nil), cfg.Filesystem.Allow...)
	allows = append(allows, cfg.Filesystem.AllowRW...)
	for _, allow := range allows {
		switch strings.TrimSpace(allow) {
		case ".", "./", "/", "*":
			return true
		}
	}
	return false
}

func activityMessage(activity doctorActivity) string {
	if activity.Last24hBlocked > 0 || activity.AllTimeBlocked > 0 {
		return fmt.Sprintf("Fence blocked %d action(s) in the last 24h (%d all-time).", activity.Last24hBlocked, activity.AllTimeBlocked)
	}
	return "No denials logged yet (either nothing tried, or fences not exercised)."
}

func localProxyBackendAvailable() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	return ln.Close()
}

func projectDotEnvWarning(checks []doctorCheck) bool {
	for _, check := range checks {
		if check.Name == "project-dotenv" && check.Severity == doctorWarning {
			return true
		}
	}
	return false
}
