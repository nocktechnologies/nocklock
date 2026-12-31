package config

// DefaultConfig returns a Config with sensible security-first defaults.
func DefaultConfig() Config {
	return Config{
		Project: ProjectConfig{
			Name: "",
			Root: ".",
		},
		Filesystem: FilesystemConfig{
			Root:             ".",
			Mode:             "read-write",
			LinuxEnforcement: "required",
			Allow: []string{
				"/tmp/",
				"/usr/",
				"/bin/",
				"/lib/",
				"/lib64/",
				// Loader cache, identity, name resolution, timezone, and public CAs.
				"/etc/ld.so.cache",
				"/etc/passwd",
				"/etc/group",
				"/etc/nsswitch.conf",
				"/etc/hosts",
				"/etc/resolv.conf",
				"/etc/localtime",
				"/etc/ssl/certs/",
				"/etc/pki/tls/certs/",
				"/etc/pki/ca-trust/extracted/",
			},
			AllowRW:   []string{},
			ReadAllow: []string{},
			Deny: []string{
				"~/.ssh/",
				"~/.aws/",
				"~/.gnupg/",
				"~/.nock/",
			},
		},
		Network: NetworkConfig{
			Allow: []string{
				"github.com",
				"api.github.com",
				"api.anthropic.com",
				"registry.npmjs.org",
				"pypi.org",
				"rubygems.org",
				"crates.io",
			},
			AllowAll: false,
		},
		Secrets: SecretsConfig{
			ScanPaths:    []string{},
			ScanEnvAllow: []string{},
			Pass: []string{
				"HOME",
				"PATH",
				"SHELL",
				"USER",
				"LANG",
				"TERM",
			},
			Block: []string{
				"AWS_*",
				"STRIPE_*",
				"DATABASE_URL",
				"ANTHROPIC_API_KEY",
				"OPENAI_API_KEY",
				"*_SECRET*",
				"*_PASSWORD*",
				"*_TOKEN*",
			},
		},
		Syscall: SyscallConfig{
			Enforcement:     "required",
			AllowNamespaces: false,
			SocketFamilies:  []string{"unix", "inet", "inet6"},
		},
		Logging: LoggingConfig{
			DB:    "events.db",
			Level: "info",
		},
		Cloud: CloudConfig{
			Enabled:  false,
			APIKey:   "",
			Endpoint: "https://cc.nocktechnologies.io/api/fence/events/",
		},
	}
}

// DefaultTOML returns the default config as a TOML string for writing to disk.
// Its filesystem.allow has two entries that DefaultConfig does not have,
// /etc/gitconfig and /etc/ssl/openssl.cnf: DefaultConfig also applies to
// existing configs without filesystem.allow, which must not widen unreviewed.
func DefaultTOML() string {
	return `[project]
name = ""
root = "."

[filesystem]
root = "."
mode = "read-write"
linux_enforcement = "required"
allow = [
    "/tmp/",
    "/usr/",
    "/bin/",
    "/lib/",
    "/lib64/",
    # Runtime data only; never grant all of /etc (host secrets live there).
    "/etc/ld.so.cache",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/localtime",
    "/etc/ssl/certs/",
    "/etc/pki/tls/certs/",
    "/etc/pki/ca-trust/extracted/",
    # git and node stop when they may not open these, even if git's does not exist.
    "/etc/gitconfig",
    "/etc/ssl/openssl.cnf",
]
# Linux: these paths are read-write; allow stays read-only. macOS: with confine_home_reads
# on, they are read grants, and write grants only inside the home's Library/Caches.
# With it off, they add no grant.
allow_rw = []
# macOS only: explicit home read grants when confine_home_reads is true.
read_allow = []
# macOS only: deny data reads under the invoking UID's home outside root, allow,
# allow_rw, read_allow and the developer-tool cache folders. Metadata queries
# remain available. Default off.
confine_home_reads = false
deny = [
    "~/.ssh/",
    "~/.aws/",
    "~/.gnupg/",
    "~/.nock/",
]

[network]
allow = [
    "github.com",
    "api.github.com",
    "api.anthropic.com",
    "registry.npmjs.org",
    "pypi.org",
    "rubygems.org",
    "crates.io",
]
allow_all = false
# Refuse wrap unless egress is kernel-enforced or Linux syscall-confined.
require_enforced = false
# Commit signed intent before explicit HTTP/CONNECT proxy egress (not netns).
require_durable_audit = false
# Require Linux CONFINED egress with Landlock ABI 9+ for Unix-socket isolation.
require_unix_socket_isolation = false

[secrets]
# Optional local preflight. A finding or incomplete scan prevents launch.
# Paths are relative to the project containing this .nock directory.
scan_env = false
scan_paths = []
scan_env_allow = []
pass = [
    "HOME",
    "PATH",
    "SHELL",
    "USER",
    "LANG",
    "TERM",
]
block = [
    "AWS_*",
    "STRIPE_*",
    "DATABASE_URL",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "*_SECRET*",
    "*_PASSWORD*",
    "*_TOKEN*",
]

[syscall]
# Linux: seccomp-BPF syscall fence. macOS: the hardened Seatbelt rules (applied
# whenever enforcement is not "off"; requires filesystem.root).
# enforcement: "required" (fail closed), "preferred" (install if supported),
# or "off" (disabled).
enforcement = "required"
allow_namespaces = false
socket_families = [
    "unix",
    "inet",
    "inet6",
]

[logging]
# A relative db goes to NockLock's audit state directory OUTSIDE this project
# ($XDG_STATE_HOME/nocklock/<project>), keeping only the filename. The fence
# grants the project root to the agent so it can create files there, and
# Landlock cannot exclude a path beneath a granted directory - so an event log
# stored in the project would be editable by the agent it records. An existing
# .nock/events.db is left where it is and keeps being used; while it sits inside
# the fence root the agent cannot create entries directly in the root. An
# absolute path is allowed only inside the project or the audit state directory.
db = "events.db"
level = "info"

# Optional Command ops-log delivery. The key stays in the operator's environment.
# [audit.forward]
# enabled = true
# url = "https://cc.nocktechnologies.io"
# api_key_env = "NOCKLOCK_FORWARD_KEY"
# The operator must also set NOCKLOCK_FORWARD_URL to the same URL and
# NOCKLOCK_FORWARD_KEY to a dedicated credential. Project config cannot redirect it.
`
}
