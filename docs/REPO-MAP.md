# Repo map

One line per directory or key package: what lives there and where its tests are. Paths verified against `origin/next` d956ac0 plus this change (2026-11-05). For the file-level tree see `ARCHITECTURE.md`; if this page and the code disagree, the code wins.

Go tests sit beside the code as `*_test.go`. Files ending `_linux_test.go` or `_darwin_test.go` run on that OS only.

## Top level

| Path | What it is | Tests |
|---|---|---|
| `cmd/nocklock/` | Entry point; calls `cli.Execute()` | none (thin) |
| `cmd/nocklock-install/` | Standalone Go entry point for explicit-tag Linux install and rollback | lifecycle tests in `internal/linuxinstall/` |
| `internal/` | All implementation packages (below) | beside each package |
| `pkg/receipt/` | Public, read-only per-session audit-chain verifier (`VerifySession`, `pkg/receipt/receipt.go`), importable by other modules | `pkg/receipt/receipt_test.go`, `external_test.go` (imports it as an outside module would), `testdata/` |
| `integration/` | End-to-end test of the built binary | `integration/integration_test.go`, run with `go test -tags=integration ./...` (`CONTRIBUTING.md`) |
| `scripts/` | `install-egress-helper.sh` (root-owned helper plus sudoers grant), `test-init-default-linux.sh` (fresh `init` then wrapped shell), `test-credential-denies.py` and `build-credential-deny-mutant.py` (CI-only fake credential canaries and per-case policy-removal controls), `credential-mutation-overlay.py` (test-only credential mutations), `test-landlock-probe-thread-affinity.py` (deterministic cross-thread control and optional unpinned soak), `check-public-content.py` (tracked-file disclosure guard), `check-gitleaks-baseline.py` (historical scan fingerprint comparison), `check-agents-paths.py` (fails when `AGENTS.md` names a path git does not track) | helper: `internal/fence/network/netns/install_helper_script_linux_test.go`; hosted credential jobs and mocked lifecycle controls in `test_credential_cleanup.py` run in `test.yml`; thread-affinity classifier/cleanup tests in `test_landlock_probe_thread_affinity.py` and non-root controls in `test.yml`; public-content and AGENTS.md path checks (with built-in controls) in `test.yml`; secret scan comparison in `gitleaks.yml` |
| `packaging/linux/` | Ubuntu 24.04 amd64 paired candidate/release build, candidate validator, CI-only bootstrap/provisioning and unprivileged acceptance, ABI 9 receipt assembly, manifest signing, public bootstrap instructions (`RELEASE-INSTALL.md`) and kernel-receipt KVM guest | `test_artifact.py`, `test_acceptance.py`, `test_assemble_release_evidence.py`; `.github/workflows/linux-candidate.yml`, `.github/workflows/release.yml`, `.github/workflows/landlock-abi9-receipt.yml` |
| `docs/` | This documentation set; index at `docs/README.md`; the full invariant list in `docs/context/invariants.md`; pod notes in `docs/HANDOFF.md` | none |
| `bench/redteam/` | NockLock + NockGuard scripted attack bench (`attacks.toml`, `run.sh`, `redteam.py`) and signed receipt report; `kernel_cases.py` records Unix-socket/io_uring proof and explicit kernel coverage gaps separately | bench cases in `attacks.toml`, Python driver/receipt tests, CI `redteam-bench` job in `.github/workflows/network-egress.yml` |
| `.claude/` | Agent config: branch-lock hook, `decisions/` (ADR-001..005), `design/`, `diagrams/`, `lessons/` | none |
| `.github/workflows/` | CI: `test.yml`, `network-egress.yml`, `gitleaks.yml`, `claude.yml`, `claude-code-review.yml`, `linux-candidate.yml` | n/a |
| `.githooks/` | Local pre-commit hook (`pre-commit`) | no direct tests |
| `.nock/` | Example project config (`config.toml.example`) | none |
| `examples/` | Copyable user examples; `examples/protect-a-folder/` keeps an agent from changing `migrations/` on macOS and Linux | none |
| `Makefile` | `build`, `build-all`, `install`, `install-egress-helper`, `fmt`, `vet`, `lint`, `test` | n/a |
| `AGENTS.md` (`CLAUDE.md` imports it) | Canonical contributor and agent index: build, required checks, rules, gotchas, task-to-location table | n/a |
| `ARCHITECTURE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `README.md` | Package tree, contribution rules, release notes, user-facing guide | n/a |

## `internal/`

| Package | What lives there | Tests |
|---|---|---|
| `internal/linuxinstall/` | Bounded release validation, pinned signature verification, root staging, atomic activation, explicit rollback and generated netns helper authorization | `artifact_test.go`, `install_unix_test.go` |
| `internal/installstate/` | Trusted install paths and shared CLI/exclusive installer lease protocol | `state_unix_test.go`, `root_unix_test.go` (root-only controls on disposable Linux hosts) |
| `internal/cli/` | Cobra command tree. `wrap.go` is the main command; `doctor.go` (with `doctor_deputies.go`, the deputy scan, and `doctor_gitconfig.go`, the repo git config that runs code), `verify.go`, `scan.go`, `anchor.go`, `init_cmd.go`, `validate.go`, `log.go`, `status.go`, `config.go`, `version.go` are the others. Hidden `__landlock-exec`, `__netns-*`, `__probe` are internal re-exec entry points. `egress_level.go` defines the egress levels. `exec_fingerprint.go` hashes the requested command for the start row. `audit_recorder.go` writes wrap's per-event rows and fails the run on a failed blocked-event write. `anchor_checkpoint.go` runs wrap's opt-in in-run anchor checkpoints. `interposer_trust*.go` validates Linux library ownership, permissions and symlink paths. `root.go` holds `exitCodeError` and `Execute()` | `internal/cli/*_test.go`, including `verify_coverage_test.go` (history-verification output and exit contracts); `anchor_checkpoint_test.go` (in-run checkpoints against an in-process compare-and-swap store); platform-specific `wrap_*_linux_test.go` and `wrap_*_darwin_test.go` |
| `internal/config/` | Strict TOML load (`config.go`), config-file trust walk and trusted read (`config_trust*.go`, with `fileOwnerUID` in `state_owner_*.go`), defaults (`defaults.go`), validation (`validate.go`), profile overlays (`overlay.go`, `profiles.go`), audit-state path resolution (`state.go`) | `internal/config/*_test.go` (trust walk in `config_trust_test.go`), `fuzz_test.go` |
| `internal/config/presets/` | Embedded runtime presets: `claude-code`, `codex`, `aider`, `gemini-cli`, `opencode`, `goose` (`.toml`) | `internal/config/profiles_test.go` |
| `internal/fence/secrets/` | Secret fence (`secrets.go`: pass/block glob filter) and the preflight scanner (`scan.go`, `dotenv.go` for bounded project dotenv inspection) | `secrets_test.go`, `scan_test.go`, `scan_unix_test.go` |
| `internal/fence/fs/` | Filesystem fence: config processing (`config.go`, `builtins.go`), mandatory macOS path-prefix rules (`builtin_profile.go`), Go wrapper (`fence.go`), collector-only connection-peer snapshots and detail envelopes (`peer*.go`), macOS Seatbelt profile (`sbpl.go`, `seatbelt.go`), macOS denial-log tailer (`denylog.go`) | `*_test.go` here, `peer_test.go` (portable spoof/signing/legacy controls), `peer_linux_test.go` (real Unix sockets and inherited writer), `seatbelt_darwin_test.go`, `fuzz_test.go` |
| `internal/fence/fs/landlock/` | Linux Landlock ruleset and exec (`landlock_linux.go`, `rules.go`); `landlock_stub.go` for other OSes | `rules_test.go`, `landlock_linux_test.go`, `defaults_linux_test.go`, `unix_socket_abi9_linux_test.go` (real kernel proof or named gap), `fuzz_test.go`, `testdata/staticprobe` |
| `internal/fence/fs/interposer/` | C `LD_PRELOAD` library `libfence_fs.c` (Linux only) that reports denied opens and maps the loopback proxy address onto a Unix socket; own `Makefile` | `internal/fence/fs/interposer_ack_linux_test.go`, `interposer_bridge_linux_test.go`, `interposer_source_test.go` |
| `internal/fence/syscallfence/` | Linux seccomp syscall fence: denylist (`denylist.go`), policy (`policy.go`), filter build (`seccomp_linux.go`); `seccomp_stub.go` elsewhere | `program_test.go`, `denylist_test.go`, `seccomp_enforce_linux_test.go` |
| `internal/fence/network/` | Local HTTP/HTTPS CONNECT proxy and domain allowlist (`proxy.go`, `handler.go`, `connect.go`), per-dial resolved-address check, watchdog, look-back rules (`lookback.go`) | `*_test.go` here, `lookback_race_linux_test.go` |
| `internal/fence/network/netns/` | Linux `--net-fence=netns`: network namespace, nftables floor, transparent proxy, egress helper, subnet reservation | `*_linux_test.go` here (`netns_bypass`, `protocol_matrix`, `dns_escape`, `subnet_reservation`) |
| `internal/logging/` | SQLite event log: hash chain, Ed25519 signing (`signing.go`), default v1 anchors (`anchor.go`), opt-in v2 record format (`anchor_v2.go`), offline rotation endorsements (`rotation_endorsement.go`), trusted identity/enrollment and prune lock (`chain_identity.go`, `chain_identity_lock_*.go`), verified v2 lifecycle and durable registration replay (`anchor_chain.go`), signed verification receipt / prefix rescan (`verify_receipt.go`), durable signed run close and lifecycle verifier (`run_close.go`), chain export | `logger_test.go`, `signing_test.go`, `anchor_test.go`, `anchor_v2_test.go`, `chain_identity*_test.go`, `anchor_chain_test.go`, `anchor_remediation_test.go` (retained-request, strict-open and WAL controls), `anchor_verify_profile_test.go` (env-gated profiling recipe), `anchor_head_only_test.go` (head-only shortcut negative control), `verify_receipt_test.go` (receipt negative controls 1-19, differential and mutation), `run_close_test.go` (run lifecycle acceptance controls), `testdata/anchor-v2/` (public interoperability vectors), `rotation_endorsement_test.go` and `testdata/rotation-endorsement/` (offline transition vectors), `logger_symlink_test.go` |
| `internal/anchorclient/` | Shared HTTP transport (`client.go`) and authenticated v2 registration/migration/CAS (`client_v2.go`) | `client_test.go`, `client_v2_test.go` |
| `internal/ocsf/` | OCSF event mapping for `verify --export ocsf`: the pinned OCSF version and class UIDs, one event per audit row, and the chain-evidence trailer (`ocsf.go`) | `internal/ocsf/ocsf_test.go` (mapper fallbacks, rejected rows); `internal/cli/verify_export_test.go` (golden export `internal/cli/testdata/ocsf/`, hash recompute, refuse on a bad chain); CI schema check `scripts/check-ocsf-schema.py` (cache controls `scripts/test_ocsf_schema_cache.py`) |
| `internal/forward/` | Opt-in `[audit.forward]` queue that sends decisions to Command's ops log (`forward.go`) | `forward_test.go` |
| `internal/version/` | Version string, set by ldflags | `version_test.go` |

## Where to start
- Changing a fence: the matching page in `docs/how-it-works/`, then its package above.
- Adding a CLI flag or exit path: `docs/reference/cli.md` and `internal/cli/`.
- Shipping: `docs/runbooks/release.md`.

Signed-release acceptance: `packaging/linux/fetch-release-ci.py` selects successful tagged artifacts; `packaging/linux/cross-version-ci.py` checks the authenticated lifecycle; `packaging/linux/network-acceptance.py` drives installed Linux and macOS network probes on disposable hosted VMs. `.github/workflows/linux-release-acceptance.yml` retains their public evidence.
