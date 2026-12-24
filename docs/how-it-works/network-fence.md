# Network fence

Citations name source files at `v0.9.0` (`f2b0d04`) (no line numbers, so they do not go stale). The boundary table and limits follow `README.md` ("What network fence active means").

## Default: local proxy with a domain allowlist
`wrap` starts a local HTTP/HTTPS proxy (`internal/cli/wrap.go`, `internal/fence/network/proxy.go`) and routes the child through it. Hostnames are checked against `network.allow`; blocked requests get a 403 and a `network_blocked` row. For HTTPS only the hostname is inspected (CONNECT, `internal/fence/network/connect.go`): no certificate injection and no decryption. Private ranges are blocked unless `--allow-private-ranges` (`proxy.go`). Every upstream dial resolves the hostname again, checks every address in the answer, and dials one of those checked addresses, never the name. An entry that is not a plain IP address, such as a zone-scoped IPv6 address, is skipped and never dialed. If any address is in a blocked range the request is refused and one `network_blocked` row records `blocked_address host=<host> ip=<ip>`; the metadata endpoints stay blocked even with `--allow-private-ranges`. A changed public answer for an allowed host is followed, so a host whose DNS rotates keeps working for the whole session. The check covers the addresses the proxy dials; it does not inspect what the upstream serves, and it does not unwrap an IPv4 address embedded in an IPv6 translation prefix such as NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`), so on a network with such a gateway those answers read as public. If the proxy is not healthy, the agent does not start.

## Optional durable audit gate

Set `[network] require_durable_audit = true` to require a signed `network_intent` row and signed chain head to commit before the explicit proxy attempts an allowed HTTP request or CONNECT tunnel. It defaults to `false`; ordinary allowed-decision telemetry remains best effort, while bytes-out rows are required at connection close. The gate runs before dialing, and before forwarding HTTP over an existing pooled connection. The row records method and destination (including port), not request contents or credentials. It authorizes an attempt, not proof of delivery: DNS, SSRF checks, look-back rules, connection setup or the upstream can still refuse afterward.

An unavailable logger, missing signer or failed transaction refuses the request with HTTP 503 and makes `wrap` cancel the child and return exit 2. The write uses SQLite WAL with `synchronous=FULL` on the transaction's connection and requests `fullfsync` on macOS. This adds synchronous storage latency; durability depends on the filesystem and device honoring sync. It does not require a remote anchor acknowledgment.

This gate covers the explicit HTTP/CONNECT proxy only. `allow_all = true` and `--net-fence=netns` are refused when it is enabled: the netns decision channel is asynchronous. In `ADVISORY` mode a client can still bypass the proxy; use `require_enforced = true` if that is unacceptable. Existing platform limitations still apply. HTTPS remains opaque: one intent authorizes the CONNECT tunnel, not every encrypted request or byte inside it, and the gate does not continuously reauthorize established tunnels.

## Allowed-host bytes out

For each completed upstream connection, the proxy writes a signed `network_bytes_out` row with `host`, `bytes_out` for that connection, and cumulative `session_bytes_out` for that host. `nocklock log --session <id>` lists the rows; the latest row for each host is its session total. The count is bytes accepted by the upstream socket, including HTTP headers or a TLS ClientHello, without reading request bodies or decrypting TLS. Linux netns mode reports the same count through its decision stream and writes a zero-byte row for an allowed connection whose upstream dial fails. The direct proxy has no bytes-out row when dialing fails.

When one host's session total exceeds 100 MiB, NockLock adds one signed `network_outlier` row with `action=alert_only`. It appears in `log --blocked` and OCSF as a detection finding; the connection continues. The fixed threshold is a triage signal, not a learned baseline or proof of exfiltration. Bytes sent before a connection closes are reported at close. A failed bytes-out audit write makes the run fail, but cannot recall bytes already sent. `allow_all`, proxy bypass in `ADVISORY`, and packets dropped by the kernel are not measured.

## Egress levels
The level is computed once by `effectiveEgressLevel` (`internal/cli/egress_level.go`), printed in the `wrap` banner and signed into the audit chain.

| Level | Boundary |
|---|---|
| `KERNEL` | Linux `--net-fence=netns`: network namespace, nftables default-drop floor, transparent HTTP(S) and DNS allowlist |
| `CONFINED` | Linux proxy mode with syscall enforcement and the interposer bridge: direct AF_INET/AF_INET6 socket creation is denied and the proxy bridge uses a Unix socket. Below Landlock ABI 9, other pathname and abstract Unix sockets accessible to the user remain reachable. On ABI 9 or later, the tested policy denies pathname sockets outside `filesystem.root` and abstract sockets, while connecting to the exact proxy and fence-event sockets it names. It makes no claim about sockets inside `filesystem.root`. |
| `SEATBELT` | macOS proxy with a Seatbelt kernel floor (needs `filesystem.root`) |
| `ADVISORY` | Proxy only; a client that ignores `HTTP_PROXY` reaches any host |
| `OFF` | `network.allow_all = true` |
| `UNREACHABLE` | Syscall fence confines the child to Unix sockets but the interposer is off; `wrap` refuses to start (`wrap.go`) |

`network.require_enforced = true` or `--require-enforced-egress` refuses `ADVISORY`, `OFF` and `UNREACHABLE`; `KERNEL`, `CONFINED` and `SEATBELT` meet it (`wrap.go`, `egress_level.go`).

## Linux netns mode (`--net-fence=netns`)
Needs Linux (`wrap.go`) and the privileged helper (`docs/setup.md`), and fails closed without the helper (README). It also needs `network.allow` entries (`wrap.go`). The child runs in its own namespace, keeps its configured IP socket families, and reaches only `network.allow` hosts through a transparent proxy and a fixed-answer DNS stub. Direct DNS to other resolvers, non-DNS UDP, QUIC, SCTP and raw IP are dropped in the kernel. The setup request travels in a 0600 file, not stdin (`.claude/decisions/004-netns-setup-request-channel.md`). Code: `internal/fence/network/netns/`. Feasibility probe: `nocklock egress-probe`.

New netns bridge allocations reserve `169.254.169.0/24` and `169.254.170.0/24`,
which contain common instance and container metadata endpoints. The remaining
16,256 aligned `/30` subnets form the candidate pool. The original random ID
still names the interfaces and namespace; the helper reserves the selected
subnet against concurrent use before setup. This exclusion does not promise
freedom from every provider-specific host route or replace fail-closed proxy
readiness. Pure mapping tests cover every original slot without running a
namespace or contacting a metadata service (`bridge_candidate_test.go`).

## macOS Seatbelt floor
With the network fence active the profile denies `network-outbound` except TCP to `localhost:<proxy port>`, allows no Unix-socket connect, and denies Mach lookups of `com.apple.mDNSResponder` and `com.apple.mDNSResponderHelper` (`CHANGELOG.md`, v0.7.0 section). The proxy listener is bound once and handed over; `[::1]:<port>` is held or wrap refuses to start.

## Look-back rules (Linux, `CONFINED` only)
`[[network.lookback]]` with `on = "file_blocked"`, `then = "deny_egress"`, optional `within`. After the interposer reports a denied open, the proxy closes open tunnels and denies new requests, logged as signed `network_blocked` rows citing `rule=lookback:<name> trigger=<id>` (`internal/fence/network/lookback.go`). `wrap` refuses to start with a rule at any other level (`egress_level.go`). A rule only narrows egress; it never adds an allow. Design: `docs/design/look-back-rules.md`.

## Honest limits
- `ADVISORY` is advisory. Read the banner.
- Hostname checks only: a permitted host can still receive anything the agent sends it.
- Below Landlock ABI 9, `CONFINED` blocks direct IP socket creation but leaves other pathname and abstract Unix sockets reachable. Default `wrap` warns and signs that limitation; `doctor` returns `PARTIAL` (exit 3). `network.require_unix_socket_isolation = true` refuses launch unless Linux `CONFINED` can enforce the ABI 9 rules. On ABI 9 or later, a signed kernel receipt tests denial of an outside-root pathname socket and an abstract socket, plus successful connections to the exact proxy and fence-event sockets; it does not cover sockets inside `filesystem.root`. The release workflow requires that receipt from the release commit. See [the Unix-socket design](../design/unix-socket-reachability.md), `internal/cli/unix_socket_policy.go`, and `internal/fence/fs/landlock/`. The `io_uring` syscall path is denied as of v0.8.0 (`internal/fence/syscallfence/denylist.go`).
- macOS: `sandbox-exec` is deprecated; reads outside the root are unconfined; with `filesystem.root = ""` there is no profile and egress is `ADVISORY`; `/etc/hosts` lookups stay allowed; resolver services not on the Mach deny list are not claimed closed. Windows has no network fence.
- Look-back rules never see static binaries, raw syscalls, or a cleared `LD_PRELOAD`.

## Tests
`internal/fence/network/*_test.go`, `internal/fence/network/netns/*_linux_test.go` (bypass, protocol matrix, DNS escape), `internal/cli/egress_level_test.go`, `internal/cli/wrap_egress_*_test.go`, `internal/cli/seatbelt_floor_test.go`, `wrap_network_floor_darwin_test.go`. CI: `.github/workflows/network-egress.yml`.
The CLI netns helper acceptance tests require `NOCKLOCK_AUDIT_REQUIRE=1` in CI or `NOCKLOCK_NETNS_TESTS=1` for a local opt-in; without either, they skip before probing sudo.
