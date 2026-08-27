# NetCenter Architecture (Post-Refactoring)

## Crates

| Crate | Responsibility | Dependencies |
|-------|---------------|-------------|
| `netcenter-core` | Pure domain models, parsing, formatting. No OS mutation. | `serde` |
| `netcenter-system` | Shared Linux runtime adapters (cleanup, command execution). | `netcenter-core` |
| `netcenterd` | Privileged daemon: D-Bus, enforcement, persistence, collection. | `netcenter-core`, `netcenter-system`, `tokio`, `zbus` |
| `netcenterctl` | CLI diagnostics and administrative operations. | `netcenter-core`, `netcenter-system`, `clap`, `zbus` |
| `netcenter-ui` | GTK4/Libadwaita presentation layer. | `netcenter-core`, `gtk4`, `adw`, `zbus` |

## Dependency Direction

```
netcenter-ui       → netcenter-core
netcenterctl       → netcenter-system → netcenter-core
netcenterd         → netcenter-system → netcenter-core
netcenterd         → netcenter-core
```

Strict rules:
- `netcenter-core`: No `std::process`, `tokio`, `zbus`, `gtk`, `adw` (verified)
- `netcenter-system`: No `tokio`, `zbus`, `gtk`, `adw` (verified; uses `std::process`)

## Module Layout

### netcenter-core
```
src/
  lib.rs          (582 lines) Module declarations, re-exports, tests
  rules.rs        Direction, Rule, RuleTarget, LimitMode, RuleState, TrafficSemantics
  applications.rs AppIdentity, ProcessGroupId, ApplicationSnapshot, ProcessSnapshot
  bandwidth.rs    parse_bandwidth, format_bandwidth
  backend.rs      DownloadBackendMode, ResolvedBackend, DownloadBackendStatus
  firewall.rs     Firewall domain model, parsers, validators, status types
  diagnostics/
    mod.rs        DiagnosticState, ServiceDiagnostics, DiagnosticSeverity, etc.
    tc_output.rs  Pure tc/nft output parsers
  cleanup.rs      CleanupStep, CleanupStepState, CleanupReport (models only)
```

### netcenter-system
```
src/
  lib.rs
  cleanup.rs      (867 lines) CleanupConfig, run_cleanup_netcenter_logic, helpers, tests
```

### netcenterd
```
src/
  main.rs (262 lines)           Entrypoint, wiring, startup resolution
  daemon.rs (1651 lines)        D-Bus interface + NetCenterManager
  state.rs                      Persistence (DaemonState, rules.json)
  traffic_control.rs (2658)     tc/nft/ip execution (monolithic, intentionally deferred)
  bpf_backend.rs (1333)         eBPF loading, attaching, map sync
  application_enforcement.rs    Upload/download planning
  applications.rs               /proc scanning, application discovery
  startup_reconciliation.rs     Cleanup of stale artifacts
  telemetry.rs                  Rate calculation from traffic deltas
  firewall/
    mod.rs                      Firewall submodule setup
    planner.rs                  Pure rule → nftables argv planning (outbound/
                                inbound/both, hostname expansion, counters)
    enforcement.rs              Firewall rules kernel application backend
    counters.rs                 Pure nft output parser for rule hit counters
    status.rs                   Status builder + rate-limited counter cache
    hostname_refresh.rs         Bounded hostname resolution store and refresh
    bpf_enforcer.rs             eBPF socket-layer enforcement (M1–M4, aya loader,
                                unpinned links, active when the firewall backend
                                resolves to `bpf`; connect4/6 + sendmsg4/6 hooks,
                                TC SNI filter, scoped domain trie + timed LRU)
bpf/netcenter_firewall.bpf.c   Firewall eBPF object (separate from the limiter's
bpf/firewall_parser.h          object; parsers are pure C, natively tested via
bpf/tests/parser_test.c        `just test-bpf-firewall-parser`)
  dbus/
    mod.rs
    authorization.rs            Polkit action IDs, pkcheck wrappers
  service/
    mod.rs
    backend_settings.rs         normalize_backend_mode, validate_backend_restart
    diagnostics.rs              DiagnosticsProbeData, evaluate_findings(), build_report()
    enforcement.rs              reset_application_signatures(), restore_enforcement()
  sampling/
    mod.rs
    reconciliation.rs           15 extracted reconciliation functions
```

### netcenterctl
```
src/
  main.rs (208 lines)           Clap parse, command dispatch
  cli.rs (59)                   Command definitions
  client.rs (45)                D-Bus proxy
  output.rs (65)                Terminal formatting helpers
  doctor.rs (933)               Diagnostic probes and presentation
  capabilities.rs (325)         Kernel/BPF capability probes
  cleanup.rs (258)              CLI cleanup orchestration
```

### netcenter-ui
```
src/
  main.rs                       Entrypoint
  window.rs (672)               Window composition, message dispatch
  config.rs                     UiConfig, ExitAction
  dbus.rs (141)                 Dispatch layer (UiMessage, thread spawning)
  client/
    mod.rs
    proxy.rs (33)               zbus proxy trait
    snapshot.rs (82)            ServiceSnapshot, fetch_snapshot
    operations.rs (234)         Rule/backend/enforcement/diagnostics async operations
  settings/
    mod.rs (96)                 Settings window composer
    general.rs (42)             Exit behavior only
    backend.rs (253)            Backend selection, active backend, restart
    diagnostics.rs (423)        Diagnostics display, cleanup UI
  settings_view.rs (1)          Re-export compatibility
  applications_view.rs          Per-app rules
  global_rules_view.rs          Global rules popover
  network_drawer.rs             Throughput graphs
  firewall_view.rs              Firewall UI controller, dropdowns, warnings
```

## Firewall Architecture & Semantics

Outbound firewall rules are planned in the daemon and applied as privileged `nftables` commands in the `inet netcenter_firewall` table.
The CLI and UI both use the daemon's D-Bus API; neither writes firewall state
files directly. `netcenterctl doctor` reports compact firewall status and dumps
the owned nftables table in verbose mode.

### Protocol Semantics:
- **Tcp:** Matches TCP only.
- **Udp:** Matches UDP only.
- **Both:** Matches strictly TCP and UDP (remains two separate rules for compatibility).
- **Icmp:** Matches ICMPv4 only.
- **Icmpv6:** Matches ICMPv6 only.
- **Any:** Matches any protocol (TCP, UDP, ICMP, ICMPv6, etc.).

### Port Rules:
- Ports are only allowed and configured for **TCP**, **UDP**, and **Both** (TCP/UDP).
- For **ICMP**, **ICMPv6**, and **Any**, port specifications must be empty (`FirewallPortSpec::Any`). Rules specifying ports for these protocols are rejected during validation.

### Direction Semantics:
- **Outbound:** Global rules are enforced in `global_output` using destination
  matches (`daddr`/`dport`). Application rules use `app_output` with cgroup
  socket matching.
- **Inbound:** Global rules are enforced in `global_input` using source
  matches (`saddr`/`sport`). Per-application inbound rules remain
  `Unsupported` because input hooks cannot reliably attribute accepted
  connections to a cgroup.
- **Both:** Expands into one outbound rule plus one inbound rule.

### Runtime Behavior:
- **Hostname refresh:** Hostname rules are resolved when applied and
  re-resolved by a daemon background task every ~5 minutes (with jitter).
  Failed lookups without prior addresses stay `Pending`; a failure after
  prior success keeps enforcing the last known addresses and marks the rule
  `Stale` (visible in status, doctor, and diagnostics). Address changes trigger
  an automatic replan/reapply.
- **Rule hit counters:** Every planned rule carries an nftables `counter`.
  Counters are parsed from the owned table, mapped to rule IDs via their
  `netcenter:firewall:<id>` comment, exposed through `GetFirewallStatus`, and
  shown live in the firewall monitor. Reads are rate-limited (2 s) and skipped
  while enforcement is inactive.
- **Rule-match activity feed:** A daemon sampler (5 s) diffs consecutive
  counter snapshots and records bounded, real "rule matched" events (rule id,
  timestamp, packet/byte deltas) in a 200-entry ring store. Events survive UI
  restarts, are cleared on pause/cleanup, and are exposed via
  `GetFirewallEvents` (D-Bus), `netcenterctl firewall events`, and the UI
  monitor feed (newest first).
- **Application inbound rules:** Planned into `app_input` using `socket
  cgroupv2` matches with source selectors (`saddr`/`sport`). Semantics: while
  a socket owned by the application's cgroup exists, matching inbound traffic
  is filtered; early packets without an associated socket fall through to
  global rules.
- **Pause integration:** Pausing enforcement removes the firewall table;
  resuming refreshes hostname resolutions immediately and reapplies.
- **eBPF layer (backend `bpf`; `auto` prefers it when the object exists):** connect4/6 and
  sendmsg4/6 hooks at the root cgroup plus a TCX egress (SNI) filter on the
  current default interface. All links are unpinned (fail-open on crash); a
  startup cleanup removes persistent filters left by pre-TCX builds. The
  2 s sync loop follows interface/VPN changes (`ensure_tc_interface`) and
  updates cgroup-scoped L4 and domain rules on app churn. Kernel events stream
  into the activity feed with reasons (`sni_block`, `quic_fallback`, …).
  `netcenterctl doctor emergency-flush` removes persistent firewall artifacts.

## Test Count

| Crate | Tests |
|-------|-------|
| netcenter-core | 59 |
| netcenter-system | 13 |
| netcenter-ui | 62 |
| netcenterctl | 30 |
| netcenterd | 236 |
| **Total** | **400** |

## Known Technical Debt

- `traffic_control.rs` (2658 lines): Monolithic, split deferred per plan (highest risk module)
- `applications.rs` (1266 lines): Application discovery not split by data source
- `application_enforcement.rs` (1518 lines): Enforcement planning not split
- `daemon.rs` (1651 lines): `set_rule`/`remove_rule`, diagnostics probe collection, backend restart, and cleanup orchestration still live in the D-Bus adapter
- `window.rs` / `network_drawer.rs`: UI controller/graph not split
- `sampling/` module: snapshot sampling loop still in daemon.rs, not in dedicated sampler
- D-Bus values: still JSON strings, typed D-Bus deferred
