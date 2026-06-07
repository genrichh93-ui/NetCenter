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
```

## Test Count

| Crate | Tests |
|-------|-------|
| netcenter-core | 27 |
| netcenter-system | 7 |
| netcenter-ui | 37 |
| netcenterctl | 16 |
| netcenterd | 139 |
| **Total** | **226** |

## Known Technical Debt

- `traffic_control.rs` (2658 lines): Monolithic, split deferred per plan (highest risk module)
- `applications.rs` (1266 lines): Application discovery not split by data source
- `application_enforcement.rs` (1518 lines): Enforcement planning not split
- `daemon.rs` (1651 lines): `set_rule`/`remove_rule`, diagnostics probe collection, backend restart, and cleanup orchestration still live in the D-Bus adapter
- `window.rs` / `network_drawer.rs`: UI controller/graph not split
- `sampling/` module: snapshot sampling loop still in daemon.rs, not in dedicated sampler
- Firewall feature: intentionally deferred
- D-Bus values: still JSON strings, typed D-Bus deferred
