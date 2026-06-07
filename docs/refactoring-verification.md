# NetCenter Refactoring Verification Baseline

## Pre-Refactoring State (2026-06-07)

### Test Count Before
| Crate | Tests |
|-------|-------|
| netcenter-core | 27 |
| netcenter-ui | 37 |
| netcenterctl | 20 |
| netcenterd | 127 |
| **Total** | **211** |

### Monolithic File Sizes Before
| File | Lines |
|------|-------|
| netcenter-core/src/lib.rs | 1736 |
| netcenterd/src/daemon.rs | 2361 |
| netcenterctl/src/main.rs | 2177 |
| netcenter-ui/src/settings_view.rs | 710 |
| netcenter-ui/src/dbus.rs | 521 |

## Post-Refactoring State

### Test Count After
| Crate | Tests |
|-------|-------|
| netcenter-core | 27 |
| netcenter-system | 7 |
| netcenter-ui | 37 |
| netcenterctl | 16 |
| netcenterd | 139 |
| **Total** | **226** |

### Module Sizes After
| File | Lines | Change |
|------|-------|--------|
| netcenter-core/src/lib.rs | 582 | -66% |
| netcenterd/src/daemon.rs | 1651 | -30% |
| netcenterctl/src/main.rs | 208 | -90% |
| netcenter-ui/src/settings_view.rs | 1 | re-export only |
| netcenter-ui/src/dbus.rs | 141 | -73% |

### New Crate
| Crate | Lines | Purpose |
|-------|-------|---------|
| netcenter-system/src/cleanup.rs | 867 | Shared Linux cleanup runtime and tests |
| netcenter-system/src/lib.rs | 1 | |

### New/Extracted Modules
| Module | Lines |
|--------|-------|
| core/rules.rs, applications.rs, bandwidth.rs, backend.rs | ~80 each |
| core/diagnostics/mod.rs, tc_output.rs | ~400 total |
| core/cleanup.rs | 30 (models only) |
| cli/cli.rs, client.rs, output.rs | 45-65 each |
| cli/doctor.rs, capabilities.rs | 933+325 |
| ui/config.rs | ~55 |
| ui/client/proxy.rs, snapshot.rs, operations.rs | 33-234 |
| ui/settings/mod.rs, general.rs, backend.rs, diagnostics.rs | 99+40+249+423 |
| daemon/dbus/authorization.rs | ~85 |
| daemon/service/backend_settings.rs, diagnostics.rs, enforcement.rs | 30+566+97 |
| daemon/sampling/reconciliation.rs | ~317 |

## Behavioral Verification

- **Automated tests**: All 226 pass (15 added after the first refactoring pass)
- **Manual smoke tests**: NOT YET EXECUTED in this environment
  - Required before deployment: full limiter behavior, VPN switch, cleanup, restart/apply
  - See Section "Manual Smoke Test Matrix" in `docs/refactor-followup-plan.md`
- **No known behavioral regressions** from automated test suite
- **Assertion**: No D-Bus method names, Polkit action IDs, or kernel object names were changed

## D-Bus Interface (unchanged)

- Service: `io.github.netcenter.NetCenter1`
- Path: `/io/github/netcenter/NetCenter1`
- Interface: `io.github.netcenter.NetCenter1.Manager`

### Public Members
- GetVersion, GetRules, GetDefaultInterface, GetDiagnostics
- GetDownloadBackendStatus, GetDownloadBackendMode
- GetApplications, GetEnforcementPaused
- SetEnforcementPaused, SetRule, RemoveRule
- SetDownloadBackendMode, RestartAndApplyDownloadBackend
- RunDiagnostics, CleanupNetCenterState

## Polkit Action IDs (unchanged)

- `io.github.netcenter.modify-rules`
- `io.github.netcenter.modify-download-backend`
- `io.github.netcenter.cleanup-state`

## Owned Kernel Objects (unchanged)

### Download Shaping
- IFB device: `ifb-netcenter`
- Redirect filter pref: `49152`
- eBPF pin dir: `/sys/fs/bpf/netcenter`
- Download qdisc: `4e44:`, class major: `4e44`
- Download filter prefs: `49169` (fw), `49170` (flower v4), `49171` (staging v4), `49172` (flower v6), `49173` (staging v6)
- Default class: `4e44:2`, parent class: `4e44:1`

### Upload Shaping
- Upload qdisc: `4e43:`, class major: `4e43`
- Upload filter pref: `49160`
- Upload mark prefix: `0x4e43`
- nftables: table `inet netcenter`, chain `app_upload`

### BPF Objects
- Programs: `netcenter_mark_socket` (cgroup/sock_create), `netcenter_ingress_action` (tc action), `netcenter_ingress_mark` (legacy tcx)
- Map: `cgroup_mark_map`
- Cgroup root: `/sys/fs/cgroup`

## Persisted State (unchanged)
- Path: `/var/lib/netcenter/rules.json`
- Fields: `rules`, `enforcement_paused`, `download_backend_mode`

## Dependency Direction (post-refactoring)

```
netcenter-ui       → netcenter-core
netcenterctl       → netcenter-system → netcenter-core
netcenterd         → netcenter-system → netcenter-core
                       netcenterd     → netcenter-core
```

- `netcenter-core`: only `serde` (no OS mutation, no UI/async/D-Bus frameworks)
- `netcenter-system`: only `netcenter-core` (no UI/async/D-Bus frameworks; allowed: `std::process`, filesystem)

## Intentional Technical Debt (deferred)

- `traffic_control.rs` (2658 lines): Not split per plan; highest-risk module
- `applications.rs` (1266 lines): Application discovery monolithic
- `application_enforcement.rs` (1518 lines): Enforcement planning monolithic
- `daemon.rs` (1651 lines): `set_rule`/`remove_rule`, diagnostics probe collection, backend restart, and cleanup orchestration still live in the D-Bus adapter
- `sampling/` module: Snapshot sampler scheduling still lives in `daemon.rs`
- `window.rs` / `network_drawer.rs`: UI controller/graph not split
- Firewall feature: Intentionally deferred
- D-Bus values: Still JSON strings; typed D-Bus deferred

## Quality Gates

```bash
just build-bpf-mark                                    # BPF object build
cargo fmt --all -- --check                             # Formatting
git diff --check                                       # Whitespace
cargo check --workspace                                # Compilation
cargo test --workspace                                 # Unit tests
cargo clippy --workspace --all-targets -- -D warnings  # Linting
xmllint --noout packaging/*.conf packaging/*.policy    # XML validation
rg 'Command::new|std::process|std::fs::remove|tokio|zbus|gtk' crates/netcenter-core/src  # Core purity
```
