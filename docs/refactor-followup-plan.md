# NetCenter Refactor Follow-Up Plan

## Purpose

This document is the follow-up plan after the first DeepSeek refactoring pass.
It is intentionally narrower and stricter than the original `refactor_plan.md`.

The first pass improved the structure substantially:

- `netcenter-core` was split into cohesive domain modules.
- `netcenter-system` was introduced for shared Linux cleanup runtime.
- `netcenterctl` was split into command, client, output, doctor, cleanup, and
  capability modules.
- UI D-Bus client, config, operations, and settings were partially separated.
- Daemon authorization, diagnostics, backend settings, and sampling
  reconciliation helpers were partially extracted.

However, the original refactor plan was not fully completed. This document
captures the remaining work, the known deviations, and the exact acceptance
criteria for the next refactor pass.

This is still a behavior-preserving refactor plan. Do not implement new product
features in these phases.

## Current Review Findings

### Finding 1: `netcenter-system` owns critical mutations but has no tests

`crates/netcenter-system/src/cleanup.rs` now executes the shared cleanup logic
for both CLI and daemon, including `tc`, `ip`, `bpftool`, and BPF pin cleanup.
The crate currently has zero tests.

Some cleanup tests still live in `crates/netcenterctl/src/cleanup.rs`. That
means the shared runtime behavior is tested indirectly through the CLI adapter,
and daemon-specific behavior is not covered.

The most important missing case is:

- `preserve_bpf_runtime = true`

That mode is used by the daemon cleanup/pause path and must preserve BPF pins
and runtime attachments while still removing active traffic-control state.

### Finding 2: Phase 5 was only partially completed

`crates/netcenterd/src/daemon.rs` is smaller than before, but it is still both a
D-Bus adapter and a service workflow coordinator.

Large workflows still live in `daemon.rs`:

- cleanup orchestration
- backend restart orchestration
- enforcement pause/resume
- rule creation/update
- rule removal
- application sampler scheduling and snapshot orchestration

The intended end state is that D-Bus methods authorize, delegate to service
workflows, and map service errors to D-Bus errors.

### Finding 3: Diagnostics were moved but not made cleanly testable

`crates/netcenterd/src/service/diagnostics.rs` currently collects probe data,
evaluates findings, formats details, and directly executes `nft`.

The original target was:

- collect probe data at the Linux/traffic-control boundary
- evaluate findings as pure logic
- format reports separately

The finding evaluation should be directly unit-testable without running `tc`,
`nft`, or `bpftool`.

### Finding 4: Phase 6 sampling/reconciliation split is incomplete

`crates/netcenterd/src/sampling/reconciliation.rs` contains useful extracted
helpers, but the sampler in `daemon.rs` still coordinates:

- timer scheduling
- application collection
- enforcement planning
- reconciliation
- BPF mark synchronization
- telemetry enrichment
- snapshot cache updates

The intended design was explicit components:

- `ApplicationCollector`
- `ApplicationPlanner`
- `EnforcementReconciler`
- `TelemetryEnricher`
- `ApplicationSnapshotSampler`

The next pass should not over-abstract this with traits unless tests need
fakes. Concrete structs/functions are preferred.

### Finding 5: Settings split is not yet high-cohesion

`crates/netcenter-ui/src/settings/general.rs` currently owns both general exit
behavior and the complete download backend selection/restart UI.

The intended split is:

- `settings/general.rs`: general app behavior only
- `settings/backend.rs`: backend selection, active backend, restart state
- `settings/diagnostics.rs`: diagnostics and technical reports
- optional `settings/recovery.rs`: cleanup/recovery UI if diagnostics grows
  too much

`settings/diagnostics.rs` also owns interface display and recovery cleanup. That
is acceptable short-term, but the backend controls should be split now because
they are already substantial.

### Finding 6: Safety documentation is incomplete and partly inaccurate

`docs/refactoring-verification.md` currently says:

- `lib.rs (130 lines)`, but the file is currently much larger because tests
  remain in `lib.rs`.
- "Zero behavioral changes", which is not proven by automated tests alone.

It also does not yet record all invariants that the first plan requested:

- D-Bus service/interface/path and public members
- Polkit action IDs
- owned kernel object names
- qdisc handles
- class IDs
- tc filter priorities
- nftables table/chain names
- BPF pin paths and program/map names
- manual smoke-test checklist

### Finding 7: Phase 10 was not completed

`docs/architecture.md` has not been updated to describe the new module/crate
boundaries.

The final cleanup tasks are still open:

- remove duplicate helpers where practical
- reduce unnecessary `pub(crate)` visibility
- document current architecture
- document intentional technical debt
- record which planned phases were intentionally deferred

### Finding 8: Phase 7 should still be deferred

`crates/netcenterd/src/traffic_control.rs` remains the riskiest file. It is
large, but it is also central to the stable limiter behavior.

Do not split `traffic_control.rs` in the next pass unless all lower-risk
boundaries below are complete and manually smoke-tested.

## Non-Negotiable Constraints

The following behavior must not regress:

- global upload limit
- global download limit
- application upload limit
- application download limit with eBPF backend
- application download legacy fallback
- global download plus per-app download hierarchy
- backend mode selection and restart/apply from UI
- pause limits on UI exit
- resume limits from UI banner
- diagnostics page
- cleanup from UI and CLI
- VPN/default-interface switching
- startup reconciliation after crash or stale artifacts
- installed-service behavior
- preservation of foreign qdiscs, filters, and nftables state

Do not:

- change kernel command arguments accidentally
- reorder traffic-control setup unless a phase explicitly requires it
- change D-Bus method names or Polkit action IDs
- introduce firewall functionality in this refactor
- replace CLI-based `tc/ip/nft/bpftool` access with netlink/eBPF libraries
- split `traffic_control.rs` yet
- perform large mechanical rewrites without moving tests with the behavior

## Required Gates For Every Phase

Run these after every phase:

```bash
just build-bpf-mark
cargo fmt --all -- --check
git diff --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
xmllint --noout \
  packaging/io.github.netcenter.NetCenter1.conf \
  packaging/io.github.netcenter.policy
```

Additional dependency checks:

```bash
rg 'Command::new|std::process|std::fs::remove|tokio|zbus|gtk|adw' crates/netcenter-core/src
rg 'zbus|gtk|adw|tokio' crates/netcenter-system/src
cargo tree -p netcenter-core
cargo tree -p netcenter-system
```

Expected result:

- `netcenter-core` has no OS mutation or UI/async/D-Bus dependency.
- `netcenter-system` has no GTK/Adwaita/zbus/tokio dependency.
- `netcenter-system` may use `std::process` and filesystem mutation because it
  is a Linux runtime adapter.

## Phase A: Fix Test Ownership For `netcenter-system`

### Objective

Make the new shared cleanup runtime independently tested.

### Tasks

1. Move cleanup runtime tests from `crates/netcenterctl/src/cleanup.rs` to
   `crates/netcenter-system/src/cleanup.rs`.
2. Keep CLI-specific presentation tests, if any, in `netcenterctl`.
3. Add a narrow fake command environment for `tc`, `ip`, and `bpftool`.
4. Ensure tests verify command order where order matters.
5. Add tests for both cleanup modes:
   - `preserve_bpf_runtime = false`
   - `preserve_bpf_runtime = true`

### Required Tests

Add or move tests covering:

- full cleanup removes redirect, IFB qdisc, IFB link, empty ingress qdisc, BPF
  socket program, legacy TCX hook, and pin directory
- idempotent cleanup reports already-absent artifacts correctly
- foreign ingress filters preserve ingress qdisc
- `preserve_bpf_runtime=false` removes BPF pins and attachments
- `preserve_bpf_runtime=true` keeps BPF pins and attachments
- permission-denied errors are warnings, not successful removals
- failed non-absent mutations set `CleanupReport.success == false`
- absent-error classification covers current known `tc`, `ip`, and `bpftool`
  messages

### Acceptance Criteria

- `cargo test -p netcenter-system` runs meaningful tests.
- Shared cleanup behavior is not only tested through `netcenterctl`.
- CLI cleanup module contains CLI orchestration and output only.
- No user-visible cleanup output changes.

### Suggested Commit

```text
Move cleanup runtime tests into netcenter-system
```

## Phase B: Correct Refactoring Verification Documentation

### Objective

Make the verification document accurate and useful before more extraction work.

### Tasks

1. Fix incorrect file-size claims in `docs/refactoring-verification.md`.
2. Replace "Zero behavioral changes" with a precise statement:
   - automated tests passed
   - manual smoke tests still required before deployment
3. Record public D-Bus members.
4. Record Polkit action IDs.
5. Record owned kernel objects:
   - `ifb-netcenter`
   - qdisc handles
   - class IDs
   - filter priorities
   - nftables table and chains
   - BPF pin directory, program names, map names
6. Add a short manual smoke-test checklist.
7. Record remaining intentional technical debt:
   - `traffic_control.rs` split deferred
   - application discovery/enforcement split deferred
   - UI controller/graph split deferred

### Acceptance Criteria

- Documentation matches the actual repository.
- It is clear which refactor phases are complete, partial, or deferred.
- No claim of behavior preservation is made without identifying the evidence.

### Suggested Commit

```text
Correct refactoring verification baseline
```

## Phase C: Split Backend Settings UI From General Settings

### Objective

Make Settings high-cohesion without changing the visible UI.

### Tasks

1. Create `crates/netcenter-ui/src/settings/backend.rs`.
2. Move backend-specific widgets and state out of `settings/general.rs`:
   - backend combo
   - active backend row
   - fallback reason row
   - restart notice row
   - restart button
   - environment override row
   - pending save/restart state
3. Leave only exit behavior in `settings/general.rs`.
4. Keep `settings/mod.rs` as the settings window composer.
5. Avoid exposing individual GTK widgets between settings modules.
6. Keep `settings_view.rs` as a compatibility re-export only if still needed by
   `window.rs`.

### Required Tests

Where practical, extract pure helpers and test:

- backend mode to combo index mapping
- backend status to visible rows
- restart button enabled/disabled logic
- environment override disables backend combo

Do not add brittle GTK tree tests.

### Acceptance Criteria

- `GeneralSettings` has one reason to change: general app behavior.
- `BackendSettings` has one reason to change: backend selection/status/restart.
- Visual layout remains unchanged.
- Existing backend restart/apply behavior still works.

### Manual Gate

Run:

- open Settings
- change backend Auto -> Legacy
- confirm restart required appears
- click Restart and Apply
- confirm backend changes after daemon restart
- change back to eBPF/Auto
- verify limiter behavior still works

### Suggested Commit

```text
Split backend controls from general settings
```

## Phase D: Make Daemon Diagnostics Pure At The Finding Layer

### Objective

Keep Linux probing at the boundary and make diagnostics finding evaluation
directly testable.

### Target Structure

```text
crates/netcenterd/src/service/diagnostics.rs
crates/netcenterd/src/service/diagnostics_probe.rs      # optional
crates/netcenterd/src/service/diagnostics_findings.rs   # optional
```

Exact filenames may vary. The boundary matters more than the names.

### Tasks

1. Introduce a diagnostics input/context struct containing already-collected
   probe state:
   - rules
   - paused state
   - backend status
   - traffic-control diagnostics
   - relevant qdisc/filter/class outputs
   - nft app-upload state
2. Keep `TrafficControl` command calls in the probe collection layer.
3. Move finding construction into pure functions that accept the input struct.
4. Move detailed report formatting into a separate function if it is mixed with
   evaluation.
5. Stop calling `Command::new("nft")` directly inside finding evaluation.
   Prefer `TrafficControl`'s configured command path or an explicit probe
   function.

### Required Tests

Pure tests should cover:

- paused enforcement produces only pause info when appropriate
- eBPF expected but redirect lacks BPF action
- forced eBPF with missing object reports error
- auto fallback reports warning with reason
- download IFB missing when download rules are active
- high default-class traffic reports warning
- upload artifacts missing with app-upload rules
- unmanaged upload qdisc warning

### Acceptance Criteria

- Finding evaluation has no process execution.
- Finding evaluation can be tested without `TrafficControl`.
- Existing UI diagnostics output remains semantically equivalent.
- Paused-state cleanup behavior remains clean.

### Suggested Commit

```text
Separate diagnostics probes from finding evaluation
```

## Phase E: Move Enforcement Lifecycle Workflows Out Of D-Bus Methods

### Objective

Make D-Bus methods thin adapters around service workflows.

### Tasks

Create focused service modules as needed:

```text
crates/netcenterd/src/service/enforcement.rs
crates/netcenterd/src/service/cleanup.rs
crates/netcenterd/src/service/rules.rs
```

Move out of `daemon.rs`:

- pause enforcement
- resume enforcement
- restore enforcement
- clear enforcement
- cleanup report merge/orchestration
- set rule workflow
- remove rule workflow

D-Bus methods should:

1. authorize caller
2. parse/validate input
3. call a service workflow
4. serialize/return result
5. map service errors to `zbus::fdo::Error`

### Important Boundaries

- Service workflows must not receive `zbus::message::Header`.
- Service workflows should not perform Polkit authorization.
- Authorization stays in `dbus/authorization.rs`.
- JSON compatibility remains at the D-Bus boundary for now.
- Do not redesign the D-Bus API in this phase.

### Required Tests

Add or preserve tests for:

- pause clears active limits and BPF marks
- resume reapplies global and app rules
- resume rollback behavior when reapply fails
- cleanup report includes active-limit cleanup step
- cleanup with `preserve_bpf_runtime=true`
- set rule while paused persists but does not mutate kernel state
- remove rule while paused persists but does not mutate kernel state
- set/remove rule while active mutates expected enforcement state

### Acceptance Criteria

- `daemon.rs` no longer contains large rule/enforcement/cleanup workflows.
- D-Bus adapter logic is mostly authorization, delegation, serialization, and
  error mapping.
- Service workflows are directly unit-testable.
- No D-Bus member or Polkit behavior changes.

### Suggested Commits

```text
Move enforcement lifecycle into daemon service layer
Move rule workflows out of D-Bus adapter
Move cleanup orchestration into daemon service layer
```

## Phase F: Separate Application Sampling From Reconciliation Coordination

### Objective

Finish the Phase 6 split without touching traffic-control internals.

### Target Components

Use concrete modules/functions first:

```text
crates/netcenterd/src/sampling/mod.rs
crates/netcenterd/src/sampling/sampler.rs
crates/netcenterd/src/sampling/collector.rs
crates/netcenterd/src/sampling/planner.rs
crates/netcenterd/src/sampling/reconciliation.rs
crates/netcenterd/src/sampling/telemetry.rs
```

Exact names may differ, but responsibilities must be clear.

### Responsibilities

`ApplicationSnapshotSampler`:

- owns timer scheduling
- invokes collection/planning/reconciliation/telemetry
- updates cache
- handles last-success behavior

`ApplicationCollector`:

- calls application collection
- returns current snapshots or error

`ApplicationPlanner`:

- builds upload/download plans from rules and snapshots

`EnforcementReconciler`:

- compares signatures
- applies upload/download changes
- updates BPF marks
- retires stale redirects

`TelemetryEnricher`:

- enriches snapshots with counters/rates
- does not mutate enforcement state

### Required Tests

- collection failure retains last successful cache
- paused enforcement skips kernel reconciliation
- unchanged signature skips kernel work
- interface change retires stale redirect
- BPF marks update only when changed
- telemetry enrichment does not lower totals
- newly started app is discovered after sampler tick

### Acceptance Criteria

- timer scheduling code does not contain enforcement command details
- reconciliation can be tested independently of timer scheduling
- planning can be tested independently of kernel mutation
- no change to the polling interval or UI behavior

### Suggested Commit

```text
Separate application sampling coordination from reconciliation
```

## Phase G: Final Architecture Documentation And Cleanup

### Objective

Make docs and APIs match the new architecture before any further feature work.

### Tasks

1. Update `docs/architecture.md`.
2. Add a module ownership/dependency diagram.
3. Document current crate responsibilities:
   - `netcenter-core`
   - `netcenter-system`
   - `netcenterd`
   - `netcenterctl`
   - `netcenter-ui`
4. Document remaining intentional technical debt:
   - `traffic_control.rs` still monolithic
   - `applications.rs` and `application_enforcement.rs` still large
   - `window.rs` / `network_drawer.rs` still not fully split
   - firewall feature intentionally deferred
5. Remove duplicate helpers if trivial and low risk.
6. Reduce unnecessary `pub(crate)` visibility only when it is obviously unused.
7. Do not split `traffic_control.rs` in this phase.

### Acceptance Criteria

- `docs/architecture.md` describes the actual implementation.
- `docs/refactoring-verification.md` describes what was verified and what was
  not verified.
- Remaining technical debt is explicit, not hidden.
- No broad mechanical cleanup without tests.

### Suggested Commit

```text
Document refactored architecture and remaining boundaries
```

## Manual Smoke Test Matrix Before Final Commit

After all phases above, run the installed-service smoke test.

### Setup

```bash
just build-bpf-mark
cargo build --workspace
sudo just install-runtime-files
sudo systemctl restart netcenterd
```

### Doctor

```bash
sudo netcenterctl doctor
sudo netcenterctl doctor --verbose
sudo netcenterctl capabilities
```

Expected:

- daemon online
- backend status correct
- no unexpected warnings for a clean state

### Limiter Behavior

Test:

- global download limit
- global upload limit
- Chrome app download limit
- Chrome app upload limit
- Steam app download limit
- app restart with persisted rule
- netcenterd restart with persisted rules
- pause limits from UI exit behavior
- resume from UI banner
- backend switch and Restart and Apply

### VPN / Interface Switch

Test:

- start without VPN
- set global and app download limits
- connect VPN
- verify active interface changes
- verify stale redirect from old interface is removed
- verify limiting still behaves like eBPF mode
- disconnect VPN
- verify rules move back to active default interface

### Cleanup

```bash
sudo netcenterctl doctor cleanup-netcenter
sudo netcenterctl doctor --verbose
```

Expected when daemon is stopped:

- owned kernel state removed
- backend inactive
- no IFB present
- no NetCenter redirect present
- no BPF pins present

Expected when daemon is running:

- cleanup warns that daemon may restore persisted rules
- daemon can restore rules if enforcement is not paused

## Stop Conditions

Stop and report before continuing if any of these occur:

- any automated gate fails
- any manual limiter behavior changes
- `doctor --verbose` loses important diagnostic information
- `netcenterd` cannot restart through UI
- eBPF backend silently falls back in forced `ebpf` mode
- legacy mode no longer works as fallback
- cleanup removes foreign ingress filters or foreign qdiscs
- VPN/default-interface switch regresses
- a phase requires splitting `traffic_control.rs` to proceed

## Recommended Execution Strategy

Do not do all phases in one run. Execute and commit in this order:

1. Phase A: `netcenter-system` tests
2. Phase B: verification docs correction
3. Phase C: backend settings split
4. Phase D: diagnostics probe/evaluation split
5. Phase E: daemon service workflow extraction
6. Phase F: sampler coordination split
7. Phase G: final docs and cleanup

After each phase:

- run all automated gates
- provide a concise summary of files changed
- list tests added/moved
- explicitly state whether behavior changed

Only after Phase G and manual smoke tests should this refactor series be
committed as complete.
