# NetCenter Refactoring Plan

## 1. Purpose

This document defines a behavior-preserving refactoring program for NetCenter.
The goal is to improve:

- Single Responsibility Principle
- Separation of Concerns
- high cohesion within modules
- low coupling between modules and crates
- testability without requiring privileged kernel mutations
- maintainability before adding firewall functionality

This is **not** a feature implementation plan. Refactoring must preserve all
currently implemented and manually verified behavior.

The plan is deliberately incremental. Each phase must compile, pass all tests,
and remain independently reviewable. Do not combine several phases into one
large rewrite.

## 2. Non-Negotiable Constraints

The following behavior is considered production-critical and must not regress:

- global upload and download limiting
- per-application upload and download limiting
- eBPF download classification
- legacy flower fallback
- global and per-application download hierarchy
- VPN/default-interface switching
- startup reconciliation and crash recovery
- persistence of rules, paused enforcement, and backend selection
- pause, cleanup, resume, and backend restart from the UI
- preservation of foreign qdiscs and filters
- D-Bus authorization and Polkit behavior
- current UI behavior and visual layout
- installed-service behavior

Rules for every refactoring phase:

1. Do not change public behavior unless the phase explicitly documents a
   required compatibility fix.
2. Do not change kernel command order or command arguments accidentally.
3. Do not mix feature work with structural refactoring.
4. Do not replace working CLI-based kernel interaction with Netlink or another
   backend as part of this plan.
5. Do not introduce generic abstractions without at least two real consumers.
6. Prefer moving existing tested code before rewriting it.
7. Keep commits small enough that a regression can be bisected.
8. Preserve all existing tests; move tests together with the responsibility
   they verify.
9. Add characterization tests before moving behavior that is not sufficiently
   covered.
10. Stop the phase if manual network behavior changes unexpectedly.

## 3. Current Repository Assessment

### 3.1 Crates

Current workspace:

```text
netcenter-core
netcenterd
netcenterctl
netcenter-ui
```

Current intended responsibilities:

- `netcenter-core`: shared domain models and pure parsing/formatting logic
- `netcenterd`: privileged service, enforcement, collection, persistence, D-Bus
- `netcenterctl`: command-line diagnostics and administrative operations
- `netcenter-ui`: GTK/Libadwaita presentation and user interaction

The intended crate split is sound, but some responsibilities have crossed
those boundaries.

### 3.2 Largest Modules

Approximate current sizes:

```text
2658  crates/netcenterd/src/traffic_control.rs
2361  crates/netcenterd/src/daemon.rs
2177  crates/netcenterctl/src/main.rs
1736  crates/netcenter-core/src/lib.rs
1518  crates/netcenterd/src/application_enforcement.rs
1333  crates/netcenterd/src/bpf_backend.rs
1266  crates/netcenterd/src/applications.rs
1062  crates/netcenter-ui/src/network_drawer.rs
1008  crates/netcenter-ui/src/applications_view.rs
 710  crates/netcenter-ui/src/settings_view.rs
 672  crates/netcenter-ui/src/window.rs
 521  crates/netcenter-ui/src/dbus.rs
```

File length alone is not a sufficient reason to split a module. The relevant
problem is whether a file contains multiple responsibilities that change for
different reasons.

### 3.3 Highest-Priority Design Problems

#### A. `netcenter-core` performs operating-system mutations

`netcenter-core/src/lib.rs` currently contains:

- shared cleanup report models
- cleanup configuration containing executable paths
- `Command` execution
- `tc`, `ip`, and `bpftool` mutation orchestration
- filesystem deletion of BPF pins

This violates the intended role of Core. Core should be deterministic and
usable without privileged OS access. It should not know executable paths or
execute processes.

#### B. `netcenterd/src/daemon.rs` is both domain coordinator and D-Bus adapter

It currently contains:

- Polkit authorization
- application snapshot caching and sampling
- upload/download reconciliation
- eBPF map synchronization
- enforcement pause/resume
- backend settings and restart orchestration
- diagnostics report construction
- cleanup orchestration
- rule mutation workflows
- JSON serialization
- D-Bus interface methods
- tests for all of the above

The D-Bus adapter is tightly coupled to domain workflows and kernel-facing
objects. Many methods are difficult to test without constructing the complete
manager.

#### C. `netcenterd/src/traffic_control.rs` contains several enforcement domains

It currently contains:

- command execution wrappers
- default-interface discovery
- global upload shaping
- global download shaping
- application upload nftables setup
- application upload HTB setup
- application download HTB setup and refresh
- flower and fw filter setup
- redirect/IFB lifecycle
- diagnostics probes
- cgroup normalization and classifier derivation
- command-output parsers

This is high-risk code. It has good test coverage and should be split only
after safer boundaries have been established.

#### D. `netcenterctl/src/main.rs` combines all CLI concerns

It currently contains:

- clap command definitions
- D-Bus client
- doctor probes
- doctor presentation
- capability probes
- BPF inspection
- cleanup runtime
- cleanup presentation
- all tests
- command dispatch

The file is a clear candidate for modularization because its responsibilities
are mostly independent and lower risk than daemon enforcement.

#### E. UI modules combine presentation, event handling, and service calls

Examples:

- `settings_view.rs` builds General, Backend, Diagnostics, and Recovery UI and
  handles their state transitions.
- `dbus.rs` contains proxy definition, thread/runtime dispatch, snapshot
  aggregation, rule use cases, backend operations, diagnostics operations, and
  local UI config persistence.
- `window.rs` builds the main window and acts as the central message
  dispatcher/controller.
- `network_drawer.rs` mixes graph state, graph presentation, and update logic.

The UI should remain simple, but cohesive page/view-model boundaries would
reduce coupling and make later Firewall UI work safer.

## 4. Target Dependency Direction

The desired dependency direction is:

```text
                       netcenter-ui
                           |
                           v
                     netcenter-core

netcenterctl ---> netcenter-system ---> netcenter-core

netcenterd  ---> netcenter-system ---> netcenter-core
    |
    +-------------------------------> netcenter-core
```

Recommended new crate:

```text
crates/netcenter-system
```

Purpose:

- shared Linux runtime adapters that are needed by both daemon and CLI
- command execution for explicit administrative operations
- NetCenter-owned kernel cleanup implementation

It must not become a generic dumping ground. Initially it should contain only
the cleanup runtime and the minimum command-runner abstraction required to
test it.

Strict dependency rules:

- `netcenter-core` must not depend on Tokio, zbus, GTK, libc, or process
  execution.
- `netcenter-system` may depend on `netcenter-core`, but never on
  `netcenterd`, `netcenterctl`, or `netcenter-ui`.
- `netcenterd` owns enforcement policy and privileged service workflows.
- `netcenterctl` owns terminal presentation and CLI command dispatch.
- `netcenter-ui` owns GTK presentation and must not execute privileged system
  commands.
- D-Bus serialization is an adapter concern, not domain logic.

## 5. Proposed Target Module Layout

This layout is a target, not a requirement to create every module immediately.
Create a module only in the phase that moves a coherent responsibility into
it.

### 5.1 `netcenter-core`

```text
src/
  lib.rs                    # declarations and intentional public re-exports
  rules.rs                  # Direction, Rule, RuleTarget, LimitMode, RuleState
  applications.rs           # AppIdentity, snapshots, process models
  bandwidth.rs              # parse_bandwidth, format_bandwidth
  backend.rs                # DownloadBackendMode, ResolvedBackend, status
  diagnostics/
    mod.rs                  # shared diagnostic/report models
    tc_output.rs            # pure tc/nft output parsers and summaries
  cleanup.rs                # CleanupReport/Step models only, no execution
```

Core acceptance rule:

```bash
rg 'Command::new|std::process|std::fs::remove|tokio|zbus|gtk' \
  crates/netcenter-core/src
```

The result must be empty after the relevant phase.

### 5.2 `netcenter-system`

```text
src/
  lib.rs
  command.rs                # small injectable command runner
  cleanup.rs                # Linux cleanup runtime and cleanup-specific config
```

Keep the abstraction narrow:

```rust
trait CommandRunner {
    fn output(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String>;
}
```

Do not build a universal process framework. The real runner and a test fake
are sufficient.

### 5.3 `netcenterd`

Suggested eventual layout:

```text
src/
  main.rs
  startup.rs

  dbus/
    mod.rs                  # zbus interface, thin method delegation
    authorization.rs        # Polkit checks and action IDs
    serialization.rs        # JSON boundary helpers, if still needed

  service/
    mod.rs                  # NetCenterService / application use cases
    rules.rs                # set/remove rule workflows
    enforcement.rs          # pause/resume/restore/clear coordination
    backend_settings.rs     # backend mode/status/restart workflow
    diagnostics.rs          # diagnostics use case and report builder
    cleanup.rs              # daemon cleanup use case

  sampling/
    mod.rs
    application_snapshot.rs
    reconciliation.rs

  traffic_control/
    mod.rs                  # facade exposed to service layer
    command.rs              # tc/ip/nft executor local to enforcement
    global.rs
    upload.rs
    download.rs
    redirect.rs
    diagnostics.rs
    classifiers.rs

  applications/
    mod.rs
    collector.rs
    procfs.rs
    sockets.rs
    grouping.rs

  application_enforcement/
    mod.rs
    planning.rs
    evaluation.rs

  bpf_backend.rs
  startup_reconciliation.rs
  state.rs
  telemetry.rs
```

Do not introduce all directories at once. The final names may be adjusted to
match the code discovered during extraction.

### 5.4 `netcenterctl`

```text
src/
  main.rs                   # parse command and dispatch only
  cli.rs                    # clap definitions
  client.rs                 # D-Bus proxy/client
  output.rs                 # common terminal formatting
  doctor/
    mod.rs
    shaping.rs
    bpf.rs
    summary.rs
  capabilities/
    mod.rs
    kernel.rs
    bpf.rs
    desktop.rs
  cleanup.rs                # CLI orchestration/presentation using netcenter-system
```

### 5.5 `netcenter-ui`

Suggested eventual layout:

```text
src/
  main.rs
  window.rs                 # window composition only
  app_controller.rs         # UiMessage dispatch and snapshot polling

  client/
    mod.rs
    proxy.rs                # zbus proxy and low-level calls
    operations.rs           # user-facing async operations
    snapshot.rs             # snapshot aggregation

  config.rs                 # UiConfig and persistence

  settings/
    mod.rs                  # settings window composition
    general.rs
    backend.rs
    diagnostics.rs

  applications_view.rs
  global_rules_view.rs

  network_drawer/
    mod.rs
    model.rs
    graph.rs
```

Avoid introducing a large framework or formal MVVM library. Small cohesive
GTK components and explicit message passing are appropriate.

## 6. Refactoring Strategy

### 6.1 General Method

For every extraction:

1. Identify the responsibility and its existing tests.
2. Add missing characterization tests before moving code.
3. Move code with minimal internal edits.
4. Keep a compatibility re-export or facade temporarily when it reduces the
   blast radius.
5. Update callers.
6. Run targeted tests.
7. Run all quality gates.
8. Commit the phase.
9. Only then begin the next extraction.

### 6.2 What Counts as a Good Boundary

A good module:

- has one concise reason to change
- exposes a small API
- does not expose internal command details unnecessarily
- owns the tests for its behavior
- depends inward on domain models rather than outward on UI/D-Bus
- can be described in one sentence without using “and”

A poor extraction:

- creates a file containing arbitrary helpers
- moves code but leaves all fields `pub(crate)`
- introduces a trait used by only one concrete type without testing need
- creates cyclic conceptual dependencies
- splits functions solely by line count

## 7. Phased Implementation Plan

## Phase 0: Establish Refactoring Safety Baseline

### Objective

Record the current behavior and create a reliable gate before moving code.

### Tasks

1. Confirm a clean working tree before starting.
2. Record the current test count and commands.
3. Add a short `docs/refactoring-verification.md` containing the invariant
   manual smoke tests.
4. Verify that no test depends on execution order.
5. Identify environment-mutating tests and serialize or isolate them where
   practical.
6. Record current public D-Bus members and Polkit action IDs.
7. Record current owned kernel object names, handles, priorities, and marks.

Important constants to preserve include:

- D-Bus service/interface/path
- Polkit action IDs
- `ifb-netcenter`
- qdisc handles and class IDs
- filter priorities
- nftables table and chain names
- BPF pin paths and program names

### Automated Gate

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

### Manual Gate

Run the existing installed-service smoke test before refactoring begins and
record the result.

### Commit

Documentation/tests only:

```text
Document refactoring safety baseline
```

## Phase 1: Restore a Pure `netcenter-core`

### Objective

Correct the highest-priority dependency violation: Core must not execute
operating-system commands.

### Part A: Split Core by cohesive domain

Move existing code without changing behavior:

- rule/domain models to `rules.rs`
- application/process models to `applications.rs`
- bandwidth parsing/formatting to `bandwidth.rs`
- backend selection/status to `backend.rs`
- diagnostics models and pure parsers to `diagnostics/`
- cleanup report models to `cleanup.rs`

`lib.rs` should contain module declarations and intentional public re-exports.

Preserve the current public API initially through `pub use` so callers do not
need to change in the same commit.

### Part B: Move cleanup execution to `netcenter-system`

Create `netcenter-system` and move:

- `CleanupConfig`
- `run_cleanup_netcenter_logic`
- process execution helpers
- absent-error classification used by cleanup
- BPF attachment parsing used only by cleanup
- BPF pin directory deletion

Keep in `netcenter-core`:

- `CleanupStep`
- `CleanupStepState`
- `CleanupReport`

Both `netcenterd` and `netcenterctl` should call the same
`netcenter-system::cleanup` implementation.

### Required Tests

- existing cleanup command-order tests move with cleanup runtime
- cleanup remains idempotent
- foreign ingress filter remains preserved
- `preserve_bpf_runtime=true` retains pins and attachments
- `preserve_bpf_runtime=false` removes pins and attachments
- absent errors remain classified as `AlreadyAbsent`
- permission errors remain classified as `Warning`
- failed mutations make `CleanupReport.success == false`

### Acceptance Criteria

- no process or filesystem mutation in `netcenter-core`
- Core public model compatibility preserved
- UI does not depend on `netcenter-system`
- CLI and daemon share one cleanup implementation
- no change to cleanup output semantics

### Manual Gate

1. Stop daemon.
2. Run `netcenterctl doctor cleanup-netcenter` twice.
3. Confirm second run is idempotent.
4. Start daemon and use UI cleanup.
5. Confirm Resume restores limits without daemon restart.

### Suggested Commits

```text
Split netcenter core domain modules
Move shared cleanup runtime out of core
```

## Phase 2: Modularize `netcenterctl`

### Objective

Turn `main.rs` into command parsing and dispatch rather than the complete CLI
implementation.

### Extraction Order

1. `cli.rs`
   - `Cli`
   - `Commands`
   - `DoctorCommand`
   - `RulesCommand`

2. `client.rs`
   - D-Bus proxy declaration
   - proxy connection helper
   - daemon status/backend calls

3. `output.rs`
   - byte formatting
   - output block helpers
   - common status labels

4. `cleanup.rs`
   - cleanup command orchestration
   - environment-derived cleanup config
   - terminal rendering of `CleanupReport`
   - use `netcenter-system`

5. `capabilities/`
   - kernel/cgroup/bpffs probes
   - BPF toolchain/kernel feature probes
   - desktop/proc visibility probes

6. `doctor/`
   - shaping probes
   - application upload/download summaries
   - BPF status inspection
   - doctor presentation

### Design Rules

- probe functions return structured values where practical
- presentation functions print structured probe results
- avoid making every probe generic
- do not modify the user-visible doctor output in this phase
- retain `--verbose` behavior exactly

### Required Tests

Move each existing test to its owning module. Add snapshot-like string
assertions for high-value compact doctor output if absent.

### Acceptance Criteria

- `main.rs` contains clap parse, command match, and minimal wiring
- cleanup tests no longer live in `main.rs`
- capability parsing tests live beside capability code
- doctor BPF parsing tests live beside doctor BPF code
- terminal output remains unchanged

### Manual Gate

Compare before/after output of:

```bash
sudo netcenterctl doctor
sudo netcenterctl doctor --verbose
sudo netcenterctl capabilities
sudo netcenterctl applications
sudo netcenterctl rules list
```

### Suggested Commits

```text
Split netcenterctl command and client modules
Split netcenterctl doctor and capability probes
```

## Phase 3: Separate UI Service Client, Operations, and Configuration

### Objective

Reduce coupling in `netcenter-ui/src/dbus.rs` before splitting views.

### Tasks

1. Move `UiConfig` and `ExitAction` into `config.rs`.
2. Move zbus proxy definition and connection creation into
   `client/proxy.rs`.
3. Move snapshot aggregation into `client/snapshot.rs`.
4. Move rule/backend/diagnostics operations into `client/operations.rs`.
5. Keep thread/runtime dispatch in one explicit executor/dispatcher module.
6. Keep `UiMessage` in the application controller layer rather than the
   low-level D-Bus proxy.

### Desired Boundary

Low-level client:

```rust
struct NetCenterClient { ... }
```

It should return typed domain values where possible. It should not know GTK
widgets or directly mutate view state.

Application operations may translate client results into `UiMessage`.

### D-Bus Serialization Improvement

Current D-Bus methods exchange several JSON strings. Do not redesign the D-Bus
API in the same phase. First isolate JSON conversion at the client/service
boundary. A later compatibility plan may introduce typed D-Bus values.

### Required Tests

- UI config load/save/default behavior
- snapshot JSON conversion
- rule ID generation
- operation error mapping
- runtime creation failure maps to the correct `UiMessage` variant

### Acceptance Criteria

- UI config no longer lives in `dbus.rs`
- low-level D-Bus proxy contains no rule construction logic
- GTK view modules do not create zbus proxies
- existing UI behavior remains unchanged

### Manual Gate

- open UI
- set/remove global rule
- set/remove app rule
- pause/resume
- change backend and restart/apply
- run diagnostics and cleanup

### Suggested Commits

```text
Separate UI configuration from D-Bus client
Separate UI service operations from proxy transport
```

## Phase 4: Split Settings into Cohesive Sections

### Objective

Make each settings feature independently maintainable.

### Current Responsibilities to Separate

`settings_view.rs` currently owns:

- window/page construction
- exit behavior setting
- backend selection
- backend restart state
- diagnostics state and report rendering
- cleanup confirmation and result rendering

### Target Components

- `settings/mod.rs`: compose pages and delegate updates/messages
- `settings/general.rs`: exit behavior
- `settings/backend.rs`: backend selection/status/restart
- `settings/diagnostics.rs`: diagnostics display, report copy, cleanup UI

Each component should own its widgets and state transitions.

Suggested APIs:

```rust
BackendSettings::new(...)
BackendSettings::update(&DownloadBackendStatus)
BackendSettings::handle_save_result(...)
BackendSettings::handle_restart_result(...)

DiagnosticsSettings::new(...)
DiagnosticsSettings::handle_report(...)
DiagnosticsSettings::handle_cleanup_result(...)
DiagnosticsSettings::set_daemon_online(...)
```

Avoid exposing individual widgets across modules.

### Required Tests

Extract pure formatting/state helpers from GTK code where they add value:

- diagnostics summary labels/icons
- cleanup report summary formatting
- backend selection/status mapping

Do not attempt brittle full GTK widget-tree unit tests.

### Acceptance Criteria

- settings sections do not access each other’s internal widgets
- diagnostics cleanup state cannot affect backend controls accidentally
- backend restart state is owned by backend settings
- the composed Settings window remains visually unchanged

### Manual Gate

Perform the complete Settings smoke test.

### Suggested Commit

```text
Split settings into cohesive feature sections
```

## Phase 5: Separate Daemon D-Bus Adapter from Service Workflows

### Objective

Make D-Bus methods thin adapters around testable service use cases.

### First Extraction: Authorization

Move:

- Polkit action IDs
- `authorize_action`
- rule/backend/cleanup authorization helpers

to:

```text
dbus/authorization.rs
```

The authorization module may execute `pkcheck`, but the service workflows
must not know D-Bus headers.

### Second Extraction: Diagnostics

Move diagnostics report generation out of `daemon.rs`:

```text
service/diagnostics.rs
```

Recommended shape:

```rust
struct DiagnosticsContext<'a> {
    state: ...,
    backend_status: ...,
    traffic_control: ...,
}

fn build_diagnostics_report(context: DiagnosticsContext<'_>) -> DiagnosticsReport
```

Separate:

- collecting probe data
- evaluating findings
- formatting the copied technical report

The finding evaluation should be pure and directly unit-testable.

### Third Extraction: Backend Settings

Move:

- backend mode normalization
- effective status calculation
- setting persisted mode
- restart validation
- systemd restart request

to:

```text
service/backend_settings.rs
```

The D-Bus method should authorize, call the use case, and serialize/return.

### Fourth Extraction: Cleanup and Enforcement Lifecycle

Move:

- pause
- resume
- restore
- clear
- cleanup orchestration

to:

```text
service/enforcement.rs
service/cleanup.rs
```

Important distinction:

- pause/resume controls enforcement lifecycle
- cleanup removes owned runtime state
- rules remain persistence/domain data

Do not merge these into one generic mutation function.

### Fifth Extraction: Rule Workflows

Move the large `set_rule` and `remove_rule` workflows into:

```text
service/rules.rs
```

Rule workflows should receive authorized intent and return domain results.
They must not receive a D-Bus header.

### D-Bus Adapter End State

`dbus/mod.rs` should primarily:

- expose zbus methods
- authorize caller
- delegate to service
- map errors to D-Bus errors
- serialize compatibility JSON where still required

### Error Boundaries

Introduce focused internal error enums only where callers need categories.
Do not replace all `Result<T, String>` in one sweep.

Good candidates:

- authorization error
- backend setting/restart error
- enforcement lifecycle error
- rule mutation error

Map internal errors to strings only at D-Bus/logging boundaries.

### Required Tests

- pure diagnostics finding tests
- backend restart validation
- paused-state behavior
- resume rollback behavior
- cleanup report merge behavior
- set/remove rule behavior
- D-Bus adapter mapping tests where practical

### Acceptance Criteria

- D-Bus methods contain minimal workflow logic
- service workflows do not depend on `zbus::message::Header`
- diagnostics finding evaluation is pure
- no behavior or Polkit action changes

### Manual Gate

Full installed-service smoke test, including Polkit prompts and restart/apply.

### Suggested Commits

```text
Separate daemon authorization and diagnostics services
Separate daemon backend and enforcement services
Separate daemon rule workflows from D-Bus adapter
```

## Phase 6: Separate Sampling and Reconciliation

### Objective

Decouple periodic application observation from enforcement reconciliation.

### Current Coupling

The snapshot sampler currently:

- collects applications
- builds enforcement plans
- reconciles upload/download
- updates BPF marks
- reads class counters
- enriches telemetry
- updates cache

### Target Responsibilities

- `ApplicationCollector`: obtains current app/process/socket state
- `ApplicationPlanner`: produces upload/download plans
- `EnforcementReconciler`: applies plans when signatures change
- `TelemetryEnricher`: enriches snapshots with counters/rates
- `ApplicationSnapshotSampler`: schedules and coordinates the above

Use concrete structs first. Introduce traits only for boundaries that need fake
implementations in tests.

### Required Tests

- collector failure retains last successful cache
- paused enforcement skips reconciliation
- unchanged signature skips kernel work
- interface change retires stale redirect
- BPF marks update only when changed
- telemetry enrichment does not lower totals

### Acceptance Criteria

- scheduling code does not contain enforcement command details
- reconciliation can be tested independently of timer scheduling
- collection can be tested independently of kernel mutation

### Manual Gate

- start apps after UI launch
- restart apps with active rules
- VPN/default-interface switch
- verify graphs and limits continue to work

### Suggested Commit

```text
Separate application sampling from enforcement reconciliation
```

## Phase 7: Split Traffic Control Behind a Stable Facade

### Objective

Improve cohesion of the highest-risk module without changing its external
behavior.

This phase must happen only after the service layer and tests provide a stable
boundary.

### Stable Facade

Keep a small `TrafficControl` facade used by the service layer. Internals may
delegate to cohesive components:

- command execution
- global shaping
- app upload shaping
- app download shaping
- redirect/IFB management
- diagnostics

Do not expose raw `run_tc`, `run_ip`, or `run_nft` outside the traffic-control
subsystem unless an explicit runtime adapter requires it.

### Recommended Extraction Order

1. pure classifier/cgroup helpers
2. pure output/error parsers
3. diagnostics probes
4. redirect and IFB lifecycle
5. global shaping
6. application upload shaping
7. application download shaping last

Application download is last because it contains the most sensitive behavior:

- global/app hierarchy
- eBPF action ordering
- fw filters
- IPv4/IPv6 flower preferences
- refresh without replacing root qdisc
- VPN/default-interface behavior

### Command Runner

Introduce a small internal command runner if it reduces repeated fake shell
scripts. Preserve exact command arguments and retry semantics.

Do not unify `tc`, `ip`, and `nft` behavior if their error semantics differ.

### Visibility Goal

Reduce `pub(crate)` fields/methods. Components should expose intent-level
operations, not command execution details.

### Required Tests

All current traffic-control tests must remain. Add explicit characterization
tests before moving each sensitive area:

- exact global upload command sequence
- exact global download redirect/action order
- application upload nft + HTB command sequence
- application download root/class/filter sequence
- refresh path does not replace root qdisc
- IPv4/IPv6 filter priority separation
- cleanup preserves foreign filters
- interface change removes only stale NetCenter redirect

### Acceptance Criteria

- service layer depends on the `TrafficControl` facade, not submodules
- command execution is localized
- classifier derivation is pure
- existing command-order behavior is unchanged

### Manual Gate

Run the full network verification matrix, not only a basic smoke test.

### Suggested Commits

```text
Extract traffic-control classifiers and diagnostics
Extract traffic-control redirect and global shaping
Extract application upload traffic control
Extract application download traffic control
```

## Phase 8: Split Application Collection and Enforcement Policy

### Objective

Improve cohesion in application discovery and enforcement planning after
traffic-control boundaries are stable.

### `applications.rs`

Separate:

- procfs parsing
- socket parsing
- desktop metadata matching
- process grouping
- snapshot assembly

Keep low-level parsers pure where possible.

### `application_enforcement.rs`

Separate:

- capability/evaluation logic
- upload plan construction
- download plan construction
- snapshot rule-state enrichment

Planning must remain independent of traffic-control command execution.

### Required Tests

Move all existing tests beside their responsibilities. Preserve Steam,
Chromium, connected/unconnected UDP, loopback, cgroup, and sorting coverage.

### Acceptance Criteria

- proc/socket parsing does not know enforcement plans
- enforcement planning consumes collected snapshots/flows
- traffic control consumes plans without application discovery knowledge

### Manual Gate

- Chrome YouTube traffic graph
- Chrome speed test
- Steam download
- newly started application discovery
- app restart with persisted rule

### Suggested Commits

```text
Split application collection by data source
Split application enforcement evaluation and planning
```

## Phase 9: Split Main UI Controller and Graph Drawer

### Objective

Prepare UI architecture for the later `Limiter | Firewall` top-level split.

### Tasks

1. Move central `UiMessage` dispatch and polling lifecycle from `window.rs`
   into `app_controller.rs`.
2. Keep `window.rs` focused on composing views and top-level navigation.
3. Split `network_drawer.rs` into graph model and GTK graph presentation if
   both responsibilities are currently mixed.
4. Keep application/global views focused on limiter UI.
5. Define an explicit future extension point for a Firewall page, but do not
   implement Firewall in this refactoring.

### Acceptance Criteria

- adding a new top-level Firewall view will not require editing every limiter
  component
- graph data model can be tested without GTK drawing
- snapshot dispatch does not directly manipulate private widgets across views

### Manual Gate

Complete UI visual and graph smoke test.

### Suggested Commit

```text
Separate main UI controller and network graph model
```

## Phase 10: Final Dependency and API Cleanup

### Objective

Remove temporary compatibility layers and document the resulting architecture.

### Tasks

- remove obsolete re-exports introduced during migration
- reduce unnecessary `pub(crate)` visibility
- remove duplicate helpers
- review dependency lists in each `Cargo.toml`
- ensure no crate depends on a higher-level adapter
- update `docs/architecture.md`
- add a module ownership/dependency diagram
- record remaining intentional technical debt

### Dependency Audit Commands

```bash
cargo tree --workspace
rg 'Command::new|std::process' crates/netcenter-core
rg 'zbus|gtk|adw' crates/netcenter-core crates/netcenter-system
rg 'pub\\(crate\\)' crates/netcenterd/src crates/netcenter-ui/src
```

### Acceptance Criteria

- Core is pure
- runtime adapters have explicit ownership
- D-Bus and GTK are boundary layers
- service workflows are testable without D-Bus headers
- major modules have a concise documented responsibility
- architecture documentation matches implementation

### Suggested Commit

```text
Document refactored module boundaries
```

## 8. Testing and Verification Matrix Per Phase

### Always Required

```bash
cargo fmt --all -- --check
git diff --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Required When Packaging or D-Bus Files Change

```bash
xmllint --noout \
  packaging/io.github.netcenter.NetCenter1.conf \
  packaging/io.github.netcenter.policy

sudo just install-runtime-files
sudo systemctl restart netcenterd
```

### Required When Cleanup or Enforcement Lifecycle Changes

- pause enforcement
- verify limits disappear
- resume enforcement
- verify limits immediately return
- UI cleanup with daemon running
- offline CLI cleanup twice
- verify foreign ingress configuration remains untouched

### Required When Traffic Control Changes

- global upload TCP
- global download TCP
- app upload Chrome
- app upload Steam
- app download Chrome
- app download Steam
- simultaneous global and app download
- VPN/default-interface switch
- daemon restart
- Wi-Fi reconnect
- cleanup

### Required When Application Collection Changes

- start app after daemon/UI
- stop and restart app
- Steam child processes
- Chrome child processes
- UDP/QUIC flow detection
- loopback exclusion
- application graph behavior

### Required When UI Structure Changes

- visual comparison
- Global and Apps popovers
- app sorting
- settings pages
- backend switch/restart
- diagnostics copy
- cleanup confirmation/result
- pause banner and Resume button
- graph drawer

## 9. Refactoring Metrics

Metrics are guides, not hard goals.

Useful outcomes:

- `netcenter-core` contains zero process execution
- `netcenterctl/main.rs` becomes primarily dispatch code
- D-Bus methods delegate to service workflows
- Settings features own their internal widgets
- traffic-control command details do not leak into daemon service workflows
- fewer `pub(crate)` fields used solely to let unrelated modules bypass an API
- tests reside beside their owned behavior

Do not optimize for an arbitrary maximum file length. A cohesive 700-line
module is preferable to several tightly coupled 150-line modules.

## 10. Explicit Anti-Goals

Do not perform these changes as part of this refactoring:

- Firewall implementation
- replacing CLI tools with Netlink
- changing bandwidth semantics
- changing eBPF program behavior
- changing D-Bus service/interface/member names
- redesigning persisted state format
- redesigning the UI
- changing Polkit authorization behavior
- adding a dependency-injection framework
- converting every error to `thiserror`/`anyhow` in one pass
- converting all JSON D-Bus values to typed values in one pass
- broad async runtime redesign
- performance optimization without measurement

These may be future projects after the architecture is clearer.

## 11. Instructions for DeepSeek

For each phase, DeepSeek must:

1. Read this plan and the relevant source modules before editing.
2. State the exact responsibility being extracted.
3. List files to be added, moved, and modified.
4. Identify existing tests that protect the move.
5. Add characterization tests first when behavior is insufficiently covered.
6. Make the smallest behavior-preserving move.
7. Avoid unrelated formatting or renaming.
8. Run targeted tests during the phase.
9. Run the full quality gate before declaring completion.
10. Report:
    - changed files
    - old and new responsibility boundaries
    - dependency changes
    - tests moved or added
    - all command results
    - manual smoke tests still required
11. Do not commit unless explicitly requested.
12. Stop and report instead of guessing if a change may alter kernel command
    order, ownership boundaries, D-Bus compatibility, or persisted state.

Required completion format for each phase:

```text
Phase:
Responsibility extracted:
Changed files:
Dependency direction before:
Dependency direction after:
Behavioral changes:
Tests moved:
Tests added:
Automated checks:
Manual tests required:
Known follow-up:
```

## 12. Recommended Execution Order

The recommended order balances architectural value and regression risk:

```text
0. Safety baseline
1. Pure Core + shared cleanup runtime
2. netcenterctl modularization
3. UI client/config separation
4. Settings feature split
5. Daemon D-Bus/service separation
6. Sampling/reconciliation separation
7. Traffic-control split
8. Application collection/enforcement split
9. UI controller/graph split
10. Final dependency cleanup and architecture docs
```

Do not begin Phase 7 merely because `traffic_control.rs` is the largest file.
It is the most behavior-sensitive part of the system and should be refactored
only after its callers and tests provide stable boundaries.

## 13. Definition of Done

The refactoring program is complete when:

- all existing behavior remains verified
- all automated checks are green
- `netcenter-core` is a pure shared domain crate
- shared Linux cleanup runtime has an explicit owner
- D-Bus and GTK code are thin boundary layers
- service workflows are independently testable
- traffic-control internals are cohesive behind a stable facade
- CLI concerns are split into focused modules
- Settings and graph UI have cohesive ownership
- `docs/architecture.md` documents actual module and dependency boundaries
- the codebase has a clear extension point for the later Firewall feature

