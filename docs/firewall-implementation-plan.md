# NetCenter Firewall Implementation Plan

This document defines the planned path from the current UI-only firewall
prototype to a real, tested firewall feature. It is intentionally detailed so
that implementation work can be split across agents without losing architectural
boundaries or safety guarantees.

## Current State

NetCenter currently has a committed firewall UI prototype in `netcenter-ui`.
The prototype provides:

- a top-level `Firewall` tab
- a left-side target list with `Global` and applications
- a rule editor with action, protocol, host/IP/CIDR, and port input
- a mock connection log
- separated mock data in `crates/netcenter-ui/src/firewall/mock_data.rs`
- UI-free model primitives in `crates/netcenter-ui/src/firewall/model.rs`
- user-facing validation for port and host/IP/CIDR inputs
- a visible preview banner making clear that no real rules are enforced

The prototype deliberately does not:

- persist firewall rules
- call D-Bus for firewall operations
- mutate nftables
- enforce application or global firewall behavior
- expose CLI firewall commands
- report firewall status in doctor/diagnostics

## Primary Goal

Implement firewall functionality that lets users define global and per-application
network allow/block rules while preserving NetCenter's existing guarantees:

- no unexpected mutation of foreign network state
- explicit ownership of all kernel artifacts
- clear diagnostics and cleanup behavior
- robust persistence and restart recovery
- no UI-only rule model divergence from daemon behavior
- no hidden enforcement when the UI still presents a prototype state

## Non-Goals For The First Real Firewall Milestone

Do not implement these in the first production milestone:

- packet payload inspection
- URL/path filtering
- TLS SNI filtering
- DNS filtering as a separate feature
- per-user firewall policies
- inbound server-management UX beyond basic global/app direction fields
- interactive prompts per connection
- persistent live connection history
- netlink/nftables library rewrite
- replacing the limiter's current `tc`, `ip`, `nft`, or `bpftool` command wrappers
- moving existing limiter traffic-control code while firewall is being added

These can be revisited later, but they must not be mixed into the first
implementation.

Three previously deferred areas are now explicitly part of the planned scope
and must each be implemented as a separate milestone:

- inbound and both-direction firewall enforcement (Milestone 10)
- hostname background DNS refresh and stale-resolution detection (Milestone 11)
- live rule counters and firewall event logging (Milestone 12)

All three milestones are implemented: inbound/both rules are enforced for
global and application targets, hostname rules refresh in the background with
visible stale status, and the UI shows live rule counters plus a real
rule-match activity feed.

## Architectural Principles

Follow the dependency direction already established after the refactor:

```text
netcenter-ui       -> netcenter-core
netcenterctl       -> netcenter-system -> netcenter-core
netcenterd         -> netcenter-system -> netcenter-core
netcenterd         -> netcenter-core
```

Strict boundaries:

- `netcenter-core`: pure domain types, validation, serialization, planning
  models, and pure parsers. No OS mutation. No `std::process`, `tokio`, `zbus`,
  `gtk`, or `adw`.
- `netcenter-system`: shared Linux runtime helpers only when they are useful to
  both daemon and CLI. No UI, no D-Bus.
- `netcenterd`: privileged enforcement, persistence, D-Bus methods, Polkit,
  startup restore, cleanup, diagnostics.
- `netcenterctl`: administrative commands and diagnostics presentation.
- `netcenter-ui`: presentation and user interaction only.

Firewall implementation must not put GTK types into shared firewall models.
Firewall implementation must not keep a second copy of the domain model in the
UI once the daemon consumes firewall rules.

## Safety Requirements

Firewall rules can block network access. Treat this feature as higher risk than
bandwidth limiting.

Required behavior:

1. Firewall enforcement is opt-in.
2. Existing limiter behavior must not regress.
3. Cleanup must remove only NetCenter-owned firewall artifacts.
4. Startup recovery must not remove foreign nftables tables/chains/rules.
5. Invalid or partially applied firewall rules must fail closed only when the
   user explicitly requested blocking behavior. Internal setup failures should
   leave enforcement inactive and report an actionable error.
6. App rules must not accidentally match broad cgroups like `/` or broad
   `app.slice` paths that would affect unrelated apps.
7. Hostname rules must never silently become stale without visible status.
8. The UI must display whether firewall enforcement is active, inactive,
   degraded, failed, or pending.
9. Pausing enforcement from settings must also disable firewall enforcement,
   unless a future setting explicitly separates limiter pause from firewall
   pause.
10. `cleanup-netcenter` must remove firewall artifacts as well as limiter
    artifacts.

## Recommended Milestone Shape

Implement this feature in small milestones. Do not jump directly from UI
prototype to live nftables mutation.

### Milestone 0: Freeze Prototype Boundary

Objective: make sure future work does not accidentally ship mock behavior as real
behavior.

Tasks:

1. Keep the preview banner visible until D-Bus-backed firewall status exists.
2. Rename mock-specific functions so they cannot be mistaken for real behavior:
   - `generate_mock_log_event`
   - `MOCK_CONNECTIONS`
   - mock rule evaluation helpers
3. Add one UI test or pure helper test ensuring mock rule evaluation is not used
   by daemon/client code.
4. Document in `docs/architecture.md` that the firewall tab is currently UI-only.

Acceptance criteria:

- no daemon, CLI, or core module imports `netcenter-ui::firewall`
- no `nft` commands are generated from UI state
- `cargo test -p netcenter-ui` passes

Suggested commit:

```text
Clarify firewall prototype boundary
```

### Milestone 1: Move Firewall Domain Model To netcenter-core

Objective: establish a shared model before adding persistence or D-Bus.

Current UI model should be migrated from:

```text
crates/netcenter-ui/src/firewall/model.rs
```

to:

```text
crates/netcenter-core/src/firewall.rs
```

Add `pub mod firewall;` and re-exports in `netcenter-core/src/lib.rs`.

#### Proposed Core Types

Use names close to the prototype, but do not blindly copy UI limitations.

```rust
pub enum FirewallTarget {
    Global,
    Application(AppIdentity),
}

pub enum FirewallDirection {
    Outbound,
    Inbound,
    Both,
}

pub enum FirewallAction {
    Allow,
    Block,
}

pub enum FirewallProtocol {
    Tcp,
    Udp,
    Both,
}

pub enum FirewallEndpoint {
    Any,
    Ip(std::net::IpAddr),
    Cidr(IpCidr),
    Hostname(String),
}

pub enum FirewallPortSpec {
    Any,
    Single(u16),
    Range { start: u16, end: u16 },
}

pub struct FirewallRule {
    pub id: String,
    pub target: FirewallTarget,
    pub direction: FirewallDirection,
    pub action: FirewallAction,
    pub protocol: FirewallProtocol,
    pub endpoint: FirewallEndpoint,
    pub port: FirewallPortSpec,
    pub priority: u32,
    pub enabled: bool,
    pub description: Option<String>,
}

pub enum FirewallRuleState {
    Inactive,
    Active,
    Pending,
    Failed,
    Degraded,
    Unsupported,
    Stale,
}

pub struct FirewallRuleStatus {
    pub rule_id: String,
    pub state: FirewallRuleState,
    pub message: Option<String>,
}
```

Notes:

- Do not keep `port: Option<String>` in the shared model.
- Do not keep `ip_cidr: Option<String>` in the shared model.
- Parsing functions may accept strings, but stored rules should be structured.
- If adding an `IpCidr` type manually is too much, use a small internal enum:

```rust
pub enum IpCidr {
    V4 { addr: std::net::Ipv4Addr, prefix: u8 },
    V6 { addr: std::net::Ipv6Addr, prefix: u8 },
}
```

Avoid bringing a new dependency unless it materially reduces risk.

#### Parser And Validator Functions

Add pure functions:

```rust
pub fn parse_firewall_port(input: &str) -> Result<FirewallPortSpec, String>;
pub fn parse_firewall_endpoint(input: &str) -> Result<FirewallEndpoint, String>;
pub fn validate_firewall_rule(rule: &FirewallRule) -> Result<(), String>;
pub fn firewall_rule_id(target: &FirewallTarget, nonce_or_hash: &str) -> String;
```

Validation rules:

- empty endpoint means `Any`
- empty port means `Any`
- port `0` rejected
- ranges must be `start <= end`
- IPv4 CIDR prefix range: `0..=32`
- IPv6 CIDR prefix range: `0..=128`
- hostnames must be normalized to lowercase
- hostnames should reject whitespace, empty labels, leading/trailing dash labels,
  and overly long labels
- `Both` direction or protocol may be accepted in the model, but enforcement
  planning must expand it into concrete nftables rules

#### Serialization Compatibility

The model must derive:

```rust
Serialize, Deserialize, Clone, Debug, PartialEq, Eq
```

Use `#[serde(default)]` carefully for fields added after the first release.

Acceptance criteria:

- `netcenter-core` remains pure
- old UI model imports are removed or converted to core imports
- validator tests move to `netcenter-core`
- UI still runs as prototype with the shared model
- no daemon behavior changes

Tests:

- parse empty endpoint
- parse IPv4
- parse IPv6
- parse IPv4 CIDR
- parse IPv6 CIDR
- reject bad CIDR masks
- parse hostname normalization
- reject invalid hostnames
- parse empty port
- parse single port
- parse port range
- reject port 0
- reject reversed range
- serialize/deserialize representative rules

Suggested commit:

```text
Move firewall domain model to netcenter-core
```

### Milestone 2: Firewall Persistence Without Enforcement

Objective: persist firewall rules through the daemon without touching nftables.

#### State Design

Extend `PersistentState` in `netcenterd/src/state.rs`:

```rust
pub struct PersistentState {
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    #[serde(default)]
    pub firewall_enforcement_enabled: bool,
    #[serde(default)]
    pub enforcement_paused: bool,
    #[serde(default)]
    pub download_backend_mode: DownloadBackendMode,
}
```

Add matching fields to `DaemonState`.

Recommendation:

- Keep firewall rules in the same state file initially to preserve the current
  atomic write path.
- Consider a separate `firewall-rules.json` only if firewall state grows enough
  to require independent backup/import/export.

Migration requirements:

- legacy state containing only `rules` must load
- existing state without `firewall_rules` must load with an empty vector
- `save()` must preserve limiter rules, paused state, backend mode, and firewall
  rules

#### D-Bus Methods

Add daemon D-Bus methods, but do not enforce yet:

```text
GetFirewallRules() -> String
SetFirewallRule(rule_json: String) -> bool
RemoveFirewallRule(rule_id: String) -> bool
SetFirewallRuleEnabled(rule_id: String, enabled: bool) -> bool
GetFirewallStatus() -> String
```

Return JSON strings for consistency with the current D-Bus boundary. Do not
redesign typed D-Bus in this feature.

`GetFirewallStatus()` should return a serializable status object:

```rust
pub struct FirewallStatus {
    pub enforcement_supported: bool,
    pub enforcement_enabled: bool,
    pub active: bool,
    pub backend: String,
    pub rule_statuses: Vec<FirewallRuleStatus>,
    pub message: Option<String>,
}
```

Authorization:

- `GetFirewallRules` and `GetFirewallStatus`: normal read policy
- `SetFirewallRule`, `RemoveFirewallRule`, `SetFirewallRuleEnabled`: new Polkit
  action

Suggested Polkit action:

```text
io.github.netcenter.modify-firewall
```

Use `auth_admin_keep`, matching other privileged configuration changes.

Packaging updates:

- `packaging/io.github.netcenter.NetCenter1.conf`
- `packaging/io.github.netcenter.policy`

Acceptance criteria:

- UI can create/update/remove firewall rules via daemon persistence
- daemon restart preserves firewall rules
- no nftables mutation occurs yet
- preview banner remains visible or changes to "Rules saved, enforcement not
  active yet"

Tests:

- legacy state migration
- firewall rule persistence
- remove existing firewall rule
- remove missing firewall rule returns false
- reject invalid firewall JSON
- reject invalid rule fields
- D-Bus methods call authorization
- environment/paused state remains independent

Suggested commit:

```text
Add firewall rule persistence and D-Bus API
```

### Milestone 3: UI Uses D-Bus-Persisted Firewall Rules

Objective: remove in-memory-only rule state from the firewall UI.

Tasks:

1. Extend `netcenter-ui/src/client/proxy.rs` with firewall methods.
2. Add operations in `netcenter-ui/src/client/operations.rs`:
   - fetch firewall rules/status
   - save firewall rule
   - remove firewall rule
   - toggle firewall rule enabled
3. Add `UiMessage` variants in `dbus.rs`:
   - `FirewallSnapshot`
   - `FirewallMutation`
4. Load firewall rules on startup and periodic refresh.
5. Replace the `Rc<RefCell<HashMap<String, Vec<FirewallRule>>>>` as the source
   of truth with snapshot data from the daemon.
6. Keep local UI state only for selected target, dialog input, search query,
   and temporary loading/error state.
7. Keep mock logs clearly separated until real logging exists.

Acceptance criteria:

- creating a firewall rule persists through UI restart
- daemon restart preserves UI-visible firewall rules
- removing a rule updates daemon state
- toggling a rule updates daemon state
- preview banner is still accurate
- no nftables mutation occurs unless Milestone 4 has landed

Tests:

- pure UI helper tests for grouping rules by target
- operation error mapping tests
- serialization/deserialization tests using core model

Manual smoke:

```bash
cargo build --workspace
sudo systemctl restart netcenterd
netcenter-ui
```

Then:

- create a global block rule
- create an app allow rule
- close UI
- reopen UI
- verify rules still exist
- restart daemon
- verify rules still exist

Suggested commit:

```text
Connect firewall UI to persisted daemon rules
```

### Milestone 4: nftables Dry-Run Planner

Objective: produce the exact nftables commands/structure in pure or mockable code
without applying them.

Do not mutate nftables in this milestone.

#### Ownership Model

Use a separate NetCenter-owned table for firewall:

```text
table inet netcenter_firewall
```

Do not reuse the limiter's `inet netcenter` table initially. This avoids
coupling firewall cleanup to limiter upload-marking behavior and makes doctor
output easier to reason about.

Proposed chains:

```text
chain global_output
chain global_input
chain app_output
chain app_input
```

Alternative:

```text
chain output
chain input
```

with rule comments/handle tracking. The split chain approach is easier to debug.

Recommended hooks:

```text
type filter hook output priority filter; policy accept;
type filter hook input priority filter; policy accept;
```

For the first enforcement milestone, prioritize outbound rules. Inbound should
be modelled but can return `Unsupported` until implemented.

#### Rule Planning

Add a new daemon module:

```text
crates/netcenterd/src/firewall/
  mod.rs
  planner.rs
  nft.rs
  status.rs
```

`planner.rs` should convert `Vec<FirewallRule>` plus application cgroup data
into a plan:

```rust
pub struct FirewallNftPlan {
    pub table: String,
    pub chains: Vec<FirewallChainPlan>,
    pub rules: Vec<FirewallNftRulePlan>,
}

pub struct FirewallNftRulePlan {
    pub rule_id: String,
    pub target: FirewallTarget,
    pub chain: String,
    pub argv: Vec<String>,
    pub status: FirewallRuleStatus,
}
```

Important: the planner returns command arguments, not shell strings.

The executor may later pass them as `&[&str]` to `nft`, matching current project
style.

#### nft Rule Shape

Global outbound examples:

```text
ip daddr 1.2.3.4 tcp dport 443 drop comment "netcenter:firewall:<rule-id>"
ip6 daddr 2001:db8::1 udp dport 53 accept comment "netcenter:firewall:<rule-id>"
tcp dport 443 drop comment "netcenter:firewall:<rule-id>"
```

Global inbound examples:

```text
ip saddr 1.2.3.4 tcp sport 443 drop comment "netcenter:firewall:<rule-id>"
```

Application outbound example using cgroupv2:

```text
socket cgroupv2 level <n> "<path>" ip daddr 1.2.3.4 tcp dport 443 drop comment "netcenter:firewall:<rule-id>"
```

The implementation must reuse or centralize the existing cgroup helper logic:

- normalize cgroup path
- derive cgroup candidates
- reject broad app-slice matches
- quote nft string literals safely
- calculate cgroup level

Those helpers currently live in `traffic_control.rs`. Before firewall uses them,
extract them into a shared daemon module, for example:

```text
crates/netcenterd/src/cgroup_match.rs
```

Do not duplicate subtly different cgroup matching logic.

#### Hostname Rules

Hostnames cannot be enforced directly by nftables without resolution.

Milestone 4 should support planning these statuses:

- `Pending`: hostname requires resolution, no resolved addresses yet
- `Active`: hostname resolved to one or more addresses and planned
- `Stale`: hostname was previously resolved but needs refresh
- `Failed`: hostname could not be resolved

Hostname rules are resolved by the daemon when firewall rules are applied. The
planner expands resolved addresses into concrete `ip daddr` / `ip6 daddr`
nftables matches. Failed or empty lookups remain `Pending`. Background DNS
refresh and stale-resolution detection are not implemented yet and are now
planned as Milestone 11.

Acceptance criteria:

- dry-run plan for IP/CIDR/port/protocol/global outbound
- dry-run plan for app outbound using cgroup candidates
- inbound rules return `Unsupported` if not implemented
- hostname rules return `Pending` or a clearly tested resolution status
- no nftables mutation

Tests:

- global block TCP endpoint+port expands to expected argv
- global block UDP endpoint+range expands predictably
- protocol `Both` expands to TCP and UDP rules
- endpoint `Any` omits address match
- port `Any` omits port match
- IPv4 and IPv6 use correct nft selectors
- app rule with precise cgroup produces socket cgroup match
- app rule with broad cgroup is skipped/degraded
- disabled rules do not produce nft commands
- inbound unsupported status is reported clearly

Suggested commit:

```text
Add dry-run planner for firewall nftables rules
```

### Milestone 5: Firewall Enforcement Backend

Objective: safely apply firewall plans to nftables.

#### Runtime Module

Add:

```text
crates/netcenterd/src/firewall/enforcement.rs
```

Responsibilities:

- ensure NetCenter firewall table exists
- ensure owned chains exist
- flush only owned chains
- apply generated rules
- collect per-rule status
- remove owned firewall table during cleanup
- never mutate foreign tables/chains

Recommended apply strategy for first version:

1. Build complete plan.
2. Ensure table and chains.
3. Flush owned chains.
4. Add planned rules.
5. If adding one rule fails, record status but continue applying other rules.
6. If table/chain setup fails, report global firewall failure and leave
   firewall inactive/degraded.

Do not use shell command concatenation. Use argument arrays.

#### Rule Ordering

nftables rule ordering matters.

Initial ordering:

1. lower `priority` value first
2. `Block` before `Allow` for equal priority, unless later UI explicitly models
   default policy and ordered rules
3. stable tie-breaker by rule id

Document this in UI and core tests.

Potential future enhancement:

- explicit drag-and-drop rule ordering
- default policy per target

Do not build drag-and-drop in the first enforcement milestone.

#### Policy Model

Initial policy should remain `accept`.

This means:

- rules are additive filters
- blocking rules block matching traffic
- allow rules only matter if a later "default block" feature is added

This is a critical UX issue: an `Allow` rule in an accept-by-default chain does
not grant anything that was blocked elsewhere unless ordering/default policy is
carefully designed.

Therefore, for the first enforcement milestone:

- either hide/disable `Allow` enforcement while policy is accept-by-default
- or treat `Allow` as a saved placeholder with status `Unsupported`
- or introduce an explicit target default policy (`Allow all except blocked`,
  `Block all except allowed`)

Recommendation:

Implement `default_policy` before enforcing `Allow` rules:

```rust
pub enum FirewallDefaultPolicy {
    Allow,
    Block,
}
```

Per target:

```rust
pub struct FirewallTargetPolicy {
    pub target: FirewallTarget,
    pub outbound_default: FirewallDefaultPolicy,
    pub inbound_default: FirewallDefaultPolicy,
}
```

For Milestone 5, the safest default is:

- global outbound default: Allow
- app outbound default: Allow
- inbound default: Allow/Unsupported until implemented
- `Block` rules enforced
- `Allow` rules visible but marked "only effective with default block policy"
  unless default block is implemented

Acceptance criteria:

- enabling firewall rules creates only `inet netcenter_firewall`
- disabling/removing firewall rules flushes/removes only owned chains/table
- daemon restart restores firewall enforcement
- cleanup removes firewall table
- diagnostics reports firewall status
- limiter functionality unaffected

Tests:

- fake nft binary records expected table/chain/rule commands
- applying empty plan removes or flushes owned firewall state
- failed table creation returns failure
- failed individual rule records degraded status
- cleanup removes `inet netcenter_firewall`
- startup restore applies persisted enabled rules
- paused enforcement skips firewall apply
- resume enforcement reapplies firewall rules

Suggested commit:

```text
Implement nftables firewall enforcement backend
```

### Milestone 7: Diagnostics, Doctor, Cleanup, And Recovery

Objective: make firewall behavior inspectable and recoverable before broad use.

Status: implemented.

#### Diagnostics

Extend daemon diagnostics:

- firewall configured/enabled
- firewall table present/missing
- owned chains present/missing
- rule count by chain
- per-rule status summary
- stale hostname resolutions
- unsupported inbound/default-policy cases

Extend `ServiceDiagnostics` in `netcenter-core` only if it remains pure and
general. Otherwise add a firewall-specific diagnostics model in core.

Doctor output should include a compact section:

```text
Firewall
OK   Backend: nftables
OK   Enforcement: active
OK   Rules: 3 active, 1 pending
INFO Hostname rule example.com pending DNS refresh
```

`--verbose` should include:

- `nft list table inet netcenter_firewall`
- per-rule status
- planned vs installed rule counts where possible

#### Cleanup

Extend shared cleanup in `netcenter-system`:

- delete `table inet netcenter_firewall`
- report absent state as `INFO`
- preserve all foreign tables
- include firewall cleanup in both CLI cleanup and daemon cleanup/pause paths

#### Startup Recovery

Extend startup reconciliation:

- detect stale `inet netcenter_firewall`
- if firewall enforcement is disabled or paused, remove owned firewall table
- if firewall enforcement is enabled, reconcile by reapplying from persisted
  state rather than preserving stale table contents

Acceptance criteria:

- `netcenterctl doctor` reports firewall section
- `netcenterctl doctor --verbose` reports useful nftables state
- `netcenterctl doctor cleanup-netcenter` removes firewall artifacts
- paused diagnostics do not report missing firewall artifacts as errors
- cleanup is idempotent
- `SetEnforcementPaused(true)` clears firewall runtime artifacts and suppresses
  firewall missing-artifact errors while paused

Tests:

- parser detects firewall table present/missing
- diagnostics suppresses firewall artifact errors while paused
- cleanup removes firewall table
- cleanup absent state is not failure
- startup recovery removes stale table when disabled
- startup recovery reapplies when enabled

Suggested commit:

```text
Add firewall diagnostics and cleanup integration
```

### Milestone 8: Replace Mock Logs With Real Firewall Events Or Remove Them

Objective: avoid misleading users with fake logs once enforcement is real.

Status: implemented for the first enforcement release by removing productive
mock log generation and replacing it with an explicit status note that live
connection logging is not implemented yet. Mock data is now compiled only in
tests.

Options:

1. Remove Monitor/Logging from the first real firewall release.
2. Keep it as "recent rule matches" only if nftables counters can be read and
   attributed clearly.
3. Implement a separate event stream later.

Recommendation:

For the first enforcement release, remove fake periodic logs and replace the
section with:

- rule counters
- last refreshed time
- "live connection logging is not implemented yet"

Live rule counters and an explicit event stream are now in scope and scheduled
as Milestone 12; this interim state remains valid until that milestone lands.

Why:

- nftables counters are reliable for rule hit counts
- live event logging requires a separate design
- fake logs become actively harmful once users expect enforcement truth

Acceptance criteria:

- no mock log generation in enforcement builds
- UI does not claim live logging unless real data exists
- mock data remains only behind explicit development/prototype code if retained

Suggested commit:

```text
Replace firewall mock logs with rule status counters
```

### Milestone 9: CLI Firewall Commands

Objective: make firewall manageable without the UI.

Status: implemented for persisted rule management and status/preview output.

Add CLI commands only after daemon persistence/enforcement exists.

Suggested command shape:

```text
netcenterctl firewall list
netcenterctl firewall status
netcenterctl firewall add --target global --action block --protocol tcp --host example.com --port 443
netcenterctl firewall add --app "Google Chrome" --action block --protocol udp --host 1.1.1.1 --port 53
netcenterctl firewall remove <rule-id>
netcenterctl firewall enable <rule-id>
netcenterctl firewall disable <rule-id>
netcenterctl firewall preview
```

Implemented command shape:

```text
netcenterctl firewall list
netcenterctl firewall status
netcenterctl firewall add --target global --action block --direction outbound --protocol udp --host 8.8.8.8 --port 53
netcenterctl firewall add --app "Google Chrome" --action block --protocol udp --host 1.1.1.1 --port 53
netcenterctl firewall remove <rule-id>
netcenterctl firewall enable <rule-id>
netcenterctl firewall disable <rule-id>
netcenterctl firewall preview
```

Keep CLI output script-friendly enough:

- normal mode: readable summary
- `--json` can be added later if desired

Acceptance criteria:

- CLI uses the same D-Bus API as UI
- CLI never writes daemon state files directly
- CLI validation uses `netcenter-core`

Tests:

- clap command parsing
- rule construction from args
- validation failures
- output formatting

Suggested commit:

```text
Add netcenterctl firewall commands
```

## Key Design Decisions To Make Before Enforcement

These decisions must be explicit before Milestone 5 starts.

### Decision 1: Default Policy

Question:

- Is firewall primarily "allow all except blocked", or should users be able to
  switch targets into "block all except allowed"?

Recommended first version:

- implement block rules with accept default
- keep allow rules as future-ready UI/model but mark them inactive/unsupported
  unless default-block policy exists

Reason:

- "Allow" in an accept-by-default firewall is misleading
- default-block can break networking very quickly
- users need clear feedback before default-block exists

### Decision 2: Inbound Rules

Question:

- Should inbound rules be enforced in the first version?

Recommended first version:

- model inbound direction
- show it as `Unsupported` or hide it in UI
- implement outbound first

Update: full inbound and both-direction enforcement is now implemented for
global AND per-application targets (app inbound uses `socket cgroupv2`
matching on the input hook; see Milestone 10).

Reason:

- the main user scenario is controlling app egress
- inbound matching for app ownership is more complex and less common for desktop
  apps

### Decision 3: Hostnames

Question:

- Should hostname rules be accepted before DNS resolution infrastructure exists?

Recommended first version:

- allow saving hostname rules
- show them as `Pending` until resolved
- enforce only resolved IP/CIDR rules
- add a visible status for hostname rules

Alternative:

- reject hostnames until DNS resolution is implemented

Do not silently resolve once at creation and forget the hostname. That creates
stale security behavior.

### Decision 4: Table Ownership

Question:

- Reuse `inet netcenter` or create `inet netcenter_firewall`?

Recommended:

- create `inet netcenter_firewall`

Reason:

- clearer doctor output
- safer cleanup
- less coupling to app upload nft mark chain
- easier to disable firewall without affecting limiter

### Decision 5: App Matching

Question:

- Use cgroupv2 socket matching for application firewall rules?

Recommended:

- yes, reuse existing cgroup matching logic

Reason:

- consistent with upload limiter
- avoids reactive port tracking
- works better with modern dynamic protocols

Required guard:

- never enforce broad `/`, user slice, or broad app-slice cgroups

## Data Flow Target State

### UI Save Flow

```text
Firewall dialog input
  -> netcenter-core parser/validator
  -> FirewallRule JSON
  -> D-Bus SetFirewallRule
  -> daemon validates again
  -> daemon persists atomically
  -> daemon applies if enforcement active
  -> daemon returns status
  -> UI refreshes snapshot/status
```

### Daemon Startup Flow

```text
load DaemonState
  -> initialize limiter backend
  -> startup reconciliation
  -> if enforcement_paused:
       skip limiter and firewall apply
     else:
       restore limiter rules
       restore firewall rules if firewall enforcement enabled
  -> register D-Bus
```

### Cleanup Flow

```text
cleanup-netcenter
  -> remove limiter artifacts
  -> remove eBPF pins/hooks as configured
  -> delete inet netcenter_firewall
  -> preserve foreign nftables tables/chains
  -> report absent artifacts as non-fatal
```

## Testing Strategy

### Always Run After Each Milestone

```bash
cargo fmt --all -- --check
git diff --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

If packaging changes:

```bash
xmllint --noout packaging/*.xml
```

If BPF-related files are touched:

```bash
just build-bpf-mark
```

### Unit Tests

Core:

- model parsing
- validation
- serialization
- rule status formatting
- nft plan model if kept pure

Daemon:

- state migration
- D-Bus validation
- Polkit action selection
- planner output
- fake `nft` execution
- cleanup
- startup reconciliation
- paused behavior

UI:

- grouping/sorting firewall targets
- dialog validation helpers
- operation error mapping
- snapshot-to-view model conversion

CLI:

- argument parsing
- rule construction
- output formatting

### Manual Smoke Tests

Run only after enforcement milestone lands.

#### Preparation

```bash
cargo build --workspace
sudo just install-runtime-files
sudo systemctl restart netcenterd
sudo netcenterctl doctor cleanup-netcenter
sudo systemctl restart netcenterd
```

#### Baseline

```bash
sudo netcenterctl doctor --verbose
nft list tables
```

Expected:

- daemon online
- limiter state sane
- firewall inactive or empty before rules
- no unexpected foreign table mutation

#### Global Outbound Block

1. Add a global outbound block rule for a controlled test IP and port.
2. Verify connection fails.
3. Remove rule.
4. Verify connection succeeds again.

Use a controlled server where possible. Do not bake private hostnames into docs
or tests.

#### App Outbound Block

1. Add a Chrome outbound block for a specific test endpoint.
2. Verify Chrome is blocked for that endpoint.
3. Verify another app is not blocked for that endpoint.
4. Remove rule and verify recovery.

#### Limiter Coexistence

1. Enable global download limit.
2. Enable app download limit.
3. Enable firewall block rule.
4. Verify limiter still works.
5. Verify firewall rule still works.

#### Pause/Resume

1. Enable a firewall rule.
2. Pause enforcement via settings.
3. Verify firewall artifact is inactive/removed.
4. Resume enforcement.
5. Verify firewall rule is restored.

#### Daemon Restart

1. Enable firewall rule.
2. Restart `netcenterd`.
3. Verify rule still enforced.
4. Run doctor.

#### Cleanup

```bash
sudo netcenterctl doctor cleanup-netcenter
sudo netcenterctl doctor --verbose
sudo nft list table inet netcenter_firewall
```

Expected:

- cleanup reports firewall table removed or absent
- doctor does not report stale firewall enforcement
- `nft list table inet netcenter_firewall` fails because table is absent

#### VPN

1. Connect VPN.
2. Verify default interface changes if applicable.
3. Verify firewall rules still target output/input hooks correctly.
4. Verify limiter behavior remains as documented.

Firewall nftables output hooks are not tied to a physical interface by default,
so VPN behavior may be more stable than limiter IFB behavior. Still test it.

#### IPv6

1. Add IPv6 block rule.
2. Verify IPv6 traffic is blocked.
3. Verify IPv4 traffic is unaffected unless rule says `Any`/Both.

If IPv6 cannot be tested locally, document as pending.

## Failure And Rollback Requirements

The daemon must remain recoverable from every partial state.

Required rollback operations:

```bash
sudo netcenterctl doctor cleanup-netcenter
sudo systemctl restart netcenterd
```

Additional nft-only manual emergency cleanup:

```bash
sudo nft delete table inet netcenter_firewall
```

Do not require users to know rule handles for NetCenter-owned firewall cleanup.

If firewall enforcement setup fails:

- daemon should keep running
- rule status should become `Failed` or `Degraded`
- UI should show actionable error
- limiter rules should remain intact

If `nft` is unavailable:

- firewall status should report unsupported
- persisted rules should remain saved
- no daemon crash unless a future explicit "firewall required" mode exists

## Security Notes

### Hostname Rules

Hostname rules are not equivalent to browser URL blocking.

They operate on resolved IP addresses. CDNs, DNS changes, split-horizon DNS, and
DoH can all affect behavior. The UI must eventually explain this.

### Allow Rules

Allow rules are dangerous to misrepresent. With an accept default policy, allow
rules do not meaningfully do anything unless they are ordered before broader
block rules or a default-block policy exists.

Before exposing allow rules as active enforcement, implement explicit rule
ordering/default policy semantics.

### Application Identity

App firewall rules depend on cgroup identity. Broad cgroups must be skipped for
safety, even if that makes the rule `Pending` or `Degraded`.

### Lockout Risk

Global outbound block rules can break:

- package managers
- DNS
- VPN clients
- captive portal handling
- NetCenter's own diagnostics

Do not add a global default-block mode without a clear recovery UX.

## Documentation Updates Required

Update these files as milestones land:

- `docs/architecture.md`
  - module layout
  - firewall table/chain ownership
  - technical debt changes
- `docs/manual-smoke-tests.md`
  - firewall smoke tests
- `docs/network-verification-matrix.md`
  - firewall cases for TCP/UDP, IPv4/IPv6, VPN, app/global
- `README.md`
  - user-facing firewall feature once enforcement exists
- packaging docs or service notes if capabilities/policies change

## Packaging Updates Required

Likely changes:

- `packaging/io.github.netcenter.NetCenter1.conf`
  - add firewall D-Bus members
- `packaging/io.github.netcenter.policy`
  - add `io.github.netcenter.modify-firewall`
- `packaging/netcenterd.service`
  - verify existing capabilities are sufficient

Existing capabilities probably cover nftables via `CAP_NET_ADMIN`, but verify
with the installed service:

```bash
sudo systemctl cat netcenterd | grep -E 'Capability|NETCENTER'
```

Do not add broader capabilities unless a failing manual test proves they are
needed.

## Suggested Implementation Order Summary

1. Clarify firewall prototype boundary.
2. Move firewall model to `netcenter-core`.
3. Add daemon persistence and D-Bus API without enforcement.
4. Connect UI to persisted daemon firewall rules.
5. Add nftables dry-run planner.
6. Add enforcement backend.
7. Add diagnostics, doctor, cleanup, and startup recovery.
8. Replace mock logs with real counters/status or remove them.
9. Add CLI firewall commands.
10. Update docs and manual smoke-test matrix.
11. Enforce inbound and both-direction firewall rules.
12. Add hostname background DNS refresh and stale detection.
13. Replace status notes with live rule counters and event logging.

## Stop Conditions

Stop and review before continuing if any of these happen:

- a firewall change requires modifying limiter `traffic_control.rs` broadly
- a rule can block all traffic without a visible recovery path
- cleanup touches a non-NetCenter nftables table
- app matching requires broad cgroup matches
- hostname rules are enforced without status for resolution freshness
- UI and daemon use different firewall rule structs
- tests require root privileges for normal `cargo test`
- `cargo clippy --workspace --all-targets -- -D warnings` fails

## First Task For The Next Agent

Start with Milestone 1 unless the prototype needs more UI review.

Concrete instructions:

1. Create `crates/netcenter-core/src/firewall.rs`.
2. Move pure firewall enums, structs, parsers, and validators from
   `netcenter-ui` into `netcenter-core`.
3. Replace UI imports with `netcenter_core::*` re-exports.
4. Keep `FirewallAppRow` and all GTK state in `firewall_view.rs`.
5. Keep mock data in `netcenter-ui`, but make it depend on core firewall types.
6. Add comprehensive core unit tests.
7. Do not add persistence, D-Bus, or nftables in the same commit.
8. Run:

```bash
cargo fmt --all -- --check
git diff --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Expected result:

- firewall prototype still works
- shared firewall model is ready for daemon persistence

## Milestone 6: ICMP, ICMPv6, and Any Protocol Support (Completed)

Objective: Extend firewall rules to support protocol-independent rules, ICMPv4, and ICMPv6.

### Implemented Semantics:
- `Tcp`, `Udp`, and `Both` (strictly TCP + UDP) allow specifying ports.
- `Icmp` (ICMPv4), `Icmpv6` (ICMPv6), and `Any` (all protocols) require `FirewallPortSpec::Any`. Attempting to set ports with these protocols results in validation failure.
- Family validation: `Icmp` rules cannot target IPv6 endpoints, and `Icmpv6` rules cannot target IPv4 endpoints.
- Dangerous block confirmation: If a user attempts to configure a `Global` target, `Block` action, `Any` protocol, and `Any` endpoint rule, a confirmation message dialog warns them that all outgoing traffic on their machine will be blocked, prompting for consent.
- Ports field and warning label are dynamically enabled/disabled and configured based on protocol selection.
- Productive UI no longer shows simulated connection log events. The old mock matching logic is retained only in tests.

### Planned nftables syntax:
- ICMP: `meta l4proto icmp` (prepended with `ip daddr <ip>` if set)
- ICMPv6: `meta l4proto ipv6-icmp` (prepended with `ip6 daddr <ip>` if set)
- Any: omit protocol checks (prepended with `ip daddr <ip>` or `ip6 daddr <ip>` if endpoint is specified)

## Milestone 10: Inbound And Both-Direction Enforcement

Status: implemented for global and per-application targets.

Objective: enforce inbound (`Inbound`) and both-direction (`Both`) firewall
rules in the owned `inet netcenter_firewall` table instead of reporting them
as `Unsupported`.

Application-target semantics (implemented):

- app outbound rules use `app_output` with destination selectors
- app inbound rules use `app_input` with source selectors and a
  `socket cgroupv2 level <n> "<path>"` match, reusing the existing cgroup
  candidate helpers
- `Both` expands into an output rule plus an input rule per cgroup candidate
- packets arriving before a socket exists cannot be attributed to the app;
  they fall through to global rules instead of being silently dropped by the
  app rule

Current behavior:

- the planner marks `Inbound` and `Both` rules `Unsupported`
- such rules remain saved but inactive

Semantics:

1. `Inbound` maps to one rule in `global_input` using source matches
   (`ip saddr` / `ip6 saddr`, `sport`).
2. `Both` expands into one outbound rule plus one inbound rule.
3. Family validation: IPv4 endpoints use `ip saddr`, IPv6 endpoints use
   `ip6 saddr`; ICMP rules cannot target IPv6 endpoints and ICMPv6 rules
   cannot target IPv4 endpoints (unchanged from outbound).
4. Application targets: implemented via `socket cgroupv2` matches on the
   input hook with source selectors. Packets that arrive before a socket
   exists cannot be attributed to the app and fall through to global rules;
   this is documented behavior rather than a silent approximation.
5. Enforcement must create and flush `global_input` like other owned chains.

Acceptance criteria:

- global `Block --direction both` produces output and input rules
- global `Inbound` blocks only matching inbound traffic
- app inbound/both rules are planned into `app_input`/`app_output` with
  socket cgroupv2 matches when a precise cgroup exists
- existing outbound behavior unchanged

Tests:

- planner expands `Inbound`/`Both` for TCP, UDP, ICMP, ICMPv6, Any
- family mismatch validation for inbound endpoints
- disabled rules produce no nft commands

Suggested commit:

```text
Enforce inbound and both-direction firewall rules
```

## Milestone 11: Hostname Background Refresh And Stale Detection

Status: implemented.

Objective: keep hostname rules current instead of resolving them only at
apply time.

Implemented behavior:

- the daemon stores resolution metadata (addresses, stale flag) per hostname
- a background task re-resolves every 300 seconds plus deterministic jitter
- failed refreshes after prior success mark rules `Stale` while continuing to
  enforce the last known addresses; never-resolved rules stay `Pending`
- address changes trigger an automatic replan and nftables reapply
- resume from pause triggers an immediate refresh
- doctor reports pending/stale hostname rules; diagnostics emit findings

Tasks:

1. Store resolution metadata per hostname rule: resolved addresses and a
   resolve timestamp.
2. Periodically re-resolve hostname rules with a bounded interval and jitter.
3. Mark rules `Stale` when refresh fails after previously succeeding or when
   resolution returns no addresses; keep `Pending` for never-resolved rules.
4. Replan and reapply nftables rules when resolved addresses change:
   flush owned chains, then apply the updated plan.
5. Surface stale/pending states in `GetFirewallStatus`, doctor output, and UI.
6. Respect pause state: no refresh while enforcement is paused; resume
   triggers an immediate refresh.

Acceptance criteria:

- DNS answer changes update nft rules without user action
- failing refresh transitions `Active` -> `Stale` with message
- doctor reports stale/pending hostname rules
- pause suppresses refresh; resume refreshes immediately
- cleanup does not touch foreign tables

Suggested commit:

```text
Add hostname background refresh and stale detection
```

## Milestone 12: Live Rule Counters And Firewall Event Logging

Status: implemented for rule hit counters.

Objective: replace the static "live connection logging is not implemented
yet" note with real rule hit counters from nftables.

Implemented behavior:

- every planned firewall rule carries a `counter` statement
- `GetFirewallStatus` returns per-rule packet/byte counts mapped through the
  `netcenter:firewall:<id>` comments, with a refresh timestamp
- counter reads are rate-limited to one `nft` call every 2 seconds and are
  skipped entirely while enforcement is inactive
- the UI monitor section shows live per-rule hit counts

Follow-up (implemented): a daemon sampler diffs consecutive counter snapshots
every 5 seconds and records real rule-match events in a bounded 200-entry
ring store. Events are exposed via `GetFirewallEvents` (D-Bus),
`netcenterctl firewall events`, and a live activity feed in the UI monitor.
This replaces the static "not implemented" note with genuine data; full
per-connection logging with payloads remains future work.

Tasks:

1. Add a `counter` statement to every planned firewall rule.
2. Read counters periodically by parsing
   `nft list table inet netcenter_firewall` output with a pure parser that
   maps rules to IDs via their `netcenter:firewall:<id>` comment.
3. Expose per-rule hit counts through `FirewallStatus`/D-Bus and show them in
   the UI monitor section together with a last-refreshed timestamp.
4. Rate-limit counter reads; skip reads while enforcement is inactive.

Acceptance criteria:

- every installed rule carries a counter
- parser maps comments to byte/packet counts
- UI shows live per-rule hit counts instead of the static note
- no reads while firewall is inactive; reads are rate-limited

Suggested commit:

```text
Add live firewall rule hit counters
```
