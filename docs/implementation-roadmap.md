# NetCenter Implementation Roadmap

This document is the operational implementation plan. `PLAN_REVIEWED_V3.md`
remains the broader product and architecture vision; this roadmap defines the
order in which the next features should be implemented and verified.

## Current Baseline

The following behavior is implemented and manually verified:

- global and per-application bandwidth rules
- stable eBPF-assisted application download classification
- global and application download limits under one HTB hierarchy
- route and VPN interface changes
- application telemetry and network graphs
- installed desktop application and system service
- startup crash recovery and deterministic cleanup
- persistent daemon-wide enforcement pause
- optional pause on UI exit and explicit resume from the UI

Changes to this baseline must keep the existing manual download, VPN,
crash-recovery, cleanup, and pause/resume tests passing.

## Delivery Rules

Every phase must:

1. Keep privileged kernel operations inside `netcenterd`.
2. Preserve foreign qdiscs, nftables tables, chains, and rules.
3. Keep persisted state backward compatible or include an explicit migration.
4. Add focused unit tests for new decision logic.
5. Add or update a reproducible manual smoke test.
6. Pass:

```bash
cargo fmt --all -- --check
git diff --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Kernel-facing phases must additionally pass installed-service tests after:

```bash
just install-runtime-files
sudo systemctl restart netcenterd
```

## Phase 1: Finish Settings

### 1.1 Pause Management and Diagnostics

Status: pause on UI exit and resume banner are implemented and manually proven.

Remaining work:

- show `Enforcement: active` or `Enforcement: paused` in `netcenterctl status`
  and `doctor`
- add CLI operations:

```bash
netcenterctl enforcement pause
netcenterctl enforcement resume
```

- make doctor treat absent NetCenter shaping artifacts as expected while paused
- document a dedicated pause/resume manual regression test

Definition of done:

- pause and resume can be understood and controlled without the UI
- doctor clearly distinguishes paused, inactive, degraded, and failed states
- daemon restart while paused does not reinstall limits

### 1.2 Display Units

Add a UI preference for the primary display unit:

- `Mbit/s`
- `MB/s`

Requirements:

- apply consistently to live rates, graphs, rule summaries, and editable limits
- keep persisted rules in bytes per second; this is presentation-only
- use one shared formatter instead of view-specific formatting
- changing the preference updates visible UI without restarting

Definition of done:

- no mixed bit/byte units remain in the main window and graph drawer
- parsing and formatting round-trip tests cover both choices

### 1.3 Graph Preferences

Add settings for:

- visible graph duration
- graph sampling/update interval

Initial supported values:

- duration: `30 s`, `60 s`, `5 min`
- update interval: `1 s`, `2 s`, `5 s`

Constraints:

- do not increase daemon polling frequency below the currently proven interval
  without a measured performance test
- bound retained samples to avoid unbounded UI memory growth
- changing settings must reset or resize graph history predictably

Definition of done:

- graph behavior matches the selected settings
- CPU and memory remain stable during a 30-minute manual run

### 1.4 Startup and Desktop Integration

Decide and implement:

- whether opening the UI while enforcement is paused should leave it paused by
  default or optionally resume automatically
- optional UI autostart for the logged-in desktop session
- whether closing the window exits the UI or keeps a background/tray process

Default safety choices:

- keep enforcement paused until the user explicitly resumes it
- autostart disabled
- closing the main window exits the UI

Autostart must affect only `netcenter-ui`; `netcenterd` remains a separately
managed system service.

### 1.5 Settings Polish

- use one language consistently throughout the UI
- group general, graph, backend, interface, and diagnostics settings clearly
- surface config write failures instead of silently ignoring them
- add safe diagnostic actions where useful, such as opening/copying doctor
  output; destructive cleanup must require explicit confirmation
- add schema versioning or tolerant defaults before adding more UI preferences

Definition of done for Phase 1:

- all settings persist in the XDG user config directory
- invalid or older config files fall back safely
- the settings window contains no prototype-only or nonfunctional controls
- settings have focused automated tests and a documented manual smoke test

## Phase 2: Firewall Architecture

Firewall functionality starts only after Phase 1 is complete.

### Product Shape

The main window receives a top-level mode switch:

```text
Limiter | Firewall
```

The Firewall view uses a left-side target list:

- Global
- applications with active firewall rules
- applications with inactive firewall rules
- applications without firewall rules

The initial rule editor supports:

- target: Global or Application
- direction: Outgoing
- action: Allow or Block
- protocol: TCP, UDP, or Both
- address: IPv4, IPv6, or CIDR
- optional port or port range
- interface: current active, wlan0, lan0, tun0
- enabled state

### Explicit First-Version Boundaries

- use a dedicated `inet netcenter_firewall` nftables table
- never mutate distribution, user, VPN, Docker, Podman, or firewalld tables
- application-specific rules initially support outgoing traffic only
- global incoming rules are deferred until their interaction with existing host
  firewalls is designed and tested
- application-specific incoming rules are not promised because incoming packets
  cannot generally be attributed reliably to an application cgroup
- hostname rules are deferred; nftables filters IP addresses, not stable DNS
  identities
- interactive connection prompts are deferred

### Rule Semantics to Decide Before Coding

Create a firewall architecture document that fixes:

- allow/block priority and conflict resolution
- default policy when no rule matches
- ordering between global and application rules
- IPv4 and IPv6 parity
- loopback, DNS, DHCP, multicast, VPN, and local-container behavior
- port-range validation
- behavior when an application is not running
- atomic rule replacement and rollback
- counters, diagnostics, cleanup, and crash recovery
- persistence schema and migrations

No firewall UI should be implemented before these semantics are documented.

## Phase 3: Firewall MVP

### 3.1 Global Outgoing Block Rules

Implement and prove global outgoing block rules for:

- IPv4 and IPv6 addresses/CIDRs
- TCP and UDP
- optional destination ports

Required safety behavior:

- rules are applied atomically
- failed apply keeps the last working ruleset
- cleanup removes only `inet netcenter_firewall`
- doctor reports active backend, rule count, and packet counters

### 3.2 Application Outgoing Block Rules

Use cgroup-v2 application identities already established by limiter rules.

Requirements:

- precise cgroup matches only
- no broad `app.slice` fallback that affects unrelated applications
- rules become pending when the application is not running
- newly started applications are picked up without UI restart
- multiple application rules can coexist

### 3.3 Allow Rules and Allowlist Mode

Add only after block rules are stable.

Before exposing allowlist mode, implement explicit protections and warnings for:

- DNS
- DHCP
- loopback
- VPN tunnel establishment
- required local-network services

The UI must make it clear when an allowlist can disconnect an application or
the entire host.

## Phase 4: Firewall Expansion

Deferred capabilities:

- hostname rules with resolver-backed IP set refresh and expiry semantics
- global incoming rules
- connection log and per-rule counters
- profiles and import/export
- temporary rules and schedules
- interactive connection prompts

Each capability requires a separate design and test plan before implementation.

## Cross-Cutting Backlog

Keep these visible while implementing the phases above:

- broaden per-application download testing across browsers, launchers, VPNs,
  IPv6, UDP, and QUIC
- reduce repeated synchronous `/proc`, `tc`, `ip`, and `nft` work where measured
  performance warrants it
- introduce structured errors where clients need to distinguish transient,
  authorization, validation, and kernel-state failures
- keep doctor output compact by default and detailed under `--verbose`
- add integration tests in isolated network namespaces when the firewall backend
  begins

## Immediate Next Task

Implement Phase 1.1: expose enforcement pause state and pause/resume operations
through `netcenterctl`, update doctor semantics, and document the regression
test. Do not begin firewall implementation before all Phase 1 settings work is
complete.
