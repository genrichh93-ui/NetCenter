# NetCenter Development Plan - reviewed and expanded v3

## Goal

NetCenter is a Linux desktop application for monitoring and limiting network
bandwidth. It focuses on the convenient bandwidth-control part of NetLimiter,
not on becoming a full clone.

The first product goal is:

- show current upload and download rates per application
- apply global upload and download limits
- apply upload and download limits per application where Linux can enforce them
  reliably
- enable, disable, and persist limits through a polished GUI
- explain degraded or approximate behavior clearly instead of pretending that all
  traffic types can be shaped perfectly

The visual direction is a native Linux system utility similar to Mission Center:
GTK4, Libadwaita, a compact application list, clear rate columns, direct
controls, and a low-noise system-utility feel. NetCenter is an independent
project and should not copy Mission Center code, assets, or layouts unless the
license choice intentionally allows that.


## V2 Update Summary

This version incorporates the second technical review with one important
correction: `tcx` should be treated as the preferred modern eBPF attachment
mechanism for TC classifier programs, not as a replacement for Linux Traffic
Control queueing disciplines. Real shaping still requires qdiscs such as CAKE,
FQ-CoDel, HTB, or TBF where queueing is needed.

Accepted additions:

- Prefer `aya` for Rust-native eBPF experiments and loaders.
- Prefer TCX/BPF links for TC eBPF attachment on supported kernels.
- Keep netlink/clsact attachment as a fallback and diagnostic comparison path.
- Add IFB-based ingress redirection as the primary global download-shaping
  experiment.
- Split control IPC and telemetry IPC: D-Bus for RPC/authorization, a Unix
  domain socket stream for high-frequency live rates after bootstrap.
- Subscribe to systemd unit/scope changes where available, with fallback scans.
- Add graceful cleanup through RAII, signal handling, startup cleanup, and an
  emergency CLI cleanup path.
- Add explicit loopback, IPv6 privacy-address, and local container/Flatpak edge
  cases.


## V3 Update Summary

This version incorporates the third technical review. The additions are useful,
but they should be implemented with precise semantics rather than broad promises:

- Harden telemetry access with Unix peer credentials and logind session checks.
- Pin selected BPF maps under `/sys/fs/bpf/netcenter/` so counters and rule state
  can survive daemon restarts where this is intentional and safe.
- Treat pinned BPF links as an explicit design choice: useful for seamless
  restart, risky if ownership/adoption and cleanup are not perfect.
- Use `gio::DesktopAppInfo` / GIO application metadata for names and icons before
  falling back to executable-path heuristics.
- Expand `netcenterctl doctor` to inspect qdisc defaults, congestion-control
  hints, firewall/network managers, bpffs state, pinned NetCenter objects, and
  qdisc conflicts.
- Prefer embedded eBPF objects for release builds, with a developer-only runtime
  override for fast M1 iteration.

Important correction: `tcx` improves the TC eBPF attachment path; it does not
replace queueing disciplines. IFB, CAKE, FQ-CoDel, HTB, or TBF remain relevant
when packets need real queues.

## Product Principles

1. **Truthful network semantics over feature checklists.** Linux upload shaping,
   download policing, TCP backpressure, UDP, QUIC, VPNs, and loopback traffic do
   not behave the same. The UI must label what is precise, approximate,
   experimental, or unsupported.
2. **GUI never runs as root.** All privileged kernel and `tc` operations stay in
   a small system service.
3. **Measure before committing.** The enforcement path must be chosen after M1
   measurements, not before.
4. **Make the useful 20% excellent first.** Global upload limit, per-app upload
   limit, live per-app rates, rule persistence, and clear errors are the MVP
   center.
5. **Prefer recoverable changes.** All qdiscs, BPF links, maps, IFB devices, and
   service-owned state need deterministic cleanup.
6. **Use modern kernel APIs with fallbacks.** Prefer TCX/BPF links and modern
   qdisc choices on new kernels, but keep a fallback path so diagnostics and
   packaging remain understandable.

## Product Scope

### P0 MVP

- Detect active network interfaces and the current default route.
- List applications with live upload and download rates.
- Show an expandable process breakdown for each application.
- Set and remove a global upload limit.
- Set and remove a per-application upload limit.
- Persist application rules and reapply them when the application starts again.
- Show whether a limit is active, pending, failed, or degraded.
- Support native installation on CachyOS and other Arch-based distributions
  first.
- Provide a `netcenterctl doctor` command that exports useful diagnostics.

### P0.5, allowed only if M1 proves reliable enough

- Global download limiting using the selected M1 path.
- Per-application download limiting, but only if measurements show acceptable
  behavior for common TCP workloads.
- UI wording for download limits must distinguish:
  - `accurate`
  - `best effort`
  - `not supported for this traffic`
  - `not active because route/interface changed`

### Later

- Traffic history and charts.
- Profiles such as `Gaming`, `Streaming`, and `Unlimited`.
- Tray controls and optional autostart.
- Rules for Linux users, executable paths, individual connections, remote IPs,
  ports, and protocols.
- Priority rules in addition to hard bandwidth limits.
- Quotas, notifications, import/export, and packaging for other distributions.
- Flatpak packaging for the GUI if the privileged service remains host-installed.
- Connection history and connection log.
- Optional firewall/blocker functionality only after the limiter is stable.
- Optional remote administration only as a separate, explicitly secured feature.

### Explicitly Out Of Scope For MVP

- Firewall rules and interactive connection prompts.
- Domain-level filtering.
- VPN-specific policy routing.
- Remote administration.
- A full NetLimiter feature clone.
- Perfect download shaping for UDP, QUIC, multicast, or arbitrary VPN traffic.
- Per-domain or per-host traffic attribution.
- Running the full application from Flatpak without a host service.

## Competitive Feature Map

| NetLimiter concept | NetCenter MVP decision |
| --- | --- |
| Per-application live rates | In MVP |
| Per-application limits | Upload in MVP; download gated by M1 |
| Global limits | Upload in MVP; download gated by M1 |
| Traffic chart | Later |
| Long-term stats | Later |
| Connection blocker | Out of MVP |
| Filters by domain/IP/user | Later |
| Quotas | Later |
| Rule scheduler | Later |
| Remote administration | Out of MVP |
| User permissions | Polkit for local rule changes in MVP |

## Architecture

Use a Rust workspace with a narrow privileged service boundary:

```text
netcenter/
  crates/
    netcenter-ui/          GTK4 + Libadwaita desktop application
    netcenterd/            privileged system service
    netcenterctl/          CLI for tests, diagnostics, and scripting
    netcenter-core/        shared types, validation, config schema
    netcenter-ebpf/        optional userspace loader/helpers if using aya
    netcenter-telemetry/   binary telemetry protocol types, if split from core
  bpf/                     eBPF C or Rust programs and build integration
  data/
    dbus/                  system bus service policy
    polkit/                authorization actions
    systemd/               netcenterd.service
    metainfo/              appstream metadata
  docs/
    architecture.md
    m1-feasibility.md
    troubleshooting.md
    packaging-arch.md
  packaging/
    arch/                  PKGBUILD and install hooks
  tests/
    netns/                 integration test scripts and fixtures
```

### Component Responsibilities

| Component | Responsibility | Must not do |
| --- | --- | --- |
| `netcenter-ui` | Render UI, search/sort apps, request rule changes, consume telemetry, show errors | Run as root, call `tc`, load BPF |
| `netcenterctl` | CLI for M1 experiments, diagnostics, scripting, tests | Bypass daemon authorization in normal mode |
| `netcenterd` | Own BPF/tc/kernel state, process grouping, persistence, D-Bus API, telemetry stream | Render UI, trust client input |
| `netcenter-core` | Shared models, validation, parsing, schema migrations | Perform privileged operations |
| `netcenter-telemetry` | Versioned binary telemetry frames, compatibility tests | Own policy or authorization |
| `bpf/` | Packet accounting/enforcement programs | Contain product policy that belongs in Rust |

### GUI

`netcenter-ui` runs as the logged-in user. It asks the service to modify limits
over D-Bus and receives high-frequency live statistics over a daemon-owned Unix
domain socket after the service has authorized the local session. It never runs
as root.

Initial layout:

```text
+------------------------------------------------------------------+
| NetCenter                                      [Search] [Menu]   |
+------------------------------------------------------------------+
| Overview                                                         |
| wlan0       Down  12.4 MiB/s       Up  1.2 MiB/s                 |
| Global upload [off]      Global download [experimental/off]       |
+------------------------------------------------------------------+
| Applications                                                     |
| Application       Download       Upload       Limits      State   |
| Steam             11.8 MiB/s      120 KiB/s    U:10 MiB/s  Active |
| Firefox          620.0 KiB/s       34 KiB/s    Unlimited   -      |
+------------------------------------------------------------------+
```

Required UI states:

- `Unlimited`
- `Active`
- `Pending authorization`
- `Pending application start`
- `Failed`
- `Degraded`
- `Unsupported`
- `Stale after interface change`

The limit dialog should use presets plus free input:

- `Unlimited`
- `128 KiB/s`, `512 KiB/s`, `1 MiB/s`, `5 MiB/s`, `10 MiB/s`
- custom value with explicit unit: `Kibit/s`, `Mibit/s`, `KiB/s`, `MiB/s`,
  `KB/s`, `MB/s`

The GUI should avoid overloaded terminology:

- Use **Upload limit** for egress shaping.
- Use **Download limit** only when the selected implementation is actually
  active.
- Use **Download control is best effort** when using policing/backpressure.

### Privileged Service

`netcenterd` owns all kernel-facing operations:

- load and attach eBPF programs
- prefer TCX/BPF links for TC classifier attachments when supported
- create, adopt, pin, and clean up selected BPF maps and links
- read traffic counters
- configure traffic control qdiscs where real queueing is required
- optionally create and manage IFB devices for ingress/download experiments
- publish live telemetry over a service-owned Unix domain socket after caller/session validation
- watch processes and application groups
- persist validated rules
- expose a small D-Bus API
- export diagnostics

Use polkit authorization for mutating operations. Read-only statistics should be
available to the active local session without repeated prompts.

Systemd hardening should be part of M2, not postponed:

```ini
CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_SYS_RESOURCE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
SystemCallArchitectures=native
LockPersonality=yes
MemoryDenyWriteExecute=yes
```

The exact capability set must be verified during M1/M2. If a kernel or distro
still requires broader capabilities for a specific BPF operation, document the
reason and reduce again when possible.

#### Kernel Object Lifetime And Pinning

NetCenter should not rely only on the daemon process lifetime for all kernel
objects. The production design should classify objects into three groups:

| Object type | Default lifetime | Notes |
| --- | --- | --- |
| Counter maps | pinned/adopted | Preserve byte counters across daemon restart. |
| Rule/config maps | pinned/adopted after schema is stable | Include map schema version and daemon build metadata. |
| TCX/BPF links | M1/M2 decision | Pin only when seamless enforcement during restart is worth the cleanup risk. |
| Qdiscs/classes/filters | host networking state | Adopt or clean by unique handles/names. |
| IFB devices | host networking state | Prefer explicit NetCenter naming and startup reconciliation. |
| Telemetry sockets | transient under `/run` | Never pin or persist. |

Recommended bpffs layout:

```text
/sys/fs/bpf/netcenter/
  v1/
    maps/
      app_counters
      rule_config
      app_identity
    links/
      tcx-egress-<ifindex>
      tcx-ingress-<ifindex>
    meta/
      owner
      schema
```

Startup sequence:

1. Ensure bpffs is mounted and `/sys/fs/bpf/netcenter/` exists with root-only
   ownership.
2. Inspect existing pinned NetCenter objects.
3. Validate schema version, map key/value sizes, expected BPF object tag, and
   owning service metadata.
4. Adopt compatible objects.
5. Quarantine or remove incompatible/stale objects only after logging them and
   making `netcenterctl doctor` able to explain the action.
6. Reconcile host objects such as qdiscs and IFB devices separately from BPF
   pins.

Do not blindly preserve enforcement links in early development. A stale pinned
link that keeps limiting traffic after the service is broken is worse than losing
counter continuity. Start by pinning maps, then decide during M1B/M2 whether link
pinning is safe enough for the MVP.


### D-Bus API Draft

Service name:

```text
io.github.netcenter.NetCenter1
```

Object path:

```text
/io/github/netcenter/NetCenter1
```

Initial interfaces:

```text
io.github.netcenter.NetCenter1.Manager
  GetVersion() -> VersionInfo
  GetCapabilities() -> Capabilities
  GetInterfaceState() -> InterfaceState[]
  GetApplications() -> ApplicationSnapshot[]
  GetRules() -> Rule[]
  OpenTelemetryStream(options: TelemetryOptions) -> UnixFd
  SetRule(rule: Rule) -> RuleApplyResult
  RemoveRule(rule_id: RuleId) -> RuleApplyResult
  SetGlobalLimit(direction: Direction, limit: Limit?) -> RuleApplyResult
  ClearGlobalLimit(direction: Direction) -> RuleApplyResult
  ExportDiagnostics() -> DiagnosticBundle

Signals:
  ApplicationsChanged(ApplicationSnapshot[])
  InterfaceStateChanged(InterfaceState[])
  RulesChanged(Rule[])
  ServiceStateChanged(ServiceState)
```

Keep the API boring and typed. Avoid exposing raw `tc` handles, BPF map names,
or kernel implementation details to the GUI.


### Telemetry IPC

D-Bus is the control plane. It is used for service discovery, capability checks,
rule changes, polkit-mediated operations, diagnostics, and low-frequency
snapshots. High-frequency live statistics should not depend on repeated D-Bus
polling once M2 begins.

Preferred M2 design:

1. GUI calls `OpenTelemetryStream()` over D-Bus.
2. The daemon obtains the D-Bus caller identity and verifies authorization for
   read-only telemetry.
3. The daemon creates or accepts a connected Unix-domain stream socket.
4. The daemon checks the telemetry peer with `SO_PEERCRED` and records PID, UID,
   and GID at connection time.
5. The daemon validates that the UID belongs to an active, local graphical
   logind session, not only to an arbitrary SSH, lingering, cron, or background
   user session.
6. The daemon returns a Unix file descriptor using D-Bus fd passing, or accepts a
   socket connection only after an authenticated D-Bus bootstrap token.
7. The GUI reads versioned binary frames from the socket.
8. The daemon rate-limits frames and coalesces updates under load.

Session validation rules:

- UID from `SO_PEERCRED` must match the D-Bus caller or an explicitly delegated
  local session user.
- The session must be local (`Remote=false`).
- The session must be active or associated with the active seat/user display.
- The session type should be graphical (`wayland` or `x11`) when the GUI asks for
  live per-application telemetry.
- SSH and inactive TTY sessions may call low-frequency diagnostic D-Bus methods
  only if authorized, but should not get the live telemetry stream by default.

Socket design options:

| Option | Pros | Cons |
| --- | --- | --- |
| D-Bus returns one end of a `socketpair()` | no filesystem socket to protect; simple per-client lifetime | bootstrap is slightly more complex |
| Path socket under `/run/netcenter/telemetry/` | easier to inspect and reconnect | must manage permissions and tokens carefully |
| Abstract socket | auto-disappears | permissions do not protect access; avoid as default |

Default recommendation: use `socketpair()` plus D-Bus fd passing for the first
implementation. Add a path socket only if multi-client reconnect semantics are
needed.

Do not send raw Rust structs directly over the wire. Use an explicitly versioned
binary schema with fixed endianness, such as `bincode` v2 with stable options,
`postcard`, or a small hand-rolled frame format.

Initial frame model:

```text
FrameHeader {
  magic: "NCTM",
  version: u16,
  frame_type: u16,
  monotonic_timestamp_ns: u64,
  payload_len: u32,
}

FrameType:
  Hello
  FullSnapshot
  AppDelta
  RuleStateDelta
  InterfaceDelta
  ServiceWarning
  ResyncRequired
```

Rules for telemetry:

- D-Bus remains the source of truth for configuration.
- Telemetry frames are disposable; the GUI can resync with `GetApplications()`.
- The daemon may reduce telemetry frequency if CPU or bus pressure is detected.
- If the telemetry socket fails, the GUI should reconnect through D-Bus.
- Keep user-facing telemetry at 250-1000 ms intervals; do not chase per-packet UI
  updates.
- Treat telemetry as privacy-sensitive even if no remote IPs/domains are exposed;
  per-app network usage can still reveal user behavior.

### Data Model

Core types:

```rust
Direction = Upload | Download
LimitMode = Unlimited | Rate { bytes_per_second, burst_bytes? }
RuleTarget = Global | Application(AppIdentity) | ProcessGroup(ProcessGroupId)
RuleState = Inactive | Active | Pending | Failed | Degraded | Unsupported
TrafficSemantics = Exact | BestEffort | AccountingOnly
```

Application snapshot fields:

- stable application identity
- display name
- icon name or icon path
- primary executable path
- Linux user id
- cgroup path
- process ids
- upload bytes total
- download bytes total
- upload rate over current sample window
- download rate over current sample window
- rule ids currently matched
- state and error text

Rule fields:

- id
- target
- direction
- limit
- priority
- created_at
- updated_at
- enabled
- match confidence
- last_apply_result
- implementation backend used

### Persistence

Recommended split:

```text
/var/lib/netcenter/rules.toml          service-owned active rules
/var/lib/netcenter/state/              runtime state and cache
/etc/netcenter/netcenter.toml          administrator defaults
/run/netcenter/                        telemetry sockets, transient state
/sys/fs/bpf/netcenter/                 pinned BPF maps and optional pinned links
```

Persist rules atomically:

1. write to temp file
2. fsync file
3. rename
4. fsync directory

Version every schema. Include migrations from the first public release onward.

Pinned BPF objects are runtime persistence, not product configuration. They must
be recoverable from `/var/lib/netcenter/rules.toml` and from live system state.
The daemon should be able to rebuild all kernel state after `/sys/fs/bpf/netcenter/`
is removed, even if counters are lost.

Persisted rule file state should include:

- rule id and schema version
- target identity and match confidence
- direction and limit
- user-visible rule name if added later
- last successful backend type
- whether degraded behavior was acknowledged by the user

Pinned map metadata should include:

- map schema version
- expected key/value size
- daemon build id or BPF object tag
- creation time
- owning NetCenter instance id

### Application Identity

Rules must survive process restarts. A PID alone is not an application identity.

Use this order:

1. Desktop application ID when available.
2. systemd user scope or cgroup identity.
3. Executable path.
4. Normalized process-tree identity as fallback.
5. Optional user-confirmed alias for problematic apps.

Keep process-level statistics internally even when the GUI groups processes into
one application row. Steam, launchers, browsers, Electron apps, Flatpak apps,
Snap apps, AppImages, and games often have multiple related processes.

Identity edge cases to test:

- Firefox/Chromium multi-process model
- Steam launcher plus game process
- Flatpak sandboxed applications
- AppImages with temporary mount paths
- Wine/Proton games
- Electron apps sharing a runtime name
- terminal-launched programs without desktop files
- KDE Plasma application grouping
- processes that fork and exit quickly

### Application Display Metadata

The daemon should report stable technical identity; the GUI should turn that into
friendly names and icons.

Preferred display mapping order:

1. If a desktop application id is known, try `gio::DesktopAppInfo` with the
   desktop file id.
2. Use GIO-provided display name and icon data when available.
3. For Flatpak apps, prefer the Flatpak application id and exported desktop file.
4. For executable-path fallback, search XDG application directories and match
   cautiously against `Exec=` entries.
5. For terminal-launched tools without desktop files, show executable basename
   and a generic icon.
6. Allow a later user alias only as a display override, not as the primary rule
   identity unless explicitly confirmed.

Do not parse `/usr/share/applications/` manually as the first choice. GIO already
knows the XDG data directories, desktop ids, localized names, icon themes, and
NoDisplay/OnlyShowIn metadata. Manual desktop-file scanning is a fallback for
ambiguous executable-path cases.

The GUI should cache resolved metadata, but invalidate it when GIO reports app
info changes or when the desktop-file mtime changes.

### Dynamic Process And Cgroup Monitoring

Avoid a pure polling design, but keep a fallback. `netcenterd` should combine
several signals because no single source is perfect across KDE, GNOME, Flatpak,
Steam, Proton, terminal-launched tools, and user services.

Preferred sources:

1. systemd Manager D-Bus signals for units and scopes, after calling
   `Subscribe()`.
2. cgroup path discovery from `/proc/<pid>/cgroup` for attribution and recovery.
3. netlink route/address notifications for interface and route changes.
4. Periodic low-frequency reconciliation scan to catch missed events.

Important nuance: `UnitNew` and `UnitRemoved` mean that a unit was loaded or
unloaded in systemd memory, not necessarily that a process started or stopped.
Treat them as invalidation signals, then query the relevant unit/cgroup state.
For desktop applications, also investigate the user systemd manager because many
application scopes live under the user manager rather than as system units.

### Linux Data Plane

The exact enforcement path must be selected by the feasibility spike. The
starting design is a hybrid:

- cgroup v2 for grouping application processes
- eBPF for per-application traffic accounting
- eBPF maps for counters and active rule configuration
- TCX/BPF links as the preferred TC eBPF attachment mechanism on supported kernels
- Linux traffic control (`tc`) qdiscs where real queueing is required
- IFB-based ingress redirection as the main global download-shaping experiment
- explicit handling of interface changes, loopback, IPv4, IPv6, VPNs, and
  multiple default routes

Upload and download are separate products:

- Upload can be queued before packets leave the host and should be implemented
  first.
- Download traffic has already crossed the external link when the host sees it.
  A host-side limiter can police, drop, delay local delivery, or rely on TCP
  backpressure, but it cannot perfectly control every protocol.

Do not promise exact download shaping for UDP or QUIC until measurements prove
acceptable behavior. The UI should describe the implemented semantics accurately.

#### Candidate Enforcement Backends

| Backend | Good for | Risks |
| --- | --- | --- |
| TCX-attached TC eBPF | modern interface ingress/egress hook, counters, classification | not a qdisc; does not queue by itself |
| `tc` qdisc such as CAKE/FQ-CoDel/HTB/TBF | global upload shaping, class-based egress | per-app classification must be robust |
| cgroup eBPF accounting | per-app counters and process-group attribution | accounting only unless paired with enforcement |
| cgroup eBPF token bucket | per-app upload limit prototype | may drop/mark rather than queue; verifier complexity |
| IFB + `tc` qdisc | global download best-effort shaping | ingress redirection complexity; per-app attribution harder |
| nftables/socket marks + `tc` | classification by marks | requires reliable process/app to packet mark mapping |

M1 should produce a decision matrix with measured results, not just notes.

### Interface and Route Handling

The daemon must watch:

- default route changes
- interface up/down
- Wi-Fi to Ethernet changes
- VPN tunnel creation/removal
- IPv4 and IPv6 address changes
- suspend/resume
- NetworkManager reconnects if present

Rules should move through states instead of silently breaking:

- `Active` when attached and enforced
- `AccountingOnly` when counters work but limits cannot be enforced
- `Stale` when the interface changed and reattachment is pending
- `Failed` with a clear kernel/permission/error message

### Security Model

Threat model for MVP:

- unprivileged local user tries to modify system-wide network limits
- compromised GUI process sends malformed D-Bus messages
- stale kernel state remains after daemon crash
- another process creates qdiscs or BPF objects with colliding names
- rule file is modified outside the daemon

Required mitigations:

- all D-Bus inputs validated in `netcenter-core`
- polkit for mutating operations
- service owns all kernel object naming under a unique prefix
- refuse unsafe rate values, negative values, huge bursts, unknown interfaces,
  and unknown targets
- atomic persistence with schema versioning
- cleanup on startup and shutdown
- cleanup through RAII guards for BPF links, qdiscs, IFB devices, and map pins
- `ExecStopPost=` or equivalent emergency cleanup for normal service stop paths
- diagnostics that show exactly what kernel objects are owned by NetCenter
- `SO_PEERCRED` plus logind validation before handing out live telemetry streams

Polkit actions:

```text
io.github.netcenter.modify-global-limit
io.github.netcenter.modify-application-limit
io.github.netcenter.clear-limits
io.github.netcenter.export-diagnostics
```

MVP policy suggestion:

- active local admin user may modify after authentication
- active local non-admin user may read stats
- remote users may not modify anything

### Privacy

The MVP should avoid collecting more data than needed.

- Store rules, not full connection history.
- Do not store remote IPs or domains in MVP unless needed for diagnostics.
- Diagnostics export should redact usernames and home paths by default, with a
  clear option to include full details.
- Long-term statistics, if added later, need retention settings and a visible
  delete button.

### Licensing

Decide the license before copying any structure from existing projects.

Recommended options:

- **GPL-3.0-or-later for the whole project** if you want maximum compatibility
  with studying or reusing GPL desktop-system-monitor code.
- **Apache-2.0/MIT for userspace plus GPL-compatible eBPF programs** if you want
  a more permissive userspace license and are careful not to derive code from
  GPL projects.

Do not copy NetLimiter UI assets, text, icons, or proprietary behavior beyond
feature-level inspiration. Use original names, icons, and documentation.

## Milestones

### M0: Repository And Build Skeleton

- Initialize Git and a Cargo workspace.
- Add `netcenter-core`, `netcenterd`, `netcenterctl`, and `netcenter-ui`.
- Build a minimal Libadwaita window.
- Add a minimal `netcenterctl --version`.
- Add formatting, linting, and unit-test commands.
- Add `justfile` or `Makefile` for common tasks.
- Add CI skeleton for `cargo fmt`, `cargo clippy`, and tests.
- Document CachyOS development dependencies.
- Add initial license, README, and architecture notes.

Exit criterion:

- one command builds all workspace crates
- one command launches an empty native window
- one command runs tests and linting
- repository can be cloned and bootstrapped from the README

Suggested commands:

```bash
just check
just run-ui
just run-daemon-dev
just test
```

### M1A: Accounting Feasibility Spike

Goal: prove that application attribution and counters work before attempting
polished enforcement.

Tasks:

- Inspect systemd user cgroups and map representative apps to stable identities.
- Evaluate Aya as the preferred Rust-native eBPF library and document any gaps.
- Decide embedded vs runtime-loaded BPF object strategy for dev and release builds.
- Build a minimal eBPF traffic counter for ingress and egress.
- Verify TCX attach support on the CachyOS kernel and test netlink fallback.
- Compare eBPF counters against `/proc`, `nethogs`, `tcpdump`, and interface
  counters where appropriate.
- Measure browser download, browser upload, Steam, a Proton/Wine game, a native
  game, and a terminal-launched CLI transfer.
- Record behavior for TCP, UDP, QUIC, VPN on/off, Wi-Fi, Ethernet, IPv4, and
  IPv6.
- Document where attribution fails or becomes ambiguous.

Exit criterion:

- CLI prototype lists app/group name, PID list, upload rate, download rate
- measured counter error is documented
- identity confidence is documented per app class
- unsupported cases are explicitly named

### M1B: Enforcement Feasibility Spike

Goal: choose the production backend.

Tasks:

- Prototype global upload limiting.
- Prototype per-application upload limiting.
- Prototype global download limiting with IFB plus qdisc.
- Prototype per-application download limiting only as an experiment.
- Compare CAKE, FQ-CoDel plus rate limiter, HTB, and TBF for the chosen scenarios.
- Measure CAKE/FQ-CoDel overhead at high throughput on the target machine.
- Test behavior with TCP, UDP, QUIC, VPN on/off, Wi-Fi, Ethernet, IPv4, IPv6.
- Measure requested vs. observed rate, latency, packet loss, CPU overhead,
  jitter, and recovery after limit removal.
- Compare at least these candidates:
  - TCX-attached TC eBPF for interface hooks
  - `tc` qdisc for global upload
  - cgroup eBPF accounting plus `tc`
  - cgroup eBPF token bucket for per-app upload
  - IFB plus CAKE/FQ-CoDel/HTB/TBF for global download
  - eBPF ingress policing/backpressure for per-app download if viable

Exit criterion:

- a command-line prototype demonstrates supported limit types
- each limit type is labeled `ship`, `experimental`, or `drop from MVP`
- production backend decision is written in `docs/m1-feasibility.md`
- the GUI MVP scope is updated according to evidence

Recommended M1 success targets:

| Scenario | Target |
| --- | --- |
| Global upload TCP | within ±10% after stabilization |
| Per-app upload TCP | within ±15% after stabilization |
| Global download TCP | within ±20% or explicitly best effort |
| UDP limiting | documented loss/behavior, not marketed as exact |
| Idle overhead | low enough to be unnoticeable on desktop |
| Cleanup | no stale qdisc/BPF/IFB objects after daemon stop/start |

### M2: Service Boundary

- Implement `netcenterd` as a systemd service.
- Define shared D-Bus request and response types.
- Define the versioned binary telemetry protocol and fd-passing flow.
- Implement `SO_PEERCRED` checks and logind active-local-graphical-session validation for telemetry.
- Expose interface state, application rates, capabilities, active rules, and telemetry stream bootstrap.
- Add polkit authorization for rule changes.
- Validate all values and reject invalid rates or unknown targets.
- Persist rules atomically.
- Reapply rules on service restart and app restart.
- Implement pinned-map adoption for counters and rule/config maps under `/sys/fs/bpf/netcenter/`.
- Subscribe to systemd Manager signals where available and add reconciliation fallback.
- Clean up kernel state on service shutdown and failed startup.
- Implement RAII ownership guards for BPF links, qdiscs, IFB devices, sockets, and pinned paths.
- Add `netcenterctl` commands:
  - `status`
  - `apps`
  - `rules list`
  - `rules set`
  - `rules clear`
  - `doctor`
  - `cleanup --dry-run`

Exit criterion:

- an unprivileged CLI can read statistics
- an authorized user can request limit changes through D-Bus
- denied authorization is handled cleanly
- daemon restart does not leave duplicate kernel state
- telemetry stream reconnect works without restarting the GUI
- diagnostics export contains enough information to debug user reports

### M3: Usable Desktop MVP

- Implement the application list and live rate updates.
- Add sorting, search, interface selection, and process expansion.
- Add upload limit dialog.
- Add download limit UI only for limit types accepted by M1.
- Add global limits and clear enabled/disabled/degraded states.
- Persist rules and reapply them when matching applications appear.
- Surface service errors in the GUI.
- Add empty states:
  - service not installed
  - service not running
  - missing permissions/capabilities
  - unsupported kernel feature
  - no active network interface
- Add about dialog, logs link, and diagnostics export button.

Exit criterion:

- NetCenter replaces the common manual `tc` upload-limiting workflow without a
  terminal
- a normal user can understand whether a rule is active or not
- failed rules provide actionable error messages
- UI remains responsive during high traffic and app churn

### M4: Reliability And Packaging

- Add integration tests in network namespaces.
- Test service restart, interface reconnect, suspend/resume, and application
  restart behavior.
- Test Wi-Fi, Ethernet, IPv4, IPv6, IPv6 privacy addresses, VPN, Steam downloads,
  browser downloads, online games, Flatpak apps, containers, loopback-heavy apps,
  and Proton/Wine games.
- Add Arch packaging and installation instructions.
- Add systemd unit hardening.
- Add AppStream metadata and desktop file.
- Add logging and diagnostics export.
- Add doctor checks for `net.core.default_qdisc`, TCP congestion control, active qdiscs, bpffs, TCX support, pinned objects, IFB devices, NetworkManager, firewalld/ufw/nftables, and conflicting `tc` state.
- Add uninstall cleanup instructions.

Exit criterion:

- the MVP can be installed and used daily on the target system
- package install enables the service correctly or documents the manual step
- uninstall removes service files and documents how to clear runtime kernel state
- known limitations are visible in README and UI

### M5: Post-MVP Productization

- Traffic history and charts.
- Profiles.
- Tray indicator.
- Rule import/export.
- More package formats.
- Long-term stats with retention policy.
- Per-connection view.
- Priority rules.
- Quotas.
- Optional blocker/firewall module.

## Test Strategy

### Unit Tests

- configuration parsing and migration
- bandwidth value parsing and formatting
- D-Bus input validation
- stable application identity selection
- rule matching and precedence
- rate calculation windows
- error mapping from daemon to GUI
- serialization compatibility

### Integration Tests

Use Linux network namespaces and controlled traffic generators:

- `iperf3` for TCP and UDP
- a local HTTP server for downloads
- QUIC-capable test traffic if available
- interface teardown and recreation
- multiple application cgroups with different simultaneous limits
- IPv4 and IPv6
- daemon crash/restart while rules are active

Measure:

- requested versus observed rate
- latency introduced below and above a limit
- CPU overhead at high throughput
- memory usage over time
- counter accuracy
- cleanup after crashes and restarts
- behavior after route/interface changes

### Manual Acceptance Tests

- Steam download throttling
- Firefox or Chromium download throttling
- Firefox or Chromium upload throttling
- game traffic while a background download is limited
- default-route changes between `wlan0` and `enp5s0`
- VPN enabled and disabled
- KDE Plasma application grouping
- Flatpak browser if used
- loopback-heavy local app or container workload
- IPv6 temporary address rotation while app identity remains stable
- Proton/Wine game launched from Steam
- suspend/resume while limits are active

### Diagnostics Acceptance

`netcenterctl doctor` should show:

- service version
- kernel version
- detected capabilities
- cgroup version
- bpffs mount status and `/sys/fs/bpf/netcenter/` contents
- `net.core.default_qdisc` and TCP congestion-control setting
- active network interfaces
- default routes
- active qdiscs/classes/filters owned by NetCenter
- active BPF programs/maps/links owned by NetCenter
- pinned BPF maps/links and whether they were adopted or newly created
- IFB devices and redirect rules owned by NetCenter
- known network managers and firewall managers that may conflict
- rule file path and schema version
- last 100 relevant daemon log lines
- redaction status

## Risk Register

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Per-app download limiting is unreliable | MVP promise breaks | Gate it behind M1; ship upload first |
| App identity differs between desktop environments | Rules attach to wrong app | identity confidence, fallbacks, user aliases |
| Flatpak/Snap/AppImage paths are unstable | Rules do not persist | prefer desktop ID/cgroup/sandbox metadata |
| BPF verifier rejects programs on target kernels | feature unusable | keep BPF small, test kernels, add fallback |
| TCX unsupported or library gap appears | modern attach path blocked | netlink/clsact fallback and explicit diagnostics |
| IFB setup breaks interface semantics | download feature disrupts networking | gate behind M1, per-interface cleanup, dry-run doctor |
| Telemetry protocol changes break GUI | UI cannot display rates | versioned frames and resync through D-Bus snapshots |
| `tc` state conflicts with user configuration | breaks networking | unique handles/names, detect conflicts, dry-run cleanup |
| VPN changes route semantics | confusing limits | explicit VPN test matrix and UI warnings |
| Daemon crash leaves limits active | user loses network speed | startup/shutdown cleanup and emergency CLI cleanup |
| Pinned link preserves a broken limiter | network remains throttled after crash | pin maps first; gate link pinning; doctor cleanup |
| Telemetry stream leaks per-app usage | privacy issue | SO_PEERCRED, logind active-session checks, no remote telemetry by default |
| GUI and daemon API freezes too early | rework | freeze API only after M1B |
| Scope grows toward full NetLimiter clone | project stalls | maintain P0/P0.5/Later split |

## Initial Technical Decisions

- Language: Rust.
- GUI: GTK4 and Libadwaita, matching the Mission Center visual direction.
- IPC: D-Bus on the system bus for control; Unix-domain-socket telemetry stream for live rates.
- Authorization: polkit.
- Init and service management: systemd.
- Process grouping: cgroup v2 with identity fallbacks.
- Kernel integration: Aya-first eBPF, TCX-first attachment where supported, and `tc` qdiscs where queueing is required; finalized after M1 measurements.
- First supported platform: native CachyOS and other Arch-based distributions.
- First enforcement priority: upload before download.
- First user experience priority: clarity of rule state before charts.

## Local Environment Snapshot

Verified on 2026-06-02:

| Component | Detected |
| --- | --- |
| Distribution | CachyOS Linux |
| Desktop | KDE |
| Kernel | `7.0.10-2-cachyos` |
| Rust | `1.96.0` |
| GTK4 | `4.22.4` |
| Libadwaita | `1.9.1` |
| cgroup | v2 |
| bpftool | `7.7.0` |
| libbpf | `1.7.0` |
| iproute2 / tc | `7.0.0` |
| clang | `22.1.6` |
| polkit | `127` |
| systemd | `260` |
| Active default interface | `wlan0` |

This is sufficient for the repository skeleton and the first eBPF experiments.

## eBPF Object Delivery Decision

Recommended approach:

- **Release builds:** embed the compiled eBPF ELF object into `netcenterd` using
  Aya's aligned include mechanism.
- **Development builds:** allow an explicit environment variable or CLI flag such
  as `NETCENTER_BPF_OBJECT=/path/to/netcenter.bpf.o` for rapid M1 iteration.
- **Packages:** install the daemon as a single trusted binary by default. Do not
  make normal users responsible for matching random object files to daemon
  versions.
- **Debug builds:** print the BPF object build id/tag, verifier log level, and
  loaded map/program names.

Why embedded for release:

- One package artifact is easier to install, sign, test, and roll back.
- Daemon and BPF object versions cannot drift accidentally.
- The threat surface is smaller because the service does not load arbitrary files
  from a writable directory.
- It fits the Arch/CachyOS-first MVP where rebuilding from source is acceptable.

Why keep a runtime override in development:

- eBPF verifier iteration is much faster.
- M1 experiments can compare TCX, cgroup hooks, IFB redirect programs, and token
  bucket variants without rebuilding the whole desktop app.
- CI can test multiple object variants against the same userspace harness.

Guardrails for runtime loading:

- Only enabled in debug builds or behind an explicit `--allow-external-bpf-object`
  flag.
- Object path must be root-owned and not writable by group/others.
- Daemon logs the object hash and refuses unknown ABI/schema versions.
- Never load BPF object files from user-writable paths in the packaged service.

## Immediate Next Steps

1. Complete M0 and create the native GTK application skeleton.
2. Add `netcenterctl` immediately; do not debug kernel experiments through the
   GUI.
3. Write `docs/m1-feasibility.md` before writing production service code.
4. Implement accounting first, then upload limiting, then IFB-based download experiments.
5. Freeze the D-Bus API only after the M1B results are documented.
6. Keep per-app download limiting out of the promised MVP until measurements
   prove it is good enough.

## First Two-Week Build Plan

### Week 1

- Create workspace and crates.
- Add minimal Libadwaita shell.
- Add `netcenterctl` skeleton.
- Add README, license, justfile, CI, and dependency docs.
- Add core models for `Direction`, `Limit`, `Rule`, `ApplicationSnapshot`.
- Add unit tests for bandwidth parsing.

### Week 2

- Add first process/cgroup inventory code.
- Print grouped applications from `netcenterctl apps`.
- Add first Aya-based eBPF or `/proc`-based accounting experiment.
- Verify TCX attach path and record fallback behavior.
- Record results for Firefox/Chromium and Steam.
- Start `docs/m1-feasibility.md` with a table of tested apps and failures.

## Definition Of Done For MVP

NetCenter MVP is done when:

- GUI shows live per-app upload/download rates.
- GUI can set and clear global upload limits.
- GUI can set and clear per-app upload limits.
- rules persist across app restart and service restart.
- failed or degraded rules are visible and actionable.
- live telemetry is delivered without high-frequency D-Bus polling.
- service runs with documented capabilities and polkit authorization.
- install instructions work on CachyOS/Arch.
- `netcenterctl doctor` can produce a useful support bundle.
- README honestly documents download-limit limitations.

