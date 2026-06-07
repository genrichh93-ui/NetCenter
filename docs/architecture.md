# Architecture Status

This file describes implemented behavior. The broader target design remains in
`PLAN_REVIEWED_V3.md`. Reproducible network validation is tracked in
`docs/network-verification-matrix.md`.

## Implemented Architecture

```text
netcenter-ui                         sudo netcenterctl
       |
       | system D-Bus
       | read-only status calls or polkit-authorized mutations
       v
   netcenterd
       |
       | tc, nft, ip, bpftool
       v
 upload: CAKE global limit or nft cgroup marks + HTB app classes
 download: ingress eBPF action + IFB redirect + HTB hierarchy
           + fw filters and legacy flower fallback
```

`netcenterd` persists accepted rules and the daemon-wide enforcement pause
state under `/var/lib/netcenter/rules.json`. The daemon restores enabled rules
when it starts unless enforcement is paused. While paused, rules remain
persisted but all NetCenter-owned shaping state and eBPF cgroup marks are
removed. Resuming enforcement immediately reapplies the persisted rules.

The GUI reads service status without elevated privileges. Rule changes require
the `io.github.netcenter.modify-rules` polkit action and are checked by the
daemon against the actual D-Bus caller.

## Upload Shaping

Global upload shaping installs a CAKE root qdisc on the active default IPv4
interface.

Per-application upload rules are enforced for cgroup-backed application
identities. The daemon creates an `inet netcenter app_upload` nftables chain,
matches precise cgroup v2 paths, sets a NetCenter-owned packet mark, and maps
that mark to an HTB class on the active interface. Multiple application upload
rules can run in parallel; marks and class IDs are derived stably from the rule
ID. Broad `app.slice` fallback matches are intentionally skipped to avoid
limiting unrelated user applications.

Global upload shaping and per-application upload shaping are mutually
exclusive because both need to own the active interface root qdisc.

## Download Shaping

Download shaping creates the dedicated `ifb-netcenter` device and redirects
ingress packets from the active default IPv4 interface through it. NetCenter
refuses to create that redirect when the interface has an unmanaged ingress
qdisc and preserves foreign filters during reconciliation and cleanup.

Global and per-application download limits share one HTB hierarchy on
`ifb-netcenter`. The root class enforces the global limit when one is enabled.
The default child carries unclassified traffic, while each enabled application
rule receives a dedicated child class.

The preferred application download backend consists of:

- a cgroup socket program that assigns stable marks to sockets belonging to
  enabled application rules
- an ingress eBPF action that performs TCP or UDP socket lookup and restores
  the socket mark before the packet is redirected
- fw filters on `ifb-netcenter` that map marks to application HTB classes
- flower filters as a compatibility fallback for observable existing flows

This classifies new TCP and UDP flows from the first packet and avoids the
large spikes caused by relying only on periodic userspace socket polling.

`NETCENTER_DOWNLOAD_BACKEND=auto|ebpf|legacy` selects the backend. Auto is the
default and falls back to legacy flower filters only after partial eBPF state
has been removed. Installed services load the object from
`/usr/lib/netcenter/netcenter_mark.bpf.o`; development runs override this with
`NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o`.

The persisted backend selection can be changed in the UI. Applying a pending
selection requires an explicit, polkit-authorized `Restart and Apply` action.
The daemon acknowledges the request before asking systemd to restart
`netcenterd.service`; persisted rules are restored by the new daemon process.
Administrative environment overrides disable this UI action.

The eBPF action handles Ethernet interfaces and raw layer-3 tunnel interfaces.
The implemented lookup paths cover IPv4 and IPv6 TCP and UDP. IPv6 packets
whose transport protocol is hidden behind extension headers are not parsed by
the eBPF fast path and may depend on the flower fallback.

## Application Enforcement

Application rules are persisted and surfaced in application telemetry. The
current `CgroupApplicationEnforcer` classifies whether a rule target and
direction are enforceable:

- Upload and download rules for `DesktopId`, `SystemdScope`, and `CgroupPath`
  identities can become `Active` after kernel setup succeeds.
- Combined upload and download rules can become `Active` when both directions
  are installed successfully.
- `ExePath` and `ProcessName` fallback identities are reported as
  `Unsupported`.
- Disabled application rules stay persisted and are reported as `Inactive`.

Failed tc, nftables, or eBPF setup is reported as a daemon error rather than
presenting a rule as active without enforcement.

## Recovery And Interface Changes

At startup and during periodic reconciliation, the daemon follows the active
default IPv4 route, removes stale NetCenter-owned redirects from previous
interfaces, and recreates persisted shaping state on the active interface.
This includes switches between physical interfaces and VPN tunnel interfaces.

Startup reconciliation preserves foreign ingress filters and does not remove
`ifb-netcenter` when redirect inspection fails on any interface. The backend
initializer repairs partial eBPF pin state before reconciliation runs.
`netcenterctl doctor cleanup-netcenter` removes only NetCenter-owned kernel
state and is idempotent.

The reproducible recovery procedure is documented in
`docs/manual-crash-recovery-test.md`.

## Verification Status

The core TCP paths, application isolation, persistence, route reconciliation,
cleanup, and preservation of foreign ingress configuration have passed manual
tests. The eBPF implementation and unit tests cover TCP/UDP and IPv4/IPv6, but
reproducible external throughput measurements are still required for UDP,
broader VPN types, and IPv6.

See `docs/network-verification-matrix.md` for the current matrix, exact test
requirements, and the distinction between automated and environment-dependent
tests.

## Not Proven Yet

- reproducible global and per-application UDP/QUIC throughput measurements
- behavior across multiple VPN implementations and split-tunnel configurations
- end-to-end IPv6 shaping on a host with globally routed IPv6
- broader per-application download testing across desktop applications

These cases must be accompanied by reproducible tests before they are treated
as production-proven.
