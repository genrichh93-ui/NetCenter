# Architecture Status

This file describes implemented behavior. The broader target design remains in
`PLAN_REVIEWED_V3.md`.

## Implemented Vertical Prototype

```text
netcenter-ui                         sudo netcenterctl
       |
       | system D-Bus
       | read-only status calls or polkit-authorized mutations
       v
   netcenterd
       |
       | tc, nft, ip
       v
 CAKE root qdisc on the default IPv4 interface
 IFB redirect + HTB/eBPF/flower download shaping
 nft cgroupv2 marks + HTB classes for application upload shaping
```

`netcenterd` persists accepted rules under `/var/lib/netcenter/rules.json` and
restores them when the service starts. Unsupported rules are rejected. The GUI
reads service status without elevated privileges. Rule changes require the
`io.github.netcenter.modify-rules` polkit action and are checked by the daemon
against the actual D-Bus caller.

The download rule creates the dedicated `ifb-netcenter` device and redirects
ingress packets through it. NetCenter refuses to create that redirect when the
default interface already has an unmanaged ingress qdisc. This avoids silently
overwriting an existing traffic-control configuration.

Per-application upload rules are enforced for cgroup-backed application
identities. The daemon creates an `inet netcenter app_upload` nftables chain,
matches precise cgroup v2 paths, sets a NetCenter-owned packet mark, and maps
that mark to an HTB class on the default interface. Multiple application upload
rules can run in parallel; marks and class IDs are derived stably from the rule
ID. Broad `app.slice` fallback matches are intentionally skipped to avoid
limiting unrelated user applications.

Global upload shaping and per-application upload shaping are mutually
exclusive, because both need to own the default interface root qdisc. Global
download shaping uses ingress plus IFB and can coexist with per-application
upload shaping.

## Download Backend

`bpf/netcenter_mark.bpf.c` contains the cgroup/socket download marker. The
daemon selects the backend through `NETCENTER_DOWNLOAD_BACKEND=auto|ebpf|legacy`.
Auto is the default and falls back to legacy flower filters only after any
partially initialized eBPF state has been removed. The eBPF action remains
paired with flower filters so existing sockets are also classified.
Installed services load the object from
`/usr/lib/netcenter/netcenter_mark.bpf.o`; development runs override this with
`NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o`.
The systemd service grants `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` because
application telemetry maps socket inodes back to user processes through
`/proc/<pid>/fd` and `/proc/<pid>/exe`.

At startup, the daemon enumerates network interfaces and removes stale
NetCenter-owned download redirects before recreating persisted shaping state.
It preserves foreign ingress filters and does not remove `ifb-netcenter` when
redirect inspection fails on any interface. The existing backend initializer
repairs partial eBPF pin state before startup reconciliation runs. The
reproducible crash-recovery procedure is documented in
`docs/manual-crash-recovery-test.md`.

## Not Proven Yet

- broader per-application download testing across applications and VPN types

These features must be accompanied by reproducible tests before the UI presents
them as production-ready.

## Application Enforcement

Application rules are persisted and surfaced in application telemetry. The
current `CgroupApplicationEnforcer` classifies whether a rule target and
direction are enforceable:

- Upload rules for `DesktopId`, `SystemdScope`, and `CgroupPath` identities can
  become `Active` after nftables and tc setup succeeds.
- Download rules are reported as `Unsupported`.
- Combined upload and download rules are reported as `Degraded`, because only
  the upload side is enforceable today.
- `ExePath` and `ProcessName` fallback identities are reported as `Unsupported`.
- Disabled application rules stay persisted and are reported as `Inactive`.

This avoids presenting weak process-name matches as enforceable. Failed tc or
nftables setup is reported as a daemon error and the rule mutation is rolled
back.
