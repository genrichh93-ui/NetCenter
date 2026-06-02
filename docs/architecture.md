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
       | tc qdisc replace/del
       v
 CAKE root qdisc on the default IPv4 interface
```

`netcenterd` persists the accepted `global-upload` rule under
`/var/lib/netcenter/rules.json` and restores it when the service starts.
Unsupported rules are rejected. The GUI reads service status without elevated
privileges. Rule changes require the `io.github.netcenter.modify-rules` polkit
action and are checked by the daemon against the actual D-Bus caller.

## Retained Experiment

`bpf/netcenter.bpf.c` contains an accounting-only cgroup v2 eBPF experiment. It
is not loaded by the production daemon and does not enforce limits.

## Not Implemented Yet

- live application telemetry
- per-application upload shaping
- global or per-application download control
- TCX attachment
- BPF map pinning and adoption
- interface-change reconciliation

These features must be added incrementally and accompanied by reproducible
tests before the UI presents them as active.
