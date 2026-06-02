# NetCenter

NetCenter is an early Linux bandwidth-control prototype. The product direction
is a native GTK4 and Libadwaita desktop utility inspired by the clarity of
Mission Center, with NetLimiter-style bandwidth controls.

## Current Status

The current vertical prototype supports one real operation:

- apply, persist, restore, and remove a global upload limit on the default IPv4
  interface using a CAKE root qdisc

The daemon rejects unsupported rules. Download limits, per-application limits,
live GUI telemetry, polkit authorization, eBPF map pinning, and TCX attachment
are planned but not implemented.

The control API currently runs on the system bus and is intentionally root-only.
This is a development constraint until mutating calls are protected with
polkit.

## Workspace

- `netcenter-core`: shared data types and bandwidth parser
- `netcenterd`: privileged system-bus daemon and global upload shaping
- `netcenterctl`: root-only CLI for the supported daemon operation
- `netcenter-ui`: native UI shell without live data
- `bpf/`: accounting experiment retained for later integration

## Development

```bash
just check
just test
just lint
```

To exercise the prototype, install the files from `packaging/`, start
`netcenterd.service`, and run:

```bash
sudo netcenterctl status
sudo netcenterctl rules set-global-upload "1 MiB/s"
sudo netcenterctl doctor
sudo netcenterctl rules clear-global-upload
```

Applying the prototype changes the root qdisc of the active default interface.
Do not test it over a remote-only connection.

## Plan

The reviewed product and architecture plan is in
[`PLAN_REVIEWED_V3.md`](PLAN_REVIEWED_V3.md). Implementation status is tracked
separately from planned design.

## License

NetCenter is licensed under GPL-3.0-or-later. See [`LICENSE`](LICENSE).
