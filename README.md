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

`netcenterd` is intentionally root-only during this development phase. A plain
`cargo run -p netcenterd` is expected to fail. Install the development D-Bus
policy once, then run the daemon in a separate terminal. With `just` installed:

```bash
just install-dev-policy
just run-daemon-dev
```

Use the CLI from another terminal:

```bash
just run-ctl status
just run-ctl rules set-global-upload "1 MiB/s"
just run-ctl doctor
just run-ctl rules clear-global-upload
```

The equivalent commands without `just` are:

```bash
sudo install -Dm644 packaging/io.github.netcenter.NetCenter1.conf \
  /etc/dbus-1/system.d/io.github.netcenter.NetCenter1.conf
sudo busctl call org.freedesktop.DBus / org.freedesktop.DBus ReloadConfig
cargo build -p netcenterd -p netcenterctl
sudo env NETCENTER_STATE_DIR=/var/tmp/netcenter-dev ./target/debug/netcenterd
```

Then use `sudo ./target/debug/netcenterctl ...` in another terminal.

Applying the prototype changes the root qdisc of the active default interface.
Do not test it over a remote-only connection.

## Plan

The reviewed product and architecture plan is in
[`PLAN_REVIEWED_V3.md`](PLAN_REVIEWED_V3.md). Implementation status is tracked
separately from planned design.

## License

NetCenter is licensed under GPL-3.0-or-later. See [`LICENSE`](LICENSE).
