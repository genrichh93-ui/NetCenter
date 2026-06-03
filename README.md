# NetCenter

NetCenter is an early Linux bandwidth-control prototype. The product direction
is a native GTK4 and Libadwaita desktop utility inspired by the clarity of
Mission Center, with NetLimiter-style bandwidth controls.

## Current Status

The current vertical prototype supports one real operation:

- apply, persist, restore, and remove a global upload limit on the default IPv4
  interface using a CAKE root qdisc
- apply, persist, restore, and remove an experimental global download limit
  using an IFB redirect and a CAKE qdisc
- list applications with active network sockets through read-only `/proc`
  telemetry and desktop-entry matching
- inspect daemon, default route, `tc`, `ip`, qdisc, ingress, and IFB state with
  `netcenterctl doctor`

The daemon rejects unsupported rules. Per-application limits, live application
traffic rates, eBPF map pinning, and TCX attachment are planned but not
implemented.
Download shaping is labeled experimental because host-side ingress control is
best effort, especially for UDP and QUIC traffic.

The control API runs on the system bus. Read-only status calls are available to
the desktop UI. Mutating calls are authorized server-side with polkit.

## Workspace

- `netcenter-core`: shared data types and bandwidth parser
- `netcenterd`: privileged system-bus daemon and traffic-control application
- `netcenterctl`: root-only CLI for the supported daemon operation
- `netcenter-ui`: native status UI and global upload-limit control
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
just run-ctl applications
just run-ctl doctor
just run-ctl rules clear-global-upload
just run-ctl rules set-global-download "25 Mbit/s"
just run-ctl rules clear-global-download
```

If development traffic-control state gets stuck, remove only NetCenter-owned
download-shaping artifacts with:

```bash
sudo ./target/debug/netcenterctl doctor cleanup-netcenter
```

The equivalent commands without `just` are:

```bash
sudo install -Dm644 packaging/io.github.netcenter.NetCenter1.conf \
  /etc/dbus-1/system.d/io.github.netcenter.NetCenter1.conf
sudo install -Dm644 packaging/io.github.netcenter.policy \
  /usr/share/polkit-1/actions/io.github.netcenter.policy
sudo busctl call org.freedesktop.DBus / org.freedesktop.DBus ReloadConfig
cargo build -p netcenterd -p netcenterctl
sudo env NETCENTER_STATE_DIR=/var/tmp/netcenter-dev ./target/debug/netcenterd
```

Then use `sudo ./target/debug/netcenterctl ...` in another terminal.

The GTK UI can change the global upload limit directly. The desktop polkit
agent asks for authorization when required:

```bash
cargo run -p netcenter-ui
```

Applying the prototype changes the root qdisc of the active default interface.
Do not test it over a remote-only connection.

## Plan

The reviewed product and architecture plan is in
[`PLAN_REVIEWED_V3.md`](PLAN_REVIEWED_V3.md). Implementation status is tracked
separately from planned design.

## License

NetCenter is licensed under GPL-3.0-or-later. See [`LICENSE`](LICENSE).
