# NetCenter

NetCenter is an early Linux bandwidth-control prototype. The product direction
is a native GTK4 and Libadwaita desktop utility inspired by the clarity of
Mission Center, with NetLimiter-style bandwidth controls.

## Current Status

The current vertical prototype supports these real operations:

- apply, persist, restore, and remove a global upload limit on the default IPv4
  interface using a CAKE root qdisc
- apply, persist, restore, and remove an experimental global download limit
  using an IFB redirect and a CAKE qdisc
- list applications with active network sockets through read-only `/proc`
  telemetry and desktop-entry matching
- apply, persist, restore, disable, and remove per-application upload limits for
  supported cgroup-backed application identities using nftables marks and HTB
  classes
- inspect daemon, default route, `tc`, `ip`, qdisc, ingress, and IFB state with
  `netcenterctl doctor`

The daemon rejects unsupported rules. Per-application download limits combine
cgroup socket marks, a classic tc BPF action in the IFB redirect path, HTB
classes, and legacy flower filters. `NETCENTER_DOWNLOAD_BACKEND=auto` is the
default: it selects eBPF when initialization succeeds and cleanly falls back to
legacy flower filters otherwise. Use `ebpf` to require eBPF or `legacy` to
disable it. The older `NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD=1` switch remains a
compatibility alias for `ebpf`.

Global upload shaping and per-application upload shaping are mutually exclusive
because both need to own the default interface root qdisc. Global download
shaping can run alongside per-application upload shaping.

The control API runs on the system bus. Read-only status calls are available to
the desktop UI. Mutating calls are authorized server-side with polkit.

## Workspace

- `netcenter-core`: shared data types and bandwidth parser
- `netcenterd`: privileged system-bus daemon and traffic-control application
- `netcenterctl`: root-only CLI for the supported daemon operation
- `netcenter-ui`: native status UI and global upload-limit control
- `bpf/`: eBPF download-marking program (`netcenter_mark.bpf.c`)
- `packaging/`: systemd service unit, D-Bus policy, polkit, desktop entry

## Installation

```bash
just install-runtime-files
sudo systemctl enable --now netcenterd
```

Run the recipe as your regular user, not through `sudo`; it builds with the
user's Rust toolchain and elevates only the installation steps internally.

The installed service uses `NETCENTER_DOWNLOAD_BACKEND=auto` and loads the BPF
object from `/usr/lib/netcenter/netcenter_mark.bpf.o`. The install recipe builds
the BPF object and release daemon/CLI, installs the systemd unit, and installs
the D-Bus and polkit policy files needed by the system service.

## Development

```bash
just check
just test
just lint
just build-bpf-mark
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
separately from planned design. The ordered near-term implementation roadmap is
in [`docs/implementation-roadmap.md`](docs/implementation-roadmap.md).

Manual verification steps for the currently implemented behavior are in
[`docs/manual-smoke-tests.md`](docs/manual-smoke-tests.md).

## License

NetCenter is licensed under GPL-3.0-or-later. See [`LICENSE`](LICENSE).
