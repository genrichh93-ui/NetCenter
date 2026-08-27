# NetCenter

NetCenter is a Linux desktop network-control project. It combines a privileged
system daemon, a GTK4/Libadwaita UI, and a CLI to manage bandwidth limits for the
active network connection.

The current focus is reliable traffic limiting plus a first outbound firewall
MVP backed by nftables.

## Status

NetCenter is usable as an advanced prototype, not as a distribution-ready
network manager. It changes kernel traffic-control state and should be tested
from a local desktop session, not over a remote-only connection.

Implemented and manually verified:

- global upload limits
- global download limits
- per-application upload limits for supported cgroup-backed applications
- per-application download limits with the eBPF-assisted backend
- coexistence of global download and per-application download limits
- application discovery from `/proc`, cgroups, sockets, and desktop metadata
- live application traffic graphs in the UI
- persistent rules restored after daemon restart
- default-route/interface changes, including tested VPN scenarios
- cleanup of NetCenter-owned traffic-control and BPF state
- diagnostics view and `netcenterctl doctor`
- backend selection: `auto`, `ebpf`, or `legacy`
- pause/resume of all enforcement, including optional pause when closing the UI
- installed systemd service, D-Bus policy, polkit policy, desktop file, and icon
- firewall UI with protocol selection (TCP, UDP, Both, ICMP, ICMPv6, Any), safety confirmations, and persisted rules
- global and per-application firewall rules for outbound, inbound, or both directions enforced via nftables
- background DNS refresh for hostname firewall rules with visible stale status
- live per-rule hit counters (packets/bytes) in the firewall monitor
- live rule-match activity feed (`netcenterctl firewall events` and UI monitor)
- eBPF socket-layer firewall backend (`netcenterctl firewall backend bpf`;
  `auto` prefers it when `netcenter_firewall.bpf.o` is installed — built with
  `just build-bpf-firewall`)
- firewall diagnostics in `netcenterctl doctor` and firewall management via `netcenterctl firewall`

Not implemented yet:

- persistent firewall connection event history across daemon restarts
- stable packaged release workflow

## How It Works

NetCenter uses normal Linux kernel facilities:

- `tc`, CAKE, HTB, IFB, and ingress redirect for shaping
- nftables cgroup marking for application upload classification
- an eBPF socket/action backend for stable application download classification
- D-Bus on the system bus for UI/CLI to daemon communication
- polkit for privileged rule changes

Application download limiting has two backends:

- `ebpf`: preferred backend. Marks sockets by cgroup and classifies packets in
  the IFB redirect path before shaping.
- `legacy`: compatibility fallback using reactive flower filters.
- `auto`: default. Tries eBPF first and falls back to legacy when unavailable.

The legacy backend is useful as a fallback, but it is less stable for modern
high-churn traffic such as Steam downloads and QUIC/UDP-heavy clients.

Global upload shaping and per-application upload shaping are currently mutually
exclusive because both need ownership of the default interface root qdisc.
Global download shaping can run together with per-application download shaping
under the shared IFB/HTB hierarchy.

## Workspace

| Path | Purpose |
| --- | --- |
| `crates/netcenter-core` | Pure domain types, parsing, formatting, diagnostics helpers |
| `crates/netcenter-system` | Shared Linux runtime helpers, currently cleanup logic |
| `crates/netcenterd` | Privileged daemon, persistence, D-Bus, enforcement |
| `crates/netcenterctl` | CLI diagnostics and administrative operations |
| `crates/netcenter-ui` | GTK4/Libadwaita desktop UI |
| `bpf/` | eBPF source for download socket marking |
| `packaging/` | systemd service, D-Bus policy, polkit policy, desktop entry, icon |
| `docs/` | architecture, smoke tests, verification matrix, firewall plan |

## Requirements

Build/runtime tools:

- Rust toolchain
- `just`
- `clang` with BPF target support
- `llvm-objdump`
- `tc` and `ip` from iproute2
- `nft`
- `bpftool`
- systemd, D-Bus, polkit
- GTK4 and Libadwaita development/runtime packages

Useful checks:

```bash
just build-bpf-mark
cargo check --workspace
cargo test --workspace
sudo ./target/debug/netcenterctl doctor capabilities
```

## Installation

Install runtime files from a normal user shell. Do not run the recipe itself via
`sudo`; it elevates only the installation steps internally.

```bash
just install-runtime-files
sudo systemctl enable --now netcenterd
```

The recipe:

- builds the BPF object
- builds release binaries for daemon, CLI, and UI
- installs `netcenterd`, `netcenterctl`, and `netcenter-ui`
- installs `/usr/lib/netcenter/netcenter_mark.bpf.o`
- installs the systemd unit
- installs D-Bus and polkit policy files
- installs the desktop entry and icon

The installed service defaults to:

```text
NETCENTER_DOWNLOAD_BACKEND=auto
NETCENTER_BPF_OBJECT=/usr/lib/netcenter/netcenter_mark.bpf.o
```

Start the UI from the app launcher or directly:

```bash
netcenter-ui
```

## Development

Common checks:

```bash
just check
just test
just lint
just build-bpf-mark
```

Run the development daemon in the foreground:

```bash
just install-dev-policy
just run-daemon-dev
```

Run the UI:

```bash
just run-ui
```

Run the CLI:

```bash
just run-ctl status
just run-ctl applications
just run-ctl doctor
just run-ctl doctor --verbose
just run-ctl doctor capabilities
```

Examples for global rules:

```bash
just run-ctl rules list
just run-ctl rules set-global-download "25 Mbit/s"
just run-ctl rules clear-global-download
just run-ctl rules set-global-upload "5 Mbit/s"
just run-ctl rules clear-global-upload
```

If development traffic-control state gets stuck, remove only NetCenter-owned
artifacts:

```bash
sudo ./target/debug/netcenterctl doctor cleanup-netcenter
```

Equivalent manual daemon start without `just run-daemon-dev`:

```bash
just build-bpf-mark
cargo build -p netcenterd -p netcenterctl -p netcenter-ui
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_DOWNLOAD_BACKEND=auto \
  NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o \
  ./target/debug/netcenterd
```

## Configuration

Important daemon environment variables:

| Variable | Values / Example | Meaning |
| --- | --- | --- |
| `NETCENTER_DOWNLOAD_BACKEND` | `auto`, `ebpf`, `legacy` | Select application download backend |
| `NETCENTER_BPF_OBJECT` | `/usr/lib/netcenter/netcenter_mark.bpf.o` | BPF object path |
| `NETCENTER_STATE_DIR` | `/var/lib/netcenter` | Directory for daemon state |
| `NETCENTER_BPF_PIN_DIR` | `/sys/fs/bpf/netcenter` | BPF pin directory |
| `NETCENTER_BPF_CGROUP_ROOT` | `/sys/fs/cgroup` | cgroup root used by BPF attachment |

The old `NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD=1` switch is kept as a
compatibility alias for requiring the eBPF backend.

## CLI Overview

```bash
netcenterctl status
netcenterctl applications
netcenterctl rules list
netcenterctl rules set-global-download "25 Mbit/s"
netcenterctl rules clear-global-download
netcenterctl rules set-global-upload "5 Mbit/s"
netcenterctl rules clear-global-upload
netcenterctl doctor
netcenterctl doctor --verbose
netcenterctl doctor capabilities
netcenterctl doctor cleanup-netcenter
```

Application rules are currently managed through the UI.

## UI Overview

The UI currently provides:

- global upload/download limit controls
- application list with per-app upload/download limit popovers
- enable/disable/remove behavior for saved app rules
- live network graph drawer
- settings for exit behavior, backend selection, restart/apply, diagnostics,
  and cleanup
- pause/resume banner when enforcement is paused
- firewall tab supporting outbound, inbound, and both-direction rules for
  TCP, UDP, ICMP, ICMPv6, and Any (global and per-application targets)
- live rule hit counters, rule-match activity feed, and hostname refresh
  status in the firewall monitor

The firewall tab does not show simulated live events. Use the built-in rule
counters, `netcenterctl firewall status`, `netcenterctl doctor --verbose`, and
`nft list table inet netcenter_firewall` to inspect enforcement.

## Verification

Relevant documentation:

- [manual smoke tests](docs/manual-smoke-tests.md)
- [manual download limit tests](docs/manual-download-limit-test.md)
- [network verification matrix](docs/network-verification-matrix.md)
- [eBPF download backend notes](docs/ebpf-download-spike.md)
- [crash recovery test](docs/manual-crash-recovery-test.md)

Standard developer gate:

```bash
cargo fmt --all -- --check
git diff --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Firewall Roadmap

The firewall implementation plan is documented in
[docs/firewall-implementation-plan.md](docs/firewall-implementation-plan.md).

The intended direction is:

1. move the firewall domain model into `netcenter-core`
2. add daemon persistence and D-Bus API without enforcement
3. connect the UI to persisted daemon rules
4. add an nftables dry-run planner
5. add enforcement using a NetCenter-owned `inet netcenter_firewall` table
6. add ICMP/ICMPv6/Any support
7. add diagnostics, cleanup, doctor output, and CLI commands

Implemented CLI examples:

```bash
netcenterctl firewall list
netcenterctl firewall status
netcenterctl firewall add --target global --action block --protocol udp --host 8.8.8.8 --port 53
netcenterctl firewall add --app "Google Chrome" --action block --protocol icmp --host 8.8.8.8
netcenterctl firewall enable-enforcement
netcenterctl firewall disable-enforcement
netcenterctl firewall events
netcenterctl firewall remove <rule-id>
netcenterctl firewall enable <rule-id>
netcenterctl firewall disable <rule-id>
netcenterctl firewall preview
```

## Documentation

- [architecture](docs/architecture.md)
- [implementation roadmap](docs/implementation-roadmap.md)
- [refactoring verification](docs/refactoring-verification.md)
- [refactor follow-up plan](docs/refactor-followup-plan.md)
- [firewall implementation plan](docs/firewall-implementation-plan.md)

The older broad product plan remains in [PLAN_REVIEWED_V3.md](PLAN_REVIEWED_V3.md).

## Safety Notes

- Do not test over a remote-only network session.
- Cleanup removes only NetCenter-owned artifacts, but always inspect doctor
  output before and after kernel-facing changes.
- Global upload and per-application upload cannot be active at the same time.
- The eBPF backend needs kernel/BPF support; use `doctor capabilities` to
  inspect host support.
- Firewall rules for global targets enforce outbound, inbound, and both
  directions. Per-application firewall rules are outbound-only because inbound
  traffic cannot be attributed to an application reliably.
- Hostname firewall rules are resolved when applied and refreshed in the
  background every ~5 minutes. If a refresh fails, the rule stays enforced on
  the last known addresses and is reported as stale in the UI, `doctor`, and
  diagnostics.

## License

NetCenter is licensed under GPL-3.0-or-later. See [LICENSE](LICENSE).
