# eBPF Download Marking Spike

This spike explores a replacement for reactive per-flow download filters.  The
current `tc flower` backend still remains as a compatibility fallback, but the
experimental eBPF path can pre-mark sockets from application cgroups so new
flows do not have to wait for `/proc` polling.

The spike source is `bpf/netcenter_mark.bpf.c`.

It contains two BPF programs:

- `cgroup/sock_create`: assigns a NetCenter socket mark from
  `cgroup_mark_map` when a socket is created inside a marked cgroup.
- `action`: looks up the receiving TCP/UDP socket for ingress packets, copies a
  NetCenter socket mark onto `skb->mark`, and returns `TC_ACT_PIPE` so the next
  classic tc action can redirect the packet into the IFB device.

The existing IFB/HTB classes can then use `fw` classification. The marker is
installed as a classic `tc action bpf` immediately before the existing `mirred`
IFB redirect. The important difference is that packet classification no longer
waits for userspace polling to discover each new flow, while the normal IFB
shaping path still sees every packet.

## Build

```bash
just build-bpf-mark
```

This writes `target/bpf/netcenter_mark.bpf.o`.

## Capability Check

```bash
sudo ./target/debug/netcenterctl doctor capabilities
```

The relevant checks are:

- `bpffs` mounted
- kernel BTF available
- `bpftool` available
- clang BPF target supported
- `cgroup_sock` BPF program type available
- `sched_act` BPF program type available
- hash maps available

## Loader Prototype

The daemon can load, pin, and attach the object when explicitly enabled:

```bash
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD=1 \
  ./target/debug/netcenterd
```

Defaults:

- object: `target/bpf/netcenter_mark.bpf.o`
- pin directory: `/sys/fs/bpf/netcenter`
- cgroup root: `/sys/fs/cgroup`
- bpftool binary: `bpftool`

Overrides:

- `NETCENTER_BPF_OBJECT=/path/to/netcenter_mark.bpf.o`
- `NETCENTER_BPF_PIN_DIR=/sys/fs/bpf/netcenter-dev`
- `NETCENTER_BPF_CGROUP_ROOT=/sys/fs/cgroup`
- `NETCENTER_BPFTOOL=/path/to/bpftool`

Expected pins after a successful load:

- `/sys/fs/bpf/netcenter/programs/netcenter_mark_socket`
- `/sys/fs/bpf/netcenter/programs/netcenter_ingress_action`
- `/sys/fs/bpf/netcenter/maps/cgroup_mark_map`

Inspect the loader state with:

```bash
sudo ./target/debug/netcenterctl doctor --verbose
```

Expected attachment diagnostics after a successful daemon start:

- `eBPF socket program attached to /sys/fs/cgroup`
- `no legacy eBPF TCX ingress hook attached to <default-interface>`

The actual ingress packet path is visible in the `Download shaping` section:
the NetCenter redirect filter should contain an `action bpf object-pinned ...`
step before `mirred (Egress Redirect to device ifb-netcenter)`.

When application download rules are active, verbose doctor output also dumps
the pinned `cgroup_mark_map`. Non-empty entries mean the daemon resolved active
application cgroups to cgroup IDs and wrote their NetCenter download marks.

## Remaining Limitations

Existing sockets are not retroactively marked by `cgroup/sock_create`; they are
still covered by the legacy flower fallback after discovery. The eBPF path is
intended to improve newly created sockets, especially short-lived TCP and
UDP/QUIC flows.

The daemon currently keeps the flower fallback active while the eBPF path is
tested. Removing that fallback should wait until repeated manual tests show
that cgroup map population and classic tc action marking are reliable across
Steam, Chrome, and ordinary desktop applications.
