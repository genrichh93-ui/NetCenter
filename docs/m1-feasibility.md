# Feasibility Notes

## Verified Locally

- The host uses cgroup v2.
- KDE applications appear under the user's systemd `app.slice`.
- The retained `cgroup_skb/ingress` and `cgroup_skb/egress` eBPF experiment
  compiles and records byte counters keyed by cgroup id when loaded manually.
- Linux `tc` is available locally.

## Implemented In The Daemon

The first production-shaped vertical prototype applies a global upload limit
with:

```bash
tc qdisc replace dev <default-interface> root cake bandwidth <bits-per-second>bit
```

The daemon persists this rule, restores it after restart, and removes the CAKE
root qdisc when requested.

An experimental global download path creates `ifb-netcenter`, redirects ingress
traffic from the default interface to that device, and attaches a CAKE root
qdisc there. Its behavior still needs manual and reproducible measurements for
TCP, UDP, QUIC, VPN, Wi-Fi, and Ethernet workloads.

Per-application upload shaping is implemented for supported cgroup-backed
application identities. The daemon installs nftables cgroup v2 match rules,
sets NetCenter-owned packet marks, and maps those marks to HTB classes on the
default interface. Multiple application upload rules can run in parallel with
distinct marks and classes.

## Not Yet Proven

The repository does not currently contain reproducible measurements for:

- shaping accuracy or CPU overhead
- reproducible per-application HTB shaping measurements
- classic tc BPF-action marking in the IFB redirect path
- UDP, QUIC, VPN, Wi-Fi, and Ethernet behavior comparisons

Those experiments remain M1 work. Do not publish accuracy percentages or mark
those features as shippable until test scripts and raw results are committed.
