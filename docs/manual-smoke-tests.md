# Manual Smoke Tests

These checks document the behavior that is currently expected to work. They are
manual because they depend on local network traffic, a running desktop session,
and root-owned traffic-control state.

## Preparation

Use a local session. Do not run these tests over a remote-only connection,
because NetCenter changes the default interface qdisc.

```bash
just install-dev-policy
just build-bpf-mark
cargo build -p netcenterd -p netcenterctl -p netcenter-ui
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_DOWNLOAD_BACKEND=auto \
  NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o \
  ./target/debug/netcenterd
```

In another terminal:

```bash
cargo run -p netcenter-ui
```

If previous download-shaping state is stuck, remove NetCenter-owned IFB and
ingress artifacts:

```bash
sudo ./target/debug/netcenterctl doctor cleanup-netcenter
```

## Baseline Doctor

Run:

```bash
sudo ./target/debug/netcenterctl doctor
```

Expected:

- daemon is online
- default IPv4 interface is detected
- `tc`, `ip`, and `nft` are available
- stale NetCenter artifacts are either absent or reported as NetCenter-owned

## Global Download Limit

In the UI, set Global Download to `25 Mbit/s` and apply.

Run:

```bash
sudo ./target/debug/netcenterctl doctor
```

Expected:

- `ifb-netcenter` exists
- ingress qdisc is present on the default interface
- NetCenter IFB redirect filter is present
- root HTB qdisc and global/default classes are present on `ifb-netcenter`
- an external download test is capped near the configured rate

## Global Upload Limit

Clear per-application upload rules first, or disable them. Global upload and
per-application upload cannot run at the same time because both own the default
interface root qdisc.

In the UI, set Global Upload to `1 Mbit/s` and apply.

Expected:

- root CAKE qdisc is present on the default interface
- an external upload test is capped near the configured rate

Then remove or disable the global upload rule before testing application upload
rules.

## Application Upload Limit

Start a network-active application such as Chrome. In the Applications list,
open its rule popover, set Upload to `1 Mbit/s`, leave Enabled checked, and
apply.

Run:

```bash
sudo ./target/debug/netcenterctl doctor
```

Expected:

- nft cgroup mark rules are present
- root HTB qdisc is present on the default interface
- application upload HTB classes are present
- application upload fw filter is present
- Application upload summary maps one NetCenter mark to one HTB class
- upload traffic from the limited app is capped near the configured rate

## Multiple Application Upload Limits

Apply upload rules to two different applications, for example Chrome and
Konsole, with different upload rates.

Run:

```bash
sudo ./target/debug/netcenterctl doctor
```

Expected:

- each application has a distinct NetCenter mark
- each mark maps to a distinct HTB class
- nft counters increase for the application cgroup paths that generate traffic
- class counters and `overlimits` increase for throttled traffic
- `application upload fw filter present` is `OK`, not `WARN`

Example healthy shape:

```text
OK   0x4e434b4b -> 4e43:4b4b: ... throttling active
OK   0x4e43ded6 -> 4e43:ded6: ... throttling active
OK   application upload fw filter present
```

## Disable And Remove Application Rules

Disable an application rule in the popover.

Expected:

- the rule values stay visible
- the application subtitle changes to `Rule inactive`
- applying while disabled keeps it disabled
- upload shaping for that app is removed after the daemon reconciles rules

Remove the same rule.

Expected:

- the rule values disappear
- the rule subtitle disappears
- the rule is absent from `get_rules` and no longer contributes nft or HTB
  state

## Known Limits

- Per-application upload and download require a cgroup-backed identity.
  Fallback `ProcessName` and `ExePath` identities are not enforced.
- Broad `app.slice` matches are skipped intentionally to avoid limiting
  unrelated applications.
- TCP download shaping has passed end-to-end tests. Reproducible UDP/QUIC,
  broader VPN, and IPv6 measurements remain pending.
- Default-route interface changes are reconciled automatically. Split-tunnel
  VPN behavior depends on which interface receives the traffic.
- See `docs/network-verification-matrix.md` for the full status and commands.
