# Manual Crash-Recovery Smoke Test

This test verifies that `netcenterd` restores persisted rules after an
unexpected termination and removes stale NetCenter-owned runtime artifacts.

Run the test locally, not over a remote-only connection.

## Prepare

```bash
just build-bpf-mark
cargo build -p netcenterd -p netcenterctl
sudo systemctl stop netcenterd
sudo ./target/debug/netcenterctl doctor cleanup-netcenter
```

Start the development daemon:

```bash
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_DOWNLOAD_BACKEND=ebpf \
  NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o \
  ./target/debug/netcenterd
```

Use the UI or CLI to create an active global download rule and at least one
active application download rule. Confirm shaping before continuing:

```bash
sudo ./target/debug/netcenterctl doctor --verbose
```

## Simulate A Crash

From another terminal:

```bash
sudo kill -9 "$(pgrep -x netcenterd)"
sudo ./target/debug/netcenterctl doctor --verbose
```

The second command should show the daemon offline while stale NetCenter
download artifacts remain present.

## Restart And Verify Recovery

Restart the daemon with the same command used during preparation:

```bash
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_DOWNLOAD_BACKEND=ebpf \
  NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o \
  ./target/debug/netcenterd
```

Expected startup behavior:

- stale NetCenter download redirects, IFB state, and nft table are removed
- persisted global and application rules are restored
- no repeating reconciliation errors are logged

Verify the restored state and actual limiting:

```bash
sudo ./target/debug/netcenterctl doctor --verbose
```

Start a limited download and confirm that the configured global and
application limits still apply.

## VPN Interface Change

Repeat the crash while disconnected from the VPN. Connect the VPN before
restarting the daemon, then verify:

```bash
sudo tc filter show dev wlan0 ingress
sudo ./target/debug/netcenterctl doctor --verbose
```

The old physical interface must not retain a NetCenter redirect, and doctor
must report the redirect on the current default interface.

## Idempotent Cleanup

Stop the daemon and run cleanup twice:

```bash
sudo ./target/debug/netcenterctl doctor cleanup-netcenter
sudo ./target/debug/netcenterctl doctor cleanup-netcenter
sudo ./target/debug/netcenterctl doctor --verbose
```

The second cleanup must report already-absent state without destructive
warnings. Doctor must report the backend as inactive and no NetCenter download
artifacts.

## Firewall TCX Fail-Open

With eBPF firewall enforcement active, verify that the SNI classifier is a
TCX link and that no legacy netlink filter exists:

```bash
sudo bpftool net show dev wlan0
tc -j filter show dev wlan0 egress
```

`bpftool` should list `firewall_sni_filter` under TCX egress; the second
command should return `[]`. Stop or kill `netcenterd`, then repeat both probes.
The firewall TCX entry must disappear immediately and the classic filter list
must remain empty. Restarting the daemon repeatedly must never create filters
with priorities around `49152`.
