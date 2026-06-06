# Manual Regression Test: eBPF Download Limits

This guide details the steps to verify that the eBPF-based download-limiting
path works correctly and is properly integrated into NetCenter.

## 1. Build

Ensure the BPF program and Rust binaries are fully built:

```bash
just build-bpf-mark
cargo build -p netcenterd -p netcenterctl
```

## 2. Start the Daemon

Start the daemon with the eBPF download backend explicitly required:

```bash
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_DOWNLOAD_BACKEND=ebpf \
  ./target/debug/netcenterd
```

## 3. Expected Daemon Logs

Upon starting the daemon and restoring any saved download rules, verify the logs show:

- `netcenterd: application download backend: eBPF`
- `netcenterd: synced application download eBPF marks`
- `netcenterd: restored/applied application download limits on <interface>`

## 4. Run Doctor Check

Verify the backend status using the doctor tool:

```bash
sudo ./target/debug/netcenterctl doctor --verbose
```

### Expected Doctor Output
- **Backend status** reports: `OK   Backend: eBPF action + fw filters`
- Verbose summary reports `configured mode: ebpf` and
  `daemon resolved backend: eBPF action + fw filters`
- Ingress filter redirect rules on the default interface show `bpf` action before `mirred`:
  - `action bpf object-pinned .../netcenter_ingress_action`
  - followed by `action mirred egress redirect dev ifb-netcenter`
- **BPF attachments** check reports:
  - `OK   eBPF socket program attached to /sys/fs/cgroup`
  - `OK   no legacy eBPF TCX ingress hook attached to <interface>`
- Under traffic, the respective application class bytes/packets count upwards.

## 5. Steam Download Test

1. Set a global download limit to `25 Mbit/s` and Steam per-app download limit to `10 Mbit/s` in the UI or configuration.
2. Start a Steam download.
3. Observe the download speed.
4. **Expected Result**: Steam download rate should remain constantly around `9.5 - 9.6 Mbit/s` without any peaks exceeding the global or app limits.

## 6. Cleanup Verification

1. Stop the `netcenterd` daemon (e.g. via `Ctrl+C`).
2. Run the cleanup subcommand:

   ```bash
   sudo ./target/debug/netcenterctl doctor cleanup-netcenter
   ```

3. Verify the doctor verbose output shows no leftover artifacts:

   ```bash
   sudo ./target/debug/netcenterctl doctor --verbose
   ```

### Expected Cleanup Results
- No `ifb-netcenter` interface exists.
- Ingress qdisc is removed from the default physical interface.
- No BPF pins exist under `/sys/fs/bpf/netcenter`.
- `bpftool cgroup show /sys/fs/cgroup` shows no attached NetCenter programs.
- The command is idempotent: running it a second time completes with `Absent` status without errors.

## 7. Backend Selection

Verify the compatibility fallback explicitly:

```bash
sudo env \
  NETCENTER_STATE_DIR=/var/tmp/netcenter-dev \
  NETCENTER_DOWNLOAD_BACKEND=auto \
  NETCENTER_BPF_OBJECT=/tmp/nonexistent-netcenter-bpf.o \
  ./target/debug/netcenterd
```

The daemon should start in legacy mode and report the exact fallback reason.
`doctor --verbose` must report `configured mode: auto`, the daemon-resolved
legacy backend, and the same fallback reason through D-Bus.
