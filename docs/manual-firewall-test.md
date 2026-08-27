# Manual Firewall Verification (Milestone 6)

This document describes the manual smoke tests required to verify the implementation of ICMP, ICMPv6, and Any protocol firewall rules in NetCenter.

## Prerequisites

Before starting, install the built NetCenter runtime files and restart the daemon:

```bash
just install-runtime-files
sudo systemctl restart netcenterd
sudo netcenterctl doctor --verbose
```

`doctor` should include a `Firewall` section. When enforcement is enabled and
rules are active, it should report the `nftables` backend, active enforcement,
rule status counts, and the `inet netcenter_firewall` table in verbose mode.

---

## Test A: Both remains TCP + UDP

**Objective:** Verify that `Both` (TCP/UDP) only blocks TCP and UDP traffic, and does not block ICMP/ping.

1. Create a firewall rule via the UI or control tool:
   - **Target:** Global
   - **Action:** Block
   - **Direction:** Outbound
   - **Protocol:** TCP/UDP
   - **Endpoint:** `8.8.8.8`
   - **Port:** Any port

   CLI equivalent:

   ```bash
   sudo netcenterctl firewall add \
     --target global \
     --action block \
     --direction outbound \
     --protocol both \
     --host 8.8.8.8
   sudo netcenterctl firewall enable-enforcement
   ```

2. Verify ICMP traffic works:
   ```bash
   ping -c 3 8.8.8.8
   # Result: Pings should succeed.
   ```

3. Verify TCP/UDP traffic is blocked:
   ```bash
   dig @8.8.8.8 example.com
   # Result: DNS request should fail or timeout.
   ```

---

## Test B: ICMPv4

**Objective:** Verify that the `ICMP` protocol selection only blocks ICMPv4, and other protocols are unaffected.

1. Create a firewall rule:
   - **Target:** Global
   - **Action:** Block
   - **Direction:** Outbound
   - **Protocol:** ICMP
   - **Endpoint:** `8.8.8.8`

   CLI equivalent:

   ```bash
   sudo netcenterctl firewall add \
     --target global \
     --action block \
     --direction outbound \
     --protocol icmp \
     --host 8.8.8.8
   sudo netcenterctl firewall enable-enforcement
   ```

2. Verify ICMP traffic is blocked:
   ```bash
   ping -c 3 8.8.8.8
   # Result: Pings should fail/timeout.
   ```

3. Verify TCP/UDP traffic works:
   ```bash
   dig @8.8.8.8 example.com
   # Result: DNS request should succeed.
   ```

---

## Test C: Any Protocol

**Objective:** Verify that the `Any` protocol selection blocks all network traffic (TCP, UDP, ICMP).

1. Create a firewall rule:
   - **Target:** Global
   - **Action:** Block
   - **Direction:** Outbound
   - **Protocol:** Any protocol
   - **Endpoint:** `8.8.8.8`

   CLI equivalent:

   ```bash
   sudo netcenterctl firewall add \
     --target global \
     --action block \
     --direction outbound \
     --protocol any \
     --host 8.8.8.8
   sudo netcenterctl firewall enable-enforcement
   ```

2. Verify ICMP traffic is blocked:
   ```bash
   ping -c 3 8.8.8.8
   # Result: Pings should fail.
   ```

3. Verify TCP/UDP traffic is blocked:
   ```bash
   dig @8.8.8.8 example.com
   # Result: DNS request should fail.
   ```

---

## Test D: ICMPv6

**Objective:** Verify that `ICMPv6` rules selectively block ICMPv6 traffic on IPv6 enabled connections.

1. (If IPv6 is functional on your connection) Create a firewall rule:
   - **Target:** Global
   - **Action:** Block
   - **Direction:** Outbound
   - **Protocol:** ICMPv6
   - **Endpoint:** `2606:4700:4700::1111`

2. Verify ICMPv6 traffic is blocked:
   ```bash
   ping -6 -c 3 2606:4700:4700::1111
   # Result: Ping should fail.
   ```

3. Disable or delete the rule.

4. Verify ICMPv6 traffic works again:
   ```bash
   ping -6 -c 3 2606:4700:4700::1111
   # Result: Ping should succeed.
   ```

---

## Test E: Hostname Resolution

**Objective:** Verify that hostname rules are resolved to concrete nftables IP
matches when firewall enforcement is applied.

1. Create a firewall rule:
   - **Target:** Global
   - **Action:** Block
   - **Direction:** Outbound
   - **Protocol:** Any protocol
   - **Endpoint:** `google.com`

   CLI equivalent:

   ```bash
   sudo netcenterctl firewall add \
     --target global \
     --action block \
     --direction outbound \
     --protocol any \
     --host google.com
   sudo netcenterctl firewall enable-enforcement
   ```

2. Verify that nftables contains concrete resolved addresses:

   ```bash
   sudo nft list table inet netcenter_firewall
   # Result: output chain contains one or more ip/ip6 daddr rules with the
   # netcenter:firewall:<id> comment.
   ```

3. Verify traffic is blocked for currently resolved addresses:

   ```bash
   ping -c 3 google.com
   # Result: Ping should fail if google.com resolves to one of the planned IPs.
   ```

4. Disable or remove the rule and verify traffic works again.

Note: Hostname rules are resolved when rules are applied. They are not URL
blocking and do not yet refresh automatically when DNS answers change.

---

## Verification of Kernel State

Verify the active rules inside nftables directly:

```bash
sudo nft list table inet netcenter_firewall
sudo netcenterctl firewall status
sudo netcenterctl firewall list
sudo netcenterctl firewall preview
```

Expected output should contain rules resembling the following formats:

- For ICMPv4:
  `ip daddr 8.8.8.8 meta l4proto icmp counter packets <n> bytes <m> drop comment "netcenter:firewall:<id>"`
- For ICMPv6:
  `ip6 daddr 2606:4700:4700::1111 meta l4proto ipv6-icmp counter packets <n> bytes <m> drop comment "netcenter:firewall:<id>"`
- For Any protocol:
  `ip daddr 8.8.8.8 counter packets <n> bytes <m> drop comment "netcenter:firewall:<id>"`

---

## Test F: Global Inbound Block

**Objective:** Verify that a global `Inbound` block rule only filters incoming
traffic.

1. Create a firewall rule:
   - **Target:** Global, **Action:** Block, **Direction:** Inbound,
     **Protocol:** TCP, **Endpoint:** any test server IP, **Port:** `22`

   ```bash
   sudo netcenterctl firewall add \
     --target global \
     --action block \
     --direction inbound \
     --protocol tcp \
     --host <test-server-ip> \
     --port 22
   sudo netcenterctl firewall enable-enforcement
   ```

2. Verify inbound connections to that port are refused/timeout.
3. Verify outbound traffic to the same host on other ports still works.

---

## Test G: Both Direction

**Objective:** Verify `Both` expands into one output and one input rule.

```bash
sudo netcenterctl firewall preview
# Expect one rule in global_output (daddr) and one in global_input (saddr).
```

---

## Test H: Live Rule Counters

**Objective:** Verify per-rule hit counters are surfaced.

1. Enable enforcement with at least one active rule and generate matching
   traffic (e.g. ping an address covered by an Any/ICMP rule).
2. Run:

   ```bash
   sudo netcenterctl doctor
   ```

   Expected: `INFO Counters: ... rules with hit data` and non-zero packet
   counts for the exercised rule (`doctor --verbose` shows per-rule status).

3. In `netcenter-ui`, open the Firewall tab monitor section: per-rule hit
   counts should appear instead of the static "not implemented" note.

---

## Test I: Hostname Background Refresh

**Objective:** Verify hostname rules refresh without user action.

1. Create a hostname block rule and enable enforcement.
2. Verify nftables contains resolved addresses:

   ```bash
   sudo nft list table inet netcenter_firewall
   ```

3. Simulate failure (e.g. disconnect DNS) and wait for the ~5 minute refresh
   cycle; `sudo netcenterctl doctor` must report the rule as stale/warn while
   the last known addresses remain enforced.
4. Restore DNS; after the next cycle the rule returns to active without
   manual reapply.

---

## Test J: Unconnected UDP `sendmsg` Hooks (eBPF M6)

**Objective:** Verify that UDP destinations passed directly to `sendto()` are
enforced even though the socket never called `connect()`.

1. Select the eBPF backend, enable enforcement, and enable at least one global
   hostname rule. This activates the QUIC fallback policy.

2. Send a datagram to UDP/443 from an explicitly unconnected socket:

   ```bash
   python3 - <<'PY'
   import socket

   sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
   try:
       sock.sendto(b"NetCenter M6 probe", ("1.1.1.1", 443))
       raise SystemExit("FAIL: unconnected UDP/443 was allowed")
   except PermissionError as error:
       print(f"OK: sendto blocked immediately: {error}")
   PY
   ```

   Expected: immediate `PermissionError: [Errno 1] Operation not permitted`.

3. Confirm the kernel event (the GUI intentionally hides this synthetic
   diagnostic event):

   ```bash
   sudo netcenterctl firewall events | tail -10
   ```

   Expected: a new event with reason `quic_fallback`.

4. Optional L3/L4 variant: add a global outbound UDP block for `1.1.1.1`
   port `5353`, change the probe port to `5353`, and expect `l4_rule` with the
   concrete rule ID. This verifies that sendmsg uses the ordinary rule maps,
   not only the QUIC special case.

---

## Persistence Verification

1. Ensure one or more ICMP/Any rules are active.
2. Restart the daemon:
   ```bash
   sudo systemctl restart netcenterd
   ```
3. List nftables rules again:
   ```bash
   sudo nft list table inet netcenter_firewall
   ```
4. Verify that the rules are successfully re-applied.

---

## Cleanup Verification

1. Stop the daemon:
   ```bash
   sudo systemctl stop netcenterd
   ```
2. Run administrative cleanup:
   ```bash
   sudo netcenterctl doctor cleanup-netcenter
   ```
3. Query the NetCenter firewall table:
   ```bash
   sudo nft list table inet netcenter_firewall
   # Result: Should fail with "table not found".
   ```
