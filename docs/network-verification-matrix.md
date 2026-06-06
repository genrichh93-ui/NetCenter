# Network Verification Matrix

This matrix separates implemented behavior from reproducible end-to-end proof.
`passed` means the case has been observed manually. `pending` means the code
path may exist, but the required external environment or measurement is still
missing.

| Case | Expected result | Status |
| --- | --- | --- |
| Global upload TCP | Hard limited | passed |
| Global download TCP | Hard limited | passed |
| Global upload UDP | Limited with documented tolerance | passed |
| Global download UDP | Limited with documented tolerance | passed |
| App upload Chrome | Only Chrome limited | passed |
| App upload Steam | Only Steam limited | passed |
| App download Chrome | Only Chrome limited | passed |
| App download Steam | Only Steam limited without large spikes | passed |
| App restart | Persisted rule reapplied | passed |
| `netcenterd` restart | Rules restored | passed |
| Wi-Fi reconnect | Rules moved to active interface | passed |
| Cleanup | All NetCenter-owned kernel state removed | passed |
| Foreign ingress qdisc/filter | Refused or preserved | passed |
| VPN active | Default-route switch works; broader VPN matrix documented | pending |
| IPv6 | Behavior documented and measured end to end | pending |

## Tests Codex Can Run

With local root access and a reachable throughput server, the following cases
can be scripted and evaluated without interaction with desktop applications:

- workspace unit, integration, formatting, and lint checks
- daemon restart and persisted-rule restoration
- idempotent cleanup and inspection of remaining kernel state
- preservation of synthetic foreign ingress filters
- global TCP and UDP upload/download measurements
- IPv4 and IPv6 measurements when both endpoints have the required
  connectivity
- controlled per-application tests using a dedicated command or systemd scope

These tests can validate the measured rate, `tc` class counters, overlimits,
eBPF map entries, backend status, and cleanup result.

## Tests Requiring User Or Environment Support

The following cases cannot be safely or meaningfully completed without the
corresponding environment:

- Chrome and Steam isolation require the user to start traffic in those
  desktop applications.
- Wi-Fi reconnect temporarily disrupts networking and requires explicit user
  coordination.
- VPN tests require the user to connect each VPN implementation and select the
  relevant full-tunnel or split-tunnel mode.
- IPv6 tests require globally routed IPv6 on the client and server. Link-local
  IPv6 is insufficient.
- QUIC behavior requires a client and server that actually negotiate HTTP/3 or
  a controlled UDP throughput test.

## Throughput Server Requirements

A dedicated throughput server can provide reproducible TCP, UDP, and IPv6
measurements if it offers:

- a public IPv4 address
- preferably a public IPv6 address and AAAA record
- bandwidth comfortably above the client connection rate
- `iperf3` listening on TCP and UDP port `5201`
- firewall rules permitting TCP and UDP port `5201`
- stable operation during repeated 30-second tests

No SSH access is required for routine client tests once the service is
available. Server-side logs are useful when diagnosing UDP loss or confirming
the address family used.

Current endpoint status:

- public IPv4 is available
- public IPv6 is available on the server
- DNS currently publishes IPv4 only
- `netcenter-iperf3.service` runs `iperf3 -s`
- UFW permits TCP and UDP port `5201` from the current test client's public
  IPv4 only
- the current test client has no globally routed IPv6

## Recorded IPv4 Global-Limit Result

Tested on June 6, 2026 against the dedicated throughput server with these
persisted rules:

- global upload: `5 Mbit/s`
- global download: `25 Mbit/s`
- UDP offered load: `100 Mbit/s`

Measured results:

| Test | Measured result | Kernel confirmation |
| --- | --- | --- |
| TCP upload | `4.61 Mbit/s` sender | CAKE root qdisc at `5Mbit` |
| TCP download | `20.97 Mbit/s` receiver | IFB HTB root class at `25Mbit` |
| UDP upload | `4.82 Mbit/s` receiver, `37.6%` loss | CAKE drops and overlimits increased |
| UDP download | `24.27 Mbit/s` receiver, `74.8%` loss | IFB HTB drops and overlimits increased |

The high UDP loss is expected because the test intentionally offered
`100 Mbit/s`, substantially above both configured limits. The received rates
stayed below and close to the configured limits, proving that global shaping
applies to UDP in both directions.

Example server process:

```bash
iperf3 -s
```

## Reproducible Throughput Commands

Install `iperf3` on the client and confirm the server is reachable before
enabling limits.

```bash
# IPv4 TCP upload and download
iperf3 -4 -c <throughput-server> -t 30
iperf3 -4 -c <throughput-server> -t 30 -R

# IPv4 UDP upload and download; request more than the configured limit
iperf3 -4 -c <throughput-server> -u -b 100M -t 30
iperf3 -4 -c <throughput-server> -u -b 100M -t 30 -R

# IPv6 equivalents, only with globally routed IPv6
iperf3 -6 -c <throughput-server> -t 30
iperf3 -6 -c <throughput-server> -t 30 -R
iperf3 -6 -c <throughput-server> -u -b 100M -t 30
iperf3 -6 -c <throughput-server> -u -b 100M -t 30 -R
```

For each run, capture:

```bash
sudo ./target/debug/netcenterctl doctor --verbose
ip route show default
ip -6 route show default
```

The measured average should stay near or below the configured limit after a
short startup interval. UDP loss and jitter must be recorded alongside the
received bitrate. The exact acceptance tolerance should be chosen before the
first formal run and then used consistently.

## VPN Test Procedure

Run the same IPv4 TCP and UDP commands before connecting the VPN, while a
full-tunnel VPN is active, and after disconnecting it. Record the default
interface and doctor output for every phase.

Expected:

- NetCenter moves its redirect to the active default-route interface.
- The eBPF action remains present in the redirect.
- Global and application limits remain effective.
- Stale redirects are removed from the previous interface.

Split-tunnel VPN behavior must be documented separately because not all traffic
uses the default-route interface.
