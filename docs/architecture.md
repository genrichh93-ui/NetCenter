# Architecture Notes

This document describes the high-level architecture, design decisions, and data plane mechanisms of **NetCenter**.

## 🧱 Component Overview

NetCenter is designed around a strict privilege separation boundary to ensure system security and stability.

```mermaid
graph TD
    UI[netcenter-ui<br/>GTK4 / Libadwaita<br/>Unprivileged User] <-->|D-Bus RPC / polkit| Daemon(netcenterd<br/>Privileged Daemon<br/>CAP_NET_ADMIN / CAP_BPF)
    UI <-->|Unix Telemetry Socket<br/>bincode Stream| Daemon
    CLI[netcenterctl<br/>Admin CLI] <-->|D-Bus RPC| Daemon
    Daemon -->|tc / TCX links| Kernel[Linux Kernel Netem / TC]
    Daemon -->|cgroup v2 / eBPF| BPF[bpffs / eBPF maps]
```

### Component Breakdown

| Crate | Privilege Level | Primary Responsibility |
|---|---|---|
| **`netcenter-ui`** | Unprivileged | User Interface, app list rendering, rule management dashboard, live telemetry visualization. |
| **`netcenterctl`** | Unprivileged / Root | CLI command-line control, admin automation scripts, system diagnosis, and rescue cleanups. |
| **`netcenterd`** | Privileged (`root`) | Kernel state management (eBPF, qdiscs, map pins), D-Bus API provider, polkit authorization, persistence. |
| **`netcenter-core`**| N/A (Shared Library)| Common data structures, config definitions, serialization frames, and unit-tested bandwidth parsers. |

---

## 📡 Telemetry & Control IPC

To maximize efficiency and reliability, NetCenter splits control and high-frequency rate telemetry:

1. **Control Plane (D-Bus)**:
   - Interface: `io.github.netcenter.NetCenter1.Manager`
   - Actions: `SetRule`, `RemoveRule`, `ClearRules`, `GetApplications`.
   - Security: Mutating actions check client credentials and require Polkit authorization.

2. **Telemetry Plane (Unix Domain Socket Stream)**:
   - Bootstrapping: The GUI makes a D-Bus call `OpenTelemetryStream()`.
   - Handshake: The daemon accepts/creates a `socketpair()`, passing one file descriptor back via D-Bus FD passing.
   - Validation: The daemon uses `SO_PEERCRED` to authenticate the peer's PID/UID and validates against `logind` to ensure it belongs to an active, local graphical session.
   - Flow: High-frequency rate telemetry frames are serialized using a versioned binary schema and pushed across the stream.

---

## 🔌 Kernel Enforcement & Data Plane

NetCenter utilizes a hybrid approach to traffic control:

- **Attribution**: Processes are tracked via `cgroup v2` paths.
- **Accounting**: Modern eBPF socket/cgroup programs count packets and bytes dynamically, storing them in pinned maps.
- **Egress (Upload) Shaping**: Packets are queued and shaped using Linux Traffic Control qdiscs (e.g. `CAKE`, `FQ-CoDel`, `HTB`, or `TBF`) to avoid bufferbloat while adhering to the user's limit.
- **Ingress (Download) Shaping**: Handled as an experiment using `IFB` (Intermediate Functional Block) redirection paired with egress shaping qdiscs, dropping or queuing packets before they are dispatched to applications.
