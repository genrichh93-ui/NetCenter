# NetCenter 🚀

NetCenter is a modern, premium Linux desktop application for monitoring and limiting network bandwidth. It focuses on the convenient bandwidth-control paradigms of NetLimiter, adapted cleanly for native Linux system environments.

Designed with a low-noise, native system-utility aesthetic matching GTK4 and Libadwaita (similar to Mission Center), NetCenter ensures that power users can track high-frequency telemetry and apply global and per-application limits safely.

---

## ✨ Features

- **Live Rate Telemetry**: High-frequency live upload and download rates grouped by application.
- **Global Limits**: Set and clear global bandwidth upload limits (and experimental download limiting).
- **Per-Application Limits**: Limit outgoing bandwidth (upload) on a per-application level.
- **Rule Persistence**: Bandwidth rules survive application restarts and system reboots.
- **Modern Linux Stack**: Utilizes `cgroup v2` for app grouping, `eBPF` for packet accounting, and `TCX`/`BPF` link attachment.
- **Secure Sandbox**: The GUI runs entirely unprivileged. Mutating commands are handled securely by `netcenterd` using D-Bus and `polkit` authorization.

---

## 🏗️ Architecture

NetCenter is structured as a multi-crate Rust workspace:

- **`netcenter-ui`**: Unprivileged GTK4 + Libadwaita desktop GUI application.
- **`netcenterd`**: Privileged system daemon that orchestrates eBPF programs, `tc` qdiscs, and rule persistence.
- **`netcenterctl`**: Control utility for diagnostics, testing, manual rule management, and health checks (`doctor`).
- **`netcenter-core`**: Core types, model definitions, serialization logic, and bandwidth parsing/validation tools.

---

## 🚀 Getting Started

### 📋 Prerequisites (Arch Linux / CachyOS)

Ensure you have the required build dependencies:

```bash
sudo pacman -S --needed \
    rustup \
    gtk4 \
    libadwaita \
    pkg-config \
    clang \
    bpftool \
    libbpf \
    just \
    polkit
```

Set up the stable Rust toolchain:

```bash
rustup default stable
rustup update
```

### 🛠️ Developer Commands

We use `just` for managing development tasks:

```bash
# List all available targets
just

# Check compilation for the whole workspace
just check

# Run unit tests
just test

# Format and lint code
just lint
just fmt

# Launch the desktop GUI
just run-ui

# Start the dev system daemon
just run-daemon-dev
```

---

## 📜 License

This project is licensed under the terms of the **GNU General Public License Version 3 (GPL-3.0-or-later)**. See the [LICENSE](file:///home/genrich/Projekte/NetCenter/LICENSE) file for details.
