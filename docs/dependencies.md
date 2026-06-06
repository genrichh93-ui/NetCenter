# Development & Build Dependencies

To build and run **NetCenter** on Arch Linux or CachyOS, you need the following system development libraries, tools, and compilers.

## 📦 System Packages

Install the required packages using `pacman` (or your AUR helper like `yay` / `paru`):

```bash
sudo pacman -S --needed \
    rustup \
    gtk4 \
    libadwaita \
    pkg-config \
    iproute2 \
    nftables \
    dbus \
    clang \
    llvm \
    bpftool \
    libbpf \
    just \
    polkit
```

### eBPF/Aya Development Extras
If you are iterating on the eBPF subprojects with `aya-bpf` or standard C bpf tooling, ensure you have:
- `llvm`
- `clang`
- `elfutils`

---

## 🦀 Rust Toolchain

NetCenter utilizes Rust's latest stable release. Ensure you have the toolchain installed and up to date:

```bash
rustup default stable
rustup update
```

For eBPF development, we also recommend:
```bash
rustup toolchain install nightly --component rust-src
```

---

## 🛠️ Project Execution with `just`

We use `just` as a command runner for typical workflows. Once dependencies are installed, you can use:

- `just check` - Check code for errors
- `just run-ui` - Run the Libadwaita desktop GUI
- `just run-daemon-dev` - Run the netcenterd service in dev/stdout mode
- `just test` - Run workspace unit tests
- `just lint` - Run rustfmt and clippy checks
