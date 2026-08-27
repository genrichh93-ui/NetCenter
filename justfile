default:
    @just --list

# Check compiling for all members of the workspace
check:
    cargo check --workspace

# Run all unit tests
test:
    cargo test --workspace

# Run rustfmt and clippy check
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace -- -D warnings

# Format all code
fmt:
    cargo fmt --all

# Build the eBPF download-marking spike object
build-bpf-mark:
    mkdir -p target/bpf
    rm -f target/bpf/netcenter_mark.bpf.o
    clang -O2 -g -target bpf -c bpf/netcenter_mark.bpf.c -o target/bpf/netcenter_mark.bpf.o
    llvm-objdump -h target/bpf/netcenter_mark.bpf.o

# Run the Libadwaita desktop GUI
run-ui:
    cargo run -p netcenter-ui

# Install the root-only system-bus policy required by the development daemon
install-dev-policy:
    sudo install -Dm644 packaging/io.github.netcenter.NetCenter1.conf /etc/dbus-1/system.d/io.github.netcenter.NetCenter1.conf
    sudo install -Dm644 packaging/io.github.netcenter.policy /usr/share/polkit-1/actions/io.github.netcenter.policy
    sudo busctl call org.freedesktop.DBus / org.freedesktop.DBus ReloadConfig

# Run the privileged service in the foreground after `just install-dev-policy`
run-daemon-dev:
    just build-bpf-mark
    cargo build -p netcenterd
    sudo env NETCENTER_STATE_DIR=/var/tmp/netcenter-dev NETCENTER_DOWNLOAD_BACKEND=auto NETCENTER_BPF_OBJECT=target/bpf/netcenter_mark.bpf.o ./target/debug/netcenterd

# Install runtime files for the production service
install-runtime-files:
    [ "$(id -u)" -ne 0 ] || { echo "ERROR: run 'just install-runtime-files' without sudo; the recipe elevates only install steps." >&2; exit 1; }
    just build-bpf-mark
    just build-bpf-firewall
    cargo build --release -p netcenterd -p netcenterctl -p netcenter-ui
    sudo mkdir -p /usr/lib/netcenter
    sudo install -Dm644 target/bpf/netcenter_mark.bpf.o /usr/lib/netcenter/netcenter_mark.bpf.o
    sudo install -Dm644 target/bpf/netcenter_firewall.bpf.o /usr/lib/netcenter/netcenter_firewall.bpf.o
    sudo install -Dm644 packaging/netcenterd.service /usr/lib/systemd/system/netcenterd.service
    sudo install -Dm755 target/release/netcenterd /usr/bin/netcenterd
    sudo install -Dm755 target/release/netcenterctl /usr/bin/netcenterctl
    sudo install -Dm755 target/release/netcenter-ui /usr/bin/netcenter-ui
    sudo install -Dm644 packaging/io.github.netcenter.NetCenter1.desktop /usr/share/applications/io.github.netcenter.NetCenter1.desktop
    sudo install -Dm644 packaging/icons/hicolor/512x512/apps/io.github.netcenter.NetCenter1.png /usr/share/icons/hicolor/512x512/apps/io.github.netcenter.NetCenter1.png
    sudo install -Dm644 packaging/io.github.netcenter.NetCenter1.conf /etc/dbus-1/system.d/io.github.netcenter.NetCenter1.conf
    sudo install -Dm644 packaging/io.github.netcenter.policy /usr/share/polkit-1/actions/io.github.netcenter.policy
    sudo systemctl daemon-reload
    sudo busctl call org.freedesktop.DBus / org.freedesktop.DBus ReloadConfig
    if command -v update-desktop-database >/dev/null; then sudo update-desktop-database /usr/share/applications; fi
    if command -v gtk-update-icon-cache >/dev/null; then sudo gtk-update-icon-cache -q /usr/share/icons/hicolor; fi
    if [ -f "$HOME/.local/share/applications/netcenter.desktop" ]; then echo "WARN stale user desktop entry may shadow the system launcher: $HOME/.local/share/applications/netcenter.desktop"; fi

# Run the root-only CLI control tool
run-ctl *args:
    cargo build -p netcenterctl
    sudo ./target/debug/netcenterctl {{args}}

# Build the eBPF firewall socket-layer object
build-bpf-firewall:
    mkdir -p target/bpf
    rm -f target/bpf/netcenter_firewall.bpf.o
    clang -O2 -g -target bpf -c bpf/netcenter_firewall.bpf.c -o target/bpf/netcenter_firewall.bpf.o
    llvm-objdump -h target/bpf/netcenter_firewall.bpf.o

# Native fixture tests for the firewall parsers (same source as the BPF programs)
test-bpf-firewall-parser:
    cc -Wall -Wextra -O2 -I bpf bpf/tests/parser_test.c -o target/bpf/parser_test
    ./target/bpf/parser_test
