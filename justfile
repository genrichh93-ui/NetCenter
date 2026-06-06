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
    cargo build -p netcenterd
    sudo env NETCENTER_STATE_DIR=/var/tmp/netcenter-dev ./target/debug/netcenterd

# Run the root-only CLI control tool
run-ctl *args:
    cargo build -p netcenterctl
    sudo ./target/debug/netcenterctl {{args}}
