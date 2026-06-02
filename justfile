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

# Run the Libadwaita desktop GUI
run-ui:
    cargo run -p netcenter-ui

# Run the privileged service (development mode)
run-daemon-dev:
    cargo run -p netcenterd

# Run the CLI control tool
run-ctl *args:
    cargo run -p netcenterctl -- {{args}}
