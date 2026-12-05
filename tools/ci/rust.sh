#!/usr/bin/env bash
# CI's `rust` job: fmt, clippy, the tests and the docs. `--locked` keeps Cargo.lock as committed.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

step "cargo fmt"
cargo fmt --all -- --check
step "cargo clippy"
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
step "cargo test"
cargo test --workspace --locked --all-features
step "cargo doc"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps --all-features
