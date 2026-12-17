#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
target=mipsel-unknown-linux-musl
# This target needs rust-src and Cargo's nightly build-std support.
toolchain=nightly-2026-12-15
command -v zig >/dev/null || { echo 'Install Zig 0.16.0 and add it to PATH' >&2; exit 1; }
rustup run "$toolchain" rustc --version
export CC_mipsel_unknown_linux_musl="$PWD/deploy/mipsel/cc.sh"
export AR_mipsel_unknown_linux_musl="$PWD/deploy/armv7/ar.sh"
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$CC_mipsel_unknown_linux_musl"
# Static PIE fails at runtime on this target. Let Zig supply musl and startup objects.
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C relocation-model=static -C target-feature=+crt-static -C link-self-contained=no -C link-arg=-static"
cargo +"$toolchain" build -Zbuild-std=std,panic_abort --locked --release --no-default-features --target "$target"
