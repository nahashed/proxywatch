#!/usr/bin/env bash
# Build static PIE binaries on native Linux runners.
set -euo pipefail
arch=$(uname -m)
target=$arch-unknown-linux-musl
export "CC_${target//-/_}=musl-gcc"
case "$arch" in
    x86_64) cargo build --locked --release --target "$target" ;;
    aarch64)
        # Use Rust's musl startup objects with the native PIE linker.
        dir="$(rustc --target "$target" --print target-libdir)/self-contained"
        cargo rustc --locked --release --target "$target" -- \
            -C linker=cc -C link-self-contained=no -C relocation-model=pic \
            -C link-arg=-static-pie -C link-arg=-nostartfiles \
            -C link-arg="$dir/rcrt1.o" -C link-arg="$dir/crti.o" \
            -C link-arg="$dir/crtn.o" -C link-arg="$dir/libc.a" -Lnative="$dir"
        ;;
    *) echo "Unsupported native Linux target: $arch" >&2; exit 1 ;;
esac
"target/$target/release/proxywatch" --version
