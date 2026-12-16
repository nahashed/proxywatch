#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

target=armv7-unknown-linux-musleabihf
lib=$(rustc --target "$target" --print target-libdir)/self-contained
command -v zig >/dev/null || { echo 'Install Zig and add it to PATH' >&2; exit 1; }
[[ -s $lib/rcrt1.o ]] || { echo "Run rustup target add $target" >&2; exit 1; }

export CC_armv7_unknown_linux_musleabihf="$PWD/deploy/armv7/cc.sh"
export AR_armv7_unknown_linux_musleabihf="$PWD/deploy/armv7/ar.sh"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=rust-lld

# Select musl's static PIE startup code explicitly on 32-bit ARM.
export BINDGEN_EXTRA_CLANG_ARGS_armv7_unknown_linux_musleabihf="--target=armv7-unknown-linux-musleabihf -nostdinc $(deploy/armv7/cc.sh -E -v -xc /dev/null 2>&1|awk '/^ \//{print "-isystem "$1}'|tr '\n' ' ')"
cargo rustc --locked --release --target "$target" -- \
    -C link-self-contained=no -C relocation-model=pic -C target-feature=+crt-static \
    -C link-arg=-static -C link-arg=-pie -C link-arg=--no-dynamic-linker \
    -C link-arg="$lib/rcrt1.o" -C link-arg="$lib/crti.o" \
    -C link-arg="$lib/crtn.o" -C link-arg="$lib/libc.a" -Lnative="$lib"
