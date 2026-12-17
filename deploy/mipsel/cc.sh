#!/usr/bin/env bash
set -euo pipefail
# cc-rs supplies the Rust target. Zig calls the soft-float ABI musleabi.
args=()
for arg in "$@"; do
    case $arg in
        --target=*) continue ;;
        *) args+=("$arg") ;;
    esac
done
exec zig cc -target mipsel-linux-musleabi -mcpu=mips32r2 "${args[@]}"
