#!/usr/bin/env bash
set -euo pipefail
# cc-rs passes the Rust target triple to Clang. Zig needs its own spelling.
args=()
for arg in "$@"; do
    case $arg in
        --target=*) continue ;;
        *) args+=("$arg") ;;
    esac
done
exec zig cc -target arm-linux-musleabihf -mcpu=generic+v7a+vfp3d16 "${args[@]}"
