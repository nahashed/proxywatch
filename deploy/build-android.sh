#!/usr/bin/env bash
set -euo pipefail

ndk=${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the Android NDK directory}
case "$(uname -s)-$(uname -m)" in
    Darwin-*) host=darwin-x86_64 ;;
    Linux-x86_64) host=linux-x86_64 ;;
    Linux-aarch64) host=linux-arm64 ;;
    *) echo 'Unsupported Android NDK build host.' >&2; exit 1 ;;
esac
tools="$ndk/toolchains/llvm/prebuilt/$host/bin"
export CC_aarch64_linux_android="$tools/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="$tools/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
[[ -x $CC_aarch64_linux_android ]] || { echo "Missing NDK compiler: $CC_aarch64_linux_android" >&2; exit 1; }
cd -- "$(dirname -- "$0")/.."
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--target=aarch64-linux-android24 --sysroot=$tools/../sysroot"
cargo build --locked --release --target aarch64-linux-android
