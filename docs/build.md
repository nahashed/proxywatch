English | [Русский](build.ru.md) | [Quick start](quickstart.md)

# Build from source

On Linux, use the current stable Rust toolchain and a C toolchain. To run Proxywatch, install Xray-core 26.7.28 or later and put it on `PATH` or enter its path in setup.

```sh
git clone https://github.com/nahashed/proxywatch.git
cd proxywatch
cargo build --release --locked
./target/release/proxywatch --version
```

To try the build with a separate configuration, open the wizard, save your settings, and close the menu. Choose free local ports if a service already uses the defaults. The second command starts the monitor in the foreground.

```sh
profile="${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch-dev"
./target/release/proxywatch --directory "$profile" tui
./target/release/proxywatch --directory "$profile" run
```

To cross-compile for Android ARM64, install the Android NDK and set `ANDROID_NDK_HOME`. From the project directory run

```sh
rustup target add aarch64-linux-android
deploy/build-android.sh
```

<details>
<summary>Static Linux release build</summary>

The x86_64, ARM64 and ARMv7 Linux archives contain static PIE binaries built with musl. To build for x86_64 or ARM64, run Bash on the target architecture with `musl-tools` and `binutils` installed. On ARM64 the command explicitly selects the static PIE startup files.

```bash
target="$(uname -m)-unknown-linux-musl"
rustup target add "$target"
deploy/build-linux.sh
```

To cross-compile for ARMv7 hard-float, install Zig 0.16.0 and make sure `zig` is on `PATH`. The build uses the linker and musl startup files from Rust.

```sh
rustup target add armv7-unknown-linux-musleabihf
deploy/build-armv7.sh
```

Use `target/armv7-unknown-linux-musleabihf/release/proxywatch` as `proxywatch-armv7` in the packaging input directory. Run `cargo fetch --locked` and `cargo fetch --locked --manifest-path tools/Cargo.toml` before packaging. The `deploy/package.sh` script collects license notices for all release targets offline.

</details>

## Build for MIPS with Entware

The [lite build](entware.md) requires Zig 0.16.0. Stable Rust ships no prebuilt standard library for this target. Use the pinned nightly toolchain to compile it from source with [Cargo build-std](https://doc.rust-lang.org/cargo/reference/unstable.html#build-std).

```sh
rustup toolchain install nightly-2026-12-15 --profile minimal --component rust-src
deploy/build-mipsel.sh
```

The result is a static MIPS32r2 little-endian soft-float executable. Static PIE failed to start in QEMU on this target. For packaging, copy `target/mipsel-unknown-linux-musl/release/proxywatch` to the input directory as `proxywatch-mipsel`.

## Reproduce the OpenWrt tests

On Linux, install QEMU system emulators for x86 and Arm, e2fsprogs, curl and unzip. Use an unprivileged account and an executable temporary directory. Put the Linux archives and `SHA256SUMS` from one release in `dist/`. Use a release that includes the procd script for your target.

```sh
tests/openwrt-vm/run.sh dist 25.12.6 armv8 256 28732
```

Choose firmware 24.10.8 or 25.12.6 and a target of `armv8`, `armv7` or `x86_64`. Optional arguments set the initial RAM in MiB and the loopback test port. The script verifies images and archives, uses disposable disks, and tests LAN authentication, service recovery and WAN loss. It then boots with 512 MiB for a same-version firmware reflash and a reboot with external storage. No physical router is involved.

## Project

Report bugs and suggest changes in [GitHub Issues](https://github.com/nahashed/proxywatch/issues). Remove subscription URLs, bot tokens, and SMTP passwords from reports.

Licensed under the [GNU Affero General Public License v3.0](https://github.com/nahashed/proxywatch/blob/main/LICENSE).

The release archives include dependency license texts and notices in `THIRD-PARTY-LICENSES/`.
