#!/usr/bin/env bash
# Usage: tests/openwrt-vm/run.sh RELEASE_DIR OPENWRT ARCH [RAM_MIB] [LAN_PORT]
# Run on Linux as an ordinary user. Only disposable raw disks reach the guest.
# Requires qemu-system-x86 or qemu-system-arm, e2fsprogs, curl, unzip and
# an executable temporary filesystem (use TMPDIR="$HOME" if /tmp is noexec).
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"
[[ $# -ge 3 && $# -le 5 && $EUID -ne 0 ]] || {
    echo 'Run unprivileged: run.sh RELEASE_DIR OPENWRT ARCH [RAM_MIB] [LAN_PORT]' >&2
    exit 2
}
release=$(cd "$1" && pwd -P)
version=$2
arch=$3
memory=${4:-256}
port=${5:-28732}
case $arch in
    x86_64) linux=x86_64; package=x86_64 ;;
    armv8) linux=aarch64; package=aarch64_generic ;;
    armv7) linux=armv7; package=arm_cortex-a15_neon-vfpv4 ;;
    *) exit 2 ;;
esac
[[ $memory =~ ^(128|256|512)$ && $port =~ ^[1-9][0-9]{3,4}$ && $port -le 65535 ]]
testdir=$(cd "$(dirname "$0")" && pwd -P)
dir=$(mktemp -d)
trap 'rm -r -- "$dir"' EXIT
cd "$dir"
mkdir volume
archives=("$release"/proxywatch-*-linux-"$linux".tar.gz)
[[ ${#archives[@]} == 1 && -f ${archives[0]} ]]
cp "${archives[0]}" "$release/SHA256SUMS" volume/
(cd volume && grep -Fx "$(sha256sum proxywatch-*.tar.gz)" SHA256SUMS)
archive=${archives[0]##*/}
tar -tzf "volume/$archive" "${archive%.tar.gz}/deploy/openwrt/proxywatch" >/dev/null
cp "$testdir/guest.sh" volume/
cp "$testdir/origin.sh" origin
chmod 755 origin

# Use only the firmware and bootloader files pinned for this target.
while read -r v target file sum url; do
    [[ $version == "$v" && $target == "$arch" ]] || continue
    curl -fsSL --retry 3 "$url" -o "$file"
    echo "$sum  $file" | sha256sum -c -
done < "$testdir/images.txt"
test -s fw.img.gz
# Some images have a trailing OpenWrt metadata block (gzip warning, exit 2).
gzip -dc fw.img.gz > os.raw || [[ $? == 2 ]]
mv fw.img.gz volume/

# The installer's pinned release also exercises a private Xray on the second disk.
installer=$testdir/../../install.sh
xray=$(sed -n 's/^xray_version=//p' "$installer")
read -r zip digest < <(sed -n "s/^ *linux-$linux) archive=\\([^;]*\\); expected=\\([0-9a-f]*\\) .*/\\1 \\2/p" "$installer")
curl -fsSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v$xray/$zip" -o "$zip"
echo "$digest  $zip" | sha256sum -c -
unzip -p "$zip" xray >volume/xray
(cd volume && sha256sum xray > Xray.SHA256)
if [[ $version == 25.12.* ]]; then
    mkdir volume/feeds
    for file in packages.adb xray-core-26.11.9-r2.apk; do
        curl -fsSL --retry 3 "https://downloads.openwrt.org/releases/$version/packages/$package/packages/$file" -o "volume/feeds/$file"
    done
fi
truncate -s 384M usb.raw
mkfs.ext4 -q -F -d volume usb.raw
bash "$testdir/boot.sh" "$arch" "$memory" small "$port"
bash "$testdir/boot.sh" "$arch" 512 upgrade "$port"
