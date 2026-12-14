#!/usr/bin/env bash
set -euo pipefail
assets=$(cd -- "${1:?usage: tests/install-xray-apt.sh RELEASE_DIR XRAY_ZIP}" && pwd -P)
archive_path=$(cd -- "$(dirname -- "${2:?missing official Xray ZIP}")" && pwd -P)/$(basename -- "$2")
test -f "$archive_path"
case ${archive_path##*/} in
    Xray-linux-64.zip) platform=linux/amd64 ;;
    Xray-linux-arm64-v8a.zip) platform=linux/arm64 ;;
    Xray-linux-arm32-v7a.zip) platform=linux/arm/v7 ;;
    *) echo 'Expected the official Linux Xray ZIP filename' >&2; exit 2 ;;
esac
engine=$(mktemp)
trap 'rm -f -- "$engine"' EXIT
unzip -p "$archive_path" xray > "$engine"
docker run --rm -i --platform "$platform" --network none -v "$assets:/release:ro" -v "$engine:/engine:ro" -v "$archive_path:/xray.zip:ro" debian:bookworm-slim bash -se <<'LINUX'
set -euo pipefail
if command -v unzip || command -v bsdtar; then exit 1; fi
case "$(uname -m)" in
    x86_64) archive=Xray-linux-64.zip ;;
    aarch64) archive=Xray-linux-arm64-v8a.zip ;;
    armv7|armv7l|armv8l) archive=Xray-linux-arm32-v7a.zip ;;
    *) exit 2 ;;
esac
mkdir /tmp/assets
cp /release/SHA256SUMS /release/*.tar.gz /tmp/assets/
ln -s /xray.zip "/tmp/assets/$archive"
version=$(sed -nE 's/^.*[[:space:]]proxywatch-([0-9.]+)-linux-aarch64\.tar\.gz$/v\1/p' /release/SHA256SUMS)
test -n "$version"

cat >/usr/bin/curl <<'CURL'
#!/bin/bash
set -eu
while [[ $1 != --output ]]; do shift; done
cp "/tmp/assets/${3##*/}" "$2"
CURL
cat >/usr/bin/apt-cache <<'CACHE'
#!/bin/sh
test "$*" = 'policy unzip' || exit 2
if [ -f /tmp/known-package ]; then echo '  Candidate: 6.0-28'; fi
CACHE
cat >/usr/bin/apt-get <<'APT'
#!/bin/sh
set -eu
test "$DEBIAN_FRONTEND" = noninteractive
echo "$*" >> /tmp/apt-calls
case "$*" in
    update) touch /tmp/known-package ;;
    'install -y --no-install-recommends --no-upgrade unzip')
        test -e /tmp/known-package
        printf '%s\n' '#!/bin/sh' 'test "$1" = -p && test "$3" = xray && cmp -s "$2" /xray.zip && cat /engine' > /usr/bin/unzip
        chmod 755 /usr/bin/unzip ;;
    *) exit 2 ;;
esac
APT
chmod 755 /usr/bin/{curl,apt-cache,apt-get}

# A preinstalled Python must neither suppress the native-tool check nor run.
printf '%s\n' '#!/bin/sh' 'touch /tmp/python-invoked; exit 1' > /usr/bin/python3
chmod 755 /usr/bin/python3

if output=$(bash /release/install.sh --from /tmp/assets --version "$version" 2>&1); then exit 1; fi
[[ $output == *'Offline Xray extraction requires unzip or bsdtar'* && ! -e /tmp/apt-calls ]]

# An incompatible system engine should trigger private installation and remain intact.
printf '#!/bin/sh\necho Xray 26.3.27\n' > /usr/local/bin/xray
chmod 755 /usr/local/bin/xray
system_digest=$(sha256sum /usr/local/bin/xray)
bash /release/install.sh
test "$(sha256sum /usr/local/bin/xray)" = "$system_digest"
install_command='install -y --no-install-recommends --no-upgrade unzip'
[[ $(cat /tmp/apt-calls) == "$(printf '%s\n%s' update "$install_command")" ]]
cmp /engine /usr/local/lib/proxywatch/xray

rm /tmp/apt-calls /usr/bin/unzip /usr/local/lib/proxywatch/xray
bash /release/install.sh
[[ $(cat /tmp/apt-calls) == "$install_command" ]]
[[ ! -e /tmp/python-invoked ]]
printf 'PASS: %s offline, missing APT index, existing APT index\n' "$(uname -m)"
LINUX
