#!/usr/bin/env bash
# Usage: tests/handoff-linux.sh LOCAL_SYSTEMD_IMAGE LINUX_PROXYWATCH OFFICIAL_XRAY_ZIP [SCENARIO ...]
# The native Debian 12 image must contain systemd, dbus-user-session, libpam-systemd,
# util-linux and unzip. Build the Rust driver with Docker before starting the offline container.
set -euo pipefail
image=${1:?missing local systemd image}
binary=$(cd "$(dirname "${2:?missing Linux proxywatch}")" && pwd -P)/$(basename "$2")
archive=$(cd "$(dirname "${3:?missing official Linux Xray ZIP}")" && pwd -P)/$(basename "$3")
tests=$(cd "$(dirname "$0")" && pwd -P)
case ${archive##*/} in
    Xray-linux-64.zip) platform=linux/amd64; checksum=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    Xray-linux-arm64-v8a.zip) platform=linux/arm64; checksum=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    *) echo 'Expected an official Xray 26.11.9 Linux ZIP filename' >&2; exit 2 ;;
esac
if [[ ! -f $binary || ! -f $archive ]]; then
    echo 'Expected a local Proxywatch binary and an official Xray ZIP file' >&2
    exit 2
fi
driver_dir=$(mktemp -d)
trap 'rm -rf -- "$driver_dir"' EXIT
docker buildx build --platform "$platform" --file "$tests/../tools/handoff.Dockerfile" \
    --output "type=local,dest=$driver_dir" "$tests/../tools"
id=$(docker create --pull=never --platform "$platform" --network none --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
    -v "$binary:/fixture/proxywatch:ro" -v "$archive:/fixture/xray.zip:ro" \
    -v "$tests/../deploy/proxywatch.service:/fixture/proxywatch.service:ro" \
    -v "$tests/../deploy/system/proxywatch.service:/fixture/proxywatch-system.service:ro" \
    -v "$driver_dir/handoff:/fixture/handoff:ro" --entrypoint /bin/sh "$image" -ec '
    for unit in systemd-binfmt.service proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount; do
        ln -sfn /dev/null "/etc/systemd/system/$unit"
    done
    exec /sbin/init')
trap 'docker rm -f "$id" >/dev/null; rm -rf -- "$driver_dir"' EXIT
wait_for_boot() {
    # docker start returns before PID 1 has opened the system bus.
    docker exec "$id" bash -ec '
        for ((attempt=0; attempt<200; attempt++)); do
            case $(systemctl is-system-running 2>/dev/null || :) in
                running|degraded) exit 0 ;;
            esac
            sleep .25
        done
        systemctl --failed >&2
        exit 1'
}
docker start "$id" >/dev/null
wait_for_boot
docker exec -e "XRAY_SHA256=$checksum" "$id" bash -ec '
    printf "%s  /fixture/xray.zip\n" "$XRAY_SHA256" | sha256sum -c -
    for unit in systemd-binfmt.service proc-sys-fs-binfmt_misc.automount; do
        [[ $(systemctl is-enabled "$unit") == masked ]]
    done
    install -Dm755 /fixture/proxywatch /usr/local/bin/proxywatch
    install -Dm644 /fixture/proxywatch.service /usr/local/lib/systemd/user/proxywatch.service
    unzip -p /fixture/xray.zip xray > /usr/local/bin/xray
    chmod 755 /usr/local/bin/xray
    systemctl start user@0.service
    exec env XDG_RUNTIME_DIR=/run/user/0 PROXYWATCH_HANDOFF_TEST=1 /fixture/handoff "$@"' bash "${@:4}"

if docker exec "$id" test -f /var/lib/proxywatch-handoff-test/previous-invocation; then
    # Boot the same filesystem with a fresh PID 1, empty /run and no interactive user session.
    docker exec "$id" systemctl poweroff
    # Poweroff in a PID namespace may terminate its init with SIGINT.
    shutdown=$(docker wait "$id")
    case "$shutdown" in
        0|130) ;;
        *) echo "Unexpected systemd poweroff status: $shutdown" >&2; exit 1 ;;
    esac
    docker start "$id" >/dev/null
    wait_for_boot
    docker exec -e PROXYWATCH_HANDOFF_TEST=1 "$id" /fixture/handoff verify-boot
fi
