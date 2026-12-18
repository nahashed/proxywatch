#!/usr/bin/env bash
set -euo pipefail

# Run only in an isolated OpenWrt rootfs, without router hardware or WAN access.
[[ $# == 2 && -f $1 && -x $2 ]] || {
    echo 'Usage: tests/openwrt.sh RELEASE.tar.gz XRAY_BINARY' >&2
    exit 2
}
case "$1" in
    *-linux-x86_64.tar.gz)
        target=x86_64
        digest=14401c04218c2e0da0448f099710ada2460636a92395f353351cc616cf3f67af ;;
    *-linux-aarch64.tar.gz)
        target=aarch64_generic
        digest=22f13387da208c0fb4150c41f3ec12e34cc5994a0717a49e50aa9f9ae6cb5e7b ;;
    *-linux-armv7.tar.gz)
        target=arm_cortex-a15_neon-vfpv4
        digest=c32d38ebe9811c647a4171b745313cb221b968198be52cedea9a4632b26195f8 ;;
    *) echo 'Expected an x86_64, ARM64 or ARMv7 Linux release' >&2; exit 2 ;;
esac
archive=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
xray=$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
sums=$(dirname "$archive")/SHA256SUMS
[[ -f $sums ]] || { echo 'Missing SHA256SUMS next to the archive' >&2; exit 1; }
docker run --rm -i --network none --entrypoint /bin/sh \
    -v "$archive:/release/$(basename "$archive"):ro" -v "$sums:/release/SHA256SUMS:ro" \
    -v "$xray:/usr/bin/xray:ro" \
    "openwrt/rootfs:$target-25.12.6@sha256:$digest" -es <<'SH'
mkdir -p /var/run/ubus /var/lock /tmp/test
cd /release
set -- proxywatch-*-linux-*.tar.gz
test "$#" -eq 1
test -s "$1"
grep -Fx "$(sha256sum "$1")" SHA256SUMS
tar -xzf "$1" -C /tmp/test
cd /tmp/test
cp proxywatch-*/proxywatch /usr/bin/proxywatch
cp proxywatch-*/deploy/openwrt/proxywatch /etc/init.d/proxywatch
service=/etc/init.d/proxywatch
test -x "$service"
proxywatch --version
xray version
ubusd &
procd -S &
for n in $(seq 1 15); do
    if ubus list 2>/dev/null | grep -qx service; then break; fi
    sleep 1
done
ubus list | grep -qx service
if "$service" start 2>/dev/null; then
    echo 'Unexpected start without settings' >&2
    exit 1
fi

mkdir web
echo loopback-proof > web/check
uhttpd -f -p 127.0.0.1:18731 -h "$PWD/web" &
uuid=$(xray uuid)
cat > server.json <<EOF
{
  "log":{"loglevel":"none"},
  "inbounds":[{"listen":"127.0.0.1","port":18730,"protocol":"vless","settings":{"clients":[{"id":"$uuid"}],"decryption":"none"}}],
  "outbounds":[{"protocol":"freedom","settings":{"redirect":"127.0.0.1:18731","finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":"18731"}]}}]
}
EOF
xray run -c server.json >/dev/null &
export HOME=/root
proxywatch configure --stdin <<EOF
{
  "manual_links":["vless://$uuid@127.0.0.1:18730?encryption=none&type=tcp&security=none#local"],
  "check_url":"http://127.0.0.1:1/check",
  "control_url":"http://127.0.0.1:1/check",
  "http_port":18732, "socks_port":null, "interval_seconds":1
}
EOF
sha256sum /root/.config/proxywatch/settings.json > settings.sha256
"$service" enable
"$service" enabled
status_is() {
    proxywatch status --json | grep -q "\"status\":\"$1\""
}
pid() {
    # procd owns the cleanup wrapper. Target its monitor child, including
    # when the test kills it to verify respawn and measures its RSS.
    wrapper=$(ubus call service list '{"name":"proxywatch"}' 2>/dev/null |
        jsonfilter -e '@.proxywatch.instances.instance1.pid' 2>/dev/null) || return 1
    case "$wrapper" in ''|*[!0-9]*) return 1 ;; esac
    for candidate in $(pidof proxywatch 2>/dev/null || :); do
        if awk -v p="$wrapper" '/^PPid:/ { child = ($2 == p) } END { exit !child }' "/proc/$candidate/status" 2>/dev/null; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}
healthy() {
    for n in $(seq 1 40); do
        if "$service" running && [ -n "$(pid)" ] && [ "$(pid)" != "${1:-}" ] && status_is healthy; then
            printf 'GET http://127.0.0.1:1/check HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n' |
                nc 127.0.0.1 18732 | grep -q loopback-proof && return 0
        fi
        sleep 1
    done
    echo 'Proxywatch did not forward the local request' >&2
    exit 1
}
"$service" start
healthy
first=$(pid)
"$service" restart
healthy "$first"
second=$(pid)
kill -KILL "$second"
healthy "$second"
"$service" stop
for n in $(seq 1 35); do
    if status_is stopped; then break; fi
    sleep 1
done
status_is stopped
"$service" disable
sha256sum -c settings.sha256
echo 'OpenWrt service start, restart, respawn, proxy request and stop passed'
SH
