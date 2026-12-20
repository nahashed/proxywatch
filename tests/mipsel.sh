#!/usr/bin/env bash
# Run in a disposable Linux CI environment with verified release binaries.
set -euo pipefail
export LC_ALL=C
[[ $# == 3 ]] || { echo 'Usage: mipsel.sh PROXYWATCH XRay VERSION' >&2; exit 2; }
pw=$(realpath "$1")
export MIPS_XRAY MIPS_QEMU
MIPS_XRAY=$(realpath "$2")
MIPS_QEMU=$(command -v qemu-mipsel || command -v qemu-mipsel-static)
version=$3
for bin in "$pw" "$MIPS_XRAY"; do
    [[ -x "$bin" ]]
    header=$(readelf -h "$bin")
    grep -q 'Class:.*ELF32' <<<"$header"
    grep -q 'Data:.*little endian' <<<"$header"
    grep -q 'Machine:.*MIPS' <<<"$header"
done
grep -q 'Type:.*EXEC' <<<"$(readelf -h "$pw")"
if grep -Eq 'INTERP|NEEDED' <<<"$(readelf -l -d "$pw")"; then
    echo 'Expected a static Proxywatch executable' >&2
    exit 1
fi

work=$(mktemp -d /tmp/pwmips.XXXXXXXX)
profile_id=$(printf %s "$work/profile" | sha256sum | cut -c1-32)
runtime="/tmp/proxywatch-intercept-$profile_id"
export HOME="$work" GOMAXPROCS=1 GOMEMLIMIT=48MiB
unset XDG_CONFIG_HOME XRAY_LOCATION_ASSET XRAY_LOCATION_CONFDIR
declare -A nodes=()
origins=()
monitor=
cleanup() {
    set +e
    for p in "$monitor" "${nodes[@]}" "${origins[@]}"; do
        [[ -n "$p" ]] && kill "$p" 2>/dev/null
    done
    wait
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# The host shell runs through execve from an emulated process. No binfmt registration.
cat >"$work/xray" <<'WRAPPER'
#!/bin/sh
set -eu
if [ "${1:-}" = run ] && [ "${2:-}" = -format ]; then
    [ "${GOMEMLIMIT:-}" = 48MiB ] && [ "${GOMAXPROCS:-}" = 1 ] || exit 1
    : > "$HOME/child-env-ok"
fi
exec "$MIPS_QEMU" "$MIPS_XRAY" "$@"
WRAPPER
chmod 700 "$work/xray"
cli() { timeout -k 2 25 "$MIPS_QEMU" "$pw" --directory "$work/profile" "$@"; }
banner=$(timeout 20 "$MIPS_QEMU" "$pw" --version)
[[ "$banner" == "proxywatch $version (lite)" ]]
echo "$banner"
timeout 20 "$work/xray" version
uuid=$(timeout 20 "$work/xray" uuid)
base=$((18000 + RANDOM % 8000))
host=127.0.0.1
http=http://$host:$((base+5))
socks=socks5h://$host:$((base+6))
url=http://$host:$base/check

request() {
    curl -q --silent --fail --max-time 6 --noproxy '' --proxy "$1" "$url"
}
origin() {
    local marker=$1 port=$2
    mkdir "$work/$marker"
    printf '%s' "$marker" >"$work/$marker/check"
    busybox httpd -f -h "$work/$marker" -p "$host:$port" &
    origins+=("$!")
}
node() {
    local name=$1 port=$2 dest=$3
    cat >"$work/$name.json" <<JSON
{
  "log":{"loglevel":"none"},
  "inbounds":[{"listen":"$host","port":$port,"protocol":"vless",
    "settings":{"clients":[{"id":"$uuid"}],"decryption":"none"}}],
  "outbounds":[{"protocol":"freedom","settings":{
    "redirect":"$host:$dest","finalRules":[{"action":"allow","ip":["127.0.0.1/32"]},
      {"action":"block","ip":["0.0.0.0/0","::/0"]}]}}]
}
JSON
    "$work/xray" run -c "$work/$name.json" >"$work/$name.log" 2>&1 &
    nodes[$name]=$!
    for _ in {1..50}; do
        kill -0 "${nodes[$name]}" || return 1
        if (: >"/dev/tcp/$host/$port") 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    echo "Upstream $name failed to start" >&2
    return 1
}
stop_node() {
    local id=${nodes[$1]}
    kill -KILL "$id"
    wait "$id" 2>/dev/null || :
    unset 'nodes[$1]'
}
wait_state() {
    local count=$1 state=$2 end=$((SECONDS+90))
    while (( SECONDS < end )); do
        kill -0 "$monitor" || { echo 'Monitor exited' >&2; return 1; }
        if [[ -f "$runtime/api.runtime" && -S "$runtime/api.sock" && -p "$runtime/daemon.stop" ]] &&
            cli status --json >"$work/status" 2>/dev/null &&
            jq -e --argjson n "$count" --arg s "$state" \
              '.configured and .nodes_total == 2 and .nodes_available == $n and .status == $s' \
              "$work/status" >/dev/null; then
            return 0
        fi
        sleep 1
    done
    echo "Expected $count nodes available, status $state" >&2
    return 1
}

# The same URL returns a different body on each route, including a direct connection.
origin direct "$base"
origin first "$((base+1))"
origin second "$((base+2))"
node first "$((base+3))" "$((base+1))"
node second "$((base+4))" "$((base+2))"
[[ $(request '') == direct ]]
cli configure --stdin <<JSON
{
  "manual_links":[
    "vless://$uuid@$host:$((base+3))?encryption=none&type=tcp&security=none#first",
    "vless://$uuid@$host:$((base+4))?encryption=none&type=tcp&security=none#second"
  ],
  "check_url":"$url","control_url":"$url","xray_binary":"$work/xray",
  "http_port":$((base+5)),"socks_port":$((base+6)),
  "interval_seconds":2,"reserve_interval_seconds":3,"failure_threshold":1,
  "timeout_seconds":12,"freeze_backoff_seconds":[2,3]
}
JSON
"$MIPS_QEMU" "$pw" --directory "$work/profile" run >"$work/monitor.log" 2>&1 &
monitor=$!
wait_state 2 healthy
[[ -f "$work/child-env-ok" && -f "$runtime/xray.runtime" ]]
for f in api.runtime api.sock daemon.stop xray.runtime; do
    [[ ! -e "$work/profile/$f" ]]
done
echo 'PASS transient monitor files stay off the profile drive'
active=$(request "$http")
case "$active" in
    first) reserve=second ;;
    second) reserve=first ;;
    *) echo 'HTTP did not use an upstream' >&2; exit 1 ;;
esac
[[ $(request "$socks") == "$active" ]]
echo 'PASS HTTP and SOCKS5 use the same upstream'
stop_node "$active"
wait_state 1 healthy
[[ $(request "$http") == "$reserve" ]]
[[ $(request "$socks") == "$reserve" ]]
echo 'PASS both ports switched to the reserve'
stop_node "$reserve"
wait_state 0 outage
[[ $(request '') == direct ]]
for proxy in "$http" "$socks"; do
    if request "$proxy" >/dev/null; then
        echo 'Unexpected success with no available nodes' >&2
        exit 1
    fi
done
kill -0 "$monitor"
cli stop
wait "$monitor"
for f in api.runtime api.sock daemon.stop xray.runtime; do
    [[ ! -e "$runtime/$f" ]]
done
monitor=
echo 'PASS outage blocks both ports while the direct URL remains reachable'
