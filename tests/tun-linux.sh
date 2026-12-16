#!/usr/bin/env bash
# Use native static binaries and a local Alpine image. Never change host routes.
set -euo pipefail
[[ $# == 2 && -x $1 && -x $2 ]] || {
    echo 'Usage: tests/tun-linux.sh LINUX_PROXYWATCH LINUX_XRAY' >&2
    exit 2
}
pw=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
xray=$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
for scenario in healthy dual guard unprivileged no-default conflict occupied split; do
    caps=(--cap-drop ALL)
    if [[ $scenario != unprivileged ]]; then caps+=(--cap-add NET_ADMIN); fi
    docker run -i --rm --pull never --network none "${caps[@]}" \
        --device /dev/net/tun:/dev/net/tun:rw -v "$pw:/pw:ro" -v "$xray:/xray:ro" \
        alpine sh -se -- "$scenario" <<'LAB'
case_id=$1
test -e /.dockerenv
test -z "$(ip route)"
test -z "$(ip -6 route show default)"
cd /tmp
version=$(/xray version | awk 'NR==1 {print $2}')
echo "Xray $version / Proxywatch / $case_id"
trap 'rc=$?; if [ "$rc" != 0 ]; then for f in *.log; do if test -f "$f"; then tail -15 "$f"; fi; done; fi' EXIT
tun='{"name":"pwtun0","gateway":["172.19.0.1/30"],"routes":["198.51.100.0/24"]}'
if [ "$case_id" != unprivileged ] && [ "$case_id" != no-default ]; then
    ip link add wan0 type dummy
    ip link set wan0 up
    ip addr add 192.0.2.9/24 dev wan0
    ip route add default via 192.0.2.1 dev wan0
    case "$case_id" in
        occupied) ip link add pwtun0 type dummy ;;
        conflict) ip route add 198.51.100.0/24 dev wan0 ;;
        split)
            ip link add wan1 type dummy
            ip link set wan1 up
            ip -6 addr add 2001:db8:1::1/64 dev wan1
            ip -6 route add default dev wan1 ;;
        dual|guard)
            ip -6 addr add 2001:db8:1::1/64 dev wan0
            ip -6 route add default dev wan0
            tun='{"name":"pwtun0","gateway":["172.19.0.1/30","fd00:172:19::1/126"],"routes":["198.51.100.0/24","2001:db8:2::/64"]}' ;;
    esac
fi
if [ "$case_id" = guard ]; then
    tun=$(echo "$tun" | sed 's/^{/{"kill_switch":true,/')
fi
cat >http-response <<'SCRIPT'
#!/bin/sh
read -r line
printf '%s\n' "$line" >> /tmp/http.log
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\ntun-ok'
SCRIPT
chmod 700 http-response
nc -lk -s 127.0.0.1 -p 18082 -e /tmp/http-response &
uuid=$(/xray uuid)
echo "{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":18081,\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"$uuid\"}],\"decryption\":\"none\"}}],\"outbounds\":[{\"protocol\":\"freedom\",\"settings\":{\"redirect\":\"127.0.0.1:18082\",\"finalRules\":[{\"action\":\"allow\",\"ip\":[\"127.0.0.1/32\"]}]}}]}" >edge.json
/xray run -c edge.json >edge.log 2>&1 &
server=$!
extra=",\"tun\":$tun"
echo "{\"manual_links\":[\"vless://$uuid@127.0.0.1:18081?encryption=none&type=tcp&security=none#local\"],\"control_url\":\"http://127.0.0.1:1/control\",\"check_url\":\"http://127.0.0.1:1/check\",\"http_port\":18080,\"socks_port\":null,\"xray_binary\":\"/xray\",\"interval_seconds\":1,\"failure_threshold\":1$extra}" >/tmp/settings
pw() { /pw --directory /tmp/config "$@"; }
pw configure --stdin </tmp/settings >config.log 2>&1
if [ "$case_id" != healthy ] && [ "$case_id" != dual ] && [ "$case_id" != guard ]; then
    if timeout 12 /pw --directory /tmp/config run >run.log 2>&1; then exit 1; else rc=$?; fi
    test "$rc" -lt 124
    if [ "$case_id" != occupied ]; then test ! -d /sys/class/net/pwtun0; fi
    tail -2 run.log
    exit 0
fi
/pw --directory /tmp/config run >run.log 2>&1 &
pid=$!
i=0
while [ "$i" -lt 25 ]; do
    sleep 1
    pw status --json >status.log 2>/dev/null || :
    if grep -q '"status":"healthy"' status.log; then break; fi
    i=$((i+1))
done
grep -q '"status":"healthy"' status.log
test "$(http_proxy=http://127.0.0.1:18080 wget -T3 -qO- http://198.51.100.17:8080/explicit)" = tun-ok
grep -q /explicit /tmp/http.log
ip addr show pwtun0 | grep -q '172.19.0.1/30'
ip route get 198.51.100.17 | grep -q 'dev pwtun0'
ip route get 203.0.113.1 | grep -q 'dev wan0'

test "$(wget -T3 -qO- http://198.51.100.17:8080/proof)" = tun-ok
grep -q '/proof' /tmp/http.log
if [ "$case_id" = dual ] || [ "$case_id" = guard ]; then
    test "$(wget -T3 -qO- 'http://[2001:db8:2::1]:8080/v6')" = tun-ok
    grep -q '/v6' /tmp/http.log
fi
check_guards() {
    test "$(ip route | grep -c '^unreachable 198.51.100.0/24 ')" = 1
    test "$(ip -6 route | grep -c '^unreachable 2001:db8:2::/64 ')" = 1
}
if [ "$case_id" = healthy ] || [ "$case_id" = guard ]; then
    if [ "$case_id" = guard ]; then check_guards; fi
    old=$(find /tmp/config -mindepth 1 -maxdepth 1 -type d -name 'pw??????')
    test -d "$old"
    kill -KILL "$pid"
    wait "$pid" || :
    i=0
    while [ -d /sys/class/net/pwtun0 ] && [ "$i" -lt 20 ]; do
        sleep 0.05
        i=$((i+1))
    done
    test ! -d /sys/class/net/pwtun0
    if [ "$case_id" = guard ]; then
        check_guards
        if ip route get 198.51.100.17 >/dev/null 2>&1; then exit 1; fi
        if ip -6 route get 2001:db8:2::1 >/dev/null 2>&1; then exit 1; fi
        if wget -T2 -qO- http://198.51.100.17:8080/leak >/dev/null 2>&1; then exit 1; fi
        if wget -T2 -qO- 'http://[2001:db8:2::1]:8080/leak6' >/dev/null 2>&1; then exit 1; fi
        if grep -q /leak /tmp/http.log; then exit 1; fi
        ip route get 203.0.113.1 | grep -q 'dev wan0'
        metric=$(ip route | awk '$1 == "unreachable" && $2 == "198.51.100.0/24" {print $4}')
        test "$metric" -ge 4096
        echo "PASS: IPv4 and IPv6 blocked after KILL"
    else
        ip route get 198.51.100.17 | grep -q 'dev wan0'
    fi
    /pw --directory /tmp/config run >restart.log 2>&1 &
    pid=$!
    i=0
    until [ ! -d "$old" ] && [ -d /sys/class/net/pwtun0 ] && pw status --json | grep -q '"status":"healthy"'; do
        i=$((i+1))
        test "$i" -lt 25
        sleep 1
    done
    test "$(wget -T3 -qO- http://198.51.100.17:8080/restarted)" = tun-ok
    if [ "$case_id" = guard ]; then check_guards; fi
    echo "PASS: TUN released after KILL, old socket directory removed, forwarding resumed"
fi
kill "$server"
sleep 4
if wget -T2 -qO- http://198.51.100.17:8080/down >/dev/null 2>&1; then exit 1; fi
ip route get 198.51.100.17 | grep -q 'dev pwtun0'
pw stop
wait "$pid"
test ! -d /sys/class/net/pwtun0
ip route get 198.51.100.17 | grep -q 'dev wan0'
if [ "$case_id" = guard ]; then
    ip -6 route get 2001:db8:2::1 | grep -q 'dev wan0'
    if ip route | grep -q '^unreachable '; then exit 1; fi
    if ip -6 route | grep -q '^unreachable 2001:db8:2::/64 '; then exit 1; fi
    echo "PASS: guards removed on shutdown"
    # Force a conflict on the second route. Roll back the fresh IPv4 guard
    # without adopting or deleting the foreign IPv6 route.
    ip -6 route add unreachable 2001:db8:2::/64 proto 99 metric "$metric"
    if timeout 5 /pw --directory /tmp/config run >conflict.log 2>&1; then exit 1; else rc=$?; fi
    test "$rc" -lt 124
    grep -q 'TUN' conflict.log
    test ! -d /sys/class/net/pwtun0
    if ip route | grep -q '^unreachable '; then exit 1; fi
    ip -6 route del unreachable 2001:db8:2::/64 proto 99 metric "$metric"
    echo "PASS: conflict preserved, partial installation rolled back"
fi
echo PASS
LAB
done
