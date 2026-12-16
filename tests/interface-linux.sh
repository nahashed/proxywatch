#!/usr/bin/env bash
# Test native static Linux binaries in a private Docker network namespace.
set -euo pipefail
[[ $# -ge 2 && $# -le 3 && -x $1 && -x $2 ]] || {
    echo 'Usage: tests/interface-linux.sh LINUX_PROXYWATCH LINUX_XRAY [interface|adapter]' >&2
    exit 2
}
pw=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
xray=$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
for scenario in ${3:-interface adapter}; do
    docker run -i --rm --pull never --network none --dns 192.0.2.9 \
        --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID \
        -v "$pw:/pw:ro" -v "$xray:/xray:ro" alpine sh -se -- "$scenario" <<'LAB'
test -e /.dockerenv
test -z "$(ip route)"
cd /tmp
version=$(/xray version | awk 'NR==1 {print $2}')
echo "Xray $version / Proxywatch / $1"
if [ "$version" = 26.7.28 ] && [ "$1" = adapter ]; then exit 0; fi
ip link add wan0 type dummy
ip link set wan0 up
ip addr add 192.0.2.9/24 dev wan0
ip route add default via 192.0.2.1 dev wan0
vpn_up() {
    ip link add vpn0 type dummy
    ip link set vpn0 up
    ip addr add 198.51.100.9/24 dev vpn0
    ip addr add 10.21.0.1/24 dev vpn0
    ip route add default via 198.51.100.1 dev vpn0 metric 2000
}
vpn_up
ip route get 203.0.113.19 | grep -q 'dev wan0'
# No privileges for the monitor, its Xray or the SOCKS adapter.
run_user() { su -s /bin/sh nobody -c "$1"; }
pw() { run_user "exec /pw --directory /tmp/config $1"; }
run_user "grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status"
if echo '{"manual_links":["interface://absent0#Invalid"]}' | pw 'configure --stdin' >/dev/null 2>&1; then exit 1; fi
link='interface://vpn0#Bound'
if [ "$1" = adapter ]; then link='socks5://127.0.0.1:18085#Bound'; fi
echo "{\"manual_links\":[\"$link\"],\"xray_binary\":\"/xray\",\"http_port\":18080,\"socks_port\":null,
  \"check_url\":\"http://vpn.test:18083/check\",\"control_url\":\"http://198.51.100.9:18083/control\",
  \"services\":[{\"name\":\"Example\",\"domains\":[\"full:vpn.test\"],\"own_route\":true,
  \"check_url\":\"http://vpn.test:18083/service\",\"interval_seconds\":1}],
  \"interval_seconds\":2,\"reserve_interval_seconds\":2,\"timeout_seconds\":1,\"failure_threshold\":1,
  \"freeze_backoff_seconds\":[],\"resolve_doh\":\"https://127.0.0.1:1/dns-query\"}" >settings
pw 'configure --stdin' <settings >/dev/null
if [ "$version" = 26.7.28 ]; then
    if run_user 'exec timeout 5 /pw --directory /tmp/config run' >run.log 2>&1; then exit 1; fi
    grep -q '26.11.9' run.log
    echo 'PASS: unsafe core rejected before forwarding'
    exit 0
fi
# Resolve names on the host's regular interface, independently of vpn0.
cat >dns.json <<'JSON'
{"dns":{"hosts":{"vpn.test":"198.51.100.9","wan.test":"192.0.2.9","private.test":"10.21.0.1"},
 "queryStrategy":"UseIPv4","servers":[{"address":"127.0.0.1","port":9}]},
 "inbounds":[{"protocol":"dokodemo-door","listen":"192.0.2.9","port":53,
 "settings":{"network":"udp,tcp","address":"127.0.0.1","port":9}}],
 "outbounds":[{"protocol":"dns","settings":{"nonIPQuery":"drop"}}]}
JSON
/xray run -c dns.json >/dev/null 2>&1 &
if [ "$1" = adapter ]; then
    cat >adapter.json <<'JSON'
{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":18085,"settings":{"auth":"noauth","udp":false}}],
 "outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"interface":"vpn0"}},
 "settings":{"domainStrategy":"ForceIP","finalRules":[{"action":"block","ip":["127.0.0.0/8","::1/128","10.0.0.0/8"]}]}}]}
JSON
    run_user 'exec /xray run -c adapter.json' >/dev/null 2>&1 &
fi
cat >reply <<'SCRIPT'
#!/bin/sh
read -r line
cr=$(printf '\r')
while IFS= read -r header && [ "$header" != "$cr" ] && [ -n "$header" ]; do :; done
case "$line" in *"/leak"*) touch /tmp/leak ;; esac
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nbound'
SCRIPT
chmod +x reply
nc -lk -p 18083 -e /tmp/reply &
sleep 0.3
nslookup vpn.test 2>/dev/null | grep -q '198.51.100.9'
test "$(wget -T2 -qO- http://wan.test:18083/normal)" = bound
run_user 'exec /pw --directory /tmp/config run' >run.log 2>&1 &
monitor=$!
ready() {
    i=0
    until pw 'status --json' 2>/dev/null | grep -q '"status":"healthy"' &&
        test "$(get vpn.test probe)" = bound; do
        i=$((i+1))
        test "$i" -lt 20
        sleep .4
    done
}
get() { http_proxy=http://127.0.0.1:18080 wget -T2 -qO- "http://$1:18083/$2" 2>/dev/null; }
deny() {
    if get "$1" leak >/dev/null; then exit 1; fi
    test ! -e /tmp/leak
}
ready
# Rebuild live rules against the actual running Xray executable.
echo '{"balance":{"mode":"round_robin"}}' | pw 'configure --stdin --merge' >/dev/null
pw reload >/dev/null
ready
test "$(get 198.51.100.9 ip)" = bound
test "$(get vpn.test name)" = bound
test "$(wget -T2 -qO- http://private.test:18083/normal)" = bound
deny private.test
deny wan.test
# The dummy uplink cannot answer. Check which link sent the TCP SYN.
tx() { cat "/sys/class/net/$1/statistics/tx_packets"; }
vpn=$(tx vpn0)
wan=$(tx wan0)
get 203.0.113.19 remote >/dev/null || :
test "$(tx vpn0)" -gt "$vpn"
test "$(tx wan0)" = "$wan"
ip link set vpn0 down
deny 192.0.2.9
ip link del vpn0
deny wan.test
deny 192.0.2.9
test "$(wget -T2 -qO- http://wan.test:18083/normal)" = bound
sleep 3
if pw 'status --json' | grep -q '"status":"healthy"'; then exit 1; fi
vpn_up
ready
test "$(get vpn.test recovered)" = bound
pw stop >/dev/null
wait "$monitor"
echo 'PASS: local DNS, bound requests, no fallback after link down or deletion, recovery'
LAB
done
