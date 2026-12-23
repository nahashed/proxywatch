#!/usr/bin/env bash
# An isolated LAN, its gateway and a test Internet. No veth end, address,
# firewall rule or route is created in the host network namespace.
set -euo pipefail
[[ $# == 3 && -x $3 && -x $1 && -x $2 && $EUID == 0 && -d /run/systemd/system ]] || {
    echo 'Usage on Linux with systemd: sudo tests/intercept-linux.sh PROXYWATCH XRAY GATEWAY_UDP' >&2
    exit 2
}
pw=$(realpath "$1")
xray=$(realpath "$2")
probe=$(realpath "$3")
service=$(dirname "$0")/../deploy/system/proxywatch.service
for tool in ip iptables-save ip6tables-save systemd-run socat dnsmasq dig curl jq mount; do
    command -v "$tool" >/dev/null
done
# Exercise the shipped post-stop command with private test paths. Disable
# automatic restart to inspect the network before starting the next instance.
post=$(sed -n 's/^ExecStopPost=-*//p' "$service")
[[ $post == '/usr/local/bin/proxywatch --directory /root/.config/proxywatch intercept-cleanup' ]]
dir=$(mktemp -d /var/tmp/pwlab.XXXXXXXX)
post=${post/\/usr\/local\/bin\/proxywatch/$pw}
post=${post/\/root\/.config\/proxywatch/$dir/config}
id=${dir##*/}
client=$id-client
gateway=$id-gateway
outside=$id-outside
unit=$id.service
spaces=()
cleanup() {
    local rc=$? ns
    trap - EXIT
    set +e
    if (( rc )); then
        journalctl --no-pager -u "$unit" -n 30
        for log in "$dir"/*.log; do [[ ! -f $log ]] || tail -20 "$log"; done
    fi
    systemctl stop "$unit" 2>/dev/null
    for ns in "${spaces[@]}"; do
        ip netns pids "$ns" | xargs -r kill -KILL 2>/dev/null
        ip netns del "$ns"
    done
    rm -rf "$dir"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
for ns in "$client" "$gateway" "$outside"; do
    ip netns add "$ns"
    spaces+=("$ns")
    ip -n "$ns" link set lo up
done
lan() { ip netns exec "$client" "$@"; }
gw() { ip netns exec "$gateway" "$@"; }
external() { ip netns exec "$outside" "$@"; }
cli() { gw "$pw" --directory "$dir/config" "$@"; }
ip link add lan0 netns "$gateway" type veth peer name eth0 netns "$client"
ip link add wan0 netns "$gateway" type veth peer name eth0 netns "$outside"
address() {
    ip -n "$1" link set "$2" up
    ip -n "$1" addr add "$3/24" dev "$2"
    ip -n "$1" -6 addr add "$4/64" dev "$2" nodad
}
# Use globally scoped destinations inside the isolated lab. Reserved test
# ranges would exercise the gateway's bypass list instead of interception.
address "$client" eth0 10.75.0.2 fd75::2
address "$gateway" lan0 10.75.0.1 fd75::1
address "$gateway" wan0 9.9.9.1 2606:4700::1
address "$outside" eth0 9.9.9.2 2606:4700::2
# The private test link allows plain VLESS without opening it on a public address.
ip -n "$gateway" addr add 10.76.0.1/24 dev wan0
ip -n "$outside" addr add 10.76.0.2/24 dev eth0
ip -n "$client" route add default via 10.75.0.1
ip -n "$client" -6 route add default via fd75::1
ip -n "$outside" route add 10.75.0.0/24 via 9.9.9.1
ip -n "$outside" -6 route add fd75::/64 via 2606:4700::1
gw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
gw sysctl -qw net.ipv4.conf.lan0.route_localnet=0

cat >"$dir/http" <<'SCRIPT'
#!/bin/sh
cr=$(printf '\r')
while IFS= read -r header && [ "$header" != "$cr" ]; do :; done
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s' "${#SOCAT_PEERADDR}" "$SOCAT_PEERADDR"
SCRIPT
chmod +x "$dir/http"
external socat TCP4-LISTEN:443,reuseaddr,fork "EXEC:/bin/sh $dir/http" &
external socat TCP4-LISTEN:8080,reuseaddr,fork "EXEC:/bin/sh $dir/http" &
external socat TCP6-LISTEN:8080,ipv6only=1,reuseaddr,fork "EXEC:/bin/sh $dir/http" &
external "$probe" listen 9.9.9.2:8081 &
external "$probe" listen '[2606:4700::2]:8081' &
# The ping fixture ignores DNS. Forward only slow.example to it, keeping
# all normal resolution local to the outside namespace.
gw "$probe" listen 9.9.9.1:8082 &
external dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
    --server=/slow.example/9.9.9.1#8082 --dns-forward-max=512 \
    --address=/test/9.9.9.2 --address=/test/2606:4700::2 >"$dir/dns.log" 2>&1 &
# These Xray releases label their generated EC private key as RSA.
"$xray" tls cert -domain test -file "$dir/doh" >/dev/null
sed -i 's/RSA PRIVATE KEY/EC PRIVATE KEY/' "$dir/doh.key"
external socat "OPENSSL-LISTEN:8443,reuseaddr,fork,verify=0,cert=$dir/doh.crt,key=$dir/doh.key" \
    "EXEC:$probe doh 127.0.0.1\:53" >"$dir/doh.log" 2>&1 &
uuid=$("$xray" uuid)
# Only a VLESS request carrying the recovered name can originate from
# 127.0.0.2. Other node traffic, including probes, uses 127.0.0.1.
cat >"$dir/edge.json" <<JSON
{
  "inbounds":[{"listen":"10.76.0.2","port":18081,"protocol":"vless",
    "settings":{"clients":[{"id":"$uuid"}],"decryption":"none"}}],
  "outbounds":[
    {"tag":"probe","protocol":"freedom","settings":{"redirect":"127.0.0.1:8080","finalRules":[{"action":"allow","ip":["127.0.0.0/8"]}]}},
    {"tag":"named","protocol":"freedom","sendThrough":"127.0.0.2","settings":{"redirect":"127.0.0.1:8080","finalRules":[{"action":"allow","ip":["127.0.0.0/8"]}]}}
  ],
  "routing":{"rules":[{"type":"field","domain":["full:proxied.test"],"outboundTag":"named"}]}
}
JSON
external "$xray" run -c "$dir/edge.json" >"$dir/edge.log" 2>&1 &
expect() {
    local received=$2
    # socat may print the IPv6 peer in brackets with all eight groups.
    if [[ $received == *:* ]]; then
        received=$(gw ip -6 route get "${received//[\[\]]/}" | awk 'NR==1 {print ($1=="local" ? $2 : $1)}')
    fi
    [[ $1 == "$received" ]] || { echo "Expected $1, got $2" >&2; exit 1; }
}
http() {
    echo "Checking HTTP $1:${3:-8080}" >&2
    local addr=$1
    [[ $addr != *:* ]] || addr=[$addr]
    lan curl -gfsS --noproxy '*' --max-time 4 -H "Host: $2" "http://$addr:${3:-8080}/"
}
udp() {
    echo "Checking UDP $1" >&2
    lan "$probe" query "$1"
}
blocked() {
    if http "$1" blocked.test >"$dir/blocked" 2>/dev/null; then
        echo "Blocked request reached $(cat "$dir/blocked")" >&2
        exit 1
    fi
}
resolve() {
    lan dig +time=2 +tries=1 +short "@$1" "$2" "$3"
}
direct() {
    expect 10.75.0.2 "$(http 9.9.9.2 blocked.test)"
    expect fd75::2 "$(http 2606:4700::2 blocked.test)"
    expect 10.75.0.2 "$(udp 9.9.9.2:8081)"
    expect fd75::2 "$(udp '[2606:4700::2]:8081')"
    expect 9.9.9.2 "$(resolve 9.9.9.2 proxied.test A)"
    expect 2606:4700::2 "$(resolve 2606:4700::2 proxied.test AAAA)"
}
selected() {
    local resolver=$1 type=$2 real=$3 peer=$4 proxied denied
    proxied=$(resolve "$resolver" proxied.test "$type")
    denied=$(resolve "$resolver" blocked.test "$type")
    for fake in "$proxied" "$denied"; do
        case "$type:$fake" in
            A:198.1[89].*|AAAA:fc00::*) ;;
            *) echo "Expected a synthetic $type address, got $fake" >&2; exit 1 ;;
        esac
    done
    [[ $proxied != "$denied" ]]
    # Do not reveal the domain in Host. Xray has to recover it from FakeDNS.
    expect 127.0.0.2 "$(http "$proxied" unrelated.test)"
    if [[ $type == A ]]; then
        expect 127.0.0.2 "$(http "$proxied" unrelated.test 443)"
    fi
    blocked "$denied"
    expect "$real" "$(resolve "$resolver" ordinary.test "$type")"
    expect "$peer" "$(http "$real" ordinary.test)"
}

stress_dns() {
    local child=$1 before after rss peak
    awk '/^Max open files/ { ok=($4==1024 && $5==1024) } END { exit !ok }' "/proc/$child/limits"
    before=$(ls -1 "/proc/$child/fd" | wc -l)
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$child/status")
    echo "Xray RSS before DNS: $rss KiB"
    lan "$probe" flood 9.9.9.2:53
    after=$(ls -1 "/proc/$child/fd" | wc -l)
    echo "Xray descriptors before/after DNS: $before/$after (limit 1024)"
    awk '/^VmRSS:|^VmHWM:/ { print "Xray after DNS:", $0 }' "/proc/$child/status"
    peak=$(awk '/^VmHWM:/ {print $2}' "/proc/$child/status")
    (( rss > 0 && peak > 0 && peak <= rss + 65536 ))
    (( after < before + 64 ))
}

overload_dns() {
    local load start
    cli status --json >"$dir/status.log"
    start=$(jq -er '.intercept.checks.checked_at' "$dir/status.log")
    lan "$probe" overload 9.9.9.2:53 &
    load=$!
    while kill -0 "$load" 2>/dev/null; do
        cli status --json >"$dir/status.log"
        jq -e '.intercept.state == "active"' "$dir/status.log" >/dev/null
        gw iptables -t nat -S PREROUTING | grep -Fq -- '-i lan0 -j PW_DNS_'
        sleep 0.5
    done
    wait "$load"
    # Counters are sampled on each guard round. Allow a final sample after
    # the last slow request has expired, without relying on exact scheduling.
    for _ in {1..30}; do
        cli status --json >"$dir/status.log"
        jq -e '.intercept.state == "active"' "$dir/status.log" >/dev/null
        if jq -e --argjson start "$start" '.intercept.checks |
            .checked_at > $start and .dns.result == "ok" and .dns_tcp.result == "ok" and
            .http.result == "ok" and .consecutive_failures == 0 and
            (.relay | .peak_active > 0 and .peak_active <= 64 and
                .peak_queued >= 0 and .peak_queued <= 192 and
                .completed >= 150 and .overflows == 0 and
                .timeouts + .errors >= 80 and .servfail >= 80)' "$dir/status.log" >/dev/null; then
            jq '.intercept.checks' "$dir/status.log"
            return 0
        fi
        sleep 0.25
    done
    echo 'DNS relay counters did not reflect overload' >&2
    return 1
}

wan_closed() {
    local address transport result
    for address in 9.9.9.1 2606:4700::1; do
        for transport in +notcp +tcp; do
            result=0
            external dig "$transport" +time=1 +tries=1 "@$address" -p 39153 proxied.test A \
                >"$dir/wan.log" 2>&1 || result=$?
            # dig returns 9 when no server responded. A DNS error reply
            # would still expose the listener and must fail this test.
            [[ $result == 9 ]]
        done
    done
    echo 'PASS: private DNS ingress unreachable from the IPv4 and IPv6 WAN'
}

# A private resolver must return the real IP. Selected mode routes the
# resulting connection directly. The same name via port 53 goes to the node.
private_dns() {
    expect 10.75.0.2 "$(lan curl -4fsS --noproxy '*' --max-time 5 --doh-insecure \
        --doh-url https://9.9.9.2:8443/dns-query http://proxied.test:8080/)"
    local via_tcp
    via_tcp=$(lan dig +tcp +time=2 +tries=1 +short @10.75.0.1 proxied.test A)
    [[ $via_tcp == 198.1[89].* ]]
    expect 127.0.0.2 "$(http "$via_tcp" unrelated.test)"
    echo 'PASS: client DoH exits directly, intercepted TCP DNS uses the selected node'
}

# Each installation gets a new ownership token. Compare the complete
# topology and every rule, normalizing only that token and counters.
rules() {
    gw sysctl net.ipv4.conf.lan0.route_localnet
    for command in iptables-save ip6tables-save; do
        gw "$command" | awk '/^-A / || $2=="-" {print}' | sed -E 's/\[[0-9]+:[0-9]+\]/[]/g; s/PW_IN_[[:xdigit:]]{8}/PW_IN_ID/g; s/PW_DNS_[[:xdigit:]]{8}/PW_DNS_ID/g; s/0x[45][[:xdigit:]]{7}/MARK/g'
    done
    for family in -4 -6; do
        ip -n "$gateway" "$family" rule show | sed -E 's/0x[45][[:xdigit:]]{7}/MARK/g'
        ip -n "$gateway" "$family" route show table all type local | awk '/ table [0-9]+ /' | sed -E 's/metric [0-9]+/metric MARK/'
    done
}
# Give only the daemon a cold boot view of the kernel targets. /proc/net
# resolves to /proc/self/net, so preserve the wrapper PID through exec.
# Keep real socket tables, Xray, firewall commands and packet forwarding.
mkdir "$dir/bin" "$dir/net"
for tool in ip ip6tables-restore uname; do
    ln -s "$(command -v "$tool")" "$dir/bin/$tool"
done
# Fail one restore during a live repair. The wrapper runs only in the
# daemon's private PATH. The client and fault injector use the real tools.
cat >"$dir/bin/iptables-restore" <<SCRIPT
#!/bin/sh
if [ -f "$dir/restore-once" ] && [ ! -f "$dir/restore-injected" ]; then
    : > "$dir/restore-injected"
    echo 'Another app is currently holding the xtables lock' >&2
    exit 4
fi
exec "$(command -v iptables-restore)" "\$@"
SCRIPT
chmod +x "$dir/bin/iptables-restore"
# Model a legacy router for the module tests. Forward all real operations.
for tool in iptables ip6tables; do
    cat >"$dir/bin/$tool" <<SCRIPT
#!/bin/sh
if [ "\$1" = --version ]; then echo '$tool (legacy)'; exit 0; fi
# Inject lock contention only after the daemon starts removing its rules.
if [ "$tool" = iptables ] && [ -f "$dir/cleanup-faults" ]; then
    case "\$*" in
        "-t mangle -D PREROUTING "*) : > "$dir/removing" ;;
        "-t mangle -C _NDM_HTTP_INPUT_TLS_ "*|"-t mangle -D _NDM_HTTP_INPUT_TLS_ "*)
            if [ -f "$dir/removing" ] && [ ! -f "$dir/fault-\$3" ]; then
                : > "$dir/fault-\$3"
                echo 'Another app is currently holding the xtables lock' >&2
                exit 4
            fi ;;
    esac
fi
exec "$(command -v "$tool")" "\$@"
SCRIPT
    chmod +x "$dir/bin/$tool"
done
cat >"$dir/cold-start" <<'SCRIPT'
#!/bin/sh
set -eu
dir=${0%/*}
for table in /proc/$$/task/$$/net/*; do
    case ${table##*/} in ip_tables_targets|ip6_tables_targets) continue ;; esac
    if test -f "$dir/ipv4"; then
        case ${table##*/} in *6|*6_*) continue ;; esac
    fi
    ln -sfT "$table" "$dir/net/${table##*/}"
done
mount --bind "$dir/net" "/proc/$$/net"
export PATH="$dir/bin"
exec "$@"
SCRIPT
cat >"$dir/bin/modprobe" <<'SCRIPT'
#!/bin/sh
echo "modprobe $*" >>"${0%/*}/../loader.log"
exit 1
SCRIPT
cat >"$dir/bin/insmod" <<'SCRIPT'
#!/bin/sh
echo "insmod $*" >>"${0%/*}/../loader.log"
echo TPROXY >"${0%/*}/../net/ip_tables_targets"
SCRIPT
chmod +x "$dir/cold-start" "$dir/bin/modprobe" "$dir/bin/insmod"
start() {
    local command=("$pw")
    local extra=()
    if [[ -f $dir/ipv4 ]]; then extra+=(-p 'RestrictAddressFamilies=~AF_INET6'); fi
    if [[ ${2:-} == cold ]]; then command=("$dir/cold-start" "$pw"); fi
    systemd-run --quiet --collect --unit="$unit" --service-type=notify \
        -p PrivateMounts=yes -p 'CapabilityBoundingSet=~CAP_SYS_MODULE' -p LimitNOFILE=1024:1024 \
        --setenv=GOMEMLIMIT=48MiB --setenv=GOMAXPROCS=1 \
        -p "NetworkNamespacePath=/run/netns/$gateway" -p "ExecStopPost=$post" \
        "${extra[@]}" "${command[@]}" --directory "$dir/config" run
    wait_for "${1:-active}"
}
# The live API can report the change before the monitor persists it.
wait_event() {
    for _ in {1..60}; do
        if grep -aFq "$1" "$dir/config"/state.sqlite3*; then return 0; fi
        sleep 0.2
    done
    echo "Missing event $1" >&2
    return 1
}
wait_for() {
    for _ in {1..100}; do
        systemctl is-active --quiet "$unit"
        if cli status --json >"$dir/status.log" && jq -e --arg target "$1" \
            '($target == "xray" or .status == "healthy") and (.intercept.reason // .intercept.state) == $target' "$dir/status.log" >/dev/null; then
            return
        fi
        sleep 0.2
    done
    echo "Gateway did not reach $1" >&2
    exit 1
}
# Dropping the outbound query makes send() return EPERM immediately.
# Dropping a reply instead would exercise the separate timeout case.
udp_retry() {
    local query=(-o lo -p udp -d 127.0.0.1 --dport 39153)
    local once=(-m limit --limit 1/min --limit-burst 1)
    local before
    before=$(jq -e '.intercept.checks.dns_udp.retries' "$dir/status.log")
    cp "$dir/config/intercept-owner.json" "$dir/owner"
    gw iptables -I OUTPUT 1 "${query[@]}" "${once[@]}" -j DROP
    for _ in {1..50}; do
        cli status --json >"$dir/status.log"
        jq -e '.intercept.state == "active"' "$dir/status.log" >/dev/null
        if jq -e --argjson n "$before" '.intercept.checks.dns_udp.retries > $n' "$dir/status.log" >/dev/null; then break; fi
        sleep 0.2
    done
    gw iptables -D OUTPUT "${query[@]}" "${once[@]}" -j DROP
    jq -c '.intercept' "$dir/status.log"
    jq -e --argjson n "$before" '.intercept.checks |
        .consecutive_failures == 0 and .http.result == "ok" and
        .dns.result == "ok" and .dns_tcp.result == "ok" and
        .relay.control.received > 0 and .relay.control.completed > 0 and
        .dns_udp.retries == ($n + 1) and .dns_udp.failure == null and
        (.dns_udp.first_failure | .stage == "send" and .errno == 1)' "$dir/status.log" >/dev/null
    cmp "$dir/owner" "$dir/config/intercept-owner.json"
    selected 9.9.9.2 A 9.9.9.2 10.75.0.2

    gw iptables -I OUTPUT 1 "${query[@]}" -j DROP
    wait_for dns
    jq -c '.intercept' "$dir/status.log"
    jq -e --argjson n "$before" '.intercept.checks |
        .consecutive_failures >= 2 and .http.result == "ok" and
        .dns.result == "failed" and .dns_tcp.result == "ok" and
        .dns_udp.retries == ($n + 1 + .consecutive_failures) and
        (.dns_udp | all(.first_failure, .failure; .stage == "send" and .errno == 1))' "$dir/status.log" >/dev/null
    direct
    gw iptables -D OUTPUT "${query[@]}" -j DROP
    wait_for active
    selected 9.9.9.2 A 9.9.9.2 10.75.0.2
    echo 'PASS: transient UDP send failure retried, persistent failure suspended interception'
}
# Measure status lag only after the kernel has completed the transition.
# Xray startup time does not count against the publication deadline.
transition() {
    local expected=$1 state=$2 attempts=$3 changed i
    for ((i=0; i<attempts; i++)); do
        rules >"$dir/transition"
        if cmp -s "$expected" "$dir/transition"; then break; fi
        sleep 0.1
    done
    changed=${EPOCHREALTIME/./}
    diff -u "$expected" "$dir/transition"
    wait_for "$state"
    (( ${EPOCHREALTIME/./} - changed < 3000000 )) || {
        echo "Status did not reflect $state within three seconds of the rule change" >&2
        exit 1
    }
}
# Model a router that applies its own management TLS policy in INPUT.
# An unmarked connection to the gateway must still reach that policy.
gw iptables -t mangle -N _NDM_HTTP_INPUT_TLS_
gw iptables -t mangle -A _NDM_HTTP_INPUT_TLS_ -j DROP
gw iptables -t mangle -A INPUT -p tcp --dport 443 -j _NDM_HTTP_INPUT_TLS_
gw socat TCP4-LISTEN:443,bind=10.75.0.1,reuseaddr,fork "EXEC:/bin/sh $dir/http" &
sleep 0.5
direct
rules >"$dir/before"
for scope in selected all; do
    echo "Checking $scope interception"
    cli configure --stdin <<JSON
{
  "manual_links":["vless://$uuid@10.76.0.2:18081?encryption=none&type=tcp&security=none#local"],
  "xray_binary":"$xray","http_port":18080,"socks_port":null,
  "check_url":"http://9.9.9.2:8080/check","control_url":"http://9.9.9.2:8080/control",
  "interval_seconds":2,"reserve_interval_seconds":2,"timeout_seconds":2,
  "routing":{"default":"direct","proxy":["domain:proxied.test"],"block":["domain:blocked.test"]},
  "intercept":{"interface":"lan0","scope":"$scope","udp":true,"dns":"9.9.9.2"}
}
JSON
    # A foreign policy at our priority must prevent startup and survive it.
    gw ip -4 rule add pref 19191 lookup main
    rules >"$dir/foreign"
    if timeout 5 ip netns exec "$gateway" "$pw" --directory "$dir/config" run; then
        exit 1
    else
        [[ $? == 1 ]]
    fi
    rules >"$dir/refused"
    diff -u "$dir/foreign" "$dir/refused"
    gw ip -4 rule del pref 19191 lookup main
    if [[ $scope == selected ]]; then
        echo 'Checking cold start with TPROXY missing for IPv6'
        echo TPROXY >"$dir/net/ip_tables_targets"
        echo TPROXY_EXTRA >"$dir/net/ip6_tables_targets"
        start tproxy_unavailable cold
        jq -e '.intercept.state == "suspended"' "$dir/status.log" >/dev/null
        wait_event '"kind":"intercept.tproxy_unavailable"'
        grep -Fxq 'modprobe xt_TPROXY' "$dir/loader.log"
        if grep -q '^insmod ' "$dir/loader.log"; then exit 1; fi
        rules >"$dir/unavailable"
        diff -u "$dir/before" "$dir/unavailable"
        direct
        echo TPROXY >"$dir/net/ip6_tables_targets"
        wait_for active
    elif iptables --version | grep -Fq '(nf_tables)' && ip6tables --version | grep -Fq '(nf_tables)'; then
        echo 'Checking nftables with no legacy target lists'
        for tool in iptables ip6tables; do
            ln -sf "$(command -v "$tool")" "$dir/bin/$tool"
        done
        rm "$dir/net/ip_tables_targets" "$dir/net/ip6_tables_targets"
        : >"$dir/loader.log"
        start active cold
        test ! -s "$dir/loader.log"
    else
        start
    fi
    jq -e --arg scope "$scope" '.intercept.checks |
        .consecutive_failures == 0 and .budget_ms == 1500 and .checked_at > 0 and
        .http.result == "ok" and .http.elapsed_ms >= 0 and
        (if $scope == "selected" then .dns.result == "ok" and .dns_tcp.result == "ok"
         else .dns == null and .dns_tcp == null end)' "$dir/status.log" >/dev/null
    rules >"$dir/active"
    if lan curl -fsS --noproxy '*' --max-time 1 http://10.75.0.1:443/ 2>/dev/null; then
        echo 'Management policy no longer enforced' >&2
        exit 1
    fi
    gw iptables -t mangle -nvxL _NDM_HTTP_INPUT_TLS_ | awk '$3=="DROP" && $1>0 {ok=1} END {exit !ok}'
    if [[ $scope == selected ]]; then
        selected 9.9.9.2 A 9.9.9.2 10.75.0.2
        selected 2606:4700::2 AAAA 2606:4700::2 fd75::2
    else
        expect 9.9.9.1 "$(http 9.9.9.2 ordinary.test)"
        expect 9.9.9.1 "$(http 9.9.9.2 ordinary.test 443)"
        expect 2606:4700::1 "$(http 2606:4700::2 ordinary.test)"
        expect 9.9.9.1 "$(udp 9.9.9.2:8081)"
        expect 2606:4700::1 "$(udp '[2606:4700::2]:8081')"
        blocked 9.9.9.2
        blocked 2606:4700::2
    fi
    if [[ $scope == selected ]]; then
        main=$(systemctl show -p MainPID --value "$unit")
        child=$(pgrep -P "$main" -x "$(basename "$xray" | cut -c1-15)")
        expect 1 "$(gw sysctl -n net.ipv4.conf.lan0.route_localnet)"
        gw iptables -t nat -S | grep -E -- '-j DNAT .*127\.0\.0\.1:39153'
        gw iptables -t raw -S | grep -F -- '-d 127.0.0.0/8 -j DROP'
        gw iptables -t raw -S | grep -F -- '-s 127.0.0.0/8 -j DROP'
        if gw iptables -t mangle -S | grep -E -- '--dport 53 .*TPROXY'; then exit 1; fi
        wan_closed
        stress_dns "$child"
        private_dns
        overload_dns
        # Simulate a system firewall rewrite in the isolated gateway only.
        # Keep unrelated rules, flush one target and remove the other stack.
        cp "$dir/config/intercept-owner.json" "$dir/owner"
        entry=$(gw ip6tables -t mangle -S PREROUTING | awk '/-i lan0 -j PW_IN_/ {print $NF}')
        [[ $entry =~ ^PW_IN_[[:xdigit:]]{8}$ ]]
        gw ip6tables -t mangle -D PREROUTING -i lan0 -j "$entry"
        gw ip6tables -t mangle -F "$entry"
        gw ip6tables -t mangle -X "$entry"
        gw ip6tables -t mangle -F PW_INTERCEPT
        gw ip6tables -t mangle -X PW_INTERCEPT
        touch "$dir/restore-once"
        gw iptables -t mangle -D PW_INTERCEPT 1
        for _ in {1..16}; do
            sleep 1
            rules >"$dir/repaired"
            if cmp -s "$dir/active" "$dir/repaired"; then break; fi
        done
        diff -u "$dir/active" "$dir/repaired"
        cmp "$dir/owner" "$dir/config/intercept-owner.json"
        test -f "$dir/restore-injected"
        wait_event '"error":"xtables_lock"'
        selected 9.9.9.2 A 9.9.9.2 10.75.0.2
        selected 2606:4700::2 AAAA 2606:4700::2 fd75::2
        wait_event '"kind":"intercept.repaired"'
        # A firewall can rewrite NAT independently of the data rules.
        gw iptables -t nat -F
        gw iptables -t nat -X
        for _ in {1..16}; do
            sleep 1
            rules >"$dir/repaired"
            if cmp -s "$dir/active" "$dir/repaired"; then break; fi
        done
        diff -u "$dir/active" "$dir/repaired"
        cmp "$dir/owner" "$dir/config/intercept-owner.json"
        selected 9.9.9.2 A 9.9.9.2 10.75.0.2
        # A competing masked mark forbids repair, even with live listeners.
        gw iptables -t mangle -A OUTPUT -m mark --mark 0x40000000/0xe0000000 -j RETURN
        gw iptables -t mangle -D PW_INTERCEPT 1
        wait_for firewall
        gw iptables -t mangle -C OUTPUT -m mark --mark 0x40000000/0xe0000000 -j RETURN
        direct
        wait_event '"rule":"mark_conflict"'
        gw iptables -t mangle -D OUTPUT -m mark --mark 0x40000000/0xe0000000 -j RETURN
        wait_for active
        udp_retry
        # Leave every socket and process up, but lose real replies.
        touch "$dir/cleanup-faults"
        for failure in dns request; do
            case $failure in
                dns) drop=(-o lo -p udp -d 127.0.0.1 --sport 39153) ;;
                request) drop=(-o lo -p tcp -d 127.0.0.2 --dport 39121) ;;
            esac
            echo "Simulating a stalled $failure probe"
            retries=$(jq -e '.intercept.checks.dns_udp.retries' "$dir/status.log")
            gw iptables -I OUTPUT 1 "${drop[@]}" -j DROP
            wait_for "$failure"
            jq -e --arg stage "$failure" --argjson retries "$retries" '.intercept.checks |
                .consecutive_failures >= 2 and .dns_tcp.result == "ok" and
                .dns_udp.retries == $retries and .dns_udp.first_failure == null and
                (if $stage == "dns" then .dns.result == "timeout" and .dns_udp.failure.stage == "receive" and .http.result == "ok"
                 else .dns.result == "ok" and .http.result == "timeout" end)' "$dir/status.log" >/dev/null
            kill -0 "$child"
            direct
            gw iptables -D OUTPUT "${drop[@]}" -j DROP
            if [[ $failure == dns ]]; then
                test -f "$dir/fault--C" && test -f "$dir/fault--D" || exit 1
                rules >"$dir/fallback"
                diff -u "$dir/before" "$dir/fallback"
            fi
            wait_for active
            jq -e '.intercept.checks.consecutive_failures == 0' "$dir/status.log" >/dev/null
            kill -0 "$child"
            selected 9.9.9.2 A 9.9.9.2 10.75.0.2
            rules >"$dir/recovered"
            diff -u "$dir/active" "$dir/recovered"
        done
        # Hold Xray stopped so even a fast restart cannot hide a stale jump.
        kill -STOP "$child"
        transition "$dir/before" xray 50
        direct
        kill -KILL "$child"
        transition "$dir/active" active 150
        selected 9.9.9.2 A 9.9.9.2 10.75.0.2
    fi
    systemctl kill --kill-who=main --signal=SIGKILL "$unit"
    for _ in {1..50}; do
        [[ $(systemctl show -p LoadState --value "$unit") == not-found ]] && break
        sleep 0.2
    done
    rules >"$dir/after"
    diff -u "$dir/before" "$dir/after"
    direct
    cli intercept-cleanup
    if [[ $scope == selected ]]; then
        echo 'Checking cold restart without modprobe and with TPROXY missing for IPv4'
        rm "$dir/bin/modprobe"
        : >"$dir/loader.log"
        echo NOT_TPROXY >"$dir/net/ip_tables_targets"
        start active cold
        expect "insmod /lib/modules/$(uname -r)/xt_TPROXY.ko" "$(cat "$dir/loader.log")"
    else
        start
    fi
    rules >"$dir/restarted"
    diff -u "$dir/active" "$dir/restarted"
    systemctl stop "$unit"
    rules >"$dir/stopped"
    diff -u "$dir/before" "$dir/stopped"
    if [[ $scope == selected ]]; then
        cli configure --stdin --merge <<<'{"intercept":{"min_available_mib":1099511627776}}'
        start memory
        rules >"$dir/low"
        diff -u "$dir/before" "$dir/low"
        direct
        systemctl stop "$unit"
    fi
    echo "PASS: $scope, dual stack, cleanup after SIGKILL and clean restart"
done

# Model a kernel without IPv6 for the gateway service. Deny IPv6 sockets,
# remove ::1 in this namespace and hide v6 proc tables and commands.
gw sysctl -qw net.ipv6.conf.all.disable_ipv6=1
rm -rf "$dir/net"
mkdir "$dir/net"
touch "$dir/ipv4"
echo TPROXY >"$dir/net/ip_tables_targets"
rm "$dir/bin/ip" "$dir/bin/ip6tables" "$dir/bin/ip6tables-restore"
cat >"$dir/bin/ip" <<SCRIPT
#!/bin/sh
for arg; do
    if [ "\$arg" = -6 ]; then echo unexpected >>"$dir/ipv6.log"; exit 1; fi
done
exec "$(command -v ip)" "\$@"
SCRIPT
chmod +x "$dir/bin/ip"
cli configure --stdin --merge <<<'{"intercept":{"scope":"selected","sources":["10.75.0.2/32"],"min_available_mib":null}}'
rules >"$dir/before"
start active cold
selected 9.9.9.2 A 9.9.9.2 10.75.0.2
ip -n "$client" addr add 10.75.0.3/24 dev eth0
expect 9.9.9.2 "$(lan dig -b 10.75.0.3 +time=2 +tries=1 +short @9.9.9.2 proxied.test A)"
test ! -s "$dir/ipv6.log"
systemctl stop "$unit"
rules >"$dir/after"
diff -u "$dir/before" "$dir/after"
echo 'PASS: IPv4-only gateway start, selected routing and cleanup'
