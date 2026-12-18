#!/bin/sh
# Disposable OpenWrt guests only. Invoke with sh from the serial console.
set -eu
export HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset XDG_CONFIG_HOME
disk=/mnt/pw
data=/root/.config/proxywatch
svc=/etc/init.d/proxywatch
mode=${1:-none}

fail() { echo "PW_FAIL $mode $*" >&2; exit 1; }
mounted() {
    [ "$(cat /sys/block/vdb/serial)" = PWTEST ] &&
    grep -q '^/dev/vdb /mnt/pw ext4 ' /proc/mounts
}
[ -f /etc/openwrt_release ] && mounted || fail wrong-guest
cd "$disk"
. /etc/openwrt_release
case "$DISTRIB_RELEASE" in 24.10.*|25.12.*) ;; *) fail firmware ;; esac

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
live() {
    current=$(pid) || return 1
    case "$current" in ''|*[!0-9]*) return 1;; esac
    [ "$current" -gt 1 ] && [ "$current" != "${1:-}" ] &&
        [ "$(cat "/proc/$current/comm" 2>/dev/null)" = proxywatch ] &&
        "$svc" running >/dev/null 2>&1
}
wan_ready() {
    ip -4 addr show dev eth1 | grep -q 'inet 10.0.2.15/24' &&
        ip -4 route show | grep -q '^default via 10.0.2.2 dev eth1'
}
wait_wan() {
    for n in $(seq 1 30); do
        if wan_ready; then return 0; fi
        sleep 1
    done
    fail wan-route
}
network() {
    uci set network.lan.proto=static
    uci set network.lan.ipaddr=192.168.1.1
    uci set network.lan.netmask=255.255.255.0
    uci set network.wan=interface
    uci set network.wan.device=eth1
    uci set network.wan.proto=static
    uci set network.wan.ipaddr=10.0.2.15
    uci set network.wan.netmask=255.255.255.0
    uci set network.wan.gateway=10.0.2.2
    uci commit network
    /etc/init.d/network reload
    wait_wan
}
engine_ready() {
    # A saved healthy snapshot can predate the current procd instance.
    for child in $(pidof xray 2>/dev/null || :); do
        if awk -v parent="$current" '
            /^PPid:/ { owned = ($2 == parent) }
            /^VmRSS:/ { resident = ($2 > 0) }
            END { exit !(owned && resident) }
        ' "/proc/$child/status" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}
wait_state() {
    expected=$1
    previous=${2:-}
    for n in $(seq 1 60); do
        if live "$previous" && { [ "$expected" != healthy ] || engine_ready; } &&
            proxywatch status --json 2>/dev/null | grep -q "\"status\":\"$expected\""; then
            echo "PW_STATE $expected pid=$current"
            return 0
        fi
        sleep 1
    done
    fail "state-$expected"
}
extract() {
    set -- proxywatch-*-linux-*.tar.gz
    [ "$#" -eq 1 ] && [ -s "$1" ] || fail archive
    grep -Fxq "$(sha256sum "$1")" SHA256SUMS || fail sha256
    source_dir="$disk/${1%.tar.gz}"
    tar -xzf "$1"
    init="$source_dir/deploy/openwrt/proxywatch"
    [ -f "$init" ] || fail missing-procd
    cp "$init" "$svc"
    chmod 755 "$svc"
}
manual_xray() {
    expected_sum=$(awk 'NR==1 { print $1 }' Xray.SHA256)
    [ "$(sha256sum xray | awk '{print $1}')" = "$expected_sum" ] || fail xray-sha256
    cp xray "$1/xray"
    chmod 755 "$1/xray"
}
versions() {
    expected=${source_dir##*/proxywatch-}
    [ "$(proxywatch --version)" = "proxywatch ${expected%-linux-*}" ] || fail wrong-version
    xray version | grep '^Xray 26\.11\.9 ' || fail xray-version
}
setup() {
    [ ! -e "$data/settings.json" ] && [ ! -e /usr/bin/proxywatch ] || fail already-installed
    network
    extract
    cp "$source_dir/proxywatch" /usr/bin/proxywatch
    chmod 755 /usr/bin/proxywatch
    case "$DISTRIB_RELEASE" in
        25.12.*)
            apk --no-network --repositories-file /dev/null --repository "$disk/feeds/packages.adb" add xray-core
            ;;
        *) manual_xray /usr/bin ;;
    esac
    versions
    proxywatch configure --stdin <<'JSON'
{
  "manual_links":["http://10.0.2.100:8080#fixture"],
  "check_url":"http://192.0.2.1/check",
  "control_url":"http://192.0.2.1/check",
  "listen_address":"0.0.0.0", "http_port":18732, "socks_port":null,
  "proxy_auth":{"username":"nahashed","password":"fixture-only"},
  "interval_seconds":2, "reserve_interval_seconds":2, "failure_threshold":1,
  "timeout_seconds":3, "freeze_backoff_seconds":[2,3]
}
JSON
    sha256sum "$data/settings.json" > settings.sha256
    "$svc" enable
    "$svc" start
    wait_state healthy
}
stats() {
    p=$(pid)
    rss=$(awk '/^VmRSS:/{print $2}' "/proc/$p/status")
    xrss=0
    for x in $(pidof xray 2>/dev/null || :); do
        xmem=$(awk '/^VmRSS:/{print $2}' "/proc/$x/status")
        xrss=$((xrss+xmem))
    done
    mem=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
    avail=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
    path=/usr/bin
    files=$data
    if [ -L "$data" ]; then path=$disk/live/bin; files=$disk/live/state; fi
    ddisk=$(du -sk "$files" | awk '{print $1}')
    app=$(du -k "$path/proxywatch" | awk '{print $1}')
    engine=$(du -k "$path/xray" | awk '{print $1}')
    [ -n "$rss" ] && [ "$xrss" -gt 0 ] && [ -n "$ddisk" ] && [ -n "$app" ] && [ -n "$engine" ] || fail measurements
    echo "PW_STATS fw=$DISTRIB_RELEASE pid=$p mem_kib=$mem avail_kib=$avail pw_rss_kib=$rss xray_rss_kib=$xrss pw_disk_kib=$app xray_disk_kib=$engine data_kib=$ddisk"
}
check() {
    "$svc" enabled
    wait_wan
    wait_state healthy
    sha256sum -c settings.sha256
    [ -s "$data/state.sqlite3" ] || fail sqlite
    if [ -f external.flag ]; then
        [ -s /tmp/pw-storage.ready ] || fail storage-boot
        [ "$(readlink -f "$data")" = "$disk/live/state" ] || fail external-settings
        [ "$(readlink -f /usr/bin/proxywatch)" = "$disk/live/bin/proxywatch" ] || fail external-app
        [ "$(readlink -f /usr/bin/xray)" = "$disk/live/bin/xray" ] || fail external-xray
        [ -s "$disk/live/state/state.sqlite3" ] || fail external-sqlite
    fi
    stats
}
upgrade() {
    "$svc" stop
    for n in $(seq 1 35); do if ! live; then break; fi; sleep 1; done
    if live; then fail still-running; fi
    sha256sum -c settings.sha256
    grep -qxF "$data/settings.json" /etc/sysupgrade.conf || echo "$data/settings.json" >>/etc/sysupgrade.conf
    sysupgrade -l | grep -Fxq "$data/settings.json" || fail backup-list
    cat /proc/sys/kernel/random/boot_id > before-upgrade
    cp fw.img.gz /tmp/fw.img.gz
    sysupgrade -T /tmp/fw.img.gz || fail sysupgrade-test
    sync
}
restore() {
    [ "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat before-upgrade)" ] || fail no-reboot
    sha256sum -c settings.sha256 || fail restored-settings
    [ ! -e /usr/bin/proxywatch ] || fail old-root
    echo "PW_RESTORED $DISTRIB_RELEASE"
}
external() {
    restore
    [ ! -e /usr/bin/xray ] && [ ! -e "$disk/live" ] || fail external-conflict
    wait_wan
    extract
    mkdir -p "$disk/live/bin" "$disk/live/state"
    chmod 700 "$disk/live/state"
    cp "$source_dir/proxywatch" "$disk/live/bin/proxywatch"
    chmod 755 "$disk/live/bin/proxywatch"
    manual_xray "$disk/live/bin"
    cp -p "$data/settings.json" "$disk/live/state/"
    cmp "$data/settings.json" "$disk/live/state/settings.json"
    mv "$data/settings.json" "$disk/restored-settings"
    rmdir "$data"
    ln -s "$disk/live/state" "$data"
    ln -s "$disk/live/bin/xray" /usr/bin/xray
    ln -s "$disk/live/bin/proxywatch" /usr/bin/proxywatch
    sha256sum -c settings.sha256
    cat > /etc/init.d/pwstorage <<'INIT'
#!/bin/sh /etc/rc.common
START=90
start() {
    [ "$(cat /sys/block/vdb/serial)" = PWTEST ] || return 1
    mkdir -p /mnt/pw
    grep -q '^/dev/vdb /mnt/pw ext4 ' /proc/mounts || mount -t ext4 /dev/vdb /mnt/pw || return 1
    [ -s /mnt/pw/live/state/settings.json ] || return 1
    echo mounted >/tmp/pw-storage.ready
}
INIT
    chmod 755 /etc/init.d/pwstorage
    /etc/init.d/pwstorage enable
    /etc/init.d/pwstorage start
    touch external.flag
    versions
    "$svc" enable
    "$svc" start
    wait_state healthy
}
case "$mode" in
    setup) setup ;;
    check) check ;;
    kill)
        live || fail no-monitor
        old=$current
        kill -9 "$old"
        wait_state healthy "$old"
        ;;
    down)
        ifdown wan
        wait_state outage
        if wan_ready; then fail wan-still-up; fi
        ;;
    up)
        ifup wan
        wait_wan
        wait_state healthy
        ;;
    upgrade) upgrade ;;
    restore) restore ;;
    external) external ;;
    *) fail bad-mode ;;
esac
sync
echo "PW_OK $mode"
