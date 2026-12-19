#!/bin/sh
# The monitor owns the rules. Coalesce firewall reloads by address family.
case "${table:-}:${type:-}" in
    mangle:iptables|mangle:ip6tables|nat:iptables|nat:ip6tables|raw:iptables)
        (
            # Volatile interception directory for /opt/etc/proxywatch.
            runtime=/tmp/proxywatch-intercept-ba1f94a08aa4c4c51196b2d1d066db1f
            [ ! -L "$runtime" ] && cd "$runtime" || exit 0
            [ -f intercept-owner.json ] && [ ! -L intercept-owner.json ] || exit 0
            [ ! -d "refresh-$type" ] || exit 0
            [ "$(/opt/bin/stat -c '%u:%a' .)" = 0:700 ] || exit 0
            umask 077
            /opt/bin/mkdir "refresh-$type" || :
        ) 2>/dev/null
        ;;
esac
