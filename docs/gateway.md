English | [Русский](gateway.ru.md) | [Quick start](quickstart.md)

# Transparent Linux gateway (experimental)

Use `intercept` when devices on your LAN already use this Linux gateway and cannot configure an HTTP or SOCKS proxy. Proxywatch sends intercepted traffic to the Xray process it already manages. The same [routing and service rules](routing.md) apply. For a gateway with its own proxy client, see [Home network](home.md).

**To restore ordinary forwarding, stop the service.** For a systemd system service, run `systemctl stop proxywatch.service`. Keep local access to the gateway and test with one device first. While interception is off, traffic follows the gateway's ordinary policy and may go directly to the internet. Use independent firewall rules if you need to prevent this.

## Choose the scope

- **`selected` (default)** requires `routing.default` set to `direct`. Proxywatch intercepts plain DNS and returns synthetic addresses for blocked domains, independently routed services and proxy rules. Xray recovers the name from the address. The gateway also intercepts matching IP networks. Other domains get real addresses and their traffic follows the normal forwarding path.
- **`all`** intercepts TCP and, by default, UDP. Xray uses visible HTTP Host, TLS SNI or QUIC names to select a route while keeping the original destination address. Private networks, reserved addresses and the gateway's own addresses are excluded from general interception. The default route determines how unmatched traffic leaves Xray.

**Encrypted DNS can bypass domain rules in `selected`.** A device using its own encrypted resolver receives real addresses. A connection to such an address can bypass Proxywatch unless an IP rule also matches. Cached addresses can have the same effect. In `all`, an encrypted or missing server name can still prevent a domain match.

## Enable interception

Use the service account and settings directory. The gateway needs network administration privileges, `ip`, `iptables` and kernel TPROXY support. When IPv6 is available, it also needs `ip6tables` and IPv6 TPROXY support. IPv4-only gateways skip the IPv6 listeners and rules. Reserve ports `39121` (TCP), `39122` (UDP) and `39153` (DNS), routing table `192` and policy priority `19191`. Stop any earlier interception script and keep `tun` set to `null`.

Before attaching LAN rules, Proxywatch checks for the TPROXY target in each available IP family. If a target is missing, it runs `modprobe xt_TPROXY`. On systems without `modprobe`, it tries `insmod /lib/modules/$(uname -r)/xt_TPROXY.ko`. The kernel must already provide the module.

If a target is still missing, the LAN keeps its normal direct route. `pwch status --json` reports `intercept.state` as `suspended` and `intercept.reason` as `tproxy_unavailable`. History records `intercept.tproxy_unavailable`. Check the module and the service's permission to load it. Proxywatch retries automatically and checks Xray before attaching the rules.

### Start with one device

Reserve a DHCP address for the test device. By default, restrict `sources` to its IPv4 address with `/32` and its IPv6 addresses with `/128`. Keep a second device outside the list to verify ordinary connectivity.

For an IPv4-only trial on a dual-stack LAN, set `intercept.ipv4_only` to `true` and list one or more individual IPv4 addresses in `sources`, with or without `/32`. This option rejects an empty list, broader subnets and IPv6 addresses. IPv6 traffic and DNS queries sent over IPv6 follow the normal LAN routes, even on the listed devices. In `selected` mode, intercepted DNS queries use only the IPv4 FakeDNS pool.

Save the dual-stack example as `gateway.json`. Replace the LAN interface, source addresses and test domains. Include all IPv6 source addresses used by the device, including temporary addresses. With the default `ipv4_only: false`, omitting `sources` covers the entire interface. **Merging replaces the listed arrays.** Keep a copy of the original routing rules.

```json
{
  "routing": {
    "default": "direct",
    "proxy": ["domain:example.net"],
    "block": ["domain:example.org"]
  },
  "intercept": {
    "interface": "lan0",
    "sources": ["192.168.1.20/32", "2001:db8:1::20/128"],
    "scope": "selected",
    "udp": true,
    "dns": null,
    "min_available_mib": null
  }
}
```

With `dns: null`, ordinary lookups use the gateway's resolver. To choose another upstream, supply its IP address without a port. Set `udp` to `false` to leave UDP data traffic alone. In `selected`, DNS still uses TCP and UDP. Set `min_available_mib` to a positive memory threshold in MiB to suspend interception when available memory runs low. With the default `null`, the gateway suspends interception when `MemAvailable` falls below 15% of `MemTotal`.

The `selected` mode requires the `nat` table. For IPv4, Proxywatch blocks spoofed loopback traffic in `raw`, enables `route_localnet` on the LAN interface only and translates DNS destinations to `127.0.0.1:39153`. Cleanup restores the original setting. IPv6 redirects DNS to a listener bound to the LAN interface. Proxywatch forwards UDP questions to Xray over short TCP connections. On legacy iptables, Proxywatch loads `iptable_raw` if needed and verifies the table before changing `route_localnet`.

In `selected` mode, Proxywatch allows Xray at least 35 seconds to start and load domain lists. A longer `timeout_seconds` still applies. This startup allowance does not extend network checks.

Save and restart the service. The commands below assume a systemd system service.

```sh
proxywatch configure --stdin --merge < gateway.json &&
  systemctl restart proxywatch.service
proxywatch status --json
```

For other service managers, use `/etc/init.d/proxywatch restart` or `/opt/etc/init.d/S95proxywatch restart`. Restart after changing interception settings or destinations in `selected`.

## Tune DNS load

For an existing Entware gateway, the example below shows the defaults. Adjust just the fields you need. Merging preserves subscriptions, routing rules and `sources`. Restart to apply changes.

```sh
pwch --directory /opt/etc/proxywatch configure --stdin --merge <<'JSON' &&
{
  "intercept": {
    "relay": {"concurrency": 64, "queue": 192, "timeout_ms": 1500},
    "probe": {"interval_ms": 3000, "budget_ms": 1500, "confirm_ms": 1000}
  }
}
JSON
  /opt/etc/init.d/S95proxywatch restart
pwch --directory /opt/etc/proxywatch status --json
```

In `selected`, UDP queries and IPv6 TCP DNS sessions share 1–256 connections (`concurrency`). The queue holds 0–1024 requests. Zero disables waiting. The `timeout_ms` deadline (100–5000 ms) includes queue time. On overflow, error or timeout the relay returns `SERVFAIL` to a valid single-question UDP request. The local probe has one reserved connection.

Read `intercept.checks.relay` for current load (`active`, `queued`), peaks (`peak_active`, `peak_queued`), completions (`completed`), `overflows`, `timeouts`, `errors` and `servfail` replies sent. Counters reset when the relay starts. If `dns` fails while `dns_tcp` succeeds, check UDP and the queue. If both fail, check Xray. A healthy local probe cannot guarantee upstream resolution. Test from a LAN client as well.

`intercept.checks.relay.traffic` splits client requests by delivery (`udp4`, `udp6`, `tcp6`). Each has `received`, `completed`, `overflows`, `queue_timeouts` (no free connection before the deadline), `timeouts` (no answer from Xray in time) and `errors`. A TCP session counts once for its whole lifetime, so a client that keeps it open past the deadline adds a timeout. For UDP, `a`, `aaaa`, `https` and `other` count `received` and `completed` requests by question type. The relay records no names or client addresses.

If the local UDP probe fails within 50 ms, the guard tries once more with a new socket and DNS ID. Both attempts share the deadline of the round. A timeout never triggers a retry. The guard ignores replies with a different ID while it waits for the matching reply.

In `intercept.checks.dns_udp`, `retries` counts retries since the guard started checking the current Xray process. `ignored_ids`, `first_failure` (before a retry) and `failure` (final error) describe the latest probe. Check `stage` and `elapsed_ms` first. The guard reports `errno` for OS errors and records `response_bytes`, `rcode` and `id_match` when available. Sample the live API to catch recovered failures between transitions.

Compare `intercept.checks.relay.control` counters across probes. If `received` stays flat, the relay saw no new control request. If it increases, check `completed`, `overflows`, `timeouts` and `errors` for the outcome.

`interval_ms` sets the probe interval (1000–10000 ms), `budget_ms` the deadline of a round (100–5000 ms) and `confirm_ms` the deadline of the second round after a failed one (100–5000 ms, or 0 to detach on the first failure). The guard waits at most one second between reviews and starts a round one interval after the previous round began. A probe in progress can delay the next process and memory check. A round that overruns the interval is followed by a one-second rest. Higher values delay failure detection. With the defaults, the guard decides to detach a running but unresponsive Xray 2.5 to 5.5 seconds after it stops answering, and one second sooner with `confirm_ms` set to 0. These are calculated limits. Scheduling delays and removing the rules take additional time.

## Verify the route

Check `intercept.state` in a fresh `status --json` snapshot. The value `active` means the rules are installed. The value `disabled` means interception is off. If the state is `suspended`, look at `intercept.reason`. The values `xray`, `memory` and `firewall` indicate an unavailable process or listener, low memory or a problem installing or checking the rules.

If the system firewall rewrites rules, Proxywatch checks the configured IP families every 10 seconds. On Entware, a hook in `/opt/etc/ndm/netfilter.d/` also requests a check after changes to `mangle`, `nat` or IPv4 `raw`. The guard restores only missing rules, keeps the original `sources` restrictions and verifies the result. An `intercept.repaired` event identifies the IP family and type of rule restored. If repair fails, the guard detaches interception and records `intercept.firewall`. Webhook and SSE events include `data.firewall.family` and `data.firewall.rule` when available.

When a restore command exits with code 4 during repair, the guard waits 150 ms and tries once more for that IP family. It checks ownership and packet marks again and rebuilds the patch from the current rules. A failed retry or another exit code triggers direct fallback for both families. The event records the first failure in `data.firewall.restore_failure` and a second restore failure in `retry_failure`. Each record contains the command, table, exit code and an error category. Raw command output stays out of events.

When detaching interception, Proxywatch removes DNS translation before restoring the loopback setting. If a firewall command exits with code 4, cleanup rechecks the remaining rules after delays of 50, 100 and 200 ms. If cleanup still fails, the gateway retains its ownership record. Check `data.firewall.cleanup_failure` for the initial trigger, command, table, exit code and error category. Verify direct access from a LAN client before restarting.

Proxywatch checks policy routing `fwmark` masks and standard marks in `mangle` when choosing a mark and before repairing rules. System tools may not expose the values used by custom extensions.

Read `intercept.checks` for the latest probe time (`checked_at`, Unix seconds), the `budget_ms` of that round and `consecutive_failures`. Each of `dns` and `http` has `elapsed_ms` and a `result` of `ok`, `failed` or `timeout`. A skipped stage is `null`. Check the timestamp when the local API is unavailable and the CLI uses a saved probe. Transition events include the measurements available at the time.

`unconfirmed` keeps the latest failed round that the second round overruled: a running `count`, the time `at`, the `reason`, the stage measurements and the resource sample. `window` summarizes the last 100 rounds with `rounds`, `failed` and the `p50`, `p95` and `max` of `elapsed_ms` per stage. `resources` holds `available_kib`, cumulative `xray_cpu_ticks` (normally 10 ms each) and the connection tracking counters `conntrack_insert_failed` and `conntrack_drop`. Its `change` gives their growth over `elapsed_ms` since the previous round.

By default, every three seconds the gateway sends a local HTTP request through the same Xray process. In `selected` mode it also requests a known local answer through the UDP listener and the TCP connection to Xray. The checks run concurrently, each within 1.5 seconds. After a failed round the gateway immediately runs a second one limited to one second. If that also fails, it removes the LAN rules and records `intercept.dns` or `intercept.request` in history. A stopped or exited Xray process is detached without the second round. The gateway waits for two successful rounds before restoring interception.

These local checks can catch a stalled Xray even when its ports remain open. They do not test your ISP, the upstream DNS server or the path from a particular device. When diagnosing a problem, test from a LAN client as well. Devices may need to refresh cached synthetic addresses after interception stops.

From the test device, clear cached DNS answers and run these commands with your test domains.

```sh
dig +short example.net A
dig +short example.net AAAA
curl -4 --noproxy '*' https://example.net/
curl -6 --noproxy '*' https://example.net/
```

In `selected`, expect addresses in `198.18.0.0/15` and `fc00::/18`. Check the source address on a server you control to confirm the expected exit. A blocked request must fail. An ordinary domain should resolve to real addresses and open directly. Repeat after stopping the service to confirm normal forwarding returns.

## Expand to the LAN

Check DNS and several fresh HTTPS connections to ordinary and selected sites on the test device. Confirm the second device still uses its original routes. When these checks pass, replace `sources` with the LAN subnets and restart the service. To cover the entire interface, set `"sources": []` explicitly. Omitting the field with `--merge` preserves the earlier restriction. Repeat the checks on both devices.

## Remove interception

Packaged services run cleanup on exit. After a crash, **stop the service first** to prevent an automatic restart. If rules remain, run `proxywatch intercept-cleanup` with the same settings directory. The command is safe to repeat. Clear client DNS caches and reconnect. No gateway reboot is needed.

To leave Proxywatch running without interception, remove the setting and restart. This keeps your routing rules for clients using the explicit proxy ports. Restore earlier rules separately if needed.

```sh
printf '%s\n' '{"intercept":null}' | proxywatch configure --stdin --merge &&
  systemctl restart proxywatch.service
```
