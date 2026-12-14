English | [Русский](zapret.ru.md) | [Proxywatch](../README.md)

# Experimental direct routes with Xray and zapret

Use this option when your server can reach a destination from its own IP, but filtering interferes with the TLS handshake. **The destination sees the server’s IP.** An IP block or a destination’s regional restriction still applies.

Proxywatch checks the service through eligible tunnels first. If they all fail, it tries ordinary direct access only with `allow_direct: true`, then the configured `direct_bypass` only with `allow_direct_bypass: true`. A service pinned to a node stays on that node or becomes unavailable. All forwarding stops when the main route has no working nodes.

## Enable one service

With a working subscription or node, adapt this example and save it as `changes.json`. **Include every service you want to keep.** The merge replaces the entire `services` array.

```json
{
  "engine_mode": "single",
  "direct_bypass": {"mode": "fragment"},
  "services": [{
    "name": "Example",
    "check_url": "https://example.org/",
    "domains": ["domain:example.org"],
    "interval_seconds": 300,
    "own_route": true,
    "allow_direct": false,
    "allow_direct_bypass": true
  }]
}
```

Run `proxywatch configure --stdin --merge < changes.json` and restart the monitor. In **Settings → Routing and services**, services can now use this exit as their last fallback. The usual [routing rules](../README.md#routing-and-services) still restrict private destinations.

Check `proxywatch status --json` or `GET /v1/status`. A selected exit has `direct_bypass: true` and `direct: false`. History and notifications show both routes when a service switches. Service webhooks include `direct_bypass` and `was_direct_bypass`.

## Choose one exit

Replace the whole `direct_bypass` object in the example before applying it. When changing modes in an existing setup, edit the full settings file and use `proxywatch configure --stdin < settings.json`. A merge retains keys from the previous mode. To disable this exit, clear each service’s permission and set `direct_bypass` to `null`.

### Xray TLS fragmentation

`{"mode":"fragment"}` splits the TLS ClientHello without an external program. These are the defaults.

```json
{"mode":"fragment","fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}}
```

Keep `packets` at `tlshello`. Use quoted integers or ascending ranges for `length` (1–16384 bytes) and `interval` (0–1000 ms).

### Local SOCKS5 with tpws

Proxywatch uses a separately managed [tpws from zapret v1](https://github.com/bol-van/zapret/blob/master/docs/readme.en.md). Start it on an unused loopback port in the same network namespace. The SOCKS mode below runs without root. It handles TCP only.

```sh
tpws --socks --bind-addr=127.0.0.1 --port=10888 --filter-tcp=443 --split-pos=2
```

```json
{"mode":"socks","socks":"127.0.0.1:10888"}
```

Use a numeric loopback address and a port distinct from every Proxywatch listener. Other local processes can also access this SOCKS server.

### Marked packets with nfqws2 on Linux

```json
{"mode":"mark","mark":256}
```

Xray marks traffic for this exit. Choose an unused nonzero 32-bit unsigned value with the `0x40000000` bit clear. Proxywatch needs effective `CAP_NET_ADMIN` and must pass it to Xray. For a non-root process in a system service, check the capability bounding set and use [systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#AmbientCapabilities=) with `AmbientCapabilities=CAP_NET_ADMIN` under `[Service]`. This grants network administration privileges to both processes.

Use a dedicated queue, mark and table. An administrator can run [nfqws2 from zapret2](https://github.com/bol-van/zapret2/blob/master/docs/manual.en.md) in the foreground with the matching Lua files. Adjust the installation path and strategy for your network.

```sh
sudo /opt/zapret2/nfq2/nfqws2 --qnum=200 \
  --lua-init=@/opt/zapret2/lua/zapret-lib.lua \
  --lua-init=@/opt/zapret2/lua/zapret-antidpi.lua \
  --filter-tcp=443 --payload=tls_client_hello --lua-desync=multisplit:pos=2
```

In another terminal, install this temporary rule **before enabling the exit**. It matches only TCP port 443 with the exact mark `256` (`0x100`), excluding packets with the nfqws2 loop prevention bit. The [queue](https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace) drops matching packets if the listener stops. Without the rule, the mark alone leaves traffic unchanged.

```sh
sudo nft -f - <<'NFT'
create table inet proxywatch_zapret
add chain inet proxywatch_zapret post { type filter hook postrouting priority srcnat + 1; }
add rule inet proxywatch_zapret post meta mark 0x100 tcp dport 443 counter queue num 200
NFT
sudo nft list table inet proxywatch_zapret
```

Check the counter after a marked request. For production, arrange for the rule and listener to start before Proxywatch on each boot. To undo this example, disable the exit, restart Proxywatch, remove only the example table with `sudo nft delete table inet proxywatch_zapret`, then stop the dedicated listener.

The zapret examples follow upstream documentation and have not been tested with live zapret processes. Proxywatch does not install zapret, change firewall rules or select strategies. Test the combination on your network.
