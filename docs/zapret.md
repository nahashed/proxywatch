English | [Русский](zapret.ru.md) | [Quick start](quickstart.md)

# Experimental direct routes with Xray and zapret

Open **Settings → DPI bypass → Compare paths** to measure the running configuration. Unsaved changes do not affect the test. Select direct paths only if the target may see your server IP.

Use this option when your server can reach a destination from its own IP, but filtering interferes with the TLS handshake. **The destination sees the server’s IP.** An IP block or a destination’s regional restriction still applies.

Proxywatch checks the service through eligible tunnels first. If they all fail, it tries ordinary direct access only with `allow_direct: true`, then the configured `direct_bypass` only with `allow_direct_bypass: true`. A pinned service can use plain direct fallback if permitted. It never tries a reserve or DPI bypass. When the main route switches to direct, each independent service still needs its own direct permission. Only a successful bypass check can activate that route.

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

Run `proxywatch configure --stdin --merge < changes.json` and restart the monitor. In **Settings → Routing and services**, services can now use this exit as their last fallback. The usual [routing rules](routing.md) still restrict private destinations.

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

## Compare download paths

Start the monitor and set `URL` to an HTTP or HTTPS file URL without credentials. Run `pwch paths "$URL"` to test eligible nodes only. This respects main route pins and exclusions, leaves route selection unchanged and keeps the destination out of Proxywatch history. Command lines may appear in shell history.

**With `--direct`, the destination sees the server IP.** The following command adds plain direct access and the configured `direct_bypass` mode. To compare different bypass modes, change the configuration as described above and repeat the command.

```sh
pwch paths "$URL" --bytes 287931 --repeat 3 --direct
```

Each row represents one attempt. Node numbers match `GET /v1/nodes` at the start of the run. Transfers run one at a time. Time to the first body byte and total time both start at the request. The speed in kB/s is the number of bytes received divided by the total elapsed milliseconds. The download stops at the byte limit or the end of the file. Redirects, empty responses and failed transfers have no speed. Add `--json` for scripts. See the [API reference](reference.md) for limits and result codes.

## What happened on two Linux servers?

We downloaded the same 287,931-byte public archive from Telegram three times per path on each of two Debian LXC containers. We used Proxywatch 1.0.1 and Xray 26.11.9. With a working REALITY tunnel, Telegram stayed on that tunnel even when we enabled `allow_direct_bypass`. To measure the individual fallback paths we sent requests through their isolated probe listeners.

- **REALITY** finished all three transfers on each server. Median elapsed time and throughput were 2.33 s and 124 kB/s on the first, 3.04 s and 95 kB/s on the second.
- **Direct** timed out before the transfer on every attempt after about 7 s. **Fragment** and **nfqws2 1.0.9** reached the 8 s connection deadline every time. The queue counters recorded 30 packets per server.
- **tpws 72.13** completed no downloads. The median time to failure was 0.05 s on the first server and 8 s on the second. A separate control request through tpws also failed on the second server, so that result cannot isolate a Telegram issue.

These numbers describe one network. A timeout gives no download speed. Repeat the test with a file your application actually needs. A service check accepts a successful or redirect response as soon as the headers arrive. A slow response body can still look healthy. The separate `volume_check` tests nodes, not the speed of direct service routes.

In unprivileged LXC, the host needs the queue modules for nfqws2. Choose a mapped UID and GID for zapret and make its Lua files readable by that account. Proxywatch leaves installation, firewall rules and strategy selection to the administrator.

## Manual fragmentation for one node

**For one tunnel**, set `{"node_bypass":{"Example exit":"fragment"}}` using the exact, case-sensitive node name. This splits the first physical hop’s TLS or REALITY handshake over TCP. Hysteria2 and XHTTP with `downloadSettings` are unsupported. Fragmentation can disrupt a working tunnel. Proxywatch never enables it automatically.
