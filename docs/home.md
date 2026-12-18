English | [Русский](home.ru.md) | [Quick start](quickstart.md)

# A home network through Proxywatch

If the gateway runs Linux, [transparent interception](gateway.md) can route traffic for LAN devices without a proxy client. The instructions below use a proxy client on the gateway.

Start with one device. Save the current gateway policy and keep a way to administer the router without the proxy. **To roll back, reassign the device or group to its original internet policy.** Test this before moving more devices.

## Connect the gateway

1. [Install Proxywatch](install.md), configure a subscription and check that `pwch status --check` succeeds. For a small router, see [MIPS with Entware](entware.md).
2. On the same router, point its proxy client at `127.0.0.1:10808` for SOCKS5 or `127.0.0.1:10809` for HTTP. If Proxywatch runs on another machine, bind to its LAN address, set [proxy credentials](ports.md) and restrict access to trusted clients. Keep the port closed to the internet.
3. On the gateway, create an outbound policy using that client. Exclude local management, the proxy host’s own traffic, DNS needed to reach upstreams and the connections to the nodes. Otherwise the proxy can feed its own requests back into itself. Assign just the test device. Only traffic passed to the proxy port follows Proxywatch rules.

## Tunnel selected destinations

The example below sends the selected domain through the main node and everything else directly. **Direct traffic exposes your public IP.** Replace the domain and the internet check URL. Review existing settings first. Merging replaces the listed arrays.

```json
{
  "routing": {"default": "direct", "proxy": ["domain:example.net"]},
  "sniffing": true,
  "internet_check_urls": ["https://example.org/"],
  "allow_direct": true
}
```

Save the example as `home.json`, then run `pwch configure --stdin --merge < home.json` and `pwch reload`. For larger lists, see [services and geo categories](routing.md).

- [Domain detection](ports.md) reads visible HTTP Host or TLS SNI when the client sends an IP. It keeps the original address. Prefer remote DNS through SOCKS5 when available.
- [Internet checks](checks.md) distinguish a failed uplink from failed nodes. With `allow_direct`, selected destinations can also go directly if all eligible nodes fail. Leave it off if that would expose sensitive traffic. Blocking rules and private address restrictions still apply.
- Check `pwch status --json` for `internet` and `main_direct`. Test a selected site, a direct site and a blocked destination from the device. Confirm both routes on endpoints you control before assigning a larger group.

## Limits

HTTP proxying carries TCP. SOCKS5 UDP requires a local client supporting UDP ASSOCIATE, a loopback listener and `udp: true`. Check the gateway’s DNS, IPv6 and QUIC policies separately. UDP or applications that ignore the proxy may take another route. If the gateway has no suitable proxy client, configure individual applications or use a separate gateway. A stopped monitor, a failed Xray process or a disconnected drive still requires the rollback above.
