English | [Русский](tun.ru.md) | [Quick start](quickstart.md)

# Linux TUN (experimental)

Use TUN for an application that cannot set an HTTP or SOCKS proxy. Set `tun` in your settings and restart the monitor. This example directs one documentation network through Xray. Replace it with the network you intend to route.

```json
{"tun":{"name":"pwtun0","gateway":["172.19.0.1/30"],"routes":["198.51.100.0/24"]}}
```

- Use an unused interface name and one unused gateway CIDR for each address family in `routes`. List distinct IPv4 or IPv6 networks. Default routes, loopback and link-local ranges are rejected. Keep the server's management addresses outside these ranges.
- The process needs access to `/dev/net/tun` and `CAP_NET_ADMIN` for itself and Xray. Xray binds outgoing connections to a shared uplink. Startup checks the default routes and rejects conflicts in the main routing table. Policy routing and later changes to the network are outside this check.
- TUN leaves system DNS settings in place. To disable TUN, set `tun` to `null` and restart.

## Block traffic when the tunnel disappears

By default, `tun.kill_switch` is `false`. When Xray exits, the previous system routes take effect. Set `kill_switch` to `true` inside `tun` and restart the monitor to protect the listed networks.

```json
{"tun":{"name":"pwtun0","gateway":["172.19.0.1/30"],"routes":["198.51.100.0/24"],"kill_switch":true}}
```

Before launching Xray, Proxywatch adds an `unreachable` route for each IPv4 and IPv6 network in `tun.routes` to the Linux main table. Each route has a higher metric than its TUN counterpart. If the tunnel disappears, connections to those networks fail instead of taking the default route.

- The protective routes survive a monitor crash. Restart with the same data directory and network list to reuse them. A normal stop with `proxywatch stop` removes them. After a crash, restart and stop cleanly before changing protected networks or moving the data directory.
- Inspect the routes with `ip -4 route show proto 253` and `ip -6 route show proto 253` using iproute2. Proxywatch derives the metric (at least 4096) from the canonical data directory path.
- **After a server reboot, these routes provide no protection until the monitor starts.** A normal stop also restores ordinary routing. Use persistent firewall rules for a strict ban on direct traffic, including during startup, maintenance and shutdown.
