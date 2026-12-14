English | [Русский](tun.ru.md) | [Quick start](quickstart.md)

# Linux TUN (experimental)

Use TUN for an application that cannot set an HTTP or SOCKS proxy. Set `tun` in your settings and restart the monitor. This example directs one documentation network through Xray. Replace it with the network you intend to route.

```json
{"tun":{"name":"pwtun0","gateway":["172.19.0.1/30"],"routes":["198.51.100.0/24"]}}
```

- Use an unused interface name and one unused gateway CIDR for each address family in `routes`. List distinct IPv4 or IPv6 networks. Default routes, loopback and link-local ranges are rejected. Keep the server's management addresses outside these ranges.
- The process needs access to `/dev/net/tun` and `CAP_NET_ADMIN` for itself and Xray. Xray binds outgoing connections to a shared uplink. Startup checks the default routes and rejects conflicts in the main routing table. Policy routing and later changes to the network are outside this check.
- **When Xray exits, the TUN routes disappear and the system's previous routes take effect.** If direct traffic is unacceptable, enforce that restriction independently with the host firewall. TUN leaves the system DNS configuration in place. To disable TUN, set `tun` to `null` and restart.
