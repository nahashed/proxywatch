English | [Русский](interfaces.ru.md) | [Subscriptions](subscriptions.md)

# Use an existing Linux interface as a node (experimental)

Start the VPN with its own client. Add a link such as `interface://awg0#Office` to `manual_links` and apply the settings with `pwch reload`. Use an existing interface name (1–15 letters, digits, periods, underscores or hyphens, excluding `lo`) and a unique label after `#`. Use `%20` for a space. Proxywatch checks the interface when saving. Subscriptions cannot enable a local interface.

**Use Xray 26.11.9 or later.** With 26.7.28, deleting an interface could send traffic through the normal uplink. Proxywatch rejects an unverified or older core when an interface node is configured. Other node types keep their existing version requirements.

Xray binds the node’s outbound sockets to that interface. Normal checks, service routes, exclusions and failover apply. If the interface goes down or disappears, the bound node fails. Proxywatch may select another eligible node. Pin the route if it must wait for this interface to recover.

- **DNS follows the host configuration.** Destination lookups can use the ordinary uplink. `resolve_doh` covers proxy server addresses only. Configure your system resolver and firewall separately if DNS must stay inside the VPN.
- The interface exit blocks private, loopback and link-local destinations. The VPN client controls encryption and routes. Use only a trusted device. A regular Ethernet interface gives direct access through that network.
- Creating the tunnel and adding routes require network administration rights. Run the monitor and Xray unprivileged where Linux allows socket binding. On systems that deny binding, check the kernel and service restrictions. The monitor does not create devices or alter routes for interface nodes.

## Keep the ordinary default route

These IPv4 examples assume a working default route with a metric below 2000. Choose a higher metric for the VPN. If the ordinary uplink disappears, the backup route can become the system default. Use separate policy routing when this is unacceptable. Leave management traffic and the VPN server reachable through the original uplink. Proxywatch's own TUN input requires a common default uplink and rejects these two-default examples.

**AmneziaWG.** In your existing `/etc/amnezia/amneziawg/awg0.conf`, set `Table = off` under `[Interface]`. Keep your provider’s keys and obfuscation settings. The peer's `AllowedIPs` must cover the destinations, typically `0.0.0.0/0` for arbitrary IPv4 destinations. Review any DNS entries and hooks that change system settings. [awg-quick on Linux](https://github.com/amnezia-vpn/amneziawg-tools/blob/master/src/wg-quick/linux.bash) skips automatic route installation with this setting.

```sh
sudo awg-quick up /etc/amnezia/amneziawg/awg0.conf
sudo ip -4 route add default dev awg0 metric 2000
ip -4 route show default
```

Use `interface://awg0#Office`. To undo the example, remove the route with `sudo ip -4 route del default dev awg0 metric 2000` and run `sudo awg-quick down /etc/amnezia/amneziawg/awg0.conf`.

**OpenVPN.** Use a point-to-point TUN client profile. Remove local `redirect-gateway` directives and any hooks that replace the default route. [OpenVPN's route options](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) let the client reject pushed routes and skip automatic route installation. Start the client in one terminal.

```sh
sudo openvpn --config /etc/openvpn/client/office.conf --dev tun42 --route-nopull --route-noexec
```

Once connected, run `sudo ip -4 route add default dev tun42 metric 2000` in a second terminal and use `interface://tun42#Office`. To undo it, run `sudo ip -4 route del default dev tun42 metric 2000` and stop the client. Reapply the route when the VPN client recreates the device. Configure IPv6 routes separately if your tunnel supports IPv6.

## Optional local SOCKS5 adapter for AmneziaWG

A separate Xray 26.11.9 or later can expose the same `awg0` tunnel as a loopback SOCKS5 server. This example allows local processes to use the VPN without a password. Use it only on a trusted single-user machine with a free port. Save as `adapter.json`.

```json
{
  "inbounds": [{"protocol":"socks","listen":"127.0.0.1","port":18085,"settings":{"auth":"noauth","udp":false}}],
  "outbounds": [{
    "protocol":"freedom",
    "streamSettings":{"sockopt":{"interface":"awg0"}},
    "settings":{"domainStrategy":"ForceIP","finalRules":[{"action":"block","ip":[
      "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12",
      "192.168.0.0/16","224.0.0.0/4","240.0.0.0/4","::/128","::1/128","fc00::/7","fe80::/10","ff00::/8"
    ]}]}
  }]
}
```

Run `xray run -c adapter.json` and use `socks5://127.0.0.1:18085#Office` in `manual_links` instead of the interface link. Verify the adapter version yourself. Proxywatch only sees the SOCKS5 endpoint. The same DNS caveat applies.
