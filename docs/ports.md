English | [Русский](ports.ru.md) | [Quick start](quickstart.md)

# Ports, access and Xray handover

## Proxy access and route changes

Choose an IPv4 or IPv6 address under **Settings → Proxy address and access**. Both listeners default to `127.0.0.1`. For local IPv6, choose `::1`. Use brackets in URLs, for example `http://[::1]:10809`.

In JSON, `listen_address` sets the address and `proxy_auth` contains the shared `username` and `password`. Use `null` to disable authentication on loopback only. For network access, select the intended interface address and set both credentials. Use a trusted network or encrypted tunnel. Proxy authentication alone does not encrypt the connection. Keep the settings directory private.

When the preferred node recovers, new connections use it immediately. Existing connections on the healthy backup get up to `drain_seconds` to finish (default 600, range 0–86400). Change **Settings → Local listeners and access → Proxy connections → Connection drain timeout** or use zero to close them immediately. Failed, excluded or removed nodes and service shutdown bypass this grace period.

Experimental connection pacing is off by default (`connection_pacing: null`). Set `{"connection_pacing":{"max_new":3,"window_ms":1000}}` to admit up to three new TCP connections per rolling second across the HTTP, SOCKS5 and mixed listeners when the main route uses raw TCP without multiplexing. Other connections wait. Each node has its own window. Both values must be positive integers. Pacing happens before Xray chooses a service or a direct route. Prometheus counts admitted connections in `proxywatch_pacing_admitted_total` and the subset that waited in `proxywatch_pacing_delayed_total`.

## Shared port and SOCKS5 UDP

Under **Settings → Local ports**, choose **HTTP and SOCKS5 on one port**. For example, if you choose port 10810, clients can use either `http://127.0.0.1:10810` or `socks5h://127.0.0.1:10810`. Both use the same route and credentials. You can also keep one or both separate ports. Each enabled listener needs a distinct port number.

To use only the shared port with an existing configuration, run the following command and restart the monitor.

```sh
printf '%s\n' '{"mixed_port":10810,"http_port":null,"socks_port":null}' | proxywatch configure --stdin --merge
```

UDP is off by default. Enable **SOCKS5 UDP** under **Settings → Local listeners and access → Proxy connections** or set `udp` to `true`. It requires a SOCKS5 or shared port on a loopback address, such as `127.0.0.1` or `::1`, and a client that supports UDP ASSOCIATE. **Use UDP only on a trusted device.** SOCKS5 does not authenticate individual UDP datagrams, even with a proxy password.

## Domain detection

Enable this on a router when clients resolve names locally and send IP addresses to the proxy. Open **Settings → Local listeners and access → Proxy connections → Domain detection**, or apply the change from the shell.

```sh
printf '%s\n' '{"sniffing":true}' | pwch configure --stdin --merge
pwch reload
```

By default, detection is off. When enabled, Xray can match [domain rules](routing.md) against HTTP Host or visible TLS SNI on new TCP connections to IP addresses on the main HTTP, SOCKS5 and shared ports. For example, a connection to an IP with SNI `video.example.org` can follow the service rule `domain:example.org`. If the client supplies a domain to the proxy, that name takes precedence. UDP, TUN and dedicated service ports are unchanged.

Xray keeps the original destination (`routeOnly: true`) so IP blocks and direct-route private network checks still apply. This keeps the client's DNS result, even if it is wrong. To have the upstream proxy resolve a name, pass the name directly, for example with `socks5h://`. A hidden or missing hostname can prevent a domain match.

## Reusing ports from an existing Xray

Enter the new subscription in setup and select the loopback ports your applications already use. Free ports work alongside your existing service. During first setup as root, an installed Proxywatch can also offer to take over the ports of a dedicated system `xray.service`. The wizard identifies HTTP and SOCKS5 from Xray's running configuration and verifies which process owns the listeners. It keeps each protocol on its original port. If Xray has both an HTTP and a SOCKS5 listener, select both before handing over the service.

For automatic handover, leave the shared port disabled until the transfer is complete. If a port is busy during setup, the wizard opens the port conflict screen. With saved settings, open the same screen from the main menu. It shows the local address, the listener’s owner when it can be identified, and what is blocking the transfer. You can test the subscription on a temporary port while the existing proxy still serves its clients. When you are ready to switch, pause the clients and check the ports again. You can also choose a different port to keep both services running.

Choose the transfer to test the new subscription through a temporary proxy while Xray continues serving clients. After a successful check, the wizard asks for permission to stop the service and checks again for active connections. There is a short interruption during the switch. If the new route fails its checks on the requested ports, Proxywatch attempts to restore Xray. If ownership is uncertain, the service has other listeners, or the existing endpoints require authentication or UDP, choose different ports or migrate them manually.

For a trial, choose a temporary handover. Both services keep their existing boot settings. In foreground mode, Ctrl+C returns the ports to Xray.

For a permanent handover, open `proxywatch` (or `pwch`) as root. Select **Settings · Resolve port conflict** and choose the handover option. When the installed system service is eligible, select **Permanently, start Proxywatch at boot**. If another systemd unit can start Xray, the wizard explains why permanent handover is unavailable. Once traffic passes on the original ports, setup enables `proxywatch.service` and disables autostart for `xray.service`. If Xray already reclaimed the ports after a reboot, use the same menu with your saved settings. A persistent startup failure is rate-limited by systemd. To return ownership to Xray after a permanent handover, stop and disable the system Proxywatch service, then enable and start `xray.service`.

## Optional systemd socket activation

On Linux, systemd can hold the listening ports across service restarts and start Proxywatch on the first connection. The first client waits while Proxywatch selects a route. Established connections still close during a restart. Monitoring begins when the daemon starts.

The installer leaves this feature off. For an already configured system service with the default ports, run these commands from the extracted Linux release directory. Switching modes briefly interrupts traffic.

```bash
sudo install -m 0644 deploy/proxywatch-http.socket deploy/proxywatch-socks.socket /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl disable --now proxywatch.service
sudo systemctl enable --now proxywatch-http.socket proxywatch-socks.socket
```

For a user service, create `~/.config/systemd/user/`, install the files there and use `systemctl --user` without `sudo`. Use one manager only.

Enable only the sockets you need. Each `ListenStream` must match the configured address and port. For a shared port, copy a template to `proxywatch-mixed.socket` and set `FileDescriptorName=mixed`. Disable and stop the socket units before changing ports or taking over from Xray.

`proxywatch stop` stops both the service and its listening sockets. Start the socket units again to resume on demand. Stopping only `proxywatch.service` allows the next connection to start it again. To restore normal startup, run `sudo systemctl disable --now proxywatch-http.socket proxywatch-socks.socket`, then `sudo systemctl stop proxywatch.service` and `sudo systemctl enable --now proxywatch.service`.
