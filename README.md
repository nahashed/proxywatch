English | [Русский](README.ru.md) | [Changelog](CHANGELOG.md)

# Proxywatch

[![Latest release](https://img.shields.io/github/v/release/nahashed/proxywatch)](https://github.com/nahashed/proxywatch/releases/latest)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

Proxywatch turns subscriptions and individual node links into a local HTTP or SOCKS5 proxy. If the active node loses access to the service you use, new connections switch to a healthy backup on the same local port.

## Install or update

Run this in a terminal on Linux (x86_64, ARM64 or ARMv7 hard-float), on macOS, or in Termux on Android ARM64.

```sh
curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh && bash install.sh
```

The installer detects your OS and architecture, verifies SHA-256, and finds or installs a compatible Xray. Run the same command to update. Your subscription, ports, and history are preserved.

The installer reuses system Xray 26.7.28 or newer. If it is missing or too old, the installer downloads and verifies Xray 26.11.9 for Proxywatch. Rerunning the installer also updates this private copy, even if Proxywatch is already current. System files belonging to Xray stay untouched. Use `--without-xray` to manage the engine yourself.

### First run

1. If the installer did not open the wizard, run `proxywatch` as your usual user. Press Enter for English or select Russian. You can change the language later in Settings.
2. Enter a subscription URL or a node link and select a service to check, such as Telegram. Choose HTTP, SOCKS5, or both.
3. Save and point your application at the selected local proxy. The wizard can start a systemd user service. In a root console without a user manager, it can start the system service with the configuration from `/root/.config/proxywatch`. If systemd is unavailable, the wizard can start Proxywatch in the current terminal.

On first setup in Termux, the wizard suggests available ports and offers authentication. Use the ports shown on the status screen in the examples below.

| Protocol | Default address | URL for `curl --proxy` |
| --- | --- | --- |
| HTTP | `127.0.0.1:10809` | `http://127.0.0.1:10809` |
| SOCKS5 | `127.0.0.1:10808` | `socks5h://127.0.0.1:10808` |

Run the command for the protocol you enabled. Substitute your port if you changed it.

```sh
curl -fsSI --noproxy '' --max-time 15 --proxy http://127.0.0.1:10809 https://example.org/
curl -fsSI --noproxy '' --max-time 15 --proxy socks5h://127.0.0.1:10808 https://example.org/
```

If Xray already occupies a port, see [Reusing ports from an existing Xray](#reusing-ports-from-an-existing-xray).

### OpenWrt (experimental)

The Linux ARM64 and ARMv7 hard-float archives include a `procd` service. Install Xray-core 26.7.28 or newer first. Copy the matching `linux-aarch64` or `linux-armv7` archive and `SHA256SUMS` from the [same release](https://github.com/nahashed/proxywatch/releases/latest) into an empty directory on the router. As root, run these commands there.

```sh
set -- proxywatch-*-linux-*.tar.gz
[ "$#" -eq 1 ] && [ -s "$1" ] &&
  grep -Fx "$(sha256sum "$1")" SHA256SUMS &&
  tar -xzf "$1" &&
  cp proxywatch-*/proxywatch /usr/bin/proxywatch &&
  cp proxywatch-*/deploy/openwrt/proxywatch /etc/init.d/proxywatch
```

Run `proxywatch`, save the settings and decline starting in the terminal. The service uses `/root/.config/proxywatch` for settings, the subscription cache and SQLite. On routers with limited flash endurance, place this directory on persistent external storage.

```sh
/etc/init.d/proxywatch enable
/etc/init.d/proxywatch start
proxywatch status --json
```

Use `/etc/init.d/proxywatch stop` to stop the service. Otherwise `procd` restarts the monitor when it exits. To update, stop the service, repeat the archive steps with the new release and start it again. Keep the data directory.

### Where the commands are installed

- **Linux** uses `/usr/local/bin`. The installer requests `sudo` when needed and restarts the active packaged systemd service on update.
- **macOS** uses `~/.local/bin`. If your shell cannot find the command yet, open the menu with `~/.local/bin/proxywatch`.
- **Termux** uses `$PREFIX/bin`. Use `exec "$PREFIX/bin/proxywatch" run` in Script Runner. Existing buttons that use `$HOME/bin/proxywatch` also work.

The installer adds the `pwch` shortcut when the name is free. Run `bash install.sh --help` for offline installation or a specific version.

### Docker Compose

The [Compose example](deploy/compose.yaml) runs `ghcr.io/nahashed/proxywatch:latest` with Xray on Linux amd64, arm64 and arm/v7. To pin a version, replace `:latest` with `:0.11.0`. Save your [JSON settings](#cli-for-scripts-and-agents) outside the repository, then run these commands from the repository root.

```sh
docker compose -f deploy/compose.yaml run --rm -T proxywatch configure --stdin < "$HOME/proxywatch.json"
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml exec proxywatch proxywatch status --json
```

The example keeps ports on the container's loopback interface. To use the proxy from a trusted service in the same Compose file, add `network_mode: "service:proxywatch"` to that service and connect to `127.0.0.1`. Set `proxy_auth` to require credentials.

Run `docker compose -f deploy/compose.yaml pull` and repeat `up -d` to update. The `state` volume keeps settings and history across upgrades. Running `down -v` deletes that volume.

## Common commands

The main menu lets you start the monitor or stop a running instance after confirmation. Closing the menu leaves a separately running monitor active.

| Task | Command |
| --- | --- |
| Open the terminal menu | `proxywatch` or `pwch` |
| Stop the instance for the current configuration | `pwch stop` |
| Pin a node until restart | `pwch select "Node name"` |
| Restore automatic selection and save it | `pwch select auto --persist` |
| Request a subscription refresh | `pwch refresh` |
| Watch live events in JSON Lines format | `pwch events` |
| Run the monitor in the current terminal | `proxywatch run` |
| Show the installed version | `proxywatch --version` |
| Read the last saved status as JSON | `proxywatch status --json` |
| Check the system service | `systemctl status proxywatch.service` |
| Check the user service | `systemctl --user status proxywatch.service` |

## Features

- Run HTTP and SOCKS5 on separate ports or share one port. Local SOCKS5 clients can also use UDP.
- Import VLESS, VMess AEAD, Trojan, Shadowsocks (AEAD and 2022), and Hysteria2. Links from Remnawave, Marzban, and 3x-ui (X-UI) work when the panel serves a supported format.
- Set a separate route for each service. Block destinations or let selected connections go directly to their destination.
- Track subscription expiry and data usage when the provider reports them. Get reminders before your subscription expires or you run out of data.
- Choose the preferred node by the fastest successful HTTP check. By default, Proxywatch checks the active node every 30 seconds and reserves every 15 minutes. After three consecutive failures it checks the reserves immediately. When the preferred node recovers, new connections return to it. During a total outage forwarding stops.
- Receive a status summary every 30 minutes by default when a notification channel is configured. Telegram sends through the active proxy. Direct SMTP provides a fallback during a total outage or if Telegram delivery fails. Alerts show UTC and the server’s local time when it differs.
- Inspect node health and event history in the terminal, or read machine-readable status from a script. History and queued alerts are stored locally in SQLite.

## Settings

Reopen `proxywatch` to change settings, view skipped subscription entries, or inspect events. The default data directory is `~/.config/proxywatch` (or `$XDG_CONFIG_HOME/proxywatch`). Use `--directory PATH` for a separate instance.

Under **Checks and intervals**, select additional resources or add your own URLs. Press Enter to keep the suggested interval. For example, set Gemini to `86400` seconds to check it once a day while the primary Telegram check runs every `30` seconds. Additional results appear in the status screen. The primary check controls failover.

### Proxy access and route changes

Choose an IPv4 or IPv6 address under **Settings → Proxy address and access**. Both listeners default to `127.0.0.1`. For local IPv6, choose `::1`. Use brackets in URLs, for example `http://[::1]:10809`.

In JSON, `listen_address` sets the address and `proxy_auth` contains the shared `username` and `password`. Use `null` to disable authentication on loopback only. For network access, select the intended interface address and set both credentials. Use a trusted network or encrypted tunnel. Proxy authentication alone does not encrypt the connection. Keep the settings directory private.

When the preferred node recovers, new connections use it immediately. Existing connections on the healthy backup get up to `drain_seconds` to finish (default 600, range 0–86400). Change **Settings → Xray mode and UDP → Connection drain timeout** or use zero to close them immediately. Failed, excluded or removed nodes and service shutdown bypass this grace period.

Experimental connection pacing is off by default (`connection_pacing: null`). Set `{"connection_pacing":{"max_new":3,"window_ms":1000}}` to admit up to three new TCP connections per rolling second across the HTTP, SOCKS5 and mixed listeners when the main route uses raw TCP without multiplexing. Other connections wait. Each node has its own window. Both values must be positive integers. Pacing happens before Xray chooses a service or a direct route. Prometheus counts admitted connections in `proxywatch_pacing_admitted_total` and the subset that waited in `proxywatch_pacing_delayed_total`.

### Shared port and SOCKS5 UDP

Under **Settings → Local ports**, choose **HTTP and SOCKS5 on one port**. For example, if you choose port 10810, clients can use either `http://127.0.0.1:10810` or `socks5h://127.0.0.1:10810`. Both use the same route and credentials. You can also keep one or both separate ports. Each enabled listener needs a distinct port number.

To use only the shared port with an existing configuration, run the following command and restart the monitor.

```sh
printf '%s\n' '{"mixed_port":10810,"http_port":null,"socks_port":null}' | proxywatch configure --stdin --merge
```

UDP is off by default. Enable **SOCKS5 UDP** under **Settings → Xray mode and UDP** or set `udp` to `true`. It requires a SOCKS5 or shared port on a loopback address, such as `127.0.0.1` or `::1`, and a client that supports UDP ASSOCIATE. **Use UDP only on a trusted device.** SOCKS5 does not authenticate individual UDP datagrams, even with a proxy password.

### Xray mode and node traffic

By default, one Xray process handles all eligible nodes (`engine_mode` set to `"single"`). Proxywatch checks up to four nodes at a time and can switch routes and update the node list without restarting Xray. If the shared process cannot start, Proxywatch can fall back to separate processes only when custom rules, independent service routes and both DPI bypass settings are disabled. To use the previous mode explicitly, select **Separate Xray per node** under **Settings → Xray mode and UDP** or set `engine_mode` to `"per-node"`.

In single mode, select a node in **Nodes** to see uploaded and downloaded data since Xray loaded that node. These counters include health checks and reset when Xray restarts. Identical profiles under different names share counters. Use the provider’s subscription totals to track your data allowance.

### Subscription and node links

In **Settings → Subscription and node links**, you can add nodes one at a time, with or without a subscription. Give each node a unique name. The menu hides the links as you enter them. Keep your settings file and subscription cache private.

Proxywatch detects the format automatically. The menu and `configure --stdin` support the following options.

- `subscription_format` accepts `auto`, `mihomo` (YAML with a `proxies` array), `xray-json`, or `links` (plain text or Base64, one link per line).
- `manual_links` adds an array of `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, or `hy2://` links. Leave `subscription_url` empty to use only manual nodes.
- `fallback_subscription_urls` lists up to eight backup URLs. If the primary source fails or returns no usable nodes, Proxywatch tries the backups in order. If all sources fail, it retains the last working list for the same settings.
- `subscription_user_agent` sets the User-Agent header. Use `null` to restore the default. For Remnawave Xray JSON, use a URL such as `https://example.invalid/<shortUuid>/json` or a subscription response rule based on User-Agent. With HWID enabled, use trusted HTTPS URLs only. Each origin gets its own automatic ID. A manual ID goes to every configured source.

The menu and `GET /v1/nodes` warn about the `randomized` client fingerprint and TLS profiles without a client fingerprint. These settings can cause connection problems on some networks. Proxywatch keeps the profile and its settings unchanged. The missing fingerprint warning does not apply to Hysteria2.

For an Xray object or array, Proxywatch selects one proxy per profile. In `single` mode it also imports up to seven additional proxies linked by `streamSettings.sockopt.dialerProxy` in the same profile. Proxywatch validates every hop and skips the entire chain if a tag is missing, ambiguous or cyclic, or a hop disables certificate checks. The `per-node` engine skips chains. Proxywatch ignores the provider’s listeners, DNS and routing rules.

Supported transports include RAW/TCP, WebSocket, HTTPUpgrade, gRPC, and XHTTP with compatible TLS or REALITY settings. VLESS Encryption can also protect the connection without TLS or REALITY. Hysteria2 supports Salamander and port hopping.

Existing settings from 0.1.x through 0.10.x work automatically. Restore your earlier settings file before downgrading because older versions reject new fields.

### Subscription updates and alerts

After adding a subscription URL, open **Settings → Subscription and node links → Subscription updates and alerts**. The status screen shows the plan name, data usage and limit, expiry date, next data reset and notices when the provider supplies them.

Use `refresh_route` to choose how Proxywatch downloads the subscription. This setting affects only subscription requests.

- `auto` (default) tries the active proxy first. It can connect directly if no route is active or the download fails.
- `direct` always connects directly to the provider.
- `proxy` requires a working route and never connects directly. To start in this mode, add a working node to `manual_links` or keep a valid cached node list for this subscription. Without either, Proxywatch cannot fetch the first list.

By default, Proxywatch reads `profile-update-interval` in hours and limits the interval to between 5 minutes and 30 days. If the header is missing or `honor_profile_update_interval` is `false`, it uses `refresh_seconds`.

Subscription alerts arrive separately from node summaries. They use the same delivery interval and channels. By default, Proxywatch warns you a week, three days and one day before expiry and at 80% and 95% of your data limit. If usage jumps from 75% to 97% between updates, only the 95% alert fires. The same rule applies to expiry reminders. Proxywatch also alerts you when the provider posts a new notice or rejects the device.

These are the default thresholds for `configure --stdin --merge`. Each list accepts up to 32 distinct integers (1–3650 days or 1–100 percent). Set either list to `[]` to disable that type of reminder.

```json
{"subscription_alerts":{"expire_days":[7,3,1],"traffic_percent":[80,95]}}
```

### Diagnosing a failed node

Open **Nodes** or inspect `GET /v1/nodes`. The `failure_stage` field describes the most recent probe. A successful probe clears it.

- `address` means the node address could not be resolved or a TCP connection to it failed. Check the hostname, port and server. Proxywatch skips the TCP test for UDP transports.
- `handshake` means the control request through the node failed too. Check credentials, TLS and transport settings.
- `target` means the control request worked. Check the selected resource or its URL.
- `volume` means a small request worked but the larger transfer failed. Try the same file through another node.

These observations alone cannot establish why traffic failed. Proxywatch requests `control_url` through the same node only when the primary check fails. Its default is `https://www.gstatic.com/generate_204`. Choose another independent URL if that service is unavailable.

To check sustained downloads, merge the following settings after replacing the example URL with a file you control. Use a successful HTTP response with at least the specified number of bytes and no redirects.

```json
{"volume_check":{"url":"https://example.org/test.bin","bytes":262144,"interval_seconds":900}}
```

The next scheduled probe after the interval reads up to 256 KiB within the request timeout. This traffic counts toward node usage. Set `volume_check` to `null` to disable it (the default). After a confirmed handshake or volume failure, `freeze_backoff_seconds` delays retries by 120 seconds, then 600 seconds until recovery. Use `[]` to disable the delay.

To resolve node addresses over HTTPS, set `resolve_doh` to an HTTPS resolver URL accepting DNS wire messages by POST. The default is `null`. Proxywatch preserves TLS server names, tries IPv4 before IPv6 and refreshes cached answers by TTL. An unresolved node stays unavailable. The resolver’s own hostname still uses system DNS.

The `failure_stage` array in `status --json` contains each node’s index and stage. Alerts, history, the `node.down` webhook and the `proxywatch_node_failure_stage` metric also report the stage.

### Route selection

While Proxywatch is running, choose **Select a node** in the main menu or run `pwch select "Node name"`. With open connections on other nodes, you can let them finish within `drain_seconds`, close them immediately or cancel. Automatic selection (`pwch select auto`) needs no confirmation. The menu saves the choice. Add `--persist` in the CLI to keep it across restarts.

For scripts, pass `--keep-sessions` or `--close-sessions`. Without a flag or a terminal, a busy selection leaves the route unchanged, writes a JSON error to stderr and exits with code 1. In `status --json`, each `active_sessions` entry has an `index` and a `count`. The list includes nodes still finishing connections.

Both route endpoints accept `"sessions":"keep"` or `"sessions":"close"`. Omitting it when a decision is required returns HTTP 409 with `error` set to `sessions_choice_required`, the number of affected connections in `active_sessions` and the available `choices`. A service selection affects only connections for that service. A main pin limits independent services to the same node. Conflicting pins return `conflicting_pins`. `GET /v1/nodes` reports `active_sessions` for each node.

In **Settings → Route selection**, use all nodes, exclude specific nodes from automatic selection, or pin a single node. For example, exclude a regional exit to keep failover across the remaining nodes. A pinned route waits for that node to recover if it fails. Selections persist across subscription refreshes and match exact node names.

The same options are available through `configure --stdin --merge`. Substitute the name from your subscription.

```sh
printf '%s\n' '{"fixed_node":null,"excluded_nodes":["Example exit"]}' | proxywatch configure --stdin --merge
printf '%s\n' '{"fixed_node":"Preferred exit","excluded_nodes":[]}' | proxywatch configure --stdin --merge
```

### Routing and services

Open **Settings → Routing and services**. By default, all client connections use the main proxy. Custom rules and independent service routes require `engine_mode` set to `"single"`. If the shared Xray cannot start, forwarding stops to keep the rules in force. **If the main route has no working nodes, forwarding also stops for direct destinations and services.**

For example, an app can use one proxy port to reach a private API directly, block telemetry and reach OpenAI through a separately checked node. Save the following example as `changes.json`, substitute your destinations and run `proxywatch configure --stdin --merge < changes.json`. This replaces the listed rule arrays and services. Restart the monitor after saving.

```json
{
  "engine_mode": "single",
  "routing": {
    "default": "proxy",
    "block": ["domain:telemetry.example.org"],
    "proxy": ["full:external.example.org"],
    "direct": ["10.20.30.40", "domain:billing.example.org"]
  },
  "services": [
    {
      "name": "OpenAI",
      "check_url": "https://openai.com/",
      "interval_seconds": 300,
      "domains": ["domain:openai.com", "domain:chatgpt.com", "domain:oaistatic.com", "domain:oaiusercontent.com"],
      "own_route": true,
      "allow_direct": false
    }
  ]
}
```

**Rule order.** The first matching rule wins. Proxywatch checks `block`, then independent services in configuration order, then `proxy`, then `direct`. Unmatched connections follow `routing.default` (`proxy` or `direct`). A direct connection exposes the server’s IP to the destination. To reach a private address directly, list its IP or CIDR in `routing.direct`. Grant access only to networks your proxy clients should reach.

- Match a hostname and its subdomains with `domain:`, or an exact hostname with `full:`. Other domain prefixes include `keyword:`, `regexp:` and `geosite:`. The client must pass the hostname to the proxy for domain rules to match. Use `socks5h://` with curl. Xray checks the full syntax of regular expressions when it starts.
- Global rules also accept IP addresses, CIDR ranges, `geoip:` and ports such as `port:443` or `port:8000-8099`. Each entry is a separate match. For `geoip:` or `geosite:`, set `geo_dir` to the absolute path of a directory containing the corresponding `geoip.dat` or `geosite.dat` file.

**Service checks.** Add up to 16 services with distinct names. Choose OpenAI, Claude, Gemini, Telegram, YouTube or Instagram to start with suggested domains, or enter your own. Each service has a check URL and an interval in seconds. The status screen shows the last result and selected route. Route changes appear in history and go to your configured notification channels.

- With `own_route: false`, Proxywatch checks the main node without changing traffic routing. Existing `diagnostic_urls` still work.
- With `own_route: true`, the service needs at least one domain rule. Proxywatch chooses a preferred node for this service, switches to a working backup when needed and returns when the preferred node recovers. Set `allow_direct` to `true` only if Proxywatch may try a direct connection when all eligible nodes fail the service check.

### Linux TUN (experimental)

Use TUN for an application that cannot set an HTTP or SOCKS proxy. Set `tun` in your settings and restart the monitor. This example directs one documentation network through Xray. Replace it with the network you intend to route.

```json
{"tun":{"name":"pwtun0","gateway":["172.19.0.1/30"],"routes":["198.51.100.0/24"]}}
```

- Use an unused interface name and one unused gateway CIDR for each address family in `routes`. List distinct IPv4 or IPv6 networks. Default routes, loopback and link-local ranges are rejected. Keep the server's management addresses outside these ranges.
- The process needs access to `/dev/net/tun` and `CAP_NET_ADMIN` for itself and Xray. Xray binds outgoing connections to a shared uplink. Startup checks the default routes and rejects conflicts in the main routing table. Policy routing and later changes to the network are outside this check.
- **When Xray exits, the TUN routes disappear and the system's previous routes take effect.** If direct traffic is unacceptable, enforce that restriction independently with the host firewall. TUN leaves the system DNS configuration in place. To disable TUN, set `tun` to `null` and restart.

### Experimental DPI bypass

Both features are off by default and require `engine_mode: "single"`.

- **For a service**, set `direct_bypass` to `{"mode":"fragment"}` for Xray TLS fragmentation, or configure [local SOCKS5 or Linux packet marking with zapret](docs/zapret.md). Enable `own_route` and `allow_direct_bypass` for that service. Proxywatch tries eligible tunnels first, then ordinary direct access if allowed, then the bypass exit. A service pinned to a node cannot use either fallback. Both direct exits expose the server’s IP.
- **For one tunnel**, set `{"node_bypass":{"Example exit":"fragment"}}` using the exact, case-sensitive node name. This splits the first physical hop’s TLS or REALITY handshake over TCP. Hysteria2 and XHTTP with `downloadSettings` are unsupported. Fragmentation can disrupt a working tunnel. Proxywatch never enables it automatically.

### Notifications

In **Settings → Notifications**, choose periodic summaries or delivery only when something changes, and set the delivery interval. The first report can be sent immediately. Later changes share a report for the interval. Detailed events remain in local history. The Telegram bot sends messages to the configured chat. Paste the full token from BotFather in the form `bot_id:secret` and enter the chat ID. Proxywatch stores the credentials in `settings.json` with access limited to the account that runs the service.

### Reusing ports from an existing Xray

Enter the new subscription in setup and select the loopback ports your applications already use. Free ports work alongside your existing service. During first setup as root, an installed Proxywatch can also offer to take over the ports of a dedicated system `xray.service`. The wizard identifies HTTP and SOCKS5 from Xray's running configuration and verifies which process owns the listeners. It keeps each protocol on its original port. If Xray has both an HTTP and a SOCKS5 listener, select both before handing over the service.

For automatic handover, leave the shared port disabled until the transfer is complete. If a port is busy during setup, the wizard opens the port conflict screen. With saved settings, open the same screen from the main menu. It shows the local address, the listener’s owner when it can be identified, and what is blocking the transfer. You can test the subscription on a temporary port while the existing proxy still serves its clients. When you are ready to switch, pause the clients and check the ports again. You can also choose a different port to keep both services running.

Choose the transfer to test the new subscription through a temporary proxy while Xray continues serving clients. After a successful check, the wizard asks for permission to stop the service and checks again for active connections. There is a short interruption during the switch. If the new route fails its checks on the requested ports, Proxywatch attempts to restore Xray. If ownership is uncertain, the service has other listeners, or the existing endpoints require authentication or UDP, choose different ports or migrate them manually.

For a trial, choose a temporary handover. Both services keep their existing boot settings. In foreground mode, Ctrl+C returns the ports to Xray.

For a permanent handover, open `proxywatch` (or `pwch`) as root and open **Resolve port conflict** and choose the handover option. When the installed system service is eligible, select **Permanently, start Proxywatch at boot**. If another systemd unit can start Xray, the wizard explains why permanent handover is unavailable. Once traffic passes on the original ports, setup enables `proxywatch.service` and disables autostart for `xray.service`. If Xray already reclaimed the ports after a reboot, use the same menu with your saved settings. A persistent startup failure is rate-limited by systemd. To return ownership to Xray after a permanent handover, stop and disable the system Proxywatch service, then enable and start `xray.service`.

### Optional systemd socket activation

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

## CLI for scripts and agents

Run these commands as the account that owns the configuration. Restrict access to files containing credentials.

```sh
proxywatch configure --stdin < settings.json
proxywatch configure --stdin --merge < changes.json
proxywatch status --json
```

A minimal settings file is `{"subscription_url":"https://example.invalid/subscription"}`. The first command writes a complete configuration and fills omitted fields with defaults. Use `--merge` to change selected fields in an existing configuration. Nested objects are merged and arrays are replaced. For example, `{"socks_port":null}` disables SOCKS5 while keeping the HTTP settings. Input is validated before saving. Restart a running daemon after changing settings from the CLI.

For providers that require device identification, set `subscription_hwid` to `true` for an automatic ID scoped to the provider origin and derived from the Linux machine ID or a persistent local seed on Android and macOS, or to a custom string such as `"my-x-hwid-01"`. Automatic IDs are 64 hexadecimal characters (HMAC-SHA256). A custom ID accepts 10 to 64 ASCII letters, digits, hyphens, or equals signs. Use custom values where you have permission to assign the identifier.

HWID is off by default. Enabling it sends `x-hwid`, the OS (`x-device-os`), its version when available (`x-ver-os`) and the device model (`x-device-model`) to each configured subscription source over HTTPS. **The device model defaults to the installation name.** Set `device_model` to a different label before enabling HWID if you prefer to keep that name private.

For a summary every half hour, use `proxywatch configure --stdin --merge` with `{"notification_mode":"summary","notification_interval_seconds":1800}`. Use `"changes"` to send only when something changes.

In `diagnostic_urls`, a URL string uses the primary check interval. An object with `interval_seconds` sets an interval for that resource. For example, use this JSON with `--merge`.

```json
{"diagnostic_urls":["https://example.org/",{"url":"https://gemini.google.com/","interval_seconds":86400}]}
```

`status --json` returns the latest saved snapshot, including node counts, the last update as a Unix timestamp, and pending alerts. JSON keys, values, and exit codes are independent of the interface language. Exit codes are `0` for success, `1` for a configuration or runtime error, and `2` for invalid command syntax.

The `services` array reports `index`, `available`, `direct`, `direct_bypass` and `checked_at` (Unix seconds). The two direct flags identify the active exit. Both are false on a tunnel or during an outage. Indices start at 1 in the same name order as the status screen. The JSON omits service names and URLs.

The `node_traffic` array lists available counters as `index`, `upload_bytes` and `download_bytes`. It omits node names. The index starts at 1 and follows the name order in **Nodes**. It can change when the list changes. The array is empty when counters are unavailable, including in `per-node` mode.

The `subscription` object contains `title`, `used_bytes`, `total_bytes`, `expire_at` and `refill_at`. Both dates are Unix timestamps in seconds. Missing values, unlimited data and an open-ended expiry appear as `null`. If there is no metadata, `subscription` itself is `null`.

If the provider returns a message such as “Subscription expired” in place of nodes, Proxywatch shows it on the status screen and keeps using the last valid list. The `status --json` command returns these messages in the `subscription_notices` array.

## Local API and events

The `select`, `refresh` and `events` commands talk to a running monitor. The API defaults to an owner-only `api.sock` with mode `0600` in the settings directory. If the socket is unavailable, the monitor prints a warning and keeps running. The `status --json` command reads SQLite even with the API disabled.

```sh
sock="${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch/api.sock"
curl --unix-socket "$sock" http://localhost/v1/nodes
curl --unix-socket "$sock" -X POST http://localhost/v1/refresh
curl --unix-socket "$sock" -N http://localhost/v1/events
```

- `GET /v1/status`, `/v1/nodes` and `/v1/endpoints` return the status, node inventory and listener addresses. `GET /v1/events` streams new events over SSE. Read the status again after reconnecting.
- `POST /v1/route` accepts `{"node":"auto","persist":true}`. Replace `auto` with an exact node name to pin it. The selection lasts until restart by default. Use `--persist` in the CLI to save it. For a service with an independent route, use `POST /v1/services/{name}/route` with a URL-encoded name. If its pinned node goes down, the service waits for recovery.
- `POST /v1/pause` temporarily pins the current main route, `/v1/resume` resumes automatic switching and `/v1/refresh` requests a subscription refresh. A `202` response confirms acceptance. Check the status or events for the result.
- `POST /v1/check` accepts `{"url":"https://example.org/","node":"active"}`. Choose `active`, `all` or an allowed node name. The `results` array reports availability and latency. Commands have a 16 KiB body limit and a 60-second response timeout.

Set `{"api":{"listen":null}}` to disable the API. For TCP use `{"api":{"listen":"127.0.0.1:19090","token_file":"/etc/proxywatch/api.token"}}`. Supply an absolute path to a regular file with mode `0600` and send `Authorization: Bearer <token>`. Generate a random token with a command such as `openssl rand -hex 32`. For Prometheus set a separate address such as `{"metrics_listen":"127.0.0.1:19091"}`. Local processes can read `GET /metrics` without a token. Labels use numeric indexes.

### Webhooks

Replace the address and secret in this example for `configure --stdin --merge`, then restart the monitor.

```json
{"webhooks":[{"url":"https://example.org/hook","secret":"replace-me","events":["route.outage","route.recovered","endpoint.changed"],"route":"direct"}]}
```

An empty event list selects all events. Configure up to 16 HTTPS destinations. HTTP is allowed only on loopback. Delivery defaults to a direct connection. The `proxy` route waits for a working proxy. Use direct delivery for urgent outage alerts.

Events contain `id`, `type`, `at` (Unix time), `instance` and `data`. The `X-Proxywatch-Signature` header contains `t=<seconds>,v1=<hex>`. Verify HMAC-SHA256 over the decimal timestamp, a period and the original request body bytes. Check the timestamp for freshness and deduplicate by `id`. Retries follow delays of 1, 5 and 15 minutes, then one hour until the event is a day old. SQLite holds up to 512 pending deliveries, dropping the oldest first.

## Build from source

On Linux, use the current stable Rust toolchain and a C toolchain. To run Proxywatch, install Xray-core 26.7.28 or later and put it on `PATH` or enter its path in setup.

```sh
git clone https://github.com/nahashed/proxywatch.git
cd proxywatch
cargo build --release --locked
./target/release/proxywatch --version
```

To try the build with a separate configuration, open the wizard, save your settings, and close the menu. Choose free local ports if a service already uses the defaults. The second command starts the monitor in the foreground.

```sh
profile="${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch-dev"
./target/release/proxywatch --directory "$profile" tui
./target/release/proxywatch --directory "$profile" run
```

To cross-compile for Android ARM64, install the Android NDK and set `ANDROID_NDK_HOME`. From the project directory run

```sh
rustup target add aarch64-linux-android
deploy/build-android.sh
```

<details>
<summary>Static Linux release build</summary>

Linux release archives contain static PIE binaries built with musl. To build for x86_64 or ARM64, run Bash on the target architecture with `musl-tools` and `binutils` installed. On ARM64 the command explicitly selects the static PIE startup files.

```bash
target="$(uname -m)-unknown-linux-musl"
rustup target add "$target"
deploy/build-linux.sh
```

To cross-compile for ARMv7 hard-float, install Zig 0.16.0 and make sure `zig` is on `PATH`. The build uses the linker and musl startup files from Rust.

```sh
rustup target add armv7-unknown-linux-musleabihf
deploy/build-armv7.sh
```

Use `target/armv7-unknown-linux-musleabihf/release/proxywatch` as `proxywatch-armv7` in the packaging input directory. Run `cargo fetch --locked` and `cargo fetch --locked --manifest-path tools/Cargo.toml` before packaging. The `deploy/package.sh` script collects license notices for all release targets offline.

</details>

## Project

Report bugs and suggest changes in [GitHub Issues](https://github.com/nahashed/proxywatch/issues). Remove subscription URLs, bot tokens, and SMTP passwords from reports.

Licensed under the [GNU Affero General Public License v3.0](LICENSE).

The release archives include dependency license texts and notices in `THIRD-PARTY-LICENSES/`.
