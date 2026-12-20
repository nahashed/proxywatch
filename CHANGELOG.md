# Changelog

[Русский](CHANGELOG.ru.md)

## [1.12.7](https://github.com/nahashed/proxywatch/releases/tag/v1.12.7)

- On Entware, gateways lock Proxywatch pages and run Xray from RAM. A background writer checkpoints the live state and event history to the drive.
- On Entware the Unix API socket and process control files now live in a private directory under `/tmp`. Update custom socket paths as described in the [Entware guide](docs/entware.md).
- Shutdown initiates firewall cleanup even when the monitor is waiting on storage. The default memory threshold is 15% of total RAM.
- The gateway retries one fast UDP probe failure within the existing deadline. Status now shows where the probe failed and how the DNS relay handled control requests.
- The gateway retries a firewall restore once on exit code 4 and reports the failing command, table, exit code and error category.
- On a dual-stack LAN, `intercept.ipv4_only` limits a trial to individual IPv4 hosts in `sources`. IPv6 stays on the normal LAN route.
- The gateway retries cleanup when the firewall is busy and retains its ownership record until cleanup succeeds.

## [1.12.6](https://github.com/nahashed/proxywatch/releases/tag/v1.12.6)

- Selected gateways queue DNS bursts and return `SERVFAIL` on overflow or timeout. Configure concurrency, queue capacity, deadlines and probe frequency without rebuilding.
- The local API reports gateway transitions as soon as the guard acts. Status includes relay counters and an independent DNS-over-TCP check against Xray.
- Gateways using legacy iptables load `iptable_raw` on demand before enabling DNS interception.

## [1.12.5](https://github.com/nahashed/proxywatch/releases/tag/v1.12.5)

- Selected gateways use NAT for DNS. Short requests to Xray bound memory and file use. The guard checks the UDP path through to Xray and restores missing DNS rules after firewall updates.
- Gateways can run without IPv6. Xray uses the service hard file limit on Linux and Android. Entware defaults to `GOMEMLIMIT=48MiB` for Xray and 4,096 FakeDNS entries per IP family.
- The isolated CI lab covers 4,200 DNS requests under a 1,024-file limit, client DoH, IPv4-only operation, firewall resets and Xray interruptions.

## [1.12.4](https://github.com/nahashed/proxywatch/releases/tag/v1.12.4)

- When the system firewall rewrites rules, the gateway restores missing rules and verifies the result before falling back to direct forwarding. The Entware installer adds a hook for prompt checks after `mangle` updates.
- Proxywatch checks masked packet marks for conflicts. History, alerts, SSE and webhooks identify the IP family and affected rule on repair or failure.

## [1.12.3](https://github.com/nahashed/proxywatch/releases/tag/v1.12.3)

- Entware keeps interception recovery files in RAM and uses SQLite WAL with a persistent writer. Recent state updates can be lost on power failure. Settings keep their existing durability.
- Gateway status and transition events report DNS and HTTP probe results, timings and consecutive failures. The guide explains how to test one device with `sources` before expanding to the LAN.
- Xray's output is drained as soon as it starts. Entware uses private temporary input in RAM when available and gives Xray more time to apply routing rules. If Xray rejects the update, `reload` identifies the failed step and explains how to retry.

## [1.12.2](https://github.com/nahashed/proxywatch/releases/tag/v1.12.2)

- On a cold boot, the Linux gateway checks for TPROXY in IPv4 and IPv6 before attaching LAN rules. If needed, it loads `xt_TPROXY` with `modprobe`, or with `insmod` when `modprobe` is missing.
- If the target stays unavailable, LAN traffic continues directly. `pwch status --json` reports `tproxy_unavailable`, and history records `intercept.tproxy_unavailable`. Proxywatch retries automatically and checks Xray before enabling interception.

## [1.12.1](https://github.com/nahashed/proxywatch/releases/tag/v1.12.1)

- The experimental Linux gateway now checks HTTP through the running Xray process every three seconds. In `selected` mode it also tests the DNS listener. A failed probe removes LAN interception and records `intercept.dns` or `intercept.request`. Two successful rounds restore it.
- Keep intercepted HTTPS out of the router's management TLS filter on systems with that filter. Connections to the router itself still follow its access rules.
- In `selected` mode, allow Xray at least 35 seconds to load domain lists on slower routers. Network probe timeouts stay unchanged.

## [1.12.0](https://github.com/nahashed/proxywatch/releases/tag/v1.12.0)

- Route LAN devices through the [experimental Linux gateway](https://nahashed.github.io/proxywatch/guide/gateway.html). Intercept selected destinations or all eligible traffic. The gateway removes its rules during Xray downtime or low memory.
- Retry a stalled direct HTTPS subscription handshake on Linux with smaller TCP segments. A fresh installation can recover without a cached subscription. TLS certificate verification stays enabled.
- Choose a service route in Telegram without changing the main route or saved configuration. Use `pwch routes --expand` or search the routing menu to see which domains follow each rule.
- A service with `allow_direct: true` can now fall back to direct when its pinned node fails. The direct route stays usable even when its health check fails. Status reports the failed check separately. Leave `allow_direct` off to block traffic instead.
- Set `time_zone` for the installation. Telegram and email show each timestamp once with the local zone and UTC offset.

## [1.11.1](https://github.com/nahashed/proxywatch/releases/tag/v1.11.1)

- Keep an independent service on its current node until `failure_threshold` consecutive checks fail. Retries use the main check interval.
- When all nodes fail, services with direct fallback enabled can keep working on their own ports after a successful direct check. Services without permission stay blocked. Traffic returns to a node when it recovers.
- See the previous route, the new route and the reason for each service switch in history, Telegram and email.
- Read shorter Telegram button labels on narrow screens. Each node has its own row.

## [1.11.0](https://github.com/nahashed/proxywatch/releases/tag/v1.11.0)

- [Control several instances from one Telegram bot](https://nahashed.github.io/proxywatch/guide/alerts.html#one-bot-for-several-instances). Enable `telegram.shared` alongside `telegram.control` on each instance. Use `/status` for all instances or add part of a name, such as `/nodes ct7`. Buttons target the instance that sent the panel or alert.
- Check Telegram control in the menu, CLI status and local API. After resolving a polling conflict, run `pwch reload`. Alerts omit buttons while control is stopped.
- Skip commands queued before startup, recognize commands addressed to the bot by username and retry rate-limited replies once.
- Choose System, Light or Dark in the guide. Existing theme preferences carry over.

## [1.10.0](https://github.com/nahashed/proxywatch/releases/tag/v1.10.0)

- [Control Proxywatch from Telegram](https://nahashed.github.io/proxywatch/guide/alerts.html#control-from-telegram) with a dedicated bot. Control is opt-in. Existing bots keep sending alerts without polling.
- Inspect node failures, switch nodes, keep or close open connections, return to automatic selection, refresh subscriptions and pause or resume switching. These commands do not overwrite saved settings.
- Only the configured chat can control the monitor. Polling uses the active proxy and stops if another receiver conflicts.

## [1.9.0](https://github.com/nahashed/proxywatch/releases/tag/v1.9.0)

- Set `internet_check_urls` to distinguish an offline network from failed nodes. Status, events and webhooks report the result without disclosing the check URLs.
- Optionally allow direct fallback on the main HTTP, SOCKS5 and mixed ports. New connections return to a node when it recovers. Direct traffic exposes your IP.
- Enable domain detection for clients that send an IP address. Choose service rules from searchable geo categories or use the built-in lists. Telegram includes IPv4 and IPv6 ranges.
- Follow the [home network guide](https://nahashed.github.io/proxywatch/guide/home.html) to try these settings on one device first. All three new network options are off by default.

## [1.8.1](https://github.com/nahashed/proxywatch/releases/tag/v1.8.1)

- Install on Entware even when only `/opt/bin` provides `uname`.
- The MIPS32r2 little-endian build has passed installation, authentication and failover tests on physical hardware. See the [memory measurements](https://nahashed.github.io/proxywatch/guide/entware.html).
- MCP Code Mode now distinguishes JavaScript exceptions, failed tool calls and unknown tools. The response keeps the original error field and logs.

## [1.8.0](https://github.com/nahashed/proxywatch/releases/tag/v1.8.0)

- Try the experimental `linux-mipsel` archive for MIPS32r2 with [Entware](https://nahashed.github.io/proxywatch/guide/entware.html). Testing used QEMU only. Physical routers remain untested.
- Install under `/opt` with Xray compatibility checks and automatic service recovery after crashes. Use `pwch stop` to keep the monitor stopped until the next start.
- The lite build keeps HTTP, SOCKS5, failover, notifications and standard MCP tools. Look for `(lite)` in `--version`. JavaScript Code Mode remains available in full builds.

## [1.7.0](https://github.com/nahashed/proxywatch/releases/tag/v1.7.0)

- Run Proxywatch under procd on OpenWrt 24.10 and 25.12 on x86_64, ARM64 and ARMv7 hard-float. The x86_64 Linux archive now ships the init script too.
- Follow the OpenWrt guide to choose a compatible Xray, keep binaries and history on external storage and preserve settings during firmware upgrades.
- Reproduce boot, service recovery, WAN loss and LAN authentication tests in QEMU. CI checks procd on each push.

## [1.6.0](https://github.com/nahashed/proxywatch/releases/tag/v1.6.0)

- See the current route, health check and local listeners first. Open Details for the full status. The menu respects `NO_COLOR`.
- Switch nodes, refresh a subscription or measure paths from the action menu. Stopping the service and installing updates require confirmation.
- Find nodes by name and browse long lists by page. Settings now group related options and show where to configure advanced fields.
- Save and apply settings while the monitor is running. The menu lists changes that need a restart and asks before restarting a managed service.
- Compare the requirements of the three direct connection methods and run a path measurement from the DPI settings.

## [1.5.0](https://github.com/nahashed/proxywatch/releases/tag/v1.5.0)

- Use SOCKS5 or HTTP CONNECT proxies in node links and subscriptions. Credentials on the connection to these proxies travel without transport encryption.
- Import a WireGuard profile with `pwch configure --wireguard FILE`. Proxywatch also accepts WireGuard links and Mihomo entries. Xray runs the tunnel in user space.
- On Linux, try an existing tunnel interface as a node with `interface://` in `manual_links`. This option requires Xray 26.11.9 or newer. Start the tunnel separately and check the DNS path before use.
- Enable `tun.kill_switch` to keep the configured networks blocked after a crash. A normal stop removes the protection. It defaults to off and starts again only when Proxywatch starts after a reboot.

## [1.4.0](https://github.com/nahashed/proxywatch/releases/tag/v1.4.0)

- Connect an MCP client over stdio with `pwch mcp`. Choose `--access read` for inspection, `control` for route and monitor actions, or `admin` to edit selected settings. The default is `control`.
- Use `pwch mcp --codemode` to expose only `search` and `execute`. A single JavaScript function can measure several paths and select a node. Each call has a fresh QuickJS runtime, a 30-second deadline and a limit of 50 tool calls.
- Connect zashboard or MetaCubeXD through the optional Clash API. It requires a secret file, uses node aliases and keeps open connections when switching routes. It is disabled by default.

## [1.3.0](https://github.com/nahashed/proxywatch/releases/tag/v1.3.0)

- Filter subscription nodes by name on the main route or an independent service. Patterns ignore case and support `*`. Empty matches keep the last usable configuration.
- Give a service a dedicated HTTP or SOCKS5 port with its own health checks and node selection. Block rules still apply.
- Download and verify geo data through a proxy with `geo_update`. Status shows when Xray needs a restart to load new files. The optional Russia routing preset asks before sending unmatched traffic directly.
- Try experimental `random` or `round_robin` balancing for new connections. It defaults to off. With balancing enabled, requests can leave through different IP addresses.

## [1.2.0](https://github.com/nahashed/proxywatch/releases/tag/v1.2.0)

- Detect slow downloads with `volume_check.min_kbps` on nodes and services. An independent service can switch paths even when the first response headers arrive quickly.
- Compare time to first body byte, total time and download speed with `pwch paths URL` or `POST /v1/paths`. Only `--direct` adds direct and configured bypass paths. These expose the server IP to the destination.
- Check readiness with `pwch status --check`. Compose now includes a health check. Both systemd units report readiness and monitor progress through the watchdog.
- Merge a JSON file on startup with `run --settings-from FILE` or `PROXYWATCH_SETTINGS_FROM`. The merged settings are saved to the state volume.
- Use `pwch update --check` to check for releases and `pwch update` to install a verified release. Set `update_check_hours` to enable background checks, menu hints, notifications and webhooks. Background checks are off by default.
- Import [Prometheus alerts and a Grafana dashboard](https://github.com/nahashed/proxywatch/tree/v1.2.0/deploy/monitoring). Proxywatch also cleans up abandoned Xray socket pairs from older installations.

## [1.1.0](https://github.com/nahashed/proxywatch/releases/tag/v1.1.0)

- Apply saved settings with `pwch reload`, `POST /v1/reload` or `SIGHUP`. Change routes, services, subscription sources, health checks and notifications while connections on unchanged routes stay open. If any change requires a restart, Proxywatch lists the fields and applies none of the changes.
- The menu and `GET /v1/nodes` explain why Proxywatch skips Mihomo profiles with certificate verification disabled and suggest trying the Remnawave `/json` endpoint.
- The [new guide](https://nahashed.github.io/proxywatch/guide/) covers installation, routing and automation, including Telegram download measurements on two Linux hosts. Release archives include both languages for offline use.

## [1.0.1](https://github.com/nahashed/proxywatch/releases/tag/v1.0.1)

- On Linux and Android the managed Xray process now exits when its monitor dies. On macOS the next start verifies the previous child before stopping it. Proxywatch reclaims its recorded socket directory on restart.
- The menu and JSON status now report a stopped monitor even when the last snapshot was healthy.
- When a local address is unavailable, the error identifies the address and IP version. Tests now cover Linux ARM64 and macOS alongside Linux x86_64. The service handoff job verifies the Xray checksum.
- The multi-platform image is now available on [Docker Hub](https://hub.docker.com/r/nahashed/proxywatch) and GHCR with matching digests.

## [1.0.0](https://github.com/nahashed/proxywatch/releases/tag/v1.0.0)

- Proxywatch 1.0 establishes the settings, machine-readable status and HTTP API v1 contracts for the 1.x series. See the [reference](https://github.com/nahashed/proxywatch/blob/v1.0.0/docs/reference.md) for defaults and compatibility rules.
- A single Xray process now manages all nodes. The legacy per-node runtime and automatic fallback have been removed. Older settings with `"engine_mode":"per-node"` load as `"single"` and are normalized on save. Keep a backup before upgrading.
- When the engine is unavailable, forwarding stops and status retains the node inventory without reporting stale successes.
- TUN, direct bypass options and connection pacing remain experimental. TUN routes disappear when Xray exits. Use separate host firewall rules when a direct connection is unacceptable.

## [0.11.0](https://github.com/nahashed/proxywatch/releases/tag/v0.11.0)

- Route selected IPv4 and IPv6 networks through an experimental Linux TUN interface. It is off by default and requires explicit CIDRs, a usable uplink, access to the TUN device and CAP_NET_ADMIN.
- Detect overlapping networks, occupied interface names and ambiguous default routes before startup. When Xray exits, TUN routes disappear and the previous system routes apply.
- Save a copy of your settings before upgrading. Restore that copy if you downgrade to a version that predates the new fields.

## [0.10.0](https://github.com/nahashed/proxywatch/releases/tag/v0.10.0)

- Allow an independent service to use an experimental direct route after its tunnels fail. Choose Xray TLS fragmentation, a local SOCKS server or Linux packet marking. These routes reveal the server’s IP and require explicit opt-in.
- Inspect the selected route in status, the API, history, webhooks and notifications. Service pins stay strict.
- Enable TLS fragmentation for a specific node by name. Other nodes keep their existing transport.
- Back up your settings before saving new fields. Older versions reject unknown settings. The included zapret examples require separate setup and have not been tested with live zapret processes.

## [0.9.0](https://github.com/nahashed/proxywatch/releases/tag/v0.9.0)

- Install Proxywatch on Linux ARMv7 hard-float with the same command used on ARM64 and x86_64. The installer verifies the matching Xray archive and preserves existing settings.
- Run Proxywatch and Xray in one unprivileged container. The Compose example keeps data in a volume and publishes no ports.
- Manage the service through procd on OpenWrt ARM64 and ARMv7.
- GitHub Actions now builds six archives, verifies licenses and checksums, tests port handoff with systemd and prepares a draft release for each version tag.

## [0.8.0](https://github.com/nahashed/proxywatch/releases/tag/v0.8.0)

- See where a node check failed in the menu, status, history, notifications, webhooks and Prometheus metrics. A failed primary check now triggers a control request through the same node.
- Delay retries for confirmed handshake and download failures. Configure the delay or turn it off with `freeze_backoff_seconds`.
- Optionally test a larger download, resolve node addresses over HTTPS and pace new raw TCP connections. These options are off by default. Connection pacing is experimental.
- Import Xray JSON proxy chains in single-process mode. Profile warnings now flag a randomized or missing TLS client fingerprint.
- Back up `settings.json` before upgrading. Proxywatch reads earlier configurations, but older versions reject the new fields after you save settings.

## [0.7.1](https://github.com/nahashed/proxywatch/releases/tag/v0.7.1)

- Keep or close existing connections when selecting a node. The menu, CLI and API report how many connections would be affected. A service can change its own route without interrupting other clients.
- Reject conflicting main and service pins before saving. Existing settings can still be opened for repair.
- Keep the panel’s explanation in status after device rejection. Ignore minor changes to the expiration time within the same alert threshold.
- Accept VLESS Encryption without an extra layer of TLS or REALITY.
- English is the default for first-time setup and configurations without a language setting. Choose Russian in the wizard or set `"language":"ru"`. Saved choices stay in effect.

## [0.7.0](https://github.com/nahashed/proxywatch/releases/tag/v0.7.0)

- Fixed a readiness race during parallel startup. Internal port reservations no longer accept connections before Xray starts listening.
- Change the selected node, refresh the subscription and follow live events with the local API or `pwch select`, `pwch refresh` and `pwch events`.
- Pin a service to a node, pause automatic changes to the main route or check a URL through selected nodes.
- Stream events over SSE, receive signed webhooks with SQLite-backed retries and export Prometheus metrics. The API defaults to an owner-only Unix socket.
- On Linux, optional systemd socket units keep new connections queued while the service restarts. Both Linux archives include examples.
- Restored the history of every release since 0.1.0. Packaging now checks the English and Russian changelogs together.

## [0.6.0](https://github.com/nahashed/proxywatch/releases/tag/v0.6.0)

- Block destinations, use the main proxy or connect directly by domain, IP range or port. Geo rules use local Xray data files.
- Give services their own checks, preferred nodes and backups. Direct fallback is opt-in for each independent route. Six editable presets are available.
- View service status and route changes in the terminal, receive alerts and read service results with `status --json`.
- Custom routing requires a single Xray. When the main route is down, forwarding stops for all destinations, including direct ones.

## [0.5.0](https://github.com/nahashed/proxywatch/releases/tag/v0.5.0)

- Proxywatch uses one Xray process by default and checks up to four nodes at a time. Routes and node lists can change without restarting Xray. The previous `per-node` mode remains available.
- Serve HTTP and SOCKS5 on a shared port, on separate ports or both. SOCKS5 UDP is optional and restricted to loopback.
- See per-node upload and download counters in **Nodes** and `status --json` in single mode. Counters include health checks.

## [0.4.0](https://github.com/nahashed/proxywatch/releases/tag/v0.4.0)

- View the plan name, data usage and limit, expiry date and next reset in the terminal and `status --json` when the provider reports them.
- Receive expiry reminders, data usage alerts, device rejections and provider notices separately from node summaries. Crossing several thresholds at once triggers only the most urgent one in each category.
- Choose how to download the subscription. The default tries the active proxy first and allows a direct fallback. Direct-only and proxy-only modes are also available. Proxy-only mode needs a working manual or cached node at startup.
- Use the provider’s update interval when available or keep the local interval.
- With HWID enabled, HTTPS requests also send the OS, its version when available and the device model. Set `device_model` to override the installation name.

## [0.3.0](https://github.com/nahashed/proxywatch/releases/tag/v0.3.0)

- Choose an IPv4 or IPv6 address and protect HTTP and SOCKS5 with a shared username and password. Network listeners require authentication.
- Keep existing connections on a healthy backup when the preferred node recovers. The default grace period is 600 seconds. Set `drain_seconds` to `0` to close them immediately.
- First-time setup in Termux suggests two available ports and offers authentication. Upgrades keep existing ports.

## [0.2.0](https://github.com/nahashed/proxywatch/releases/tag/v0.2.0)

- Import Xray JSON, plain or Base64 link lists, and individual links alongside Mihomo YAML. Manual nodes can also work without a subscription.
- Configure backup URLs, a custom User-Agent and format detection in the menu or through JSON.
- Added VMess AEAD, Trojan, Shadowsocks, VLESS over TLS and more transports, plus Hysteria2 port hopping. Unsafe settings are rejected and unrecognized optional fields produce a warning.

## [0.1.8](https://github.com/nahashed/proxywatch/releases/tag/v0.1.8)

- Show provider notices in the menu and `status --json`. Keep cached nodes if a refresh returns only notices.
- Ship static PIE Linux builds for x86_64 and ARM64. Use native archive tools and update the private Xray to 26.11.9 while preserving system installations.
- Moved license collection and port handover tests to Rust. CI checks formatting, Clippy and generated configurations with the minimum and current supported Xray.

## [0.1.7](https://github.com/nahashed/proxywatch/releases/tag/v0.1.7)

- One install and update command now covers Linux, macOS and Android ARM64 in Termux. The installer detects the operating system and architecture, verifies the archive against SHA-256 and requests privileges on Linux when needed.
- On macOS the installer reuses a compatible Xray or installs a verified copy for Proxywatch.

## [0.1.6](https://github.com/nahashed/proxywatch/releases/tag/v0.1.6)

- Added macOS builds for Apple Silicon and Intel, and an Android ARM64 build for Termux. Termux requires neither root nor systemd. Updates keep ports, settings and Script Runner launch paths.
- Start and stop the monitor from the terminal menu or stop the selected instance with `pwch stop`.
- Exclude individual nodes from automatic selection or pin a single node. If a pinned node goes down, forwarding pauses until it recovers.

## [0.1.5](https://github.com/nahashed/proxywatch/releases/tag/v0.1.5)

- Port handover recognizes legacy HTTP timeout settings and explains when a separate systemd unit could restart Xray.
- The wizard and `configure --stdin` validate the Telegram token format before saving. Existing settings remain readable so SMTP delivery can continue.
- Both Linux archives include third-party licenses and notices.

## [0.1.4](https://github.com/nahashed/proxywatch/releases/tag/v0.1.4)

- When a port is busy, the menu shows its owner and the number of connected clients. Test a subscription on a temporary port while the previous proxy continues to serve traffic.
- Retry handover once clients disconnect. Enabled services can recover after conflicts clear. Listener checks now match both address and port.

## [0.1.3](https://github.com/nahashed/proxywatch/releases/tag/v0.1.3)

- Node alerts default to a single summary every 30 minutes. Change the interval or choose changes only in the menu. Local history retains each event.
- Hysteria2 profiles with a `client-fingerprint` field can now be imported.
- Permanent Xray handover checks the new route before changing boot settings. Fixed command discovery in minimal Linux shells and user service restarts during upgrades.

## [0.1.2](https://github.com/nahashed/proxywatch/releases/tag/v0.1.2)

- Root installations in systemd containers can start a system service with existing settings even without a user session. The proxy keeps running after the console closes.
- Each additional diagnostic resource can have its own check interval. Setup explains how to free busy Xray ports.

## [0.1.1](https://github.com/nahashed/proxywatch/releases/tag/v0.1.1)

- Rerun the installer to finish an interrupted setup. Proxywatch finds a compatible Xray or installs a private copy when needed, preserving the system binary.
- Run the monitor in the foreground when the systemd user manager is unavailable. The wizard offers to take over local ports from a verified Xray service once its clients disconnect.

## [0.1.0](https://github.com/nahashed/proxywatch/releases/tag/v0.1.0)

- First release for Linux x86_64 and ARM64. Proxywatch reads a Mihomo YAML subscription with VLESS/REALITY/Vision and Hysteria2 nodes, launches Xray and serves HTTP, SOCKS5 or both.
- Checks against the selected resource determine the preferred node. New connections switch to a backup on the same local port during an outage and return when the preferred node recovers.
- Includes English and Russian setup, JSON configuration, `status --json`, optional HWID over HTTPS, SQLite history, and Telegram and SMTP alerts.
