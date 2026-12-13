# Changelog

[Русский](CHANGELOG.ru.md)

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
