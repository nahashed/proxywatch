# Changelog

[Русский](CHANGELOG.ru.md)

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
