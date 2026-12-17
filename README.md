English | [Русский](README.ru.md) | [Documentation](https://nahashed.github.io/proxywatch/guide/) | [Changelog](CHANGELOG.md)

# Proxywatch

[![Latest release](https://img.shields.io/github/v/release/nahashed/proxywatch)](https://github.com/nahashed/proxywatch/releases/latest)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

Your bot or background job needs a proxy. When one node stops reaching Telegram or another service you rely on, you want the application to reconnect without editing its settings.

Point the app at **one local HTTP or SOCKS5 port**. Proxywatch checks the service through each node in your subscription. If the active node fails, new connections use a working backup on the same port. They return to the preferred node when it recovers. If all nodes fail, forwarding stops by default. For a [home network](https://nahashed.github.io/proxywatch/guide/home.html), you can opt into direct fallback after an internet check.

<img src="docs/menu.png" width="462" alt="Proxywatch terminal menu with two healthy test nodes and Node B active">

## Install or update

1. Run this command on Linux, macOS or in Termux on Android ARM64. Repeat it to update while keeping your settings and history.

   ```sh
   curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh && bash install.sh
   ```

2. Open `proxywatch` if setup did not start. Add an Xray JSON or Mihomo YAML subscription, or paste node links. Select a service to check, save and start the monitor. Use at least two nodes for failover.
3. Set the app’s proxy to the address shown in the menu. The defaults are `http://127.0.0.1:10809` and `socks5h://127.0.0.1:10808`. [Test the connection](https://nahashed.github.io/proxywatch/guide/quickstart.html).

The installer checks SHA-256 and finds or installs a compatible Xray.

OpenWrt 24.10 and 25.12 support x86_64, ARM64 and ARMv7 hard-float. [Install on OpenWrt or use Docker Compose](https://nahashed.github.io/proxywatch/guide/install.html). The same image is available as `ghcr.io/nahashed/proxywatch` and [`docker.io/nahashed/proxywatch`](https://hub.docker.com/r/nahashed/proxywatch).

For [MIPS with Entware](https://nahashed.github.io/proxywatch/guide/entware.html), use the `linux-mipsel` archive and follow the installation guide.

## What can I do with it?

- [Keep a service on its own route](https://nahashed.github.io/proxywatch/guide/routing.html) or pick a node and decide what happens to open connections.
- [Apply saved settings](https://nahashed.github.io/proxywatch/guide/automation.html) with `pwch reload`. Connections on unchanged routes stay open.
- [Diagnose a failing node](https://nahashed.github.io/proxywatch/guide/checks.html) when a small request works but a download stalls.
- [Get alerts](https://nahashed.github.io/proxywatch/guide/alerts.html) through Telegram or SMTP, sign webhooks and scrape Prometheus metrics.
- [Control Proxywatch from Telegram](https://nahashed.github.io/proxywatch/guide/alerts.html#control-from-telegram) with one bot for one or more instances. Inspect failures and switch nodes without opening a terminal.
- [Automate setup](https://nahashed.github.io/proxywatch/guide/automation.html) with JSON, the CLI and the local API.

[Offline guide](docs/quickstart.md) · [Settings and API v1](docs/reference.md) · [Build from source](docs/build.md) · [Report a problem](https://github.com/nahashed/proxywatch/issues)
