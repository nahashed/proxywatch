English | [Русский](quickstart.ru.md) | [Proxywatch](../README.md)

# Keep one proxy address

Your Telegram bot can use a proxy, but one of your nodes sometimes stops reaching Telegram. Give the bot a single local address such as `http://127.0.0.1:10809`. Proxywatch checks Telegram through each node. If the active node fails, new requests use a working backup on the same port.

You need a subscription or individual node links. Use at least two nodes for automatic failover. Proxywatch runs Xray locally. It works independently of the subscription panel.

## Start in a terminal

Run this on Linux, macOS or in Termux on Android ARM64. For Docker, OpenWrt or an existing Xray service, see [installation options](install.md).

For [MIPS with Entware](entware.md), use the `linux-mipsel` archive and follow the installation guide.

```sh
curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh && bash install.sh
```

1. If the installer did not open the wizard, run `proxywatch` as your usual user. Press Enter for English or select Russian. You can change the language later in Settings.
2. Enter a subscription URL or a node link and select a service to check, such as Telegram. Choose HTTP, SOCKS5, or both.
3. Save and point your application at the selected local proxy. The wizard can start a systemd user service. In a root console without a user manager, it can start the system service with the configuration from `/root/.config/proxywatch`. If systemd is unavailable, the wizard can start Proxywatch in the current terminal.

## Check the connection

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

A response such as `HTTP/2 200` from the site confirms an HTTPS request through that port. With an HTTP proxy, `200 Connection established` alone only confirms the tunnel was opened.

Open [the menu](commands.md) to see the active node, health check and proxy addresses. The first screen suggests a next step if a check fails. If the test fails, follow the [troubleshooting guide](troubleshooting.md).

## Guide contents

- [Install or update](install.md)
- [Everyday commands](commands.md)
- [Ports, access and Xray handover](ports.md)
- [Subscriptions and node links](subscriptions.md)
- [Health checks and failure stages](checks.md)
- [Routing by node and service](routing.md)
- [A home network through Proxywatch](home.md)
- [Notifications, webhooks and metrics](alerts.md)
- [CLI and API for scripts and agents](automation.md)
- [Experimental direct routes with Xray and zapret](zapret.md)
- [Linux TUN (experimental)](tun.md)
- [Proxywatch 1.x configuration and API v1](reference.md)
- [Troubleshooting](troubleshooting.md)
- [Build from source](build.md)
