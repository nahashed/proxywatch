English | [Русский](troubleshooting.ru.md) | [Quick start](quickstart.md)

# Troubleshooting

## The command is missing

Try `proxywatch` first. The installer adds `pwch` only if the name is free. If neither works, check [the installation directory](install.md). In a minimal Linux shell, try `/usr/local/bin/proxywatch --version`. If that works, add the directory to your shell’s `PATH`.

## The service is running but status is unknown or stopped

Run `proxywatch status --json` as the user who started the monitor, with the same `--directory` if you use one. The default path is `${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch`. A root service and your user normally have separate configurations.

An empty directory returns `unknown`. After a crash, `stopped` can appear alongside old node counts. Check `updated_at` and restart the correct instance. With systemd socket activation, a waiting socket can start the monitor on the next connection.

If the monitor exits unexpectedly on Linux or Android, its managed Xray exits too. On macOS, start Proxywatch again with the same settings directory. It verifies the previous child process before stopping it and clears its old socket directory. Leave other Xray processes running.

At startup Proxywatch also checks for socket directories left by versions before 1.0.1. It checks only the private settings directory (mode `0700`) and skips shared temporary directories. Cleanup requires an idle `api.sock` and its empty, unlocked `api.sock.lock`. Active sockets, symbolic links and directories with extra files are left in place. Avoid deleting directories by the `pw` prefix alone.

## The listener will not start

Check that the selected address belongs to this machine. If IPv6 is unavailable, use `127.0.0.1` instead of `::1` for local access. If another service owns the port, use [port handover](ports.md) or choose an unused port.

## A node is missing or unavailable

Open **Nodes** and check the skipped entries on the status screen or inspect `GET /v1/nodes`. Proxywatch rejects profiles that disable certificate checks. If a Remnawave subscription loses certificate pinning in Mihomo format, ask for [Xray JSON](subscriptions.md) using the `/json` endpoint. For imported nodes, check the [failure stage](checks.md) and any fixed route before changing credentials.

## A switch or an alert is missing

A [pinned route](routing.md) waits for its node. An extra diagnostic check does not trigger a switch. If Telegram fails during an outage, check your direct SMTP configuration, delivery interval and `pending_notifications`. See [delivery settings](alerts.md).

When filing [an issue](https://github.com/nahashed/proxywatch/issues), include your version, OS and error message. Remove URLs, IP addresses, credentials and subscription details.
