English | [Русский](README.ru.md)

# Proxywatch

[![Latest release](https://img.shields.io/github/v/release/nahashed/proxywatch)](https://github.com/nahashed/proxywatch/releases/latest)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

Proxywatch gives applications a stable local HTTP or SOCKS5 proxy. It checks whether each upstream can reach the service you use. If the active route fails, new connections use a healthy backup on the same local port.

## Install or update

Use this command to install or update Proxywatch on Linux x86_64 or ARM64.

```sh
curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh &&
  sudo bash install.sh
```

If you are already root, run `bash install.sh` without `sudo`.

### Android ARM64 in Termux

Open Termux and run the installer as the app user.

```sh
curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh &&
  bash install.sh
```

The installer verifies SHA-256 and installs `proxywatch` and the shortcut `pwch`, when available, in `$PREFIX/bin`. It reuses a compatible Xray or installs a verified Android binary in `$PREFIX/lib/proxywatch/xray`. Updates preserve the subscription, ports, and history. Existing Script Runner commands that use `$HOME/bin/proxywatch run` keep working.

Use `pwch` to open the menu. For Script Runner, use `exec "$PREFIX/bin/proxywatch" run`. Stop that instance with `pwch stop`. When upgrading a running 0.1.5 instance, stop it once in its original terminal or launcher, then use the same button to start the update.

### macOS on Apple Silicon and Intel

Download the archive for your Mac and verify its checksum.

```sh
arch=$(uname -m)
[ "$arch" != arm64 ] || arch=aarch64
base=https://github.com/nahashed/proxywatch/releases/download/v0.1.6
name=proxywatch-0.1.6-macos-$arch
curl -fsSLO "$base/$name.tar.gz" &&
  curl -fsSLO "$base/SHA256SUMS" &&
  awk -v file="$name.tar.gz" '$2 == file { print; found++ } END { exit found != 1 }' SHA256SUMS > "$name.sha256" &&
  shasum -a 256 -c "$name.sha256" &&
  tar -xzf "$name.tar.gz" &&
  "./$name/proxywatch" --version
```

Install Xray-core 26.7.28 or later for your architecture. Open `"./$name/proxywatch"` for setup and enter the Xray path if it is outside `PATH`. Use `"./$name/proxywatch" run` to run in the terminal. Replacing the binary preserves your settings and database in your user directory.

### First run

1. If the installer did not open the wizard, run `proxywatch` as the same user who ran the installer.
2. Enter the Mihomo YAML subscription URL and select a service to check, such as Telegram. Choose HTTP, SOCKS5, or both.
3. Save and point your application at the selected local proxy. The wizard can start a systemd user service. In a root console without a user manager, it can start the system service with the configuration from `/root/.config/proxywatch`. If systemd is unavailable, the wizard can start Proxywatch in the current terminal.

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

### Linux installer behavior

The installer checks SHA-256 and uses an existing compatible [Xray-core](https://github.com/XTLS/Xray-core) (26.7.28 or later). If Xray is missing or too old, it installs a verified copy of 26.7.28 in `/usr/local/lib/proxywatch/xray` automatically. The system copy stays available to other applications. On Debian or Ubuntu, the online installer uses APT to install `unzip` if both `unzip` and Python 3 are missing. Use `--non-interactive` for unattended installation. See `bash install.sh --help` for offline installation or a specific version.

Updates preserve settings and the database. An identical release leaves the installed application and its running service untouched. When files change, the installer restarts the invoking account’s active packaged service if available and reports when a manual restart is needed. The primary command is `proxywatch`. The installer adds the shortcut `pwch` when available. It also makes the commands available in minimal root shells such as Proxmox `pct enter` through free names in `/usr/bin`. The installed binary is `/usr/local/bin/proxywatch`.

## Common commands

The main menu lets you start the monitor or stop a running instance after confirmation. Closing the menu leaves a separately running monitor active.

| Task | Command |
| --- | --- |
| Open the terminal menu | `proxywatch` or `pwch` |
| Stop the instance for the current configuration | `pwch stop` |
| Run the monitor in the current terminal | `proxywatch run` |
| Show the installed version | `proxywatch --version` |
| Read the last saved status as JSON | `proxywatch status --json` |
| Check the system service | `systemctl status proxywatch.service` |
| Check the user service | `systemctl --user status proxywatch.service` |

## Features

- Run HTTP, SOCKS5 (TCP), or both.
- Read VLESS/REALITY/Vision over TCP and Hysteria2 nodes from a Mihomo YAML subscription. You can use a link from Remnawave, Marzban, or 3x-ui (X-UI) when the panel serves a compatible `proxies` list. Hysteria2 profiles may include the generic `client-fingerprint` field. Their QUIC connection uses the profile’s TLS settings, including certificate pinning with `fingerprint` when supplied. Setup only needs the subscription URL. If a refresh fails, Proxywatch keeps the last valid list.
- Choose the preferred node by the fastest successful HTTP check. By default, Proxywatch checks the active node every 30 seconds and reserves every 15 minutes. After three consecutive failures it checks the reserves immediately. When the preferred node recovers, new connections return to it. During a total outage forwarding stops. Existing connections may need to reconnect.
- Receive a status summary every 30 minutes by default when a notification channel is configured. Telegram sends through the active proxy. Direct SMTP provides a fallback during a total outage or if Telegram delivery fails. Alerts show UTC and the server’s local time when it differs.
- Inspect node health and event history in the terminal, or read machine-readable status from a script. History and queued alerts are stored locally in SQLite.

## Settings

Reopen `proxywatch` to change settings, view skipped subscription entries, or inspect events. The default data directory is `~/.config/proxywatch` (or `$XDG_CONFIG_HOME/proxywatch`). Use `--directory PATH` for a separate instance.

Under **Checks and intervals**, select additional resources or add your own URLs. Press Enter to keep the suggested interval. For example, set Gemini to `86400` seconds to check it once a day while the primary Telegram check runs every `30` seconds. Additional results appear in the status screen. The primary check controls failover.

### Route selection

In **Settings → Route selection**, use all nodes, exclude specific nodes from automatic selection, or pin a single node. For example, exclude a regional exit to keep failover across the remaining nodes. A pinned route waits for that node to recover if it fails. Selections persist across subscription refreshes and match exact node names.

The same options are available through `configure --stdin --merge`. Substitute the name from your subscription.

```sh
printf '%s\n' '{"fixed_node":null,"excluded_nodes":["Example exit"]}' | proxywatch configure --stdin --merge
printf '%s\n' '{"fixed_node":"Preferred exit","excluded_nodes":[]}' | proxywatch configure --stdin --merge
```

### Notifications

In **Settings → Notifications**, choose periodic summaries or delivery only when something changes, and set the delivery interval. The first report can be sent immediately. Later changes share a report for the interval. Detailed events remain in local history. The Telegram bot sends messages to the configured chat. Paste the full token from BotFather in the form `bot_id:secret` and enter the chat ID. Proxywatch stores the credentials in `settings.json` with access limited to the account that runs the service.

### Reusing ports from an existing Xray

Enter the new subscription in setup and select the loopback ports your applications already use. Free ports work alongside your existing service. During first setup as root, an installed Proxywatch can also offer to take over the ports of a dedicated system `xray.service`. The wizard identifies HTTP and SOCKS5 from Xray's running configuration and verifies which process owns the listeners. It keeps each protocol on its original port. If Xray has both an HTTP and a SOCKS5 listener, select both before handing over the service.

If a port is busy during setup, the wizard opens the port conflict screen. With saved settings, open the same screen from the main menu. It shows the local address, the listener’s owner when it can be identified, and what is blocking the transfer. You can test the subscription on a temporary port while the existing proxy still serves its clients. When you are ready to switch, pause the clients and check the ports again. You can also choose a different port to keep both services running.

Choose the transfer to test the new subscription through a temporary proxy while Xray continues serving clients. After a successful check, the wizard asks for permission to stop the service and checks again for active connections. There is a short interruption during the switch. If the new route fails its checks on the requested ports, Proxywatch attempts to restore Xray. If ownership is uncertain, the service has other listeners, or the existing endpoints require authentication or UDP, choose different ports or migrate them manually.

For a trial, choose a temporary handover. Both services keep their existing boot settings. In foreground mode, Ctrl+C returns the ports to Xray.

For a permanent handover, open `proxywatch` (or `pwch`) as root and open **Resolve port conflict** and choose the handover option. When the installed system service is eligible, select **Permanently, start Proxywatch at boot**. If another systemd unit can start Xray, the wizard explains why permanent handover is unavailable. Once traffic passes on the original ports, setup enables `proxywatch.service` and disables autostart for `xray.service`. If Xray already reclaimed the ports after a reboot, use the same menu with your saved settings. A persistent startup failure is rate-limited by systemd. To return ownership to Xray after a permanent handover, stop and disable the system Proxywatch service, then enable and start `xray.service`.

## CLI for scripts and agents

Run these commands as the account that owns the configuration. Restrict access to files containing credentials.

```sh
proxywatch configure --stdin < settings.json
proxywatch configure --stdin --merge < changes.json
proxywatch status --json
```

A minimal settings file is `{"subscription_url":"https://example.invalid/subscription"}`. The first command writes a complete configuration and fills omitted fields with defaults. Use `--merge` to change selected fields in an existing configuration. Nested objects are merged and arrays are replaced. For example, `{"socks_port":null}` disables SOCKS5 while keeping the HTTP settings. Input is validated before saving. Restart a running daemon after changing settings from the CLI.

For providers that require device identification, set `subscription_hwid` to `true` for an automatic ID derived from the Linux machine ID and provider origin, or to a custom string such as `"my-x-hwid-01"`. Automatic IDs are 64 hexadecimal characters (HMAC-SHA256). A custom ID accepts 10 to 64 ASCII letters, digits, hyphens, or equals signs. Use custom values where you have permission to assign the identifier. The default is `false`. When enabled, Proxywatch sends `x-hwid` with HTTPS subscription requests to the configured origin.

For a summary every half hour, use `proxywatch configure --stdin --merge` with `{"notification_mode":"summary","notification_interval_seconds":1800}`. Use `"changes"` to send only when something changes.

In `diagnostic_urls`, a URL string uses the primary check interval. An object with `interval_seconds` sets an interval for that resource. For example, use this JSON with `--merge`.

```json
{"diagnostic_urls":["https://example.org/",{"url":"https://gemini.google.com/","interval_seconds":86400}]}
```

`status --json` returns the latest saved snapshot, including node counts, the last update as a Unix timestamp, and pending alerts. JSON keys, values, and exit codes are independent of the interface language. Exit codes are `0` for success, `1` for a configuration or runtime error, and `2` for invalid command syntax.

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

## Project

Report bugs and suggest changes in [GitHub Issues](https://github.com/nahashed/proxywatch/issues). Remove subscription URLs, bot tokens, and SMTP passwords from reports.

Licensed under the [GNU Affero General Public License v3.0](LICENSE).

The release archives include dependency license texts and notices in `THIRD-PARTY-LICENSES/`.
