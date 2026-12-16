English | [Русский](install.ru.md) | [Quick start](quickstart.md)

# Install or update

## Linux, macOS and Termux

Run this in a terminal on Linux (x86_64, ARM64 or ARMv7 hard-float), on macOS, or in Termux on Android ARM64.

```sh
curl -fsSLo install.sh https://github.com/nahashed/proxywatch/releases/latest/download/install.sh && bash install.sh
```

The installer detects your OS and architecture, verifies SHA-256, and finds or installs a compatible Xray. Run the same command to update. Your subscription, ports, and history are preserved.

The installer reuses system Xray 26.7.28 or newer. If it is missing or too old, the installer downloads and verifies Xray 26.11.9 for Proxywatch. Rerunning the installer also updates this private copy, even if Proxywatch is already current. System files belonging to Xray stay untouched. Use `--without-xray` to manage the engine yourself.

Back up your settings before an upgrade. Versions 0.1.x through 1.0.x are supported. Restore the earlier file before a downgrade because older releases reject unknown settings.

For the first launch, follow [Quick start](quickstart.md). If Xray owns your ports, see [port handover](ports.md) before stopping a running service.

## Check for updates

Run `pwch update --check` to check GitHub directly for a new stable release without installing it. On Linux, macOS and Termux, `pwch update` downloads `install.sh` only when a newer version exists. Proxywatch checks the script’s SHA-256 digest against GitHub release metadata before running it. A missing or mismatched digest cancels installation. The installer receives the exact version tag and verifies the archive against `SHA256SUMS`. Inside a container, the command prints instructions for updating the image on the host.

The service skips update checks by default. To allow a direct connection to GitHub at startup and then once a day, run the following commands. GitHub sees your server’s outbound IP address.

```sh
printf '%s\n' '{"update_check_hours":24}' | pwch configure --stdin --merge
pwch reload
```

The service remembers the last attempt and the available version across restarts. The menu shows the new version when the service discovers it. Each new release triggers a notification and an `update.available` event for the event stream and configured webhooks. The monitor never installs updates. To disable checks, replace `24` with `null` and reload again.

## Where the commands are installed

- **Linux** uses `/usr/local/bin`. The installer requests `sudo` when needed and restarts the active packaged systemd service on update.
- **macOS** uses `~/.local/bin`. If your shell cannot find the command yet, open the menu with `~/.local/bin/proxywatch`.
- **Termux** uses `$PREFIX/bin`. Use `exec "$PREFIX/bin/proxywatch" run` in Script Runner. Existing buttons that use `$HOME/bin/proxywatch` also work.

The installer adds the `pwch` shortcut when the name is free. Run `bash install.sh --help` for offline installation or a specific version.

## Docker Compose

The [Compose example](https://github.com/nahashed/proxywatch/blob/main/deploy/compose.yaml) runs Proxywatch and Xray together as a non-root user on Linux amd64, arm64 and arm/v7. It pulls `ghcr.io/nahashed/proxywatch:latest`. You can use the same image from [Docker Hub](https://hub.docker.com/r/nahashed/proxywatch) by setting `image: docker.io/nahashed/proxywatch:latest`. To pin a release, replace `:latest` with a version such as `:1.2.0`.

Save your [JSON settings](automation.md) outside the repository and run these commands from the repository root.

```sh
docker compose -f deploy/compose.yaml run --rm -T proxywatch configure --stdin < "$HOME/proxywatch.json"
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml exec proxywatch proxywatch status --json
```

The example keeps ports on the container's loopback interface. To use the proxy from a trusted service in the same Compose file, add `network_mode: "service:proxywatch"` to that service and connect to `127.0.0.1`. Set `proxy_auth` to require credentials.

Run `docker compose -f deploy/compose.yaml pull` and repeat `up -d` to update. The `state` volume keeps settings and history across upgrades. Running `down -v` deletes that volume.

## OpenWrt (experimental)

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
