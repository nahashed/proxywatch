English | [Русский](install.ru.md) | [Quick start](quickstart.md)

# Install or update

For [MIPS with Entware](entware.md), use the `linux-mipsel` archive and follow the installation guide.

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

The [Compose example](https://github.com/nahashed/proxywatch/blob/main/deploy/compose.yaml) runs Proxywatch and Xray together as a non-root user on Linux amd64, arm64 and arm/v7. It pulls `ghcr.io/nahashed/proxywatch:latest`. You can use the same image from [Docker Hub](https://hub.docker.com/r/nahashed/proxywatch) by setting `image: docker.io/nahashed/proxywatch:latest`. To pin a release, replace `:latest` with a version such as `:1.12.7`.

Save your [JSON settings](automation.md) outside the repository and run these commands from the repository root.

```sh
docker compose -f deploy/compose.yaml run --rm -T proxywatch configure --stdin < "$HOME/proxywatch.json"
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml exec proxywatch proxywatch status --json
```

The example keeps ports on the container's loopback interface. To use the proxy from a trusted service in the same Compose file, add `network_mode: "service:proxywatch"` to that service and connect to `127.0.0.1`. Set `proxy_auth` to require credentials.

Run `docker compose -f deploy/compose.yaml pull` and repeat `up -d` to update. The `state` volume keeps settings and history across upgrades. Running `down -v` deletes that volume.

## OpenWrt

Use the Linux archive for OpenWrt 24.10 or 25.12. Choose `linux-x86_64` for x86/64, `linux-aarch64` for armsr/armv8 or `linux-armv7` for armsr/armv7 hard-float. MIPS is outside the supported targets. Work as root on the router unless specified otherwise.

### Memory and storage

These snapshots used one local test node in QEMU with Proxywatch 1.6.0 and Xray 26.11.9. RSS measures resident memory per process. Disk usage comes from `du` on ext4.

- **128 MiB, ARMv7, 25.12.6**. Proxywatch used 8.5 MiB of RAM and Xray used 27.0 MiB. Their binaries occupied 14.7 and 29.4 MiB respectively.
- **256 MiB, x86_64, 24.10.8**. Proxywatch used 9.6 MiB of RAM and Xray used 31.9 MiB. Their binaries occupied 15.9 and 33.8 MiB respectively.

Initial state occupied 40 KiB in each guest. Allow extra room for installation, updates, subscriptions and growing history. These snapshots do not establish minimum requirements. The firmware test used 512 MiB to reflash the same version with `sysupgrade`. A separate virtual ext4 disk held the external installation. Physical routers and USB hardware were not tested.

### Choose Xray

Proxywatch needs Xray-core 26.7.28 or newer. Check `xray version` first. Keep an existing compatible binary. Proxywatch starts its own child process.

- **25.12**. Check `apk update && apk list xray-core`. The [25.12.6 feeds](https://downloads.openwrt.org/releases/25.12.6/packages/) offer 26.11.9-r2. On a fresh installation, run `apk add xray-core`, then `/usr/bin/xray version`.
- **24.10**. Check `opkg update && opkg list xray-core`. The [24.10.8 feeds](https://downloads.openwrt.org/releases/24.10.8/packages/) offer 25.1.30-r1, below the minimum.

For an older package or an external drive, prepare a private [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) on a Linux computer. In an empty directory, set `arch` to the router architecture.

```sh
arch=aarch64
(
  set -e
  case "$arch" in
    x86_64) file=Xray-linux-64.zip
      sum=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    aarch64) file=Xray-linux-arm64-v8a.zip
      sum=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    armv7) file=Xray-linux-arm32-v7a.zip
      sum=19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3 ;;
    *) exit 1 ;;
  esac
  curl -fsSLO "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$file"
  printf '%s  %s\n' "$sum" "$file" | sha256sum -c -
  unzip "$file" xray
  sha256sum xray > xray.sha256
)
```

### Verify the archive

Copy the Proxywatch archive and `SHA256SUMS` from the [same release](https://github.com/nahashed/proxywatch/releases/latest) into an empty directory on the router. For a private Xray, also copy `xray` and `xray.sha256`. Use a working directory on the mounted drive for external storage. Run the remaining installation steps in this directory. Stop on any error.

```sh
set -- proxywatch-*-linux-*.tar.gz
[ "$#" -eq 1 ] && [ -s "$1" ] &&
  grep -Fx "$(sha256sum "$1")" SHA256SUMS &&
  tar -xzf "$1" &&
  src=${1%.tar.gz}
```

### Internal storage

For a fresh installation, copy Proxywatch to `/usr/bin`. The optional private Xray goes in its own directory.

```sh
(
  set -e
  [ ! -e /usr/bin/proxywatch ] && [ ! -L /usr/bin/proxywatch ] || exit 1
  if [ -f xray ]; then
    sha256sum -c xray.sha256
    mkdir -p /usr/local/lib/proxywatch
    [ ! -e /usr/local/lib/proxywatch/xray ] && [ ! -L /usr/local/lib/proxywatch/xray ] || exit 1
    cp xray /usr/local/lib/proxywatch/xray
    chmod 755 /usr/local/lib/proxywatch/xray
    /usr/local/lib/proxywatch/xray version
  fi
  cp "$src/proxywatch" /usr/bin/proxywatch
  chmod 755 /usr/bin/proxywatch
)
```

### External storage instead

Use a trusted ext4 partition. Install `block-mount` and the required USB and ext4 drivers. In LuCI under **System → Mount Points**, enable automatic mounting by UUID at `/mnt/pw` with execution allowed. Reboot to confirm the mount before transferring files. For a fresh installation use the following commands instead of the internal storage step.

```sh
(
  set -e
  grep -q ' /mnt/pw ext4 ' /proc/mounts
  live=/mnt/pw/live
  data=/root/.config/proxywatch
  for path in "$data" /usr/bin/proxywatch; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || exit 1
  done
  sha256sum -c xray.sha256
  umask 077
  mkdir -p /root/.config
  mkdir "$live" "$live/bin" "$live/state"
  cp "$src/proxywatch" xray "$live/bin/"
  chmod 755 "$live/bin/proxywatch" "$live/bin/xray"
  "$live/bin/xray" version
  ln -s "$live/state" "$data"
  ln -s "$live/bin/proxywatch" /usr/bin/proxywatch
  if [ ! -e /usr/bin/xray ] && [ ! -L /usr/bin/xray ]; then
    ln -s "$live/bin/xray" /usr/bin/xray
  fi
)
```

Programs, settings, the subscription cache and SQLite stay on the drive. Leave the underlying mount point empty. If the disk is missing, the links to Proxywatch and its settings stay broken and the service cannot start. Restore the mount before starting or updating. Stop the service before unplugging the disk.

### Start and update

Install the `procd` service and open the menu.

```sh
cp "$src/deploy/openwrt/proxywatch" /etc/init.d/proxywatch &&
  chmod 755 /etc/init.d/proxywatch &&
  proxywatch
```

For a private Xray, set the Xray path to `/usr/local/lib/proxywatch/xray` or `/mnt/pw/live/bin/xray`. For LAN clients, use the router's LAN address and set a username and password. Save settings and decline the foreground launch.

```sh
/etc/init.d/proxywatch enable
/etc/init.d/proxywatch start
proxywatch status --json
```

To update, stop the service with `/etc/init.d/proxywatch stop`, verify the new archive as above and replace the executable in `/usr/bin` or `/mnt/pw/live/bin`. Copy the new init script and start the service. Keep the data directory.

### Firmware upgrades

Back up the state directory securely off the router with the service stopped. For internal storage, include settings in the firmware backup and check the list.

```sh
file=/root/.config/proxywatch/settings.json
grep -Fxq "$file" /etc/sysupgrade.conf || echo "$file" >> /etc/sysupgrade.conf
sysupgrade -l | grep -Fx "$file"
```

Only proceed with the correct verified firmware image for your device. Keep settings enabled.

```sh
sysupgrade -T /tmp/firmware.img.gz && sysupgrade /tmp/firmware.img.gz
```

After reboot, reinstall missing binaries and the service. For external storage, restore the mount and missing links to the existing `live` directory. Check settings, then enable and start the service again.
