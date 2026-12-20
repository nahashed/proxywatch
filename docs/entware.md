English | [Русский](entware.ru.md) | [Quick start](quickstart.md)

# MIPS with Entware

Use the `linux-mipsel` archive for MIPS32r2 little-endian with the Entware `mipselsf-k3.4` feed. Hardware tests covered installation, LAN authentication, failover and shutdown. Boot integration and swap on a physical drive remain untested.

The lite build keeps HTTP, SOCKS5, health checks, failover, notifications and standard MCP tools. It omits the JavaScript engine and [Code Mode](automation.md#code-mode). The `--codemode` option reports that it is unavailable. Run `proxywatch --version` to check for the `(lite)` suffix.

## Check the router

Work as root. Confirm that a writable external drive is mounted at `/opt` and allows execution. Check the drive and Entware architecture before installing anything.

```sh
df -h /opt
grep -E '^(arch|cpu_type|float)=' /opt/etc/entware_release
/opt/bin/opkg print-architecture
grep -E '^(MemTotal|MemAvailable|SwapTotal):' /proc/meminfo
```

Look for `arch=mipsel`, `cpu_type=mips32r2`, `float=soft` and the `mipsel-3.4` package architecture. Stop if the drive is missing or the architecture differs.

- **Storage.** Allow about 13 MiB for Proxywatch and 33 MiB for Xray, plus space for Entware packages, downloaded archives, temporary copies during updates and SQLite history.
- **Memory.** On a 256 MiB router without swap, the highest combined RSS of Proxywatch and Xray 26.10.29 was 39.3 MiB. At least 149.5 MiB remained available. These samples cover 30 minutes at one-minute intervals with nine nodes and light traffic. Memory use depends on the subscription and traffic.
- **Geo categories.** On the same router, Xray took a median of 590 ms to open its local listener with short lists and 800 ms with six categories in an 8.6 kB file. Resident memory was about 23 MiB in both cases. Each configuration ran three times with the same 14 IP ranges and no client traffic. Larger files can take more memory and time.
- **128 MiB of RAM.** Enable swap on the external drive using the firmware’s storage settings before starting the service. Check `cat /proc/swaps` after reboot. Keep swap off internal flash. Proxywatch does not create a swap file.

## Install or update

Install these tools once.

```sh
/opt/bin/opkg update &&
  /opt/bin/opkg install bash curl ca-bundle coreutils-stat coreutils-od \
    coreutils-timeout coreutils-install coreutils-ln coreutils-mv \
    coreutils-sha256sum diffutils flock tar gzip unzip
```

Run the same command for a fresh installation or an update.

```sh
/opt/bin/curl -fsSLo /opt/install-proxywatch.sh \
  https://github.com/nahashed/proxywatch/releases/latest/download/install.sh &&
  /opt/bin/bash /opt/install-proxywatch.sh --with-entware-packages
```

The installer verifies the archive’s SHA-256. The flag allows `opkg` to install or update `daemontools-encore` and `xray-core` as needed. Proxywatch prefers a compatible `/opt/sbin/xray` (26.7.28 or newer) and starts its own Xray process. The separate `xray` service package is unnecessary.

If the feed lacks a suitable engine, the installer checks the official Xray 26.11.9 archive against a pinned SHA-256 and tests the binary before installing it at `/opt/lib/proxywatch/xray`. This hard-float build ran on the emulated 24Kf and failed on the 24Kc. On a CPU without floating-point support, use a compatible soft-float `xray-core` package.

Save a subscription and choose your ports in the wizard. Reopen it with `/opt/bin/proxywatch` or `pwch` if the shortcut was free. The default address is `127.0.0.1`. To use the proxy from another device, [select the router’s LAN address and require a username and password](ports.md). Updates preserve settings and SQLite history under `/opt/etc/proxywatch`.

### Memory and checkpoints

When interception is enabled, Proxywatch locks its mapped pages and copies Xray into a private directory under `/tmp`. Use an executable tmpfs with room for the Xray image, live database and running processes. If staging fails, interception stays off. The default guard detaches the rules when available memory falls below 15% of total RAM. Set `intercept.min_available_mib` to override that threshold in MiB.

On Entware, control files and sockets live in RAM. With the default profile the API socket is `/tmp/proxywatch-intercept-ba1f94a08aa4c4c51196b2d1d066db1f/api.sock`. For a custom profile, replace the ID with the first 32 hex characters of the SHA-256 digest of its canonical directory path without a trailing newline. Proxywatch commands find the socket automatically.

The service keeps live state, refreshed subscription data and history in memory and checkpoints them in the background every five minutes or after 2,048 events. Shutdown waits up to 1.5 seconds for the final checkpoint. A power loss can discard recent unsaved events. The in-memory history holds up to 4,096 events during extended storage failures.

## Manage the service

On systems where the firewall rewrites rules, the installer adds `/opt/etc/ndm/netfilter.d/95-proxywatch.sh`. When the system runs this script after changes to `mangle`, `nat` or IPv4 `raw`, an active Proxywatch monitor checks the affected address family and restores missing interception rules. Repeated calls within a second share one check. The script cannot enable interception on its own. Rerun the installer to restore a missing script.

Entware’s `rc.unslung` runs `S95proxywatch` at startup. After you save settings, check the service and the latest health snapshot.

```sh
/opt/etc/init.d/S95proxywatch status
/opt/bin/proxywatch status --json
```

If the service is stopped, run `/opt/etc/init.d/S95proxywatch start`. The supervisor `daemontools-encore` restarts the monitor after a crash. To stop it deliberately, run `pwch stop` or `/opt/etc/init.d/S95proxywatch stop`.

## Limit Xray memory

Xray inherits Go runtime settings from Proxywatch. Without an explicit value, Proxywatch sets `GOMEMLIMIT=48MiB` for Xray. FakeDNS keeps up to 4,096 entries per IP family. The service reads one value per file. This example sets a soft memory limit of 48 MiB and limits Go code to one CPU at a time. Restarting interrupts active connections.

```sh
printf '%s\n' 48MiB > /opt/etc/proxywatch/GOMEMLIMIT
printf '%s\n' 1 > /opt/etc/proxywatch/GOMAXPROCS
/opt/etc/init.d/S95proxywatch restart
```

`GOMEMLIMIT` guides Go’s garbage collector. Xray’s total resident memory can exceed it. Remove the two files and restart the service to restore the defaults.
