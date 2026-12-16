English | [Русский](commands.ru.md) | [Quick start](quickstart.md)

# Everyday commands

The main menu lets you start the monitor or stop a running instance after confirmation. Closing the menu leaves a separately running monitor active.

Choose **Refresh status** to reread the monitor state. **Details** shows listener options, diagnostics, services, subscription notices and skipped entries. When the monitor is stopped, the first screen shows the configured proxy addresses. Set `NO_COLOR=1` to disable color.

| Task | Command |
| --- | --- |
| Open the terminal menu | `proxywatch` or `pwch` |
| Stop the instance for the current configuration | `pwch stop` |
| Pin a node temporarily | `pwch select "Node name"` |
| Restore automatic selection and save it | `pwch select auto --persist` |
| Apply saved settings to the running monitor | `pwch reload` |
| Request a subscription refresh | `pwch refresh` |
| [Compare download speeds across nodes](zapret.md) | `pwch paths URL` |
| Watch live events in JSON Lines format | `pwch events` |
| [Give an agent read-only access over MCP](automation.md#mcp) | `proxywatch mcp --access read` |
| Run the monitor in the current terminal | `proxywatch run` |
| Merge settings from a file and start the monitor | `proxywatch run --settings-from changes.json` |
| Show the installed version | `proxywatch --version` |
| Check for a new release | `pwch update --check` |
| Install a newer release | `pwch update` |
| Read the last saved status as JSON | `proxywatch status --json` |
| Check availability by exit code | `proxywatch status --check` |
| Check the system service | `systemctl status proxywatch.service` |
| Check the user service | `systemctl --user status proxywatch.service` |

## Settings

Reopen `proxywatch` to change settings, view skipped subscription entries, or inspect events. The default data directory is `~/.config/proxywatch` (or `$XDG_CONFIG_HOME/proxywatch`). Use `--directory PATH` for a separate instance.

Use `pwch reload` after editing `settings.json`. Use `pwch refresh` when only the provider’s node list has changed. A reload restores the pins saved in the file. Use `pwch select "Node name" --persist` to keep a manual choice.

See the [1.x settings and API v1 reference](reference.md) for defaults, compatibility guarantees and examples of machine-readable responses.

## Xray and node traffic

One Xray process handles all eligible nodes. Proxywatch checks up to four nodes at a time and can switch routes and update the node list without restarting Xray. Older configurations with `"engine_mode":"per-node"` load as `"single"`. The next save records the new value. If the shared process fails, Proxywatch blocks traffic until it recovers.

Select a node in **Nodes** to see uploaded and downloaded data since Xray loaded that node. These counters include health checks and reset when Xray restarts. Identical profiles under different names share counters. Use the provider’s subscription totals to track your data allowance.

See [routing](routing.md) for pinning a node while connections are active. If the command cannot find your instance, check the user and [settings directory](troubleshooting.md).
