English | [Русский](commands.ru.md) | [Quick start](quickstart.md)

# Everyday commands

The first screen shows the current route and proxy addresses. When the monitor is stopped, the addresses come from the saved settings. Set `NO_COLOR=1` to disable color. Use the arrow keys and Enter to choose an action in one list.

- **Now** · **Refresh status** rereads local state. With the monitor and local API running, you can also select a node, request a subscription refresh if configured, or measure paths. Enter a public HTTP or HTTPS test URL. Input is hidden. Each path downloads up to 256 KiB. Only nodes are tested by default. A direct test exposes your server’s IP address and requires confirmation. It also includes the configured DPI bypass, if any.
- **View** · Inspect nodes, service routes and event history. **Details** shows listener options, diagnostics, subscription notices and skipped entries.
- **Settings** · Configure Proxywatch or resolve a port conflict.
- **Service** · Start or stop Proxywatch, or update the installed version. Stopping and updating require confirmation. The updater connects directly to GitHub and may restart the service.

Closing the menu leaves a separately running monitor active.

| Task | Command |
| --- | --- |
| Open the terminal menu | `proxywatch` or `pwch` |
| Stop the instance for the current configuration | `pwch stop` |
| [Remove remaining gateway rules](gateway.md) after stopping the service | `proxywatch intercept-cleanup` |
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

In **Settings**, choose **Sources and subscriptions** to change where nodes come from. **Local listeners and access** groups ports and authentication. Under **Routing and services**, select **Route selection** for node preferences or **Services and rules** to add a service. Checks, DPI bypass, tunnels, notifications and tools for agents and dashboards have their own sections. To change the language, open **Installation, language and Xray**.

In [**DPI bypass**](zapret.md), compare the requirements for each method. **Compare paths** uses the running monitor. The default measures only proxy nodes. A direct connection requires separate confirmation and reveals the server IP to the destination.

In the node list or route picker, choose **Search nodes** and enter part of a name. Search ignores case. Browse the matching pages or use **Clear search** to restore the full list.

Reopen `proxywatch` to change settings, view skipped subscription entries, or inspect events. The default data directory is `~/.config/proxywatch` (or `$XDG_CONFIG_HOME/proxywatch`). Use `--directory PATH` for a separate instance.

**Save and apply** writes the file and requests a reload from the running monitor. Save a main node pin separately so you can choose what happens to [active connections](routing.md).

If a [field requires a restart](reference.md#reloading-settings), the menu lists the field names. A verified systemd service can restart after confirmation. Restarting closes active connections. Choose **No** or press Esc to keep the file for the next start. For a manual run or a container, restart it the same way you started it.

If the monitor is offline, the settings are saved for startup. If the API does not confirm the reload, check the monitor before trying again. To cancel an edit before saving, choose **Exit without saving** and confirm. Open **JSON settings** for a read-only summary of additional options and paths to their guides. Select a row to see the link to its guide. The summary hides addresses, keys and node names.

Use `pwch reload` after editing `settings.json`. Use `pwch refresh` when only the provider’s node list has changed. A reload restores the pins saved in the file. Use `pwch select "Node name" --persist` to keep a manual choice.

See the [1.x settings and API v1 reference](reference.md) for defaults, compatibility guarantees and examples of machine-readable responses.

## Xray and node traffic

One Xray process handles all eligible nodes. Proxywatch checks up to four nodes at a time and can switch routes and update the node list without restarting Xray. Older configurations with `"engine_mode":"per-node"` load as `"single"`. The next save records the new value. If the shared process fails, Proxywatch blocks traffic until it recovers.

Select a node in **Nodes** to see uploaded and downloaded data since Xray loaded that node. These counters include health checks and reset when Xray restarts. Identical profiles under different names share counters. Use the provider’s subscription totals to track your data allowance.

See [routing](routing.md) for pinning a node while connections are active. If the command cannot find your instance, check the user and [settings directory](troubleshooting.md).
