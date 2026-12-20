English | [Русский](automation.ru.md) | [Quick start](quickstart.md)

# CLI and API for scripts and agents

Run these commands as the account that owns the configuration. Restrict access to files containing credentials.

```sh
proxywatch configure --stdin < settings.json
proxywatch configure --stdin --merge < changes.json
proxywatch status --json
```

A minimal settings file is `{"subscription_url":"https://example.invalid/subscription"}`. The first command writes a complete configuration and fills omitted fields with defaults. Use `--merge` to change selected fields in an existing configuration. Nested objects are merged and arrays are replaced. Proxywatch validates the input before saving.

## Load a JSON file at startup

Run `proxywatch run --settings-from changes.json` to apply the file on each start. The command uses the same merge rules as `configure --stdin --merge`. If the state directory is empty, include a subscription or manual links in the file.

For Docker, mount a readable JSON secret and set `PROXYWATCH_SETTINGS_FROM` to its path inside the container. For example, add the following entries to the [Compose file](https://github.com/nahashed/proxywatch/blob/main/deploy/compose.yaml).

```yaml
services:
  proxywatch:
    environment:
      PROXYWATCH_SETTINGS_FROM: /run/secrets/settings
    secrets: [settings]
secrets:
  settings:
    file: ${HOME}/proxywatch.json
```

**Protect the state volume.** Proxywatch saves the merged settings, including credentials, in `settings.json`. Removing a field from the secret leaves its saved value in place. To rotate credentials, update the secret and recreate the container. The `reload` command only reads the saved settings.

## Apply settings without a restart

To check the active node every minute, save the change and ask the running monitor to read `settings.json`.

```sh
printf '%s\n' '{"interval_seconds":60}' | proxywatch configure --stdin --merge &&
  proxywatch reload
```

On success, `pwch reload` exits with code 0 and writes `{"schema_version":1,"reloaded":true}` to stdout. Connections on unchanged routes stay open.

If any field [requires a restart](reference.md), the command exits with code 1 and writes an error such as `{"error":"restart_required","fields":["http_port"]}` to stderr. The monitor keeps all previous settings. The file still contains your edits. Revert the listed fields and retry, or schedule a restart.

With the API disabled, send `SIGHUP` to the Proxywatch monitor process. Check its log for errors.

## Read the current status

`status --json` returns the latest saved snapshot, including node counts, the last update as a Unix timestamp, and pending alerts. JSON keys, values, and exit codes are independent of the interface language. Exit codes are `0` for success, `1` for a configuration or runtime error, and `2` for invalid command syntax.

Use `proxywatch status --check` in scripts. It runs without a network request or API connection and returns 0 for `healthy` or `degraded`, 1 for any other state or a read error. Add `--json` to print the snapshot as well.

The Compose health check runs this command every 30 seconds. The packaged systemd units use `Type=notify`. Readiness means the listeners are open and the first snapshot has been saved. The monitor sends watchdog messages as it makes progress, including during an upstream outage. The 20-minute watchdog timeout allows for several consecutive network timeouts in one probe.

The `services` array reports `index`, `available`, `direct`, `direct_bypass` and `checked_at` (Unix seconds). The two direct flags identify the active exit. Both are false on a tunnel or during an outage. Indices start at 1 in the same name order as the service list in **Services**. The JSON omits service names and URLs.

The `node_traffic` array lists available counters as `index`, `upload_bytes` and `download_bytes`. It omits node names. The index starts at 1 and follows the name order in **Nodes**. It can change when the list changes. The array is empty when counters are unavailable.

The `subscription` object contains `title`, `used_bytes`, `total_bytes`, `expire_at` and `refill_at`. Both dates are Unix timestamps in seconds. Missing values, unlimited data and an open-ended expiry appear as `null`. If there is no metadata, `subscription` itself is `null`.

If the provider returns a message such as “Subscription expired” in place of nodes, Proxywatch shows it in **Details** and keeps using the last valid list. The `status --json` command returns these messages in the `subscription_notices` array.

## Local API and events

The `select`, `paths`, `refresh`, `reload` and `events` commands talk to a running monitor. The API defaults to an owner-only `api.sock` with mode `0600` in the settings directory. On [Entware](entware.md), the socket lives in a private per-profile directory under `/tmp`. If the socket is unavailable, the monitor prints a warning and keeps running. The `status --json` command reads SQLite even with the API disabled.

```sh
sock="${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch/api.sock"
curl --unix-socket "$sock" http://localhost/v1/nodes
curl --unix-socket "$sock" -X POST http://localhost/v1/refresh
curl --unix-socket "$sock" -N http://localhost/v1/events
```

- `GET /v1/status`, `/v1/nodes` and `/v1/endpoints` return the status, node inventory and listener addresses. `GET /v1/events` streams new events over SSE. Read the status again after reconnecting.
- `POST /v1/reload` takes an empty body or `{}`. HTTP 200 confirms the settings were applied.
- `POST /v1/route` accepts `{"node":"auto","persist":true}`. Replace `auto` with an exact node name to pin it. By default the selection lasts until the next settings reload or restart. Use `--persist` in the CLI to save it. For a service with an independent route, use `POST /v1/services/{name}/route` with a URL-encoded name. If its pinned node goes down, the service waits for recovery.
- `POST /v1/pause` temporarily pins the current main route, `/v1/resume` resumes automatic switching and `/v1/refresh` requests a subscription refresh. A `202` response confirms acceptance. Check the status or events for the result.
- `POST /v1/check` accepts `{"url":"https://example.org/","node":"active"}`. Choose `active`, `all` or an allowed node name. The `results` array reports availability and latency. Commands have a 16 KiB body limit and a 60-second response timeout except for the longer `paths` timeout.
- `POST /v1/paths` and `pwch paths URL --json` [compare download speeds](zapret.md) through eligible nodes. The command times out after 15 minutes.

Set `{"api":{"listen":null}}` to disable the API. For TCP use `{"api":{"listen":"127.0.0.1:19090","token_file":"/etc/proxywatch/api.token"}}`. Supply an absolute path to a regular file with mode `0600` and send `Authorization: Bearer <token>`. Generate a random token with a command such as `openssl rand -hex 32`. For Prometheus set a separate address such as `{"metrics_listen":"127.0.0.1:19091"}`. Local processes can read `GET /metrics` without a token. Labels use numeric indexes.

For the full list of fields, responses and errors, see the [API reference](reference.md).

## MCP

Run the monitor first. In your MCP client, add a stdio server with these settings to let an agent inspect the instance.

```json
{
  "command": "proxywatch",
  "args": ["mcp", "--access", "read"]
}
```

Use the same OS account and settings directory as the monitor. For a custom directory, put `--directory` and its absolute path before `mcp`. For a remote instance, use `ssh` as the command and `["-T", "host", "proxywatch", "mcp", "--access", "read"]` as the arguments. Replace `host` with your SSH alias. Keep stdout free of prompts or banners. The server uses the monitor's local API and opens no additional port.

Start with `status` and `nodes`. The `active` field matches the `name` alias in the node list. Aliases stay the same while the underlying node names stay the same. The agent sees local listener addresses and statistics. Credentials, subscription links, provider messages and original node names are omitted.

Removing `--access read` enables `control` by default. Use it only with a trusted client. It can make network requests, switch routes and apply saved settings. Ask it to check a URL you approve using `check` with `node: "all"`, then pass the chosen alias to `select_node`. If the monitor reports active sessions, choose `keep` to leave them running or `close` to disconnect them. For download tests, `paths` with `direct: true` exposes the server's IP address to the destination.

With `--access admin`, the agent can also save selected settings. Review the patch before allowing `settings_merge`, then call `reload` to apply it. See the [MCP reference](reference.md#mcp) for arguments and limits.

## Code Mode

Use standard MCP tools on [MIPS with Entware](entware.md). The lite build omits the JavaScript engine.

An agent can combine several Proxywatch tools in one JavaScript function. By default `proxywatch mcp` lists `search` and `execute` alongside the tools available to your access level. Add `--codemode` to expose just these two entry points. The access level still limits what the function can do.

For a read-only client, set `args` to `["mcp", "--access", "read", "--codemode"]`. Try `search` with `{"query":"history"}` to see the argument schema. Then call `execute` with `{"code":"async () => (await codemode.history({limit:5})).events"}`.

### Troubleshoot an execution

If `error` is `execution_failed`, check `code` and `logs`. For example, `async () => { console.log("start"); await codemode.history({limit:0}); }` returns the following response.

```json
{"error":"execution_failed","code":"invalid_arguments","tool":"history","logs":["start"]}
```

Use `search` to check the arguments for `history`. For `unknown_tool`, check the spelling and your access level. For `javascript_exception`, inspect the function and the optional `message` field.

### Choose the lowest latency while keeping connections open

This example requires `--access control` and a running monitor. Review the code before approving it. Replace the example URL with a target you agree to check through all eligible nodes. Pass the entire function as the `code` string in a single `execute` call.

```js
async () => {
  const { nodes } = await codemode.nodes({});
  const candidates = nodes.filter(n => n.available && !n.retry_at);
  if (candidates.length > 48) return { accepted: false, reason: "narrow_selection" };
  const results = [];
  for (const n of candidates) {
    const probe = await codemode.check({
      node: n.name,
      url: "https://example.org/"
    });
    results.push(...probe.results);
  }
  const best = results
    .filter(r => r.available && r.node && Number.isFinite(r.latency_ms))
    .sort((a, b) => a.latency_ms - b.latency_ms)[0];
  if (!best) return { accepted: false };
  const { accepted } = await codemode.select_node({
    node: best.node,
    sessions: "keep"
  });
  return { accepted, latency_ms: best.latency_ms };
}
```

A check with `node: "all"` can return `node_backoff` while a node waits for a retry. This example probes available nodes individually and skips those waiting for a retry. It leaves the route unchanged if no node qualifies or more than 48 qualify. For large subscriptions, narrow the selection before calling `check` to stay within 50 tool calls and 30 seconds. Otherwise it requests a temporary selection. Existing sessions keep their route. Verify the change with `status`. For a bandwidth comparison use `paths` separately, as a large measurement can exceed the [Code Mode time limit](reference.md#code-mode).

## Connect zashboard or MetaCubeXD

The dashboard listener is off by default. Use a trusted local copy of [zashboard](https://github.com/Zephyruso/zashboard) or [MetaCubeXD](https://github.com/MetaCubeX/metacubexd). A dashboard can store your secret in the browser, change routes and request probes through your nodes.

1. Create a separate secret as the account running Proxywatch. This example creates a new file and refuses to overwrite an existing key.

   ```sh
   (umask 077 && set -C && openssl rand -hex 32 > "$HOME/.proxywatch-clash.key")
   ```

2. Add the following field to `settings.json`, replacing the example path with the absolute path of that file. Restart Proxywatch.

   ```json
   {"clash_api":{"listen":"127.0.0.1:9090","secret_file":"/home/nahashed/.proxywatch-clash.key"}}
   ```

3. In zashboard choose Clash, HTTP, host `127.0.0.1` and port `9090`. In MetaCubeXD enter `http://127.0.0.1:9090` and leave cookies off. Enter the file contents in Password or Secret. For a remote server, keep the listener on loopback and forward its port through SSH. HTTP and WebSocket traffic is unencrypted. Disable URL logging on any intermediary, since browser WebSocket requests carry the token in the query string.
4. Open Proxies and expand Main or a service with its own route. Select a node to pin new connections there. Existing sessions stay open. The pin lasts until reload or restart. Run `pwch select auto` to restore automatic selection for Main. Services without an independent route follow Main.

Proxywatch assigns `Node 1`, `Node 2` and so on in inventory order and numbers services in configuration order. These labels hide private names. The numbers can change after a restart. With Main pinned, probes only use the permitted node. Use `"clash_api": null` and restart to disable this listener. See the [dashboard API reference](reference.md#clash-api).

With balancing enabled, Main shows the monitor’s primary node. New connections may use other healthy nodes. Selecting a node in Main suspends balancing until you clear the pin. Main only offers nodes compatible with the main filter, all service filters and existing service pins. A service uses its own filter when set. A dedicated HTTP or SOCKS port follows the same selection as its service.
