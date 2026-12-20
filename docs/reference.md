English | [Русский](reference.ru.md) | [Quick start](quickstart.md)

# Proxywatch 1.x configuration and API v1

The documented settings, JSON status fields and HTTP v1 operations are stable within 1.x. Clients should ignore additional response fields, tolerate new event types and check `schema_version` on JSON responses. The interface language affects human messages only. SQLite tables, Xray configuration and terminal text are internal.

## settings.json

`proxywatch configure --stdin` reads one JSON object and replaces the saved configuration after validation. Unknown settings are errors. With `--merge`, nested objects merge recursively, arrays replace entire arrays and `null` clears nullable fields. Run `pwch reload` to apply saved changes. Protect this file like a password.

On each `run`, `--settings-from FILE` takes precedence over `PROXYWATCH_SETTINGS_FROM`. Proxywatch reads one JSON object from the specified file, applies the same merge rules, validates the result and atomically saves it to `settings.json` (mode `0600`), including any credentials. Without a saved configuration, the input must supply enough fields for a valid first start. A missing or invalid input file aborts startup and leaves the saved settings unchanged. Other commands, including `reload`, ignore the environment variable.

This is the saved configuration for three explicit inputs, `instance_name`, `subscription_url` and `xray_binary`. All other fields show defaults. The name normally comes from the hostname, with `Proxywatch` as fallback. The executable defaults to an installed Xray or `xray` on PATH. Supply a real subscription URL or leave it empty and supply `manual_links`.

```json
{
  "language": "en", "instance_name": "Example", "instance_description": "",
  "time_zone": null,
  "subscription_url": "https://example.invalid/sub", "subscription_format": "auto",
  "subscription_user_agent": null, "fallback_subscription_urls": [], "manual_links": [],
  "subscription_hwid": false, "device_model": null, "resolve_doh": null,
  "honor_profile_update_interval": true, "refresh_route": "auto", "refresh_seconds": 3600,
  "engine_mode": "single", "xray_binary": "xray",
  "listen_address": "127.0.0.1", "proxy_auth": null,
  "http_port": 10809, "socks_port": 10808, "mixed_port": null, "udp": false, "sniffing": false,
  "node_filter": {"include": [], "exclude": []},
  "balance": {"mode": "off", "max_nodes": 2},
  "fixed_node": null, "excluded_nodes": [], "drain_seconds": 600, "connection_pacing": null,
  "tun": null, "intercept": null, "direct_bypass": null, "node_bypass": {},
  "allow_direct": false,
  "routing": {"default": "proxy", "direct": [], "proxy": [], "block": []},
  "services": [], "geo_dir": null, "geo_update": null,
  "check_url": "https://telegram.org/", "control_url": "https://www.gstatic.com/generate_204",
  "interval_seconds": 30, "reserve_interval_seconds": 900, "failure_threshold": 3,
  "timeout_seconds": 8, "freeze_backoff_seconds": [120, 600],
  "volume_check": null, "diagnostic_urls": [], "internet_check_urls": [],
  "subscription_alerts": {"expire_days": [7, 3, 1], "traffic_percent": [80, 95]},
  "update_check_hours": null,
  "notification_interval_seconds": 1800, "notification_mode": "summary",
  "telegram": null, "smtp": null, "webhooks": [],
  "api": {"listen": "unix", "token_file": null}, "metrics_listen": null, "clash_api": null
}
```

- **Internet check.** `internet_check_urls` accepts up to four HTTP(S) URLs. An empty list disables it. In CLI and API status, `internet` is `true` if a direct check succeeded, `false` if all failed and `null` if no direct check was needed. See [Health checks](checks.md).
- **Main direct fallback.** The top-level `allow_direct` defaults to `false`. Enabling it requires a nonempty `internet_check_urls`. The CLI and API report `main_direct: true` only while the main proxy ports use the direct fallback. Node status stays `outage`. See [routing](routing.md).
- **Compatibility.** Missing fields take defaults. Proxywatch reads legacy `"per-node"` as `"single"` and writes `"single"` on the next save. The only engine uses one shared Xray.
- **Sources.** Formats are `auto`, `mihomo`, `xray-json` and `links`. Up to eight fallback URLs require a primary URL. Refresh routes are `auto`, `proxy` and `direct`. HWID accepts a boolean or a custom ID and requires HTTPS when enabled. `resolve_doh` accepts an HTTPS URL. `manual_links` and link subscriptions accept [SOCKS5 and HTTP upstream proxies](subscriptions.md#socks5-and-http-upstream-proxies) with explicit ports.
- **Experimental interface nodes.** Use `interface://device#Name` in `manual_links` only. Requires Linux, an existing interface when saving, and Xray 26.11.9 or later when running. See [interface nodes](interfaces.md).
- **Listeners.** Keep at least one distinct port in 1–65535. Use `null` to disable a listener. Outside loopback, supply `proxy_auth` with `username` and `password`. UDP requires SOCKS5 or mixed on loopback. `drain_seconds` accepts 0–86400. Pacing takes positive `max_new` and `window_ms`.
- **Domain detection.** `sniffing` (default `false`) enables [routing by HTTP Host or TLS SNI](ports.md#domain-detection) for TCP connections to IP addresses on the main ports. Apply with `pwch reload`.
- **Checks.** Active and reserve intervals accept 1–86400 seconds, timeout 1–300, failure threshold 1–100. Refresh and notification intervals accept 1–2592000 seconds. Up to 16 diagnostics accept a URL or `{url, interval_seconds}`. Volume checks take `{url, bytes, interval_seconds}` with defaults of 262144 bytes and 900 seconds. Node and service `volume_check` accept an optional positive integer `min_kbps` (decimal kilobits per second). Service samples use `{url, bytes, min_kbps}` on the service schedule. The default size is 262144 bytes. See [checks](checks.md).
- **Node filters.** `node_filter` at the top level or on a service with `own_route` takes `include` and `exclude`. Each list accepts up to 512 patterns of 1–150 characters. Patterns ignore case and `*` matches any sequence. Empty lists preserve the existing selection policy. On reload, `empty_node_filter` returns HTTP 400 with a one-based `service_index` or `null` for the main route. See [filters and pins](routing.md).
- **Routes.** Node names are case-sensitive. Each of up to 16 services needs `name`, `check_url` and `interval_seconds`. Optional keys are `domains`, `node_filter`, `listen`, `own_route`, `fixed_node`, `allow_direct` and `allow_direct_bypass`. Independent routes need at least one entry in `domains` or a dedicated port. The list accepts domain rules, IP addresses, CIDR ranges and `geoip:` categories. Both direct permissions default to false. See [DPI bypass](zapret.md).
- **Service ports.** With `own_route: true`, set `http_port`, `socks_port` or both in `listen` (default `null`). The object requires at least one port in 1–65535. Use distinct ports across all listeners, including the API, metrics and local SOCKS bypass. See the [routing example](routing.md).
- **Experimental balancing.** `balance.mode` accepts `off` (default), `random` or `round_robin`. A positive integer `balance.max_nodes` limits the pool to the fastest healthy nodes (default 2). New main proxy connections may use different exit IP addresses. Apply with `pwch reload`. See [routing](routing.md).
- **Experimental Linux TUN.** `tun` takes `{name, gateway, routes}`. Use an unused interface name, one interface CIDR per address family in `gateway` and explicit non-overlapping network CIDRs of the same families in `routes`. Startup requires access to `/dev/net/tun`, `CAP_NET_ADMIN` for Proxywatch and Xray, a common uplink and no route conflicts. Keep a proxy listener enabled. The optional `tun.kill_switch` boolean defaults to `false`. When enabled, fallback routes block traffic to the listed networks if TUN disappears. See [Linux TUN](tun.md).
- **Proxywatch updates.** `update_check_hours` sets the interval for direct GitHub checks as a positive whole number of hours. The default `null` disables checks. Apply with `pwch reload`. The `update.available` event includes the release tag in `data.version`. See [install or update](install.md).
- **Geo data.** `geo_update` defaults to `null`. When enabled, set `interval_hours` to a positive whole number and list one or two unique files under `sources`. Each object needs `file` (`geoip.dat` or `geosite.dat`), `url` and `sha256_url`. Use HTTPS without credentials or fragments. HTTP is allowed only on loopback. The checksum response must be a SHA-256 hex digest or a `sha256sum` entry for that filename. Limits are 256 MiB per file and 64 KiB per checksum response. The default `route` is `proxy`. Use `direct` or `auto` only if direct access is acceptable. See [routing](routing.md) for startup and file permissions.
- **Notifications.** Choose `summary` or `changes`. Telegram needs `{token, chat_id}` as strings. Set `telegram.control` to `true` for [chat control](alerts.md#control-from-telegram) with a numeric chat ID. Enable `telegram.shared` on each instance sharing the bot. Both flags default to `false`. Sharing requires control. SMTP needs `{host, port, from, to, username, password}`. Leave both credentials empty for anonymous delivery. Up to 16 webhooks accept `{url, secret, events, route}`. An omitted or empty event list selects all. Delivery defaults to `direct` and can use `proxy`.

### Reloading settings

`proxywatch reload`, `POST /v1/reload` and `SIGHUP` tell the monitor to reread `settings.json`. The monitor applies the whole file or keeps its previous configuration. A rejected reload leaves the edited file on disk. Connections on unchanged routes stay open.

You can change routing, services, node pins and exclusions, subscription sources, check URLs and intervals, `volume_check`, backoff, connection pacing, notifications and webhooks while running. A service can change `allow_direct_bypass` when the exit is already configured.

**Restart required** for changes to `listen_address`, `http_port`, `socks_port`, `mixed_port`, `proxy_auth`, `udp`, `api`, `metrics_listen`, `clash_api`, `tun`, `intercept`, `geo_dir`, `geo_update`, `direct_bypass` or `xray_binary`. See the [CLI example](automation.md) for handling a rejected reload. Adding, removing or changing a dedicated port or renaming its service requires a restart. The `fields` array in a `restart_required` response includes `services`. Reordering services with unchanged port assignments works with `reload`.

If Xray rejects a rule update, the API returns `409 reload_failed` with `stage: xray_routes`. Retry `pwch reload` and check `pwch routes --json`. If it fails again, restart the service. Changing intercepted destinations in `selected` requires a restart.

Entware stores state in SQLite WAL mode with `synchronous=NORMAL`. A power loss can discard recent state changes. Settings are saved separately. Stop the service cleanly before copying `state.sqlite3` alone. On a running gateway, use SQLite’s backup API.

## WireGuard

- `configure --wireguard FILE` imports a regular file of up to 256 KiB. Use this option separately from `--stdin` and `--merge`. The `[Interface]` section needs `PrivateKey` and `Address` and may include `MTU`. Supply one or more `[Peer]` sections with `PublicKey`, `Endpoint`, `AllowedIPs` and optional `PresharedKey` and `PersistentKeepalive`. See [import instructions](subscriptions.md#wireguard).
- A `wireguard://` or `wg://` link uses the private key as user information before `@`, followed by a host and port. Enclose IPv6 hosts in brackets. Supply the tunnel `address` and peer `publicKey` in the query. Optional fields are `preSharedKey`, `allowedIPs`, `keepAlive`, `mtu` and `reserved`. Use comma-separated lists, percent-encode values and set the name in the URL fragment. The default name is `WireGuard`.
- A [Mihomo](https://wiki.metacubex.one/en/config/proxies/wg/) `type: wireguard` entry takes `private-key`, `ip` or `ipv6` or both, and optional `mtu`, `reserved` and `persistent-keepalive`. Supply `server`, `port`, `public-key` and optional `pre-shared-key` and `allowed-ips` directly or inside `peers`.
- Use Base64 keys of 32 bytes each. MTU defaults to 1420. All peers must share the same three `reserved` bytes, default `[0,0,0]`. With multiple peers, specify CIDR ranges for each, without duplicate prefixes. For a single peer in a link or Mihomo entry, omitted ranges cover both IP families. With `resolve_doh`, an unresolved peer makes the entire node unavailable.

**Transparent gateway (experimental).** Set `intercept` to enable [Linux network interception](gateway.md). The default is `null`. In `selected` mode, changing the intercepted destinations also requires a restart.

## status --json

The CLI and API report `intercept.state` as `disabled`, `active` or `suspended`. A suspended gateway sets `intercept.reason` to `xray`, `dns`, `request`, `tproxy_unavailable`, `memory` or `firewall`. History records transitions. Proxywatch checks `internet` when the main route is unavailable and `internet_check_urls` is configured. If every direct check fails, history records `internet.down`. Recovery records `internet.up`. These checks measure connectivity from the gateway. Clients can still have local network problems.

With `status --check`, the CLI exits silently with code 0 for `healthy` or `degraded` and 1 for any other status. Read errors also return 1. Use `status --json --check` to print the same snapshot with these exit codes. Without `--check`, reading the snapshot successfully returns 0 regardless of status.

The CLI reads the latest saved snapshot even when the daemon is offline. If the monitor no longer holds the service lock, a previously live status becomes `stopped`. The other fields describe the last snapshot. Exit codes are 0 for success, 1 for runtime or validation errors and 2 for invalid command syntax. An unconfigured directory returns this object.

```json
{
  "schema_version": 1, "configured": false, "paused": false,
  "main_direct": false, "intercept": {"state":"disabled"}, "telegram_control": "disabled",
  "status": "unknown", "updated_at": 0, "active_is_preferred": null,
  "services": [], "active_sessions": [], "failure_stage": [], "internet": null, "node_traffic": [],
  "nodes_total": 0, "nodes_available": 0, "pending_notifications": 0,
  "subscription": null, "subscription_notices": []
}
```

- Only the CLI adds `geo_update` for an enabled updater. Its `checked_at` (Unix seconds) and `success` fields are null until a check completes. The interval starts at completion, including after a failed check, and survives restarts. The `restart_required` flag stays true after a file replacement until a new Xray process starts. This field reports pending data and does not trigger a restart.
- The CLI and API field `telegram_control` is `disabled` when control is off or the daemon is stopped, `running` when the controller is active, or `conflict` when polling stopped because another client or webhook receives updates. This field does not indicate network reachability.
- `status` is `unknown`, `starting`, `healthy`, `degraded`, `outage` or `stopped`. Timestamps use Unix seconds. `active_is_preferred` is null if either node is unknown.
- Service records carry `index`, `available`, `direct`, `direct_bypass` and `checked_at`. Session records carry `index` and `count`, including draining connections. Failure records carry `index` and `stage` (null, `address`, `handshake`, `target` or `volume`). Traffic records carry `index`, `upload_bytes` and `download_bytes` when both counters are available.
- Indices start at 1 in name order within each inventory. Lists can differ and change. Use the node name from the live API for commands.
- `subscription` is null or contains `title`, `expire_at`, `used_bytes`, `total_bytes` and `refill_at`. Values may be null. `subscription_notices` contains provider messages.

## Local HTTP API v1

The default socket is `api.sock` in the settings directory (0600). On [Entware](entware.md), the socket lives in a private per-profile directory under `/tmp`. Set `api.listen` to null to disable it or `127.0.0.1:PORT` for TCP. TCP requires `Authorization: Bearer TOKEN` and an absolute `api.token_file` path to a regular 0600 file. A separate `metrics_listen` on `127.0.0.1:PORT` serves unauthenticated `GET /metrics`. Use distinct ports.

See `deploy/monitoring/` for [Prometheus alerts and a Grafana dashboard](alerts.md) for the `proxywatch` job. The templates identify each target by `instance`. A `node="0"` label on `proxywatch_service_up` means there is no associated node. Read the metric value to determine availability because a direct route can also work.

### Reads

- `GET /v1/status` returns the current summary plus nullable `active` and `preferred` names. The API filters sensitive labels and may omit the subscription title.
- `GET /v1/nodes` returns `nodes` with `index`, `name`, `tag`, `active_sessions`, `retry_at`, `failure_stage`, `available`, `latency_ms`, `upload_bytes` and `download_bytes`. Unknown values can be null. Entries in `skipped` contain `index` and either `reason` or `warning`. For Mihomo profiles with `skip-cert-verify: true`, `reason` explains why the node was skipped and suggests `/json` for Remnawave.
- `GET /v1/endpoints` returns `endpoints` with `protocol` (`http`, `socks5`, `mixed`), `address`, `port`, `auth_required`, `temporary` and `until`.
- `GET /v1/events` streams new events over SSE. Each data record contains `id`, `type`, `at`, `instance` and `data`. Refresh status after reconnecting. There is no replay.

### Commands and errors

Use a JSON object up to 16 KiB without query parameters. An empty body means `{}`. Commands other than `check`, `paths` and `reload` return HTTP 202 with `accepted: true`. Verify the outcome with status or events.

- `POST /v1/reload` takes only `{}` or an empty body. HTTP 200 returns `reloaded: true`. Invalid settings return 400 `invalid_settings`. HTTP 409 `restart_required` lists the changed fields that require a restart in `fields`. HTTP 409 `reload_failed` means the monitor could not apply the configuration, for example because the new source was unavailable.
- `POST /v1/refresh`, `POST /v1/pause` and `POST /v1/resume` take `{}` to refresh sources, hold the current main node or resume selection.
- `POST /v1/route` and `POST /v1/services/{name}/route` accept `{"node":"Example","persist":false,"sessions":"keep"}`. Percent-encode the UTF-8 service name. Use `auto` to clear a pin. Persistence defaults to false. Choose `keep` or `close` for affected connections. Omitting the choice when required returns 409 with `sessions_choice_required`, `active_sessions` and `choices`, leaving the route unchanged.
- `POST /v1/check` accepts `{"node":"active","url":"https://example.org/"}`. Use `active`, `all` or an eligible node name. HTTP 200 returns `results` with `node`, `available` and nullable `latency_ms`.
- `POST /v1/paths` accepts `{"url":"https://example.org/","bytes":262144,"repeat":1,"direct":false}`. Only `url` is required. Other fields show defaults. Limit each attempt to 1–67108864 bytes and repeat 1–10 times. Only `direct: true` adds direct paths and exposes the server IP. Each attempt uses `timeout_seconds`. The whole command has a 15-minute deadline. HTTP 200 returns `results` with `path` (`node`, `direct`, `fragment`, `socks`, `mark`), `index` from `/v1/nodes` or `null`, `attempt`, `bytes`, `ttfb_ms`, `total_ms`, `kilobytes_per_second` (kB/s) and `result` (`ok`, `failed`, `timeout`, `backoff`, `unavailable`). Missing measurements are `null`. See the [CLI example](zapret.md).

JSON replies include `schema_version: 1`. Errors include a machine-readable `error` code.

- 400 `invalid_settings`, `invalid_json`, `invalid_request`, `invalid_url`, `unexpected_query`
- 401 `unauthorized`, 404 `not_found`, `unknown_node`, `unknown_service`, 405 `method_not_allowed`
- 408 `request_timeout`, 413 `body_too_large`
- 409 `restart_required`, `reload_failed`, `sessions_choice_required`, `conflicting_pins`, `no_route`, `save_failed`, `node_backoff`, `route_unavailable`, `busy`
- 503 `busy`, `unavailable`, 504 `command_timeout`

The [blocked destinations preset](routing.md) sets `routing.default` to `direct`, clears `routing.direct` and sets `routing.proxy` to `["geosite:ru-blocked","geoip:ru-blocked"]` after confirmation.

## MCP

`proxywatch mcp [--access read|control|admin] [--codemode]` uses [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) over stdio. Send one UTF-8 JSON-RPC message per line with the protocol version and client capabilities in `params._meta`. Discovery via `server/discover` is optional. Clients using MCP 2025-11-25 can start with `initialize`. See [client setup](automation.md#mcp).

The access level controls both `tools/list` and `tools/call`. Pass an object as `arguments`. Tools taking no arguments accept `{}`. Results are available as `structuredContent` and JSON text. An unavailable tool returns JSON-RPC error `-32602`. A failed operation returns `isError: true` and an `error` code.

**read** allows the following calls.

- `status`, `nodes` and `endpoints` return monitor health, node measurements and local listeners. Use the `name` alias from `nodes` as the `node` argument. A name hidden by the local API appears as `null`.
- `history` takes an optional `limit` from 1 to 500, default 20. It reads the latest local events in reverse chronological order and omits free-form messages.
- `settings_get` reads saved settings. It reports editable fields, listener ports, `proxy_auth_required`, `fixed_node` by alias, `manual_node_count`, `service_count` and `has_subscription`.

**control** is the default and adds these calls.

- `check` takes `{"node":"active","url":"https://example.org/"}`. Use `active`, `all` or a node alias. Read `results[].available` and `results[].latency_ms`.
- `paths` takes `{"url":"https://example.org/","bytes":262144,"repeat":1,"direct":false}`. Only `url` is required. The limits and results match `POST /v1/paths`. Direct tests reveal the server IP. Both network tools accept HTTP(S) URLs without embedded credentials.
- `select_node` takes `node` (an alias or `auto`), optional `persist` (default false) and optional `sessions` (`keep` or `close`). If `sessions_choice_required` returns `active_sessions` and `choices`, the route has not changed. Repeat the call with the chosen policy.
- `refresh`, `pause` and `resume` confirm acceptance. Check `status` for the outcome. `reload` confirms application of saved settings.

**admin** also allows `settings_merge`, for example `{"patch":{"timeout_seconds":5}}`. It uses the same validation and atomic merge as `configure --stdin --merge`. A successful save returns `{"saved":true,"reloaded":false}`. Apply it separately with `reload`.

The patch must contain at least one of `language`, `interval_seconds`, `reserve_interval_seconds`, `timeout_seconds`, `failure_threshold`, `refresh_seconds`, `honor_profile_update_interval`, `drain_seconds`, `freeze_backoff_seconds`, `notification_interval_seconds`, `notification_mode`, `subscription_alerts`, `connection_pacing` or `update_check_hours`. Any other key rejects the whole patch.

Each process accepts lines up to 1 MiB, four simultaneous tool calls and 120 calls per minute. Excess calls return `busy`. Cancellation suppresses the reply. An operation already submitted to the monitor can still finish. Without a running monitor you can still search for tools, read history and work with saved settings, including from Code Mode.

### Code Mode

`--codemode` limits direct MCP calls to `search` and `execute`. Without it both are available alongside the other tools. The server checks `--access` during discovery and on every nested call.

- `search` takes `{"query":"select_node"}`. Every word must occur in the tool name or localized description, ignoring case. Exact names rank first. An empty query returns all tools available inside JavaScript. Each entry in `tools` includes `name`, `description` and `inputSchema`.
- `execute` takes one asynchronous JavaScript arrow function in `code`. Call tools with `await codemode.name(args)`. An omitted argument defaults to `{}`. Neither `search` nor `execute` is available inside the function. A rejected tool call exposes its sanitized details as `error.details` in a `catch` block. For example, `sessions_choice_required` includes `active_sessions` and `choices`.
- Success returns `{result, logs}`. Returning nothing yields `null`. Failures include `error` and `logs`. The `logs` array holds strings from `console.log`, `info`, `warn` and `error`. The caller sees all logged values. Keep credentials out of the function and logs.
- For `error: "execution_failed"`, `code` identifies the reason. An uncaught JavaScript exception returns `javascript_exception` with an optional short `message`. For rejected calls, `tool` identifies the tool and `code` gives its error code. Missing and unauthorized tools both return `unknown_tool`. Diagnostics omit potentially sensitive text and names, stack traces and arguments.

Each execution gets a fresh QuickJS runtime with a 16 MiB heap limit and a 384 KiB stack limit. It has no direct file, network, process or environment access. Authorized tools can still make requests or save settings. Each execution has 30 seconds and up to 50 tool calls. The serialized response including logs must fit in 64 KiB. The respective errors are `timeout`, `call_limit` and `output_limit`. Requests already sent can still complete. Earlier changes are not rolled back.

The query, code and each tool's serialized arguments are limited to 64 KiB each. An individual nested reply can be up to 1 MiB. See the [example](automation.md#code-mode).

## Clash API

The optional listener implements a [subset of the Mihomo API](https://wiki.metacubex.one/en/api/) for [dashboards](automation.md). Set `clash_api` to `null` (default) or an object with `listen` (IP address and dedicated TCP port, e.g. `127.0.0.1:9090`) and `secret_file` (absolute path to a regular 0600 file with one Bearer token, up to 4096 characters). Restart after changes or key rotation. The listener is independent of API v1 and metrics.

Every request requires `Authorization: Bearer TOKEN`, including on loopback. Browser WebSocket upgrades also accept `?token=TOKEN`. Only CORS preflight (`OPTIONS`) is public. Cookies are unsupported.

- `GET /version`, `/configs` (read-only), `/proxies`, `/group`, `/proxies/{name}` and `/group/{name}` expose version, listener options, groups and recent node checks. URL-encode path segments. `GET /rules` summarizes routes without match values. `GET /providers/proxies` reports available quota and expiry. Combined usage is in `Download`, with `Upload` set to zero.
- `PUT /proxies/Main` or `/proxies/Service%201` with `{"name":"Node 2"}` selects a node with `sessions: keep` and `persist: false`. Only services with `own_route` can be pinned. HTTP 204 confirms the requested node is active. A conflicting pin returns 409. A 504 `selection_pending` means the monitor accepted the pin but did not confirm activation within eight seconds. Check `/proxies` again.
- `GET /proxies/{name}/delay` and `/group/{name}/delay` measure eligible nodes through the monitor. Optional `url` defaults to `check_url`. The response deadline `timeout` is in milliseconds (default 5000, range 1–60000). Monitoring restrictions and backoff still apply.
- `GET` or WebSocket on `/traffic`, `/memory`, `/connections` and `/logs` reports sampled Xray counters, Proxywatch resident memory, totals without connection records, and changes to monitor status. HTTP returns a single object for `/connections` and newline-delimited JSON for other streams. No request destinations or raw logs are exposed. The API cannot edit settings, synchronize dashboard preferences or close sessions.
- `GET /proxies/Main` includes `balance.mode` (`off` while pinned or paused). The `now` field identifies the primary node. Group delay probes respect the group’s filter. Service-only nodes stay outside the main group. Dedicated service ports appear in `/rules` as `InPort` and cannot share the dashboard port.
