English | [Русский](routing.ru.md) | [Quick start](quickstart.md)

# Routing by node and service

## Route selection

While Proxywatch is running, choose **Select a node** in the main menu or run `pwch select "Node name"`. With open connections on other nodes, you can let them finish within `drain_seconds`, close them immediately or cancel. Automatic selection (`pwch select auto`) needs no confirmation. The menu saves the choice. Add `--persist` in the CLI to keep it across reloads and restarts.

For scripts, pass `--keep-sessions` or `--close-sessions`. Without a flag or a terminal, a busy selection leaves the route unchanged, writes a JSON error to stderr and exits with code 1. In `status --json`, each `active_sessions` entry has an `index` and a `count`. The list includes nodes still finishing connections.

Both route endpoints accept `"sessions":"keep"` or `"sessions":"close"`. Omitting it when a decision is required returns HTTP 409 with `error` set to `sessions_choice_required`, the number of affected connections in `active_sessions` and the available `choices`. A service selection affects only connections for that service. A main pin limits independent services to the same node. Conflicting pins return `conflicting_pins`. `GET /v1/nodes` reports `active_sessions` for each node.

In **Settings → Route selection**, use all nodes, exclude specific nodes from automatic selection, or pin a single node. For example, exclude a regional exit to keep failover across the remaining nodes. A pinned route waits for that node to recover if it fails. Selections persist across subscription refreshes and match exact node names.

The same options are available through `configure --stdin --merge`. Substitute the name from your subscription.

```sh
printf '%s\n' '{"fixed_node":null,"excluded_nodes":["Example exit"]}' | proxywatch configure --stdin --merge
printf '%s\n' '{"fixed_node":"Preferred exit","excluded_nodes":[]}' | proxywatch configure --stdin --merge
```

## Filter nodes by name

Use `node_filter` to narrow a large subscription for the main route. The following example selects names starting with `DE-` or `NL-` except those containing `test`. Replace the patterns with your own.

```sh
printf '%s\n' '{"node_filter":{"include":["DE-*","NL-*"],"exclude":["*test*"]}}' | pwch configure --stdin --merge
pwch reload
```

Patterns match the whole name regardless of case. An asterisk `*` matches any number of characters, including zero. All other characters are literal. Any match in `include` qualifies and an empty list accepts all names. A match in `exclude` always rules out the node. To reset a filter with `--merge`, supply two empty lists.

A service with `own_route: true` inherits the main filter. To select a separate group, add, for example, `"node_filter":{"include":["JP-*"]}` to the service object. A nonempty service filter replaces the main filter. Exact exclusions in `excluded_nodes` and a main pin still apply to every route. A pin must match every affected filter. If the groups do not overlap, keep the main route on `auto`. Both `pwch paths` and `POST /v1/check` probe only main-route nodes.

When saving, Proxywatch checks manual links or a matching cache offline. It checks a new subscription when it first receives the list. If a route has no matches, saving or reloading settings fails. On subscription refresh, Proxywatch keeps the last matching inventory. Without one, forwarding stays blocked. An empty selection never authorizes direct access.

## Experimental connection balancing

**Requests from the same application can leave through different public IP addresses.** Leave balancing off for applications that require a stable address, or pin their independent service route to a single node.

Enable round-robin selection for the two fastest healthy nodes on the main route.

```sh
printf '%s\n' '{"balance":{"mode":"round_robin","max_nodes":2}}' | proxywatch configure --stdin --merge
pwch reload
```

Use `random` for a random choice on each new connection or `off` to return to one primary. A change in pool membership leaves existing connections on their original nodes. Requests sharing a connection use the same exit. A main pin or pause suspends balancing. Independent services retain their own routes. Direct and block rules still apply.

Proxywatch ranks eligible nodes by their latest successful latency and checks pool members on the active schedule. Other reserves keep their normal schedule. After a failed check the node leaves the pool immediately, even before the usual failover threshold. If no eligible node passed its latest check, new main proxy connections are blocked. During a pool change, new service connections can briefly be blocked while Xray restores their routes.

The active node in status is still the primary for failover and diagnostics. Connection pacing applies at admission using the primary's profile. See `GET /v1/nodes` for live session and traffic counters per node.

## Direct fallback on the main ports

If keeping applications online matters more than hiding your address, open **Settings → Checks and intervals**. Add at least one [internet check](checks.md) and enable direct fallback. **Destinations will see the server’s public IP address.** To configure this in JSON, replace the example URL with a reachable endpoint you trust.

```sh
printf '%s\n' '{"internet_check_urls":["https://example.org/"],"allow_direct":true}' | pwch configure --stdin --merge
pwch reload
```

If all eligible nodes fail and a direct internet check succeeds, new connections on the same HTTP, SOCKS5 and mixed ports use the direct exit. This includes traffic normally sent through the main proxy by `routing.proxy`. Blocks and private address restrictions still apply. A pin or a pause prevents fallback. TUN stays blocked. An independent service can use the direct exit on its own ports and matching destinations only if the service also has `allow_direct: true`. If the service check fails on that path, the route stays direct and status reports `direct: true`, `available: false`. A service without permission stays blocked. Proxywatch rechecks service routes when a node recovers.

If internet checks fail, Proxywatch stops forwarding. Once a node recovers, new connections use the proxy again. Already established direct streams can finish, even when `drain_seconds` is zero. Set the top-level `allow_direct` to `false` to disable this behavior.

## Routing and services

Open **Settings → Routing and services**. By default, all client connections use the main proxy. If the shared Xray cannot start, forwarding stops to keep the rules in force. By default, losing every eligible node also stops forwarding to direct destinations and services.

For example, an app can use one proxy port to reach a private API directly, block telemetry and reach OpenAI through a separately checked node. Save the following example as `changes.json`, substitute your destinations and run `proxywatch configure --stdin --merge < changes.json`. This replaces the listed rule arrays and services. Run `pwch reload` to apply the rules.

```json
{
  "engine_mode": "single",
  "routing": {
    "default": "proxy",
    "block": ["domain:telemetry.example.org"],
    "proxy": ["full:external.example.org"],
    "direct": ["10.20.30.40", "domain:billing.example.org"]
  },
  "services": [
    {
      "name": "OpenAI",
      "check_url": "https://openai.com/",
      "interval_seconds": 300,
      "domains": ["domain:openai.com", "domain:chatgpt.com", "domain:oaistatic.com", "domain:oaiusercontent.com"],
      "own_route": true,
      "allow_direct": false
    }
  ]
}
```

**Rule order.** The first matching rule wins. Proxywatch checks `block`, then independent services in configuration order, then `proxy`, then `direct`. Unmatched connections follow `routing.default` (`proxy` or `direct`). A direct connection exposes the server’s IP to the destination. To reach a private address directly, list its IP or CIDR in `routing.direct`. Grant access only to networks your proxy clients should reach.

- Match a hostname and its subdomains with `domain:`, or an exact hostname with `full:`. Other domain prefixes include `keyword:`, `regexp:` and `geosite:`. Pass the hostname to the proxy with `socks5h://` in curl. If clients send IP addresses, consider [domain detection](ports.md#domain-detection). Xray checks the full syntax of regular expressions when it starts.
- Both global rules and service `domains` accept IP addresses, CIDR ranges and `geoip:`. Only global rules accept destination ports such as `port:443` or `port:8000-8099`. A match on any one entry is enough.

**Geo categories.** Point `geo_dir` at an absolute directory containing `geosite.dat` or `geoip.dat`, or let the geo updater download them first. In a rule list or **Service domains and networks**, select **Choose a geo category**. Enter part of a name such as `tube` to find `geosite:youtube`, or leave the search blank to browse all local categories.

When you add a preset, Proxywatch uses its `geosite:` category if present. If the file or category is missing, it uses a short built-in list of domains. You can edit the result. Adding a file later leaves saved rules unchanged.

Prefer domains for most services. Content delivery networks use different IP addresses across regions and may share addresses between services. Use address lists only for services with their own networks. The Telegram preset includes [Telegram's IPv4 and IPv6 ranges](https://core.telegram.org/resources/cidr.txt) because clients can connect by IP without sending a hostname. These ranges are bundled with Proxywatch.

**Service checks.** Add up to 16 services with distinct names. Choose OpenAI, Claude, Gemini, Telegram, YouTube or Instagram to start with suggested domains, or enter your own. Each service has a check URL and an interval in seconds. Open **Services** to see the last result and selected route. History, Telegram and email show the previous route, the new route and the reason for the change. For example, a failed service check on one node is reported separately from an outage affecting all nodes.

- With `own_route: false`, Proxywatch checks the main node without changing traffic routing. Existing `diagnostic_urls` still work.
- With `own_route: true`, the service needs at least one domain or network rule, or a dedicated port. Proxywatch chooses a preferred node for this service, switches to a working backup when needed and returns when the preferred node recovers. Set `allow_direct` to `true` only if Proxywatch may try a direct connection when all eligible nodes fail the service check.

For a service with its own route, Proxywatch keeps the current node until it fails `failure_threshold` checks in a row. After the first failure, retries use the main route’s `interval_seconds`. A successful check resets the count and restores the service’s normal interval. A removed or excluded node is no longer eligible, even before the threshold is reached.

## Domains by route

In **Settings → Routing and services → Domains by route**, search for part of a domain name to find matching entries, including those inside collapsed geo categories. The search shows the route and category for each match. It scans the rule text locally without resolving hostnames or testing connections.

```sh
pwch routes
pwch routes --expand
pwch routes --json --expand
```

The CLI lists saved rules in first-match order alongside the latest recorded exits. Apply pending changes before comparing them to live traffic. Services that only check availability have no separate rule. A stopped monitor reports `stopped` instead of its old exit.

`--json` returns an ordered array. Each route has a `kind`, configured `policy`, current `destination`, optional `node`, `service` and `listen` values, and an `entries` array. Each entry keeps the original `rule`. For `geosite:` and `geoip:`, `count` gives the number of matching domains or networks. A missing category or unreadable record has a null count. Add `--expand` to stream `members` with their match prefixes or CIDR ranges from the local files. The output can contain private domain and node names.

## Dedicated service ports

Give two applications separate ports to reach the same destination through different routes. Under **Settings → Routing and services**, choose a service, select an independent route and open **Dedicated ports**. Enter 0 in the menu to disable a port. In JSON, omit the unused key or set it to `null`.

In this example, use `http://127.0.0.1:18081` for the first app and `socks5h://127.0.0.1:18082` for the second. Replace both node names and check URLs. Applying the example with `pwch configure --stdin --merge` replaces the entire `services` array. Include every service you want to keep.

```json
{
  "services": [
    {
      "name": "Work",
      "check_url": "https://example.org/",
      "interval_seconds": 60,
      "own_route": true,
      "fixed_node": "Node A",
      "listen": {"http_port": 18081}
    },
    {
      "name": "Media",
      "check_url": "https://example.org/",
      "interval_seconds": 60,
      "own_route": true,
      "fixed_node": "Node B",
      "listen": {"socks_port": 18082}
    }
  ]
}
```

Restart the monitor. Both ports share the main `listen_address` and `proxy_auth`. One service can accept both HTTP and SOCKS5 on distinct available ports. Keep at least one main listener enabled.

The `routing.block` rules run first. All remaining traffic on a dedicated port follows that service regardless of domain or global `proxy` and `direct` rules. Add `domains` to route matching requests from the main listeners through the service too. Omit `fixed_node` for automatic failover. If the pinned node fails, the port waits for recovery unless you enable `allow_direct`. It never switches to another node. A permitted direct fallback applies to every destination on that service port.

After a restart, wait for the dedicated service to report availability in `status --json`. The main route can be healthy while the first service check is still running.

## Update geo data

Automatic downloads are off by default. To use them, add `geo_update` to your settings. The following example uses placeholder URLs. Replace both with HTTPS URLs from a provider you trust. The checksum verifies the downloaded bytes. It cannot detect a compromised provider that publishes a matching checksum.

```json
{
  "geo_update": {
    "sources": [
      {
        "file": "geoip.dat",
        "url": "https://example.invalid/geoip.dat",
        "sha256_url": "https://example.invalid/geoip.dat.sha256sum"
      }
    ],
    "interval_hours": 24,
    "route": "proxy"
  }
}
```

1. Configure one source for each required file, `geoip.dat` or `geosite.dat`. By default Proxywatch creates `geo` in the settings directory. To use an existing directory, set `geo_dir` to its absolute path. Use a directory and files owned by the service account. Grant directory write access only to the owner. Use regular files without symbolic or hard links.
2. Restart Proxywatch. With `proxy` (the default), downloads wait for an active node and use its private probe connection. If you need geo rules on a new installation, download the files before enabling the rules so Xray can start. Choose `direct` to bypass the proxy or `auto` to permit direct fallback if the node is unavailable or the download fails. Both options can reveal the server IP to the source.
3. Check `pwch status --json`. After a successful check, `geo_update.success` is true. Proxywatch verifies all downloads before replacing each changed file atomically. An unchanged file keeps its existing contents and permissions. A checksum mismatch leaves the previous files in place.
4. If `geo_update.restart_required` is true, the files will take effect in full when Xray next starts. Proxywatch keeps the existing tunnels open and shows a reminder in the menu. A settings reload alone does not reliably refresh geo data.

## Proxy blocked destinations in Russia

**Unmatched traffic goes directly to its destination and exposes the server IP.** The preset uses a list of domains and IP networks. It cannot detect whether a specific request would be blocked. A missing entry goes direct. Keep the default proxy route if you need all traffic to stay in the tunnel.

1. Choose a trusted data source. The [Runet Freedom rules](https://github.com/runetfreedom/russia-v2ray-rules-dat) include both `geosite:ru-blocked` and `geoip:ru-blocked`. The example below updates the files through a working proxy. Set `geo_dir` to a directory owned by the service. Start with the default proxy route and wait for both files.
2. In **Settings → Routing and services**, choose **Preset: proxy blocked destinations in Russia**. Confirm direct access, save and restart after the first download. This replaces both the proxy and direct lists. Block rules and service routes keep priority. The two lists match the domain supplied to the proxy or an IP supplied by the client.
3. To return to proxy-only routing for unmatched destinations, set the default route back to **Main proxy**. Review independent service permissions separately.

```json
{
  "geo_update": {
    "interval_hours": 24,
    "route": "proxy",
    "sources": [
      {
        "file": "geoip.dat",
        "url": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat",
        "sha256_url": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum"
      },
      {
        "file": "geosite.dat",
        "url": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat",
        "sha256_url": "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum"
      }
    ]
  }
}
```
