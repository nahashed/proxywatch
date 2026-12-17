English | [Русский](checks.ru.md) | [Quick start](quickstart.md)

# Health checks and failure stages

Proxywatch selects the node with the fastest successful HTTP check as the preferred route. By default, Proxywatch checks the active node every 30 seconds and reserves every 15 minutes. After three consecutive failures it checks the reserves immediately. When the preferred node recovers, new connections return to it. If all nodes fail, forwarding stops by default. You can enable [direct fallback](routing.md) for your main proxy ports.

## Check your internet connection

In **Settings → Checks and intervals**, add one to four HTTP or HTTPS addresses you normally reach without a proxy. Leave the list empty to disable direct checks. Pick independent sites that do not require a login. Their operators will see your public IP. Private addresses require an explicit direct rule.

```json
{"internet_check_urls":["https://example.org/"]}
```

When no eligible node can carry traffic, Proxywatch checks the addresses in parallel without following redirects. One 2xx or 3xx response means the internet is reachable. If all checks fail, Proxywatch preserves the previous node observations and retry delays and checks again at the active interval. The history, event stream and webhooks record `internet.down` and `internet.up` once per transition. A problem with the selected sites can look like an internet outage.

## Check additional resources

Under **Checks and intervals**, select additional resources or add your own URLs. Press Enter to keep the suggested interval. For example, set Gemini to `86400` seconds to check it once a day while the primary Telegram check runs every `30` seconds. Open **Details** for the additional results. The primary check controls failover.

In `diagnostic_urls`, a URL string uses the primary check interval. An object with `interval_seconds` sets an interval for that resource. For example, use this JSON with `--merge`.

```json
{"diagnostic_urls":["https://example.org/",{"url":"https://gemini.google.com/","interval_seconds":86400}]}
```

## Diagnosing a failed node

Open **Nodes** or inspect `GET /v1/nodes`. The `failure_stage` field describes the most recent probe. A successful probe clears it.

- `address` means the node address could not be resolved or a TCP connection to it failed. Check the hostname, port and server. Proxywatch skips the TCP test for UDP transports.
- `handshake` means the control request through the node failed too. Check credentials, TLS and transport settings.
- `target` means the control request worked. Check the selected resource or its URL.
- `volume` means a small request worked but the larger transfer failed. Try the same file through another node.

These observations alone cannot establish why traffic failed. Proxywatch requests `control_url` through the same node only when the primary check fails. Its default is `https://www.gstatic.com/generate_204`. Choose another independent URL if that service is unavailable.

To check sustained downloads, merge the following settings after replacing the example URL with a file you control. Use a successful HTTP response with at least the specified number of bytes and no redirects.

```json
{"volume_check":{"url":"https://example.org/test.bin","bytes":262144,"interval_seconds":900}}
```

The next scheduled probe after the interval reads up to 256 KiB within the request timeout. This traffic counts toward node usage. Set `volume_check` to `null` to disable it (the default). After a confirmed handshake or volume failure, `freeze_backoff_seconds` delays retries by 120 seconds, then 600 seconds until recovery. Use `[]` to disable the delay.

Add `"min_kbps": 800` to reject transfers below 800 kilobits per second (100 kB/s). The average includes connection setup and the time to read the requested bytes. A short body, timeout, non-2xx response or low speed fails at the `volume` stage. Without a threshold, only the existing size, status and timeout checks apply.

A service can require its own sample after a successful header check. Add this field to the service object.

```json
{"volume_check":{"url":"https://example.org/test.bin","bytes":262144,"min_kbps":800}}
```

Each candidate uses the same path for both requests. The service interval sets the cadence. A slow path drops out of this scan. An independent service tries its remaining candidates in the usual order, respecting fixed nodes and direct access permissions. The result does not freeze the node for other services. Budget for a sample per candidate, including during the initial scan.

To resolve node addresses over HTTPS, set `resolve_doh` to an HTTPS resolver URL accepting DNS wire messages by POST. The default is `null`. Proxywatch preserves TLS server names, tries IPv4 before IPv6 and refreshes cached answers by TTL. An unresolved node stays unavailable. The resolver’s own hostname still uses system DNS.

The `failure_stage` array in `status --json` contains each node’s index and stage. Alerts, history, the `node.down` webhook and the `proxywatch_node_failure_stage` metric also report the stage.
