English | [Русский](alerts.ru.md) | [Quick start](quickstart.md)

# Notifications, webhooks and metrics

Receive a status summary every 30 minutes by default when a notification channel is configured. Telegram sends through the active proxy. Direct SMTP provides a fallback during a total outage or if Telegram delivery fails. Alerts show UTC and the server’s local time when it differs.

In **Settings → Notifications**, choose periodic summaries or delivery only when something changes, and set the delivery interval. The first report can be sent immediately. Later changes share a report for the interval. Detailed events remain in local history. The Telegram bot sends messages to the configured chat. Paste the full token from BotFather in the form `bot_id:secret` and enter the chat ID. Proxywatch stores the credentials in `settings.json` with access limited to the account that runs the service.

For a summary every half hour, use `proxywatch configure --stdin --merge` with `{"notification_mode":"summary","notification_interval_seconds":1800}`. Use `"changes"` to send only when something changes.

## Webhooks

Replace the address and secret in this example for `configure --stdin --merge`, then restart the monitor.

```json
{"webhooks":[{"url":"https://example.org/hook","secret":"replace-me","events":["route.outage","route.recovered","endpoint.changed"],"route":"direct"}]}
```

An empty event list selects all events. Configure up to 16 HTTPS destinations. HTTP is allowed only on loopback. Delivery defaults to a direct connection. The `proxy` route waits for a working proxy. Use direct delivery for urgent outage alerts.

Events contain `id`, `type`, `at` (Unix time), `instance` and `data`. The `X-Proxywatch-Signature` header contains `t=<seconds>,v1=<hex>`. Verify HMAC-SHA256 over the decimal timestamp, a period and the original request body bytes. Check the timestamp for freshness and deduplicate by `id`. Retries follow delays of 1, 5 and 15 minutes, then one hour until the event is a day old. SQLite holds up to 512 pending deliveries, dropping the oldest first.

## Prometheus

Set `metrics_listen` to a separate loopback port such as `127.0.0.1:19091`. After starting the monitor, request metrics from the same machine. Local processes can read them without credentials. Labels use numeric indexes.

```sh
curl -fsS --noproxy '*' http://127.0.0.1:19091/metrics
```

For an outage, start with `proxywatch_node_failure_stage`. See [failure stages](checks.md) to interpret the labels.
