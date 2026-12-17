English | [Русский](alerts.ru.md) | [Quick start](quickstart.md)

# Notifications, webhooks and metrics

Receive a status summary every 30 minutes by default when a notification channel is configured. Telegram sends through the active proxy. Direct SMTP provides a fallback during a total outage or if Telegram delivery fails. Alerts show UTC and the server’s local time when it differs.

In **Settings → Notifications**, choose periodic summaries or delivery only when something changes, and set the delivery interval. The first report can be sent immediately. Later changes share a report for the interval. Detailed events remain in local history. The Telegram bot sends messages to the configured chat. Paste the full token from BotFather in the form `bot_id:secret` and enter the chat ID. Proxywatch stores the credentials in `settings.json` with access limited to the account that runs the service.

For a summary every half hour, use `proxywatch configure --stdin --merge` with `{"notification_mode":"summary","notification_interval_seconds":1800}`. Use `"changes"` to send only when something changes.

A change to the main direct fallback emits `route.direct` when it starts, `route.proxy` when a node recovers or `route.blocked` when forwarding stops. Summaries show the current route. Telegram still requires a working proxy. Configure SMTP for delivery during an outage.

## Control from Telegram

By default the bot only sends alerts. To enable control, use a dedicated bot, a numeric chat ID and **Settings → Notifications**. Prefer a private chat. In a group, every member who can interact with the bot can control the proxy.

For an existing alert bot, enable control and reload the service with these commands.

```sh
printf '%s\n' '{"telegram":{"control":true}}' | pwch configure --stdin --merge
pwch reload
```

Open **Status** or **Nodes** under an alert, or send `/status` or `/nodes`. Status shows the current route and lets you refresh subscriptions, pause or resume switching, and restore automatic selection. The node list shows the stage of a failed check when known. Select a node to route new connections through it. If other connections are open, **Keep** lets them finish within `drain_seconds` and **Close** disconnects them immediately. Confirm in the same account within five minutes. Open a new menu if the buttons expire. Chat actions never rewrite the saved configuration.

Control uses [Bot API long polling](https://core.telegram.org/bots/api#getupdates) through the same active proxy as alerts. When all routes fail, control waits for recovery. A webhook or another client polling the same bot can cause a conflict. Proxywatch reports the conflict and stops polling. Alerts continue without buttons. Resolve the conflict and run `pwch reload` to resume polling, even if the settings are unchanged. To return to alerts only, set `telegram.control` to `false` and reload.

## Webhooks

Replace the address and secret in this example for `configure --stdin --merge`, then run `pwch reload`.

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

## Use the monitoring templates

The repository includes [seven Prometheus alerts](https://github.com/nahashed/proxywatch/blob/main/deploy/monitoring/proxywatch.rules.yml) and a [Grafana dashboard](https://github.com/nahashed/proxywatch/blob/main/deploy/monitoring/proxywatch.json). Proxywatch installs neither tool. Both templates expect the scrape job name `proxywatch`.

1. Set `metrics_listen` as above and restart Proxywatch. Run the scraper in the same network namespace. A separate container has its own loopback interface.
2. Copy `proxywatch.rules.yml` into the Prometheus rules directory. Merge these entries into your Prometheus configuration, adjusting the path and port as needed.

```yaml
rule_files:
  - /etc/prometheus/rules/proxywatch.rules.yml

scrape_configs:
  - job_name: proxywatch
    static_configs:
      - targets: ["127.0.0.1:19091"]
```

3. Run `promtool check config /etc/prometheus/prometheus.yml` and reload Prometheus. Check that `up{job="proxywatch"}` returns 1 for each target. Give each target a distinct `instance` label if you override the default host and port. To receive notifications, route the alerts through your existing Alertmanager.
4. In Grafana, import `proxywatch.json`. Select a Prometheus data source and an instance at the top of the dashboard. The overview shows the current route, node states, failure stages, latency, traffic and connection pacing. Optional checks and subscription fields show no data until Proxywatch reports them.

### What triggers an alert?

- **Critical** alerts fire after two minutes of failed scrapes or two minutes without an active node while scrapes succeed. An empty inventory also counts as a missing route.
- **Warning** alerts cover an unavailable service for five minutes while the main route is active, at least five estimated switches in 15 minutes for two minutes, or a webhook queue that stays nonempty for an hour.
- **Subscription warnings** fire after ten minutes with at least 90% of the quota used or less than seven days left, including expired subscriptions. Missing provider fields skip the corresponding check.

Tune the thresholds to your check intervals. Node, service and diagnostic indices can change when the inventory changes. Webhooks count toward the total delivery queue. Identical node profiles can share traffic counters, so use the provider’s totals for billing.
