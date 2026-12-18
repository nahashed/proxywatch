English | [Русский](alerts.ru.md) | [Quick start](quickstart.md)

# Notifications, webhooks and metrics

Receive a status summary every 30 minutes by default when a notification channel is configured. Telegram sends through the active proxy. Direct SMTP provides a fallback during a total outage or if Telegram delivery fails.

In **Settings → Notifications**, choose periodic summaries or delivery only when something changes, and set the delivery interval. The first report can be sent immediately. Later changes share a report for the interval. Detailed events remain in local history. The Telegram bot sends messages to the configured chat. Paste the full token from BotFather in the form `bot_id:secret` and enter the chat ID. Proxywatch stores the credentials in `settings.json` with access limited to the account that runs the service.

For a summary every half hour, use `proxywatch configure --stdin --merge` with `{"notification_mode":"summary","notification_interval_seconds":1800}`. Use `"changes"` to send only when something changes.

A change to the main direct fallback emits `route.direct` when it starts, `route.proxy` when a node recovers or `route.blocked` when forwarding stops. Summaries show the current route. Telegram still requires a working proxy. Configure SMTP for delivery during an outage.

## Alert time zone

Telegram and email show each timestamp on one line, for example `2026-12-18 08:15 MSK (UTC+03:00)`. By default, `time_zone` is `null`. Proxywatch uses the system time zone and falls back to UTC if it cannot determine the zone.

Under **Settings → Installation, language and Xray → Alert time zone**, enter an installed zone name such as `Europe/Moscow` or a POSIX rule. On a router without a time zone database, use `MSK-3` for Moscow time. To restore system time, clear the field or set `time_zone` to `null`. Proxywatch rejects unknown values before saving.

```sh
printf '%s\n' '{"time_zone":"MSK-3"}' | pwch configure --stdin --merge
pwch reload
```

## Control from Telegram

By default the bot only sends alerts. Under **Settings → Notifications**, enter a numeric chat ID and enable control. Leave sharing off if you control just one instance. Prefer a private chat. In a group, every member who can interact with the bot can control the proxy.

For an existing alert bot, enable control and reload the service with these commands.

```sh
printf '%s\n' '{"telegram":{"control":true}}' | pwch configure --stdin --merge
pwch reload
```

Open **Status** or **Nodes** under an alert, or send `/status` or `/nodes`. **Status** shows the current route. Choose **Auto** to restore automatic node selection, **Refresh** to fetch the subscription again, or **Pause** and **Resume** to control automatic switching.

Each node has its own row. Two buttons share a row only when both labels are at most 12 characters long. The node list shows the stage of a failed check when known. Select a node to route new connections through it. If other connections are open, **Keep** lets them finish within `drain_seconds` and **Close** disconnects them immediately. Confirm in the same account within five minutes. Open a new menu if the buttons expire. Chat actions never rewrite the saved configuration.

### Choose a route for one service

Open **Services** in **Status** or send `/services` to see the current route and last check for each service. Only services with `own_route: true` have a button. The others follow the main route.

Tap a service to see the nodes allowed by its filter, exclusions and any fixed main route. Choose a node or use **Auto** to clear just that service’s pin. **Back** returns to the list. If asked, choose **Keep** or **Close** for that service’s open connections. The buttons expire after five minutes and only the account that opened the panel can use them once. The change leaves other routes and the settings file untouched.

With `allow_direct: true`, the service can use a direct connection when its fixed node fails. The list shows the route separately from the check result, so a direct route can still show a failed check.

### One bot for several instances

Use shared mode to control several servers from the same bot. Each instance reads only commands from its configured chat. You can use one private chat for all of them or assign different chats.

1. Give each instance a distinct `instance_name`. Proxywatch cannot detect duplicate names on other machines.
2. Upgrade all instances that receive commands to 1.11.0 or later. Use the same bot token on each. Disconnect other programs that read the bot’s updates and remove any Telegram webhook.
3. In **Settings → Notifications**, enable control and answer **Yes** to sharing on each instance. For a bot already configured for alerts, run the following on each machine.

```sh
printf '%s\n' '{"telegram":{"control":true,"shared":true}}' | pwch configure --stdin --merge
pwch reload
```

- `/status`, `/nodes` and `/services` ask every instance in your chat for a panel. Check the name in the header before choosing a node.
- `/status ct7` matches both `ct707` and `ct717`. Use `/nodes ct717` or `/services ct717` to ask just one instance. Matching ignores case. In groups you can also address the bot by its Telegram username.
- Buttons under a panel or alert go back to the instance that sent it. On older, unlabelled menus, **Status** and **Nodes** reach all instances. Open a fresh panel for other actions.

Allow a few seconds for the first reply. After a button press, the selected instance polls more often for one minute. A slow connection or several servers polling together can push the wait past 10 seconds. An instance that cannot poll during the 30-second delivery window may miss a command. After a restart, queued commands are skipped. If a reply is missing, check `/status` before repeating an action.

Use up to five or six instances per bot. Split larger fleets across bots. Telegram limits groups to 20 messages per minute per bot, so prefer a private chat.

### Troubleshooting control

Proxywatch polls the [Bot API](https://core.telegram.org/bots/api#getupdates) through the active proxy. An instance without a working proxy cannot respond until it recovers. The others keep working.

A Telegram webhook stops polling. Sharing a token with an instance running 1.10.0 or with sharing off can stop control on that instance. Check `telegram_control` in `pwch status --json`. In `conflict`, alerts continue without buttons. Resolve the conflict and run `pwch reload` even if settings have not changed. To return to alerts only, set both `telegram.shared` and `telegram.control` to `false` and reload.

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
