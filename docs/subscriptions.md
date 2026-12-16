English | [Русский](subscriptions.ru.md) | [Quick start](quickstart.md)

# Subscriptions and node links

Import VLESS, VMess AEAD, Trojan, Shadowsocks (AEAD and 2022), Hysteria2, SOCKS5, HTTP, and [WireGuard](#wireguard). Links from Remnawave, Marzban, and 3x-ui (X-UI) work when the panel serves a supported format.

In **Settings → Subscription and node links**, you can add nodes one at a time, with or without a subscription. Give each node a unique name. The menu hides the links as you enter them. Keep your settings file and subscription cache private.

Proxywatch detects the format automatically. The menu and `configure --stdin` support the following options.

- `subscription_format` accepts `auto`, `mihomo` (YAML with a `proxies` array), `xray-json`, or `links` (plain text or Base64, one link per line).
- `manual_links` adds an array of `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `socks5://`, `http://`, `wireguard://`, or `wg://` links. Leave `subscription_url` empty to use only manual nodes.
- `fallback_subscription_urls` lists up to eight backup URLs. If the primary source fails or returns no usable nodes, Proxywatch tries the backups in order. If all sources fail, it retains the last working list for the same settings.
- `subscription_user_agent` sets the User-Agent header. Use `null` to restore the default. For Remnawave Xray JSON, use a URL such as `https://example.invalid/<shortUuid>/json` or a subscription response rule based on User-Agent. With HWID enabled, use trusted HTTPS URLs only. Each origin gets its own automatic ID. A manual ID goes to every configured source.

The menu and `GET /v1/nodes` warn about the `randomized` client fingerprint and TLS profiles without a client fingerprint. These settings can cause connection problems on some networks. Proxywatch keeps the profile and its settings unchanged. The missing fingerprint warning does not apply to Hysteria2.

A profile with certificate verification disabled (`skip-cert-verify: true` or `allowInsecure: true`) is skipped. For Mihomo, the menu and `skipped[].reason` in `GET /v1/nodes` identify the setting. If a Remnawave panel loses certificate pinning when it converts to Mihomo, ask the provider for Xray JSON or use its `/json` URL. Confirm that the returned profile verifies the certificate.

For an Xray object or array, Proxywatch selects one proxy per profile. It also imports up to seven additional proxies linked by `streamSettings.sockopt.dialerProxy` in the same profile. Proxywatch validates every hop and skips the entire chain if a tag is missing, ambiguous or cyclic, or a hop disables certificate checks. Proxywatch ignores the provider’s listeners, DNS and routing rules.

Supported transports include RAW/TCP, WebSocket, HTTPUpgrade, gRPC, and XHTTP with compatible TLS or REALITY settings. VLESS Encryption can also protect the connection without TLS or REALITY. Hysteria2 supports Salamander and port hopping.

## SOCKS5 and HTTP upstream proxies

Add a link to `manual_links` or supply it in a plain or Base64 subscription. An HTTP link **inside the list** denotes an HTTP CONNECT proxy. The separate `subscription_url` field still identifies the list to download. Proxywatch checks these nodes and switches between them like other nodes.

```json
{
  "manual_links": [
    "socks5://proxy.example.invalid:1080#Local%20SOCKS",
    "http://nahashed:example%40password@proxy.example.invalid:8080#Office"
  ]
}
```

Specify a port and put IPv6 addresses in brackets. Omit the entire `username:password@` section for anonymous access. Percent-encode special characters in each field, for example `%40` for `@` and `%23` for `#`. SOCKS5 limits each credential to 255 bytes. HTTP usernames cannot contain a colon. Paths, query parameters and TLS to the proxy are unsupported. Use a public label after `#`. Without a label, Proxywatch generates a stable name from the protocol and a short hash of the host and port.

**Use a trusted local or protected connection.** These protocols send proxy credentials without encryption, even when the destination uses HTTPS. The proxy must support TCP connections to your check URL and intended destinations. HTTP CONNECT does not carry UDP. Proxywatch also accepts simple Mihomo entries with `type: socks5` or `type: http` and optional `username` and `password`. It rejects entries requesting TLS or custom headers to avoid losing those protections.

## WireGuard

Import a local [wg-quick](https://man7.org/linux/man-pages/man8/wg-quick.8.html) profile as a manual node. The file name without the extension becomes the node name.

```sh
proxywatch configure --wireguard ./office.conf
```

The command appends a self-contained entry to `manual_links`. Existing settings remain in place. A duplicate manual name or an invalid profile leaves the file unchanged. Run `pwch reload` if the monitor is already running. Otherwise start it as usual. Changes to the original profile do not update the saved copy. Both files contain key material. Protect them like passwords.

Xray runs [WireGuard in user space](https://xtls.github.io/en/config/outbounds/wireguard.html) without root. The importer reads the interface addresses, keys, MTU and peers. It never runs hooks, changes the host DNS settings or installs routes. Peer `AllowedIPs` determine which destinations the node can reach, including check URLs. WireGuard uses UDP, so Proxywatch skips the TCP `address` stage.

Standard WireGuard [can be identified and blocked in Russia](https://amnezia.org/ru/blog/vpn-protocols-and-how-they-differ). This importer supports standard WireGuard only. Use a profile without AmneziaWG extensions.

For subscriptions or manual entry, use `wireguard://` or `wg://` links. Mihomo subscriptions can also supply `type: wireguard`. See [accepted fields](reference.md#wireguard).

## Network interface nodes

On Linux, use an existing VPN interface as a manual node with `interface://awg0#Office`. See [interface nodes and local SOCKS5 adapters](interfaces.md).

## Device identification

For providers that require device identification, set `subscription_hwid` to `true` for an automatic ID scoped to the provider origin and derived from the Linux machine ID or a persistent local seed on Android and macOS, or to a custom string such as `"my-x-hwid-01"`. Automatic IDs are 64 hexadecimal characters (HMAC-SHA256). A custom ID accepts 10 to 64 ASCII letters, digits, hyphens, or equals signs. Use custom values where you have permission to assign the identifier.

HWID is off by default. Enabling it sends `x-hwid`, the OS (`x-device-os`), its version when available (`x-ver-os`) and the device model (`x-device-model`) to each configured subscription source over HTTPS. **The device model defaults to the installation name.** Set `device_model` to a different label before enabling HWID if you prefer to keep that name private.

## Subscription updates and alerts

After adding a subscription URL, open **Settings → Subscription and node links → Subscription updates and alerts**. The **Details** screen shows the plan name, data usage and limit, expiry date, next data reset and notices when the provider supplies them.

Use `refresh_route` to choose how Proxywatch downloads the subscription. This setting affects only subscription requests.

- `auto` (default) tries the active proxy first. It can connect directly if no route is active or the download fails.
- `direct` always connects directly to the provider.
- `proxy` requires a working route and never connects directly. To start in this mode, add a working node to `manual_links` or keep a valid cached node list for this subscription. Without either, Proxywatch cannot fetch the first list.

By default, Proxywatch reads `profile-update-interval` in hours and limits the interval to between 5 minutes and 30 days. If the header is missing or `honor_profile_update_interval` is `false`, it uses `refresh_seconds`.

Subscription alerts arrive separately from node summaries. They use the same delivery interval and channels. By default, Proxywatch warns you a week, three days and one day before expiry and at 80% and 95% of your data limit. If usage jumps from 75% to 97% between updates, only the 95% alert fires. The same rule applies to expiry reminders. Proxywatch also alerts you when the provider posts a new notice or rejects the device.

These are the default thresholds for `configure --stdin --merge`. Each list accepts up to 32 distinct integers (1–3650 days or 1–100 percent). Set either list to `[]` to disable that type of reminder.

```json
{"subscription_alerts":{"expire_days":[7,3,1],"traffic_percent":[80,95]}}
```
