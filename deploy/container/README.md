# Proxywatch

Give applications one local HTTP or SOCKS5 address. Proxywatch checks your subscription nodes through Xray, routes new connections through a working reserve when the preferred node fails and switches back after recovery. You can also pin a node or choose a separate route for a service.

This image includes Proxywatch and Xray. It runs as an unprivileged user on Linux amd64, arm64 and arm/v7. Use `latest` for the current stable release or pin a version such as `1.1.0`.

## Start with Docker Compose

Save your [settings](https://nahashed.github.io/proxywatch/guide/automation.html) in a private JSON file. Keep the file outside your source tree. A subscription URL can grant access to your account.

Save this as `compose.yaml`.

```yaml
services:
  proxywatch:
    image: nahashed/proxywatch:latest
    init: true
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    volumes:
      - state:/var/lib/proxywatch
volumes:
  state:
```

```sh
docker compose run --rm -T proxywatch configure --stdin < "$HOME/proxywatch.json"
docker compose up -d
docker compose exec proxywatch proxywatch status --json
```

By default HTTP listens on `127.0.0.1:10809` and SOCKS5 on `127.0.0.1:10808` inside the container. To use these addresses from another Compose service, set its `network_mode` to `service:proxywatch`. For other network layouts, see [listeners and authentication](https://nahashed.github.io/proxywatch/guide/ports.html).

## Update

```sh
docker compose pull
docker compose up -d
```

Keep the `state` volume to preserve settings and history. Running `docker compose down -v` removes it.

[Guide](https://nahashed.github.io/proxywatch/guide/) · [Source and releases](https://github.com/nahashed/proxywatch) · [Report a problem](https://github.com/nahashed/proxywatch/issues)
