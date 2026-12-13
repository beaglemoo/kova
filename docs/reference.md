# Configuration and API reference

[Training exclusions and optional CrowdSec decisions](training-exclusions.md)

Kova embeds Caddy's standard modules plus the Kova app and middleware, Coraza and the CrowdSec HTTP bouncer. Use Caddyfile syntax. Only the bundled binary includes all of these by default. Check with `kova list-modules --versions`.

## Global options

```caddyfile
{
    kova_console {
        listen 127.0.0.1:9090
        data_dir /var/lib/kova
        max_clients 10000
        train_hours 24
        model_url http://127.0.0.1:8843/v1
        model Qwen3.5-9B-MLX-4bit
        webhook https://alerts.example.org/kova
    }
}
```

| Option | Meaning |
|---|---|
| listen | Loopback IP and port only. Default 127.0.0.1:9090. |
| data_dir | Absolute private writable path. Defaults to kova under Caddy's app data directory. Use one process per directory. |
| max_clients | Per-service client ceiling, 1 to 1,000,000. Default 10,000. Old clients are evicted. Restart to change. Monitor memory before raising. |
| train_hours | Omit to disable scheduling. An integer from 1 to 8,760 stages a new candidate at that interval. The timer starts at server start or reload. No automatic promotion. |
| model_url and model | Optional pair. OpenAI-compatible base including /v1 and exact model identifier. |
| webhook | Optional JSON POST URL. Integrations require HTTPS or loopback HTTP. Redirects are refused. Treat the URL as sensitive. |

Environment variables are read on start. Use a protected environment file. Restart after rotation.

| Variable | Purpose |
|---|---|
| KOVA_TOKEN | Console and API bearer token, minimum 24 characters. Generate 32 random bytes in hex. |
| KOVA_CONSOLE | CLI destination IP and port, loopback only. Defaults to 127.0.0.1:9090. |
| KOVA_MODEL_KEY | Optional inference bearer token. |
| KOVA_WEBHOOK_TOKEN | Optional alert bearer token. |
| KOVA_TOPIC | Topic field for an ntfy-style JSON receiver. |

## HTTP policy

`kova <service> <rpm>` goes inside a site before `reverse_proxy`. Use 1–64 ASCII characters for the ID, starting with a letter or digit and continuing with letters, digits, dots, underscores or hyphens. RPM is an integer from 1 to 10,000,000. Its purpose is to corroborate suspicious activity. It is not a hard capacity limit. The same ID must use the same rate everywhere.

For Coraza, add `order coraza_waf first` to the global block and insert the following inside the site. Start with detection only. Test legitimate requests and tune rules before changing SecRuleEngine to On.

```caddyfile
coraza_waf {
    load_owasp_crs
    directives `
        Include @coraza.conf-recommended
        SecRuleEngine DetectionOnly
        Include @crs-setup.conf.example
        Include @owasp_crs/*.conf
    `
}
```

The WAF may buffer or inspect bodies and log sensitive details independently. Early rule denials do not appear as learned decisions. Test body limits, streaming and exclusions on staging. See [Coraza connector documentation](https://github.com/corazawaf/coraza-caddy).

For CrowdSec use a dedicated bouncer key and reachable Local API. Add the following inside the global block alongside kova_console. Protect any adapted configuration and autosave files since Caddyfile environment expansion can include credentials.

```caddyfile
crowdsec {
    api_url http://127.0.0.1:8080
    api_key {$CROWDSEC_API_KEY}
    ticker_interval 15s
}
```

Choose a separate LAPI port if using the loopback demo. Explicitly order site handlers with a route.

```caddyfile
route {
    crowdsec
    kova app 120
    reverse_proxy 127.0.0.1:8100
}
```

This consumes external decisions. Kova does not submit learned IP bans to CrowdSec. Review [upstream bouncer settings](https://github.com/hslatman/caddy-crowdsec-bouncer) separately. The module is bundled, but a live LAPI is not required by the demo.

## Operator commands and HTTP

The CLI uses the same local API. Run the binary with `--version` for the Kova release, `help` for inherited Caddy commands, and `run --config /etc/kova/Caddyfile` for the foreground server. Use GET for state and metrics. All operations below require the Authorization header with Bearer followed by the token. For POST use a single JSON object, at most 4 KiB.

| CLI after kova | HTTP | Required JSON fields |
|---|---|---|
| status or models | GET /api/state | None. CLI omits events. |
| train app | POST /api/train | service |
| replay app | POST /api/replay | service |
| promote app | POST /api/promote | service |
| rollback app | POST /api/rollback | service |
| mode app shadow | POST /api/mode | service, mode |
| feedback app ID benign | POST /api/feedback | service, id, label (benign or threat) |
| explain app ID | POST /api/explain | service, id |
| Metrics scrape | GET /metrics | None |

```sh
curl -fsS -H "Authorization: Bearer $KOVA_TOKEN" http://127.0.0.1:9090/api/state
curl -fsS -H "Authorization: Bearer $KOVA_TOKEN" -H 'Content-Type: application/json' \
  -d '{"service":"demo","mode":"observe"}' http://127.0.0.1:9090/api/mode
```

State includes services, events, model, release version, uptime in seconds, dropped records and background failures. Each candidate includes training and calibration counts, test size, forest flags, quantile flags, rate flags and combined counts. POST success returns a message. Errors have an error field. Check 400 for malformed requests, 401 for token mismatch, 404 for missing resources, 409 for unavailable operations, 429 for a busy analyst and 503 for storage failure. If saving a change fails, verify in-memory state before restarting.

## Monitoring and alerts

Example for a Prometheus instance running on the same host. The credentials file should contain just the operator token. Protect access to the file and scrape process.

```yaml
scrape_configs:
  - job_name: kova
    authorization:
      credentials_file: /etc/prometheus/kova-token
    static_configs:
      - targets: ['127.0.0.1:9090']
```

Graph `rate(kova_requests_total[5m])`, `increase(kova_blocked_total[1h])` and `kova_model_version` by service. Alert on increases in `kova_dropped_total` or `kova_background_errors_total`. Other series include kova_clients, kova_samples, kova_rpm, kova_flagged_total and kova_limited_total. Counters reset on process restart.

Limit and block events enqueue one notification per service per minute at most. JSON includes content, message, title, topic and priority. Use a Discord-compatible webhook, a Gotify message receiver or an ntfy JSON endpoint with the required authentication, or adapt the object through a local relay. Check receiver acceptance before relying on notifications. Delivery is best effort, with a five-second timeout and no retries.
