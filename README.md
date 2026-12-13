# Kova

A self-hosted reverse proxy that learns traffic patterns separately for each service. Kova combines Caddy, a local Isolation Forest, a browser console and optional Coraza and CrowdSec protection. A local language model can explain a decision on demand.

**Early access.** New services start in observe mode. Evaluate on a separate host before routing production traffic. The learning layer estimates unusual behaviour and can misclassify normal users.

[Install](docs/installation.md) · [User guide](docs/guide.md) · [Configuration and API](docs/reference.md) · [Local AI](docs/models.md) · [Performance](docs/performance.md) · [Security](SECURITY.md)

![Kova console showing a replay of synthetic requests](docs/console.png)

## Try it locally

Use Go 1.26.12 and Python 3.10+ for the optional test. Run from the repository root.

```sh
CGO_ENABLED=0 go build -trimpath -o kova ./cmd/kova
python3 scripts/verify.py ./kova
export KOVA_TOKEN="$(openssl rand -hex 32)"
mkdir -p -m 700 data
sed "s|/var/lib/kova|$PWD/data|g" packaging/Caddyfile.example > data/Caddyfile
./kova run --config data/Caddyfile
```

Keep that terminal open. The token stays in the launching shell. To sign in, copy it from that shell to your clipboard **before** starting the server, for example with `printf %s "$KOVA_TOKEN" | pbcopy` on macOS. Never paste it into an issue. Open [the console](http://127.0.0.1:9090) and visit [the demo](http://127.0.0.1:8080). The example uses loopback for both the proxy and its synthetic upstream. Stop it with Ctrl-C.

## Training exclusions

Local screening keeps common probe patterns, bursts of failed requests and incomplete responses out of model fitting and calibration. Optional CrowdSec IP and range decisions can exclude earlier observations. Both work independently of traffic enforcement. See [training exclusions](docs/training-exclusions.md).

## How a decision works

```text
HTTPS → Caddy → optional rules → Kova → upstream
                                  │
                    bounded telemetry queue → SQLite → console
                                  │
                    per-service samples → train → replay → promote
```

The handler reads recent activity and a local model before forwarding. Completed responses inform future requests. Training and explanations run outside the request path. Learned limits require repeated anomalies plus a separate configured request count. A new model enters shadow mode when promoted.

- **Observe** gathers service-specific samples.
- **Shadow** scores requests while forwarding them.
- **Limit** can return HTTP 429.
- **Block** escalates persistent activity to a temporary HTTP 403 for that service.

## Distribution

[GitHub releases](https://github.com/beaglemoo/kova/releases) include Linux builds. The repository also includes a Dockerfile, a native systemd service, a Proxmox installer and a reproducible test harness. The Kova distribution embeds the web console. No GPU or model download is required.

[Implementation research](docs/source-review.md) · [Initial compatibility trial](docs/loopback-trial.md) · [Apache-2.0 licence](LICENSE) · [Dependency notices](packaging/THIRD_PARTY_NOTICES.md)
