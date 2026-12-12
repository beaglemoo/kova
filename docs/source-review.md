# Local learning reverse proxy — source review

12 December 2026 · Design research · Links pin the reviewed code.

**Decision:** Build a new Go HTTP middleware on upstream Caddy. Use Coraza as an optional rule engine. Train service-specific anomaly models independently. Keep the release usable with no GPU, cloud account, Docker daemon or Python runtime on the proxy.

Only Caddy and Coraza were executed. The other findings come from source inspection. Resource figures below distinguish measurements from configuration limits.

## Caddy v2.11.9

The [entry point](https://github.com/caddyserver/caddy/blob/0d98caea58f794f88e709b1bef2880996a471bca/cmd/caddy/main.go) imports modules at build time. The [middleware contract](https://github.com/caddyserver/caddy/blob/0d98caea58f794f88e709b1bef2880996a471bca/modules/caddyhttp/caddyhttp.go#L80-L93) allows a handler to respond directly or delegate to the [proxy](https://github.com/caddyserver/caddy/blob/0d98caea58f794f88e709b1bef2880996a471bca/modules/caddyhttp/reverseproxy/reverseproxy.go#L507-L527). No core patch is required.

Use the [client identity derived by Caddy](https://github.com/caddyserver/caddy/blob/0d98caea58f794f88e709b1bef2880996a471bca/modules/caddyhttp/server.go#L1409-L1416) with explicitly trusted proxies. Use the [streaming response recorder](https://github.com/caddyserver/caddy/blob/0d98caea58f794f88e709b1bef2880996a471bca/modules/caddyhttp/responsewriter.go#L77-L96) with buffering disabled. The current response status and duration become available only after dispatch. A middleware error may be mapped to an HTTP status by an outer error route. Record that case separately.

This scope covers HTTP requests after TLS termination, including upgrade requests. It does not inspect TCP handshakes, failed TLS sessions or individual WebSocket frames. Multiple HTTP requests may share one connection.

## Coraza v3.8.1 and coraza-caddy v2.7.0

The [connector manifest](https://github.com/corazawaf/coraza-caddy/blob/989e2a806a0d45c2c4211160a4265468709f3c85/go.mod#L1-L10) targets Caddy v2.11.7 and Go 1.26. The trial below explicitly selected Caddy v2.11.9. The [connector](https://github.com/corazawaf/coraza-caddy/blob/989e2a806a0d45c2c4211160a4265468709f3c85/coraza.go#L201-L263) creates a transaction, checks request phases, then wraps the response. [Body access and limits](https://github.com/corazawaf/coraza/blob/9f8521398d1ff023b958fad0b944cac265763866/config.go#L25-L55) affect memory, disk and streaming. Test uploads and media separately.

Follow the [documented first position](https://github.com/corazawaf/coraza-caddy/blob/989e2a806a0d45c2c4211160a4265468709f3c85/README.md#L55-L74). A request blocked there never reaches the learner. Count these blocks separately from sanitised audit events and exclude them from normal training. A later response-phase intervention can still change the final result. Verify final outcomes with the outer access log during testing.

## ModIntel

The [training pipeline](https://github.com/modintel/modintel/blob/31b783064e4d3b3b34d77c5e1dafb53734504163/ml-pipeline/train_model.py#L324-L366) uses attack labels. The [log review path](https://github.com/modintel/modintel/blob/31b783064e4d3b3b34d77c5e1dafb53734504163/README.md#L32-L45) coexists with a [synchronous Go blocker](https://github.com/modintel/modintel/blob/31b783064e4d3b3b34d77c5e1dafb53734504163/services/waf-blocker/main.go#L487-L595). The latter selects requests by signature before inference and can reject them using a composite score. The existence of this code does not establish that every deployment routes through it.

The [Compose file](https://github.com/modintel/modintel/blob/31b783064e4d3b3b34d77c5e1dafb53734504163/docker-compose.yml#L90-L176) defines a 2 GB inference limit and three Docker socket mounts. That limit is neither measured consumption nor a minimum. Adopt the review workflow concept. Avoid the multi-service dependency chain and management access to the container runtime.

## open-appsec

The [architecture](https://github.com/openappsec/openappsec/blob/c737e255c5f0c520cee99ab6b6df51c5f4e355a2/README.md#L9-L31) combines a global supervised model with contextual learning. The [HTTP manager](https://github.com/openappsec/openappsec/blob/c737e255c5f0c520cee99ab6b6df51c5f4e355a2/components/http_manager/http_manager.cc#L313-L358) aggregates verdicts. Its [agent and attachment deployment](https://github.com/openappsec/openappsec/blob/c737e255c5f0c520cee99ab6b6df51c5f4e355a2/README.md#L147-L167) requires interprocess communication and durable storage. No supported Caddy attachment was identified. [Standalone learning and tuning](https://docs.openappsec.io/how-to/configuration-and-learning/track-learning-and-local-tuning-in-standalone-deployments) uses additional Compose components. Borrow the distinction between learning and prevention. Avoid a new attachment protocol.

## Caddy-ADF

The [handler](https://github.com/fabriziosalmi/caddy-adf/blob/a40468e2a5c37765ecd441d19a07cb9edf78c770/caddyadf.go#L282-L425) combines configurable weights with history. Its [CSV loader and lookup](https://github.com/fabriziosalmi/caddy-adf/blob/a40468e2a5c37765ecd441d19a07cb9edf78c770/ml.go#L58-L158) apply fixed values. There is no model fitting in this path. The [history map](https://github.com/fabriziosalmi/caddy-adf/blob/a40468e2a5c37765ecd441d19a07cb9edf78c770/history.go#L10-L86) prunes on client activity. The handler keys history by remote address, which can include an ephemeral port. Use an explicit memory ceiling and periodic expiry. Keep [administrative operations](https://github.com/fabriziosalmi/caddy-adf/blob/a40468e2a5c37765ecd441d19a07cb9edf78c770/admin.go#L24-L71) on a separate, protected listener in the new design.

## Distribution review

| Component | Evidence | Decision |
|---|---|---|
| [Caddy](https://github.com/caddyserver/caddy/blob/0d98caea58f794f88e709b1bef2880996a471bca/LICENSE), [Coraza](https://github.com/corazawaf/coraza/blob/9f8521398d1ff023b958fad0b944cac265763866/LICENSE), [connector](https://github.com/corazawaf/coraza-caddy/blob/989e2a806a0d45c2c4211160a4265468709f3c85/LICENSE) | Apache-2.0 | Pin upstream modules, retain applicable notices and include the licence in releases. |
| [ModIntel](https://github.com/modintel/modintel/blob/31b783064e4d3b3b34d77c5e1dafb53734504163/LICENSE) | MIT | Reference only. Keep licence and copyright if code is incorporated later. |
| [open-appsec](https://github.com/openappsec/openappsec/blob/c737e255c5f0c520cee99ab6b6df51c5f4e355a2/README.md#L186-L191) | Apache-2.0 engine and basic model, separate advanced model terms | No model or code imports. |
| Caddy-ADF | [README says MIT](https://github.com/fabriziosalmi/caddy-adf/blob/a40468e2a5c37765ecd441d19a07cb9edf78c770/README.md#L652-L654), [licence file says AGPL-3.0](https://github.com/fabriziosalmi/caddy-adf/blob/a40468e2a5c37765ecd441d19a07cb9edf78c770/LICENSE) | Independently implement. Do not copy code under an assumed MIT grant. |

Propose Apache-2.0 for original code. Before publishing a binary, audit the resolved dependency graph, embedded rules, UI assets and any datasets. Generate an SBOM and third-party notices, mark changed upstream files and check branding separately. [Apache terms, sections 4 and 6](https://www.apache.org/licenses/LICENSE-2.0). This review covers the named projects, not every transitive dependency.
