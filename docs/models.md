# Local learning and Qwen

[Training exclusions and optional CrowdSec decisions](training-exclusions.md)

## What to run

For the request path, use the built-in CPU model. Kova fits a deterministic Isolation Forest of 64 trees with 256 sampled rows per tree. A separate short-rate quantile catches bursts. A language model adds latency and unpredictable decisions to this path, so Kova keeps it outside enforcement.

For short explanations on an Apple Silicon machine that already serves **Qwen3.5-9B-MLX-4bit**, start there. It returned a usable explanation through Kova in a live oMLX test with synthetic evidence. This is a compatibility recommendation. We did not run a head-to-head model benchmark. Smaller instruction models may reduce latency. Judge them on factual accuracy, refusal to invent intent, and warm and cold response times.

## Connect an OpenAI-compatible server

1. On the model host, verify the endpoint and exact ID using the provider's model list. Keep the API bound to loopback when possible.
2. If the proxy runs elsewhere, create an SSH tunnel from the proxy host using a dedicated, restricted account. Verify the host key independently. Run the tunnel under a service manager if it must survive restarts.
3. Set model and model_url inside the existing global kova_console block. Store the bearer key outside the Caddyfile in KOVA_MODEL_KEY and restart Kova.
4. Open a decision and request an explanation. Check the saved evidence yourself. Model output is advisory.

```sh
ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:18843:127.0.0.1:8843 analyst@model.example.org
```

In another shell on the proxy, with the inference token already exported, check the forwarded endpoint.

```sh
curl -fsS -H "Authorization: Bearer $KOVA_MODEL_KEY" http://127.0.0.1:18843/v1/models
```

```caddyfile
model_url http://127.0.0.1:18843/v1
model Qwen3.5-9B-MLX-4bit
```

For a direct HTTPS endpoint, use its verified HTTPS base URL including /v1. Do not open an unauthenticated inference listener to the network. The same procedure works with compatible chat-completion providers that accept Kova's request fields. Check compatibility before switching.

Kova submits method, route category, status, duration, decision, numeric score, model revision and an engine-generated reason. Service IDs and client digests are omitted. No model request is made until an operator asks. Only one analysis runs at once. The client times out after 90 seconds. A 401 suggests a missing or incorrect key, 404 suggests a wrong base path or model ID, and an empty reply can indicate an incompatible thinking template. Cold loading may take time. If the model is offline the proxy continues independently.

## How the detector learns

Each observation summarises the preceding ten seconds and five minutes of retained client activity. Inputs include short request rate, longer activity, route and method diversity, prior client-error share, mean duration, method class, concurrency and the current minute count. The per-client history retains up to 512 recent entries. The minute counter has separate one-second buckets. Current response fields are unavailable until the request completes.

A high forest score means an observation was easier to isolate. The score is on a 0–100 scale and has no probability interpretation. The default threshold uses a 98th percentile. The model can flag ordinary behaviour. The shorter rate baseline can also flag traffic independently. See the [review workflow](guide.md#5-collect-calibrate-and-review).

Per service, training uses up to 100,000 recent observations. Checkpoints run roughly every 30 seconds and at graceful shutdown. Events in SQLite are independently trimmed to about 50,000 rows or seven days. The proxy uses a bounded queue of 4,096 entries. A process crash can lose recent observations. Scheduled fits never approve themselves. Keep verified backups before major model changes.
