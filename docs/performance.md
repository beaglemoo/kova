# Performance and validation

A Debian 13 unprivileged LXC with four virtual CPU cores and 4 GiB of RAM ran the Linux amd64 binary against a synthetic HTTP upstream on loopback. Each scenario used 500 warmup requests and 1,000 measured requests. Shadow cases trained on 400 earlier requests. The client used sequential connections. The Python upstream disabled Nagle's algorithm. The baseline used the same binary with Kova and Coraza disabled.

| Scenario | p50 ms | p95 ms | p99 ms | Requests/s | RSS KiB | CPU seconds |
|---|---:|---:|---:|---:|---:|---:|
| Caddy | 0.206 | 0.367 | 0.493 | 4,226 | 75,596 | 0.15 |
| Kova shadow | 0.287 | 0.436 | 0.572 | 3,272 | 81,036 | 0.21 |
| Coraza with CRS | 0.915 | 1.351 | 1.856 | 1,011 | 127,316 | 0.90 |
| Both | 0.928 | 1.353 | 1.793 | 1,007 | 136,944 | 0.95 |

This development run recorded zero reported telemetry drops. The p99 differences were +0.079 ms and −0.063 ms. The small negative difference illustrates measurement noise. A single local run does not quantify variation, internet latency, TLS costs, concurrent workloads, sustained throughput, training contention or detection accuracy.

## Reproduce

Use Python 3.10+ and a locally built binary. Both scripts create disposable listeners on loopback and temporary state.

```sh
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -o kova ./cmd/kova
python3 scripts/verify.py ./kova
python3 scripts/benchmark.py --kova ./kova --output benchmark.json
```

The verification script exercises the proxy, a deterministic Coraza denial, authentication, metadata redaction, feedback, training, activation, service-scoped enforcement, mode changes, rollback and hot reload. It deliberately uses a low threshold to exercise policy. A synthetic denial proves execution of the policy only.

## Before enforcement

Replay representative normal operations on a staging upstream. Include shared addresses, app updates, 404 bursts, uploads, ranged downloads, WebSocket upgrades, HTTP/2, redirects and long streams. Verify status, byte counts, time to first byte and uninterrupted playback against plain Caddy. Run training during a burst, monitor queue drops and RSS, disconnect the analyst and check request service. Test restoring a copy of the state before depending on it.

Manually review flagged requests and a random sample of ordinary traffic. Count legitimate sessions affected per service and compare labelled incidents caught at the same false-positive budget. Candidate replay counts alone cannot establish precision or recall. No claim of superiority over rate limiting is made. Keep observe or shadow enabled if the data is sparse or results are ambiguous.

## Labelled synthetic sessions

Run `go test -run TestSyntheticSessions -v ./internal/guard` to reproduce a controlled limit-mode comparison. Twelve training sessions contain ordinary media requests with a 404 every third response. The configured secondary gate is 90 requests per minute. These labels describe intended behaviour in the fixture only.

| Session | Total | Forest flags alone | Above static limit | Enforced by policy |
|---|---:|---:|---:|---:|
| Ordinary playback | 60 | 1 | 0 | 0 |
| Metadata burst | 80 | 1 | 0 | 0 |
| Sustained burst | 120 | 1 | 30 | 29 |

The forest by itself did not distinguish these three traces. The short-window quantile caught the sustained burst, and the separate minute counter prevented restrictions on both legitimate sessions. This fixture supplies no evidence that the forest outperforms a simple rate limit. Evaluate shadow data for each application before enabling restrictions.

Additional tests cover out-of-order responses, TLS with concurrent HTTP/2 requests, 1 MiB uploads, byte ranges, redirects, WebSocket echo, model tampering, invalid state recovery, webhook redaction, alert cooldown and continued proxy service after the telemetry database closes.
