# Security and privacy

Use GitHub's private vulnerability reporting feature on this repository for security reports. Include the version and a minimal synthetic reproduction. Keep credentials, real URLs, private addresses, access logs and model files out of public issues.

## Trust boundaries

The Caddy admin API controls the whole server. Restrict it to a trusted host or protected socket. Kova adds a separate loopback-only console. Every API endpoint and the metrics endpoint require the same operator token. This token grants full control of learning and policy. The public static interface contains no credentials. Close the browser tab after use. Do not expose either listener through a public reverse proxy.

Keep the state directory private to the service account and use encrypted backups. SQLite stores pseudonymous per-request records including timestamps, method category, route category, status, timing, action, score, model revision and review labels. The client digest uses a random in-memory HMAC key, service ID and UTC day. It changes at restart or UTC midnight. It is still potentially identifying. The state file contains model parameters and recent numeric vectors. Queue pressure can lose telemetry. Deletion from logical tables does not ensure physical erasure from SQLite pages, backups or snapshots.

Kova's event recorder omits request bodies, cookies, query strings, raw IP addresses and raw paths. Caddy errors, separately enabled access logs, rule violations, model servers, notification services and upstream applications have independent logging behaviour. Review them before use. Configure explicit trusted proxies and prevent direct bypass of them. Clients behind the same NAT may share a restriction.

An analyst endpoint receives only selected evidence on operator request. Its output is untrusted text. It cannot promote models, change policy or run commands. Optional alerts send service name, action, score and revision to the configured receiver. Use TLS or a loopback tunnel and keep webhook URLs secret.

The anomaly engine is experimental. It does not replace access control, software updates, network filtering or application-specific protections. It checks HTTP requests after TLS termination. Existing upgraded connections and raw TCP sessions are outside its scope. No independent security audit has been performed.

## Optional CrowdSec training source

Enabling the training feed adds a bounded, short-lived in-memory mapping from recent client addresses to pseudonyms for matching delayed IP and range bans. Never expose the source file or bouncer key. Review [retention and limitations](docs/training-exclusions.md).
