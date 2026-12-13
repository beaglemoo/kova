# Keeping untrusted traffic out of training

Kova screens the observations used to fit the Isolation Forest, estimate the rate baseline and calibrate the anomaly threshold. **The default filter runs locally with no CrowdSec, model server, network lookup or training labels.** It works in observe mode before the first model exists.

An exclusion affects learning only. Kova retains the event for review under the usual retention policy. A request can be allowed and still be excluded. The chronological test partition remains intact so that replay measures the candidate against real traffic, including undesirable behaviour.

## Local screening

The unit of isolation is one service and one pseudonymous client. Indicators apply to the five minutes before and after a trigger. This catches the successful requests preceding a burst and the observations derived from that burst afterwards.

| Evidence | Treatment |
|---|---|
| Common probes for configuration, repository or credential files | Mark the episode as a probe. Only a Boolean indicator is saved. Paths and queries are omitted. |
| At least 12 non-media, non-asset 401, 403 or 404 responses within 30 seconds, accounting for at least 70% of the window | Exclude the error burst. |
| At least 30 such responses within 60 seconds | Exclude a sustained burst even when successful requests are mixed in. |
| Missing final response, 499, or server error | Exclude the individual observation as incomplete. |
| Reviewed threat or unreviewed model flag | Exclude the observation. A benign review can clear a local heuristic or model flag for that observation. |

A service with legitimate high error rates can still produce false positives. Clients sharing one address may share an episode. A lone missing page or a high request rate by itself does not trigger the built-in burst filter. These rules do not guarantee detection of slow or distributed abuse.

On upgrade, Kova matches retained SQLite events to historical samples by event ID and recovers available status and route categories. Missing outcomes stay out of training. Paths were never stored, so historical probe indicators cannot be reconstructed. The client identifier changes on restart and at UTC midnight.

## Review before promotion

1. In **Learning**, select the service. Check eligible and excluded counts and the breakdown by reason. Each retained sample counts once. Counts cover the full retained history before chronological splitting and per-client caps.
2. In **Live traffic**, filter by service or reason, then click the training cell to review a recent event. A benign label applies only to that event. It cannot override a CrowdSec exclusion or a missing or failed outcome.
3. Train a candidate. The first roughly 72% of all observations supply fitting rows, the next 8% supply calibration rows, and the newest 20% remain available for replay. Within the fitting partition, at least 256 clean observations are required, with at most 2,048 fitting observations per client. If the calibration partition has no eligible rows, Kova uses its clean fitting data for the score threshold.
4. Review replay counts. Before promotion, Kova checks whether the eligible observations in the fitting and calibration partitions still match the candidate. If a late ban, new burst, label or retention change invalidates that selection, train again. Candidates made before this feature must be retrained. Existing active models are never silently replaced. Return to observe mode if a deployed model may already be contaminated.

## Optional CrowdSec decisions

Choose **one** source in the existing global kova_console block. Omit crowdsec_source entirely for standalone operation. The bundled CrowdSec HTTP bouncer is a separate enforcement integration. Using the training feed does not require enabling the bouncer.

### Local API

```caddyfile
crowdsec_source http://127.0.0.1:8080
```

Use a dedicated CrowdSec bouncer key in the service environment as KOVA_CROWDSEC_KEY. Do not include credentials in the URL. Choose a separate port if the demo already occupies 8080. Remote endpoints require HTTPS and a trusted certificate. The client requests a full snapshot from /v1/decisions/stream?startup=true and refuses redirects. A dedicated key keeps the snapshot reader separate from enforcement clients.

### Local file

```caddyfile
crowdsec_source /run/kova-feed/decisions.json
```

For a same-host installation with cscli, run the following as an authorised operator using a one-minute system timer. Write the new file in the same directory and rename it atomically. Adjust the group for a custom installation. Keep it outside the proxy's document root.

```sh
set -eu
umask 077
install -d -o root -g kova -m 0750 /run/kova-feed
tmp=$(mktemp /run/kova-feed/snapshot.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cscli decisions list -l 0 -o json > "$tmp"
chgrp kova "$tmp"
chmod 0640 "$tmp"
mv "$tmp" /run/kova-feed/decisions.json
```

The reader also accepts cscli alert exports with nested decisions. These can contain sensitive metadata. Prefer a minimal decision list and restrict access to its contents. Snapshot files must be regular files refreshed within three minutes. Snapshot size is limited to 16 MiB and 8,192 decisions. Verify that upstream export limits do not silently truncate the list.

### Matching and failure handling

Kova polls every 30 seconds and refreshes before manual or scheduled fitting and before promotion. Only non-simulated IP or CIDR bans contribute. A ban covers the interval from five minutes before its known start until five minutes after expiry. Without a start time, the snapshot timestamp supplies the reference. Kova derives expiry from the supplied end time or remaining duration. Previously excluded samples remain marked when the feed changes.

With the feed enabled, matching uses a bounded in-memory mapping of recently seen client addresses to service-specific digests. It is limited by max_clients per service and pruned after 15 minutes of inactivity during refresh. It disappears with the process. Kova persists only the exclusion marker, never the raw IP or the API key. A delayed decision may be impossible to match after eviction, rotation or restart. Existing logs, external snapshot files and Caddy error logs have their own privacy rules.

A missing, stale or unreachable configured source pauses new training and promotion. Existing routing, observation, local screening and replay remain available. Check the feed indicator in Learning. Restore the feed or deliberately remove the option and reload to resume standalone training. The proxy does not wait for the feed when serving requests.

## API and metrics

The authenticated state endpoint exposes services[].training with eligible, excluded and reasons, plus crowdsec.configured, crowdsec.healthy and the last successful refresh when available. Recent records include an exclusion reason when excluded. Outside history means the sample is no longer available for review in the training store.

Prometheus gauges include kova_training_eligible, kova_training_excluded and kova_training_exclusions by service and reason. The optional kova_crowdsec_feed_healthy gauge is zero on failure and one after a successful refresh. Monitor kova_background_errors_total for persistence and integration failures.

[Operator guide](guide.md) · [Configuration](reference.md) · [Model behaviour](models.md)
