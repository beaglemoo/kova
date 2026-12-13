# Kova user guide

[Training exclusions and optional CrowdSec decisions](training-exclusions.md)

[Install](installation.md) · [Reference](reference.md) · [Analyst setup](models.md) · [Privacy](../SECURITY.md) · [Tests](performance.md)

## 1. Check your first route

Start with the two loopback listeners in the [example Caddyfile](../packaging/Caddyfile.example). The upstream on 8081 returns a fixed message. Port 8080 goes through the learning middleware. Port 9090 serves the management console. Port 2019 is Caddy's privileged configuration API.

On a native installation, load the token into a private operator shell. Disable shell tracing first. Run the commands below as an authorised administrator on the server. Use a password manager to transfer the token to your browser on a trusted workstation.

```sh
set +x
export KOVA_TOKEN="$(sudo sed -n 's/^KOVA_TOKEN=//p' /etc/kova/kova.env)"
sudo systemctl enable --now kova
curl -fsS http://127.0.0.1:8080/
kova status
```

From a workstation with SSH access, forward only the console to a local port.

```sh
ssh -NT -L 127.0.0.1:9090:127.0.0.1:9090 operator@proxy.example.org
```

Visit [the console](http://127.0.0.1:9090). Enter the operator token. If the port is busy, change the **first** 9090 to another free port and open that address instead. Close the SSH process to disconnect. The browser stores the credential in session storage. Sign out when done.

## 2. Explore the console

| View | What to do |
|---|---|
| Overview | Check connectivity, totals and recent activity. Totals start at process start. The recent chart uses a bounded sample. |
| Live traffic | Filter by service and route category. Pause to inspect a moving list. Export a CSV of recent records. |
| Services | Check the configured identifiers, rates, clients and selected modes. Change one service at a time. |
| Decisions | Inspect flagged, throttled and blocked requests. Review the reason, score, revision and response. Record benign or threat only when you have evidence. |
| Learning | Select a service, fit a candidate, compare replay counts, promote or restore the previous model. |
| Settings | Check the running configuration. Edit deployment settings on the server. |

The console polls every three seconds. Persistence batches events, so allow a moment for new activity. It shows at most 300 recent records across services. Exported data is sensitive. Successfully forwarded requests may still return an application error. A zero status means there was no final status at the middleware boundary.

## 3. Practise on synthetic traffic

Use a throwaway state directory. The built-in demonstration is deliberately repetitive and makes a poor training set for a real service. Never carry demo state over to a production route.

```sh
for i in $(seq 1 400)
do
    curl -fsS -o /dev/null http://127.0.0.1:8080/api/demo
done
kova train demo
kova models
kova replay demo
kova promote demo
kova status
```

A successful promotion switches to shadow. Send more requests. Inspect changes in Decisions. Re-run training with more observations to stage a second model. Compare that model with the active one before promotion. After a second promotion, try `kova rollback demo`. A rollback activates the previous model under a new revision in shadow. Without a previous model, use `kova mode demo observe`.

## 4. Configure real applications

Back up the Caddyfile and replace both demo sites. Keep the existing global console and storage configuration. Example addresses below require your own DNS and reachable upstreams.

```caddyfile
media.example.org {
    kova media 600
    reverse_proxy 127.0.0.1:8100
}

accounts.example.org {
    kova accounts 90
    reverse_proxy 127.0.0.1:8200
}
```

The numbers are examples. Choose values from measured busy periods. Client identity is scoped by service ID. Two sites configured with the same ID share state. Keep IDs distinct across trust boundaries. Preserve the ID across a rename only when traffic semantics remain equivalent.

Use a staging hostname first. A public DNS name can activate Caddy automatic HTTPS. Confirm DNS, certificate issuance, firewall rules and upstream reachability independently. When another proxy precedes Kova, configure [Caddy trusted proxies](https://caddyserver.com/docs/caddyfile/options#trusted-proxies) narrowly and check client counts before learning. A single apparent client behind a gateway often indicates missing proxy attribution.

Validate with the environment available to the service. Run this on the host with the token exported. The example assumes the operator can read the config and write the storage directory.

```sh
sudo --preserve-env=KOVA_TOKEN -u kova /usr/bin/kova validate --config /etc/kova/Caddyfile --adapter caddyfile
sudo systemctl reload kova
sudo journalctl -u kova -n 30 --no-pager
```

Check every upstream through the public or internal hostname it will actually use. Keep the previous route available until results are verified. A reload reuses the active state for the same data directory. Restart for environment changes or a new client ceiling.

## 5. Collect, calibrate and review

Cover ordinary busy and quiet periods, mobile clients, automated jobs, media seeking, upgrades and recovery after outages. Use only representative data. No fixed number of days guarantees coverage. Low-volume services can remain in observe indefinitely.

Each request contributes a feature vector based on recent activity. The oldest roughly 72% of retained observations supply fitting examples. The next 8% calibrate the score threshold where eligible. The newest 20% provide chronological replay. Training needs at least 256 eligible fitting examples, usually 356 or more total requests. Per-client contributions are capped at 2,048 fitting examples. Threat-labelled and unreviewed flagged examples are excluded from fitting. A benign label can admit a flagged observation to later training. Labels never grant an immediate bypass.

The replay table compares the forest, learned short-window rate quantile and configured minute limit. Counts can overlap. Combined flags use the union of the first two. The configured minute count is an additional requirement for enforcement. A replay uses saved numeric observations. No requests are sent upstream again. Replay after more traffic to include new observations since the held-out period began. Training replaces the staged candidate. Promotion affects future requests only.

Inspect known-good sessions as well as alerts. If ordinary clients would be restricted, remain in shadow, correct identity or scope, adjust the minute threshold, gather new data and retrain. Changes in application behaviour may justify a new service ID. Do not train automatically on an incident.

## 6. Enable and reverse enforcement

```sh
kova mode media shadow
kova mode media limit
kova mode media block
kova mode media observe
```

These commands illustrate the stages. Review results between changes. A promoted model is required for learned actions. Limit mode starts returning 429 on the second consecutive suspicious request over the minute threshold. Block mode escalates on the fourth to a five-minute service-scoped restriction. Switching modes clears existing strikes and temporary blocks. A 429 includes Retry-After of 60 seconds. Traffic under a shared address can affect other users. The client digest rolls over at UTC midnight and on process restart.

To respond to a false positive, immediately select observe for the affected service. Record the event as benign after investigation, verify the client can reach the upstream and check any independent rules or CrowdSec decisions. Use rollback when an older model is suitable. Re-enter shadow before considering enforcement again.

## 7. Operate and recover

- Monitor dropped events, background errors, time since model promotion and storage use. A stale model stops enforcing after seven days. A scheduled fit stages a candidate only.
- Keep the console behind authenticated SSH. Never give a monitoring user an operator token unless full control is appropriate. Use a private metrics relay if needed.
- Back up an offline copy of the configuration, environment file, entire data directory including SQLite sidecars, and Caddy certificate storage. Encrypt backups and verify restore on an isolated instance.
- To recover, stop the service, preserve the current state, restore a matched binary and backup, check ownership, start and verify through the proxy. State that cannot be parsed is quarantined beside the state file. Review the log and restore a trusted backup. If the database cannot open, fix storage permissions or capacity before restarting.
- For upgrades, read the release notes, verify the archive and retain the working binary. The installer preserves existing site configuration. Restart after replacing a running executable. Revert to the saved binary and matching data when necessary.
- To retire a deployment, first redirect traffic elsewhere and verify it. Stop and disable the unit. Keep backups until retention requirements allow removal. Review independently configured DNS, firewall, monitoring and credential records.
