# Installation and operation

Kova is an intelligent Caddy distribution. It evaluates local behavioural
signals before proxying each HTTP request. It ships in `observe` mode by
default, which records proposed decisions without changing application
traffic.

The first public release supports Debian 13 on amd64 and arm64. Use a separate
unprivileged LXC while evaluating it. Keep existing production edge proxies in
place until replay and shadow evidence meet your acceptance criteria.

## Requirements

- Debian 13 with systemd and outbound HTTPS for installation
- A unique DNS name and upstream service for each protected site
- At least 2 vCPU, 2 GiB RAM and 16 GiB storage for a small evaluation
- The recommended 4 vCPU, 4 GiB RAM and 32 GiB storage for replay and console
- A `KOVA_TOKEN` of at least 24 characters in `/etc/kova/kova.env`

No GPU, cloud account or model server is needed for request protection.

## Container image

The image is intended for controlled development and test environments. It runs
as a non-root user. Grant only `NET_BIND_SERVICE` when the Caddyfile listens on
ports below 1024, mount configuration read-only and persist `/var/lib/kova`.

```sh
docker build -t kova:dev .
docker run --rm --cap-add NET_BIND_SERVICE \
  -p 8080:80 -p 8443:443 \
  -v "$PWD/Caddyfile:/etc/kova/Caddyfile:ro" \
  -v kova-data:/var/lib/kova \
  -e KOVA_TOKEN="replace-with-a-long-random-secret" \
  kova:dev
```

Do not publish the admin or console listener from the container. Use a
separate management network or a loopback tunnel.

## Create an isolated Proxmox container

Run the provisioning script only on a Proxmox node. Fetch a current Debian 13
template first, choose an unused container ID and internal address, then run
the script. It checks the template and refuses to overwrite an existing CT.
Omit `--start` when you want to review the finished configuration before boot.

```sh
pveam update
pveam available --section system | grep debian-13
pveam download local debian-13-standard_13.0-1_amd64.tar.zst

sudo ./scripts/create-proxmox-lxc.sh \
  --id 390 --hostname kova-dev --storage local-lvm \
  --template local:vztmpl/debian-13-standard_13.0-1_amd64.tar.zst \
  --bridge vmbr0 --ip 192.0.2.90/24,gw=192.0.2.1 --start
```

The ID and IP are examples. Update the container before installing Kova.

```sh
pct enter 390
apt-get update && apt-get dist-upgrade
apt-get install -y ca-certificates curl
```

## Install a verified release

Download a tagged source archive, inspect it and use the pinned installer. It
downloads the selected archive and `SHA256SUMS` over HTTPS, verifies the
archive before installation, creates the `kova` service user and does not
start the service.

```sh
curl -fsSLO https://github.com/beaglemoo/kova/archive/refs/tags/v0.1.0.tar.gz
tar -xzf v0.1.0.tar.gz
cd kova-0.1.0
sudo ./scripts/install.sh --version v0.1.0
```

Pin a version for all unattended installs. `latest` is for exploratory use.
Verify `SHA256SUMS` and its Sigstore bundle before automated deployment.

## Configure a service

`/etc/kova/Caddyfile` is `root:kova` with mode `0640`. Replace the example
hostname and upstream before starting the service.

```caddyfile
{
    admin 127.0.0.1:2019
    kova_console {
        listen 127.0.0.1:9090
        data_dir /var/lib/kova
        max_clients 10000
        # Optional, used for explanations only.
        # model_url https://model.example.org:8843/v1
        # model Qwen3.5-9B-MLX-4bit
    }
}

app.example.net {
    kova app 120
    reverse_proxy 10.0.0.20:8080
}
```

The `kova` directive takes a stable protected-service ID and its expected
requests per minute. Do not derive it from a client host header. Access logs
are off by default, and Kova keeps bounded sanitised aggregates under
`/var/lib/kova`.

The console listener defaults to loopback. Reach it over an authenticated SSH
tunnel. Authenticate with the secret in `/etc/kova/kova.env`, which the
service never prints.

```sh
export KOVA_TOKEN="$(sudo sed -n 's/^KOVA_TOKEN=//p' /etc/kova/kova.env)"
sudo --preserve-env=KOVA_TOKEN -u kova /usr/bin/kova validate --config /etc/kova/Caddyfile --adapter caddyfile
sudo systemctl enable --now kova
sudo journalctl -u kova -f
ssh -L 9090:127.0.0.1:9090 root@kova-host
```

Open `http://127.0.0.1:9090` locally. To rotate the token, replace it with a
fresh random 32-byte value, preserve mode `0640` and restart Kova.

## Connect local Qwen

Kova does not involve an LLM in the request decision. A local
OpenAI-compatible endpoint can generate console explanations from sanitised
aggregates. Enable it only after Kova works in Shadow mode.

```caddyfile
kova_console {
    listen 127.0.0.1:9090
    data_dir /var/lib/kova
    max_clients 10000
    model_url https://model.example.org:8843/v1
    model Qwen3.5-9B-MLX-4bit
}
```

Store an optional endpoint key as `KOVA_MODEL_KEY` in `/etc/kova/kova.env`.
Allow the LXC to reach the Qwen host through a narrowly scoped firewall rule.
The recommended starting model is a compatible `Qwen3.5-9B-MLX-4bit` endpoint, used only
for rich investigations. A smaller local instruction model is suitable when
summary latency becomes inconvenient. Model failures leave the proxy and its
learned actions unchanged.

## Learning modes

| Mode | Result |
| --- | --- |
| Observe | Builds bounded sanitised aggregates. Existing Caddy and Coraza rules still operate. |
| Shadow | Scores requests and stores proposed decisions. Traffic continues upstream. |
| Limit | Explicit per-service approval allows a scoped `429` after repeated corroborated anomalies. |
| Block | Escalates repeated restrictions to a temporary service-specific 403. |

Collect ordinary traffic, updates, redirects, uploads, streams and shared
address use before Shadow mode. Compare shadow outcomes with simple rate
limits. Promote one service at a time after reviewing false positives. Learned
logic does not create global IP bans.

## Operation and recovery

```sh
sudo systemctl reload kova
sudo systemctl restart kova
```

Back up `/etc/kova` and `/var/lib/kova` to encrypted storage. Protect
`kova.env` as a secret. To restore, stop the service, restore the directories,
verify `kova:kova` ownership under `/var/lib/kova`, validate the Caddyfile and
start the service.

Kova has no destructive uninstall command. Stop and disable it, make a
verified state backup, then remove the binary, unit and selected data.

| Symptom | Check |
| --- | --- |
| Service fails | `journalctl -u kova -b` then `kova validate --config /etc/kova/Caddyfile --adapter caddyfile` |
| Port busy | `ss -ltnp`, then use a separate IP or stop the conflicting proxy after review |
| Console unavailable | Confirm the SSH tunnel, console listener and `KOVA_TOKEN` |
| No explanations | Test `model_url` from the LXC and check `KOVA_MODEL_KEY` |
| False positive | Add console feedback, stay in Shadow mode, replay and rollback the revision |
| Memory pressure | Check client cardinality and retention before raising `max_clients` |

## Build and release

Use Go 1.26.12.

```sh
go mod download
go test ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o kova ./cmd/kova
./kova --version
```

Pushing a `v0.1.0` tag from the public repository tests the source, builds
amd64 and arm64 archives, produces SPDX SBOMs, creates SHA-256 checksums and
signs the checksum manifest with keyless Sigstore.
