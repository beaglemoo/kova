# Kova
Develop on feature branches. Keep changes in atomic commits. Ask before opening pull requests.
The root package registers Caddy modules. cmd/kova builds the distribution, internal/guard owns learning, web contains embedded assets and packaging contains deployment files.
Use Go 1.26.12, gofmt, go test -race ./... and CGO_ENABLED=0 go build ./cmd/kova. Exercise the loopback integration suite with synthetic traffic before release.
Keep credentials, real telemetry, hostnames and model state outside Git. No network, database or language-model calls on the proxy request path. Preserve upstream errors, streaming and HTTP upgrade support. Start new services in observe mode.
