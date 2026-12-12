# Caddy and Coraza compatibility trial

12 December 2026 · macOS arm64 · Go 1.26.12 · temporary build · no public listeners

The binary imported Caddy's standard modules and the Coraza connector. Build metadata confirmed Caddy v2.11.9, coraza-caddy v2.7.0, Coraza v3.8.1 and embedded CRS v4.30.0. The unstripped binary occupied 89,042,370 bytes. Caddy listed the connector as http.handlers.waf.

| Configuration | RSS snapshot before requests | /ok | /deny-test | /ok-again | Backend log |
|---|---:|---:|---:|---:|---|
| Single local rule | 47,296 KiB | 200 | 403 | 200 | /ok, /ok-again |
| Same rule plus recommended config and OWASP CRS | 86,928 KiB | 200 | 403 | 200 | /ok, /ok-again |

Both configurations validated. The second listener returned the expected upstream-ok body for both allowed requests. Only these paths appeared in its log. The deliberate test rule produced the denial. This checks wiring, not CRS accuracy, TLS, model quality, throughput, or Linux memory requirements. Both listeners ran in one process. RSS was sampled once per configuration about one second after launch.

## Repeat in an empty temporary directory

Use an isolated build environment with Go 1.26.12. The equivalent xcaddy build is shown below. The trial used a temporary Go main importing the same modules and pinned them with go.mod.

```sh
xcaddy build v2.11.9 --with github.com/corazawaf/coraza-caddy/v2@v2.7.0 --output ./proxy
go version -m ./proxy
./proxy list-modules --versions
```

Save this as Caddyfile. For the single-rule run omit load_owasp_crs and all three Include lines. Use separate working directories or fresh log names between runs.

```caddyfile
{
	admin off
	auto_https off
	persist_config off
	order coraza_waf first
}
http://127.0.0.1:48731 {
	bind 127.0.0.1
	coraza_waf {
		load_owasp_crs
		directives `
			Include @coraza.conf-recommended
			SecRuleEngine On
			Include @crs-setup.conf.example
			Include @owasp_crs/*.conf
			SecRule REQUEST_URI "@streq /deny-test" "id:10001,phase:1,deny,status:403,nolog"
		`
	}
	reverse_proxy 127.0.0.1:48732
}
http://127.0.0.1:48732 {
	bind 127.0.0.1
	log {
		output file ./backend.log
		format json
	}
	respond "upstream-ok" 200
}
```

Run the following in a shell with both ports available.

```sh
./proxy validate --config Caddyfile
./proxy run --config Caddyfile
```

From a second shell in that directory, run the checks below. Stop the foreground process with Ctrl-C after each trial.

```sh
for path in ok deny-test ok-again
do
    curl --noproxy '*' -sS -w " $path %{http_code}\n" "http://127.0.0.1:48731/$path"
done
jq -r '.request.uri' backend.log
```
