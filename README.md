# faxches

Agentic Web Application Firewall. A fast reverse proxy built on
[Pingora](https://github.com/cloudflare/pingora), to be driven by AI agents
that analyze traffic and manage the rules.

## Layout

```
crates/proxy/   reverse proxy engine (HTTP/HTTPS, TLS, routing, limits, fingerprints)
config/         waf.example.yaml — copy to waf.yaml
```

## Run

```sh
cp config/waf.example.yaml config/waf.yaml
cargo build --release
./target/release/waf-proxy -c config/waf.yaml -t   # validate config
./target/release/waf-proxy -c config/waf.yaml
```

## Client fingerprints

Computed per connection and sent to the backend as request headers
(client-supplied copies are stripped):

| Header | What |
|---|---|
| `X-Bot-Score` | 1 = automated, 99 = human (Cloudflare's scale) |
| `X-Bot-Class` | Why: `browser`, `declared-bot`, `spoofed-browser`, `tls-mismatch`, `library`, `no-user-agent`, `unverified`, `unknown` |
| `X-JA4` | TLS ClientHello fingerprint, stable across extension shuffling |
| `X-JA3` | Legacy TLS fingerprint (MD5), kept for existing threat feeds |
| `X-H2-Fingerprint` | Akamai-style HTTP/2 fingerprint: `SETTINGS\|WINDOW_UPDATE\|PRIORITY\|pseudo-header order` |

The score checks the `User-Agent` against the TLS and HTTP/2 layers: a client
that says "Chrome" must also handshake and speak HTTP/2 like Chrome. Nothing is
blocked yet; the verdict is only forwarded and logged.

## Branches

- `development` — all work lands here first
- `production` — stable releases, merged from `development`
