# faxches

Agentic Web Application Firewall. A fast reverse proxy built on
[Pingora](https://github.com/cloudflare/pingora), to be driven by AI agents
that analyze traffic and manage the rules.

## Layout

```
crates/proxy/   reverse proxy engine (HTTP/HTTPS, TLS, routing, limits)
config/         waf.example.yaml — copy to waf.yaml
```

## Run

```sh
cp config/waf.example.yaml config/waf.yaml
cargo build --release
./target/release/waf-proxy -c config/waf.yaml -t   # validate config
./target/release/waf-proxy -c config/waf.yaml
```

## Branches

- `development` — all work lands here first
- `production` — stable releases, merged from `development`
