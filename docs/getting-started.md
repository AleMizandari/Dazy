# Getting started

## Requirements

- Rust (stable) and a C toolchain, to build the proxy.
- Node.js 20 or newer, to build the browser sensor.
- Linux for production. The DDoS shield's firewall uses nftables, or XDP at
  the network card, for which clang has to be installed when the proxy is built.
- Optional: Redis, as a shared cache for IP reputation.

## Build

```sh
cargo build --release
cd sensor && npm install && npm run build && cd ..
```

The proxy is `target/release/waf-proxy`. The sensor build writes several
obfuscated variants of the browser script to `sensor/dist`. Rebuild it from
time to time: each build makes taking the previous ones apart worthless.

## Configure

```sh
cp config/waf.example.yaml config/waf.yaml
cp config/rules.example.yaml config/rules.yaml
cp .env.example .env
```

In `config/waf.yaml`, at least:

- `sites`: your domains and the origin servers behind them;
- `listeners`: the addresses and ports to serve on;
- TLS certificates for your domains, ECDSA (P-256) rather than RSA: a new
  connection costs the proxy about 2.5 times as much with RSA. certbot issues
  ECDSA by default since 2.0 (`--key-type ecdsa`). A certificate renewed in
  place is served within seconds, without a reload. Installed with `dazy`, a
  fleet obtains and renews them itself: `tls: { auto: true }`
  ([Fleet](fleet.md#automatic-certificates));
- `waap.model`: `training/models/waap.data`, Dazy's own detection model.

Every option is explained in the file itself. Sections you remove are turned
off; the shield and the cache are on with their defaults even when left out.

## Secrets

Secrets are read from the environment, never from the config file. Put them in
`.env`:

| Variable | What | Needed for |
|---|---|---|
| `IPGEO_API_KEY` | ipgeolocation.io API key | [IP reputation](ip-reputation.md) |
| `WAF_SENSOR_SECRET` | 64 hex characters (`openssl rand -hex 32`) | Keeping sensor sessions and challenge passes across restarts and servers |
| `WAF_ADMIN_TOKEN` | At least 16 characters | The admin listener (cache purge) |

`.env` is ignored by git. Never commit it.

## Run

```sh
set -a; . ./.env; set +a                           # load the secrets
./target/release/waf-proxy -c config/waf.yaml -t   # check the config
./target/release/waf-proxy -c config/waf.yaml
```

## As a service

`dazy install` sets Dazy up as a systemd service, tunes the kernel, and
upgrades without dropping connections: see [Deployment](deployment.md).

Rules are reloaded when the rules file changes, without a restart. Other
config changes need a restart.
