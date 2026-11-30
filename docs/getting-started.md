# Getting started

## Requirements

- Rust (stable) and a C toolchain, to build the proxy.
- Node.js 20 or newer, to build the browser sensor.
- Linux for production. The DDoS shield's firewall uses nftables.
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
- TLS certificates for your domains;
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

A systemd unit, with the secrets in a root-only file:

```ini
[Unit]
Description=Dazy
After=network-online.target
Wants=network-online.target

[Service]
User=dazy
Group=dazy
WorkingDirectory=/opt/dazy
EnvironmentFile=/etc/dazy/env
ExecStart=/opt/dazy/waf-proxy -c /etc/dazy/waf.yaml
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
LimitNOFILE=1048576
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
```

`CAP_NET_BIND_SERVICE` lets it bind ports 80 and 443, and `CAP_NET_ADMIN` lets
the shield put bans in nftables. `/etc/dazy/env` holds the same lines as
`.env`; make it readable by root only (`chmod 600`).

Rules are reloaded when the rules file changes, without a restart. Other
config changes need a restart.
