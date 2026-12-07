# IP reputation

Dazy can look up every client address: its country, network (ASN), threat
score, and whether it is a VPN, proxy, Tor exit, datacenter, known bot or
known attacker. The bot score and the rules use this. It is optional: without
it, everything else works, and rules that use `ip.src.*` fields see nothing
known.

The data comes from [ipgeolocation.io](https://ipgeolocation.io/), which needs
an API key. Their free plan is enough to try it; a busy site needs a paid plan
with the security data.

## Set it up

1. Register at [ipgeolocation.io](https://ipgeolocation.io/) and copy your API
   key from the dashboard.

2. Put the key in `.env`:

   ```sh
   IPGEO_API_KEY=your-key-here
   ```

3. Turn the lookups on in `config/waf.yaml` by uncommenting the `ip_intel`
   section:

   ```yaml
   ip_intel:
     redis_url: redis://127.0.0.1:6379   # optional shared cache; omit for memory only
     max_lookups_per_minute: 600         # a cap on what an attack can cost you
   ```

4. Load the key and try a lookup:

   ```sh
   set -a; . ./.env; set +a
   ./target/release/waf-proxy -c config/waf.yaml --check-ip 185.220.101.1
   ```

   It prints what the provider knows about that address. Then start the proxy
   the same way, with the key loaded. As a service, put the key in the unit's
   `EnvironmentFile` (see [Getting started](getting-started.md)).

The key is only ever read from the environment. Never put it in a config file
or commit it.

## How lookups work

Requests never wait for the provider. A request only reads a cache in memory;
an address not seen before is queued and scored on reputation from its next
request on. One background worker takes the queue in batches, checks Redis,
asks the other servers of its [fleet](fleet.md), asks the provider for the
rest, and saves the answers to Redis and memory and gives them to the fleet.

- `ram_ttl_secs` and `redis_ttl_secs`: how long an answer is reused (an hour in
  memory, a week in Redis by default).
- `max_lookups_per_minute`: during a flood of new addresses, lookups past this
  wait. This keeps an attack from running up your provider bill.

## How reputation is used

An address's record belongs to whoever used it before, and VPN exits and
mobile carriers' shared addresses are full of ordinary people. So in Dazy the
address decides where a visitor **starts**, not where it ends:

- a browser on a bad address starts with a low bot score, so it is checked;
- once the browser sensor sees a person using a real browser, the score rises,
  less the worse the address;
- reputation alone never makes a block. Write block rules that also need
  something about the client, such as a non-browser TLS stack or an attack in
  the request.

Rule fields: `ip.src.country`, `ip.src.asnum`, `ip.src.threat_score`,
`ip.src.is_tor`, `ip.src.is_proxy`, `ip.src.is_vpn`, `ip.src.is_datacenter`,
`ip.src.is_attacker`, `ip.src.is_bot`, `ip.src.is_verified_bot` and
`ip.src.known`. The origin receives `X-IP-Country`, `X-IP-ASN` and
`X-IP-Threat`.
