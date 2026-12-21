# Operations

## Load balancing

Per site: `round_robin` (default), `random`, or `ip_hash` (a client sticks to
one backend). All three honour weights and skip backends that fail health
checks.

```yaml
sites:
  - hosts: ["example.com"]
    load_balancing: random
    upstreams:
      - { addr: "10.0.0.1:8080", weight: 3 }
      - "10.0.0.2:8080"
```

## Caching

Memory in front of disk, built on Pingora's cache. Static files (styles,
scripts, images, fonts, media) are kept even without cache headers; everything
else only when the origin's `Cache-Control` or `Expires` allow it. Never kept:
responses that set a cookie, `private` or `no-store`, and requests with
credentials. Rules with the `cache` action change this per path. On by default;
`cache: null` turns it off.

To purge, enable the admin listener and set `WAF_ADMIN_TOKEN`:

```sh
curl -H "Authorization: Bearer $WAF_ADMIN_TOKEN" -X POST \
     --data '{"url": "https://example.com/assets/site.css"}' \
     http://127.0.0.1:9900/cache/purge
```

A purge can also name a `prefix`, `hosts`, or `tags` the origin sent in
`Cache-Tag`. Keep the admin listener on a private address.

## Event log

`events` in the config keeps a record of each request as it ended: who sent it
(address, country, ASN, fingerprints, user agent), what it asked for, what Dazy
knew about it (bot score, sensor, behaviour, content inspection) and what it
did and why.

Writing it costs the request almost nothing: the request's thread only copies
bytes into a buffer of its own, and one writer thread compresses and writes
them. If the disk can't keep up, records are dropped and counted, and no
request waits. Disk use is capped by `max_bytes`; the oldest files go first.
With `sample: N`, one in N ordinary requests is kept; requests Dazy acted on
are always kept.

Cookie values, `Authorization` and request bodies are never kept, and
credential-looking query parameters (`password`, `token`, `api_key`, ...) are
replaced by `*`.

Read it with `waf-events`:

```sh
waf-events /var/lib/dazy/events --since 10m --acted
waf-events /var/lib/dazy/events --ip 203.0.113.9 --follow
waf-events /var/lib/dazy/events --action blocked --count
waf-events /var/lib/dazy/events --bot-category ai-crawler --since 1d --count
```

Options: `--site`, `--ip`, `--action`, `--bot`, `--bot-category`, `--status`, `--path`, `--acted`,
`--since`, `--limit`, `--count`, `--follow`. Output is one JSON object per line.

## Traffic counters

`stats` in the config counts every request, plus connections and handshakes
refused before any request: per site, per second and per minute, broken down
by host, path, country, ASN, address, JA4, client, person or program, the bot
named and its category (`bot_name`, `bot_category`), and what Dazy did. Memory stays fixed under any flood: each breakdown keeps its largest
values and counts the rest as "(other)". `stats.file` gets a JSON snapshot
every second.
