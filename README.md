# faxches

Agentic Web Application Firewall. A fast reverse proxy built on
[Pingora](https://github.com/cloudflare/pingora), to be driven by AI agents
that analyze traffic and manage the rules.

## Layout

A modular monolith: one binary, built from crates that each own one concern and
do not know about the proxy.

```
crates/proxy/      the binary: Pingora glue, TLS, routing, config, rule actions
crates/security/   who is the client: fingerprints, IP reputation, sensor report analysis, bot score
crates/rules/      rule engine: Cloudflare-style expressions over request facts
crates/ratelimit/  sliding-window rate limiter
crates/stats/      traffic counters per site, fixed memory, read as a snapshot
crates/events/     the event log: each request as it ended, written off the request path; `waf-events` reads it
sensor/            browser script: raw client signals, sealed and reported to the proxy
config/            waf.example.yaml, rules.example.yaml — copy and edit
```

New concerns (caching, challenges, ...) get their own crate; `proxy` only wires them in.

## Run

```sh
cp config/waf.example.yaml config/waf.yaml
cargo build --release
./target/release/waf-proxy -c config/waf.yaml -t   # validate config
./target/release/waf-proxy -c config/waf.yaml
```

## Browser sensor

Optional (`sensor` in the config). The proxy adds a script tag to HTML pages; the
script (`sensor/`) reports raw facts from inside the browser, sealed under a key
that changes with every report. The proxy checks the report three ways:

- against what it saw itself: User-Agent and client-hint headers, TLS stack,
  language, and the time zone of the client's address;
- against itself: the page, an iframe and a worker must tell the same story, and
  the JavaScript engine, platform, GPU and fonts must fit the browser claimed;
- against how people behave: scripted events, clicks with no pointer movement,
  ruler-straight mouse paths, metronome typing.

The outcome moves the bot score: `verified-browser` (90, or 95 once a person is
seen using the page), `suspicious-client`, `inconsistent-client` (3),
`automated-browser` (1), or `no-sensor` (20) for a client that keeps loading pages
and never runs the script. That is counted per visitor cookie and per client (an
address and TLS stack), so dropping the cookie does not start it over: a browser
whose first page went unanswered is held at 50 (`unproven-browser`), and after
three such pages it is `no-sensor`. People who share an address all answer; a
program among them shows once it loads ten times the pages that are answered. Findings reach the backend in `X-Bot-Sensor` and rules as
`sensor.status` and `sensor.findings`. API endpoints are left alone.

Trust stays with the client that earned it. A clean verdict counts only for the
browser whose own pages reported (its TLS stack and User-Agent), for six hours
after its last report: the visitor cookie copied to another client carries
nothing over, while what was found wrong follows the cookie. A page's first
report must carry what every browser can say about itself; one that does not was
not written by the script, and counts as automation. The challenge pass is bound
the same way, and to the client's network (IPv4 /24, IPv6 /64).

```sh
cd sensor && npm install && npm run build
```

The build writes several obfuscated variants of the script, each with its own key.
The proxy serves a random one per page load. Rebuild and restart regularly.

## Behaviour

A client that looks like a browser on every single request can still give
itself away over many of them. Per site, the proxy remembers each client (an
address, or IPv6 /64, with its TLS stack) and looks for:

- `scanning`: most of the pages it asks for do not exist;
- `no-resources`: page after page, never the styles, scripts and images that
  come with them (only on sites whose visitors do load them through the proxy);
- `ignores-cookies`: cookies the site sets never come back;
- `machine-timing`: new pages at intervals too regular for a person;
- `no-navigation`: page after page, never by following a link.

Each needs many requests before it counts, and is a share or a total a crowd
behind one gateway does not reach either. Two or more lower the bot score to 10
(`bot-behaviour`); one alone is left to rules, as `behaviour.findings`. Verified
crawlers and API endpoints are not recorded, and a client that passed the
challenge is believed.

## API endpoints

Mark what programs call, per site: `api: true`, or `api: ["/api/", "/graphql"]`
for path prefixes. There a script is normal, so honest automation scores a neutral
50 as `api-client` instead of a bot's 5. A client claiming to be a browser is
still checked against its fingerprints, and IP reputation still applies. Rules see
it as `http.request.is_api`, next to `http.request.has_authorization`.

## Load balancing

Per site: `round_robin` (default), `random`, or `ip_hash` (a client IP sticks to
one backend). All three honour weights and skip backends that fail health checks.

```yaml
sites:
  - hosts: ["example.com"]
    load_balancing: random
    upstreams:
      - { addr: "10.0.0.1:8080", weight: 3 }
      - "10.0.0.2:8080"
```

## Client fingerprints

Computed per connection and sent to the backend as request headers
(client-supplied copies are stripped):

| Header | What |
|---|---|
| `X-Bot-Score` | 1 = automated, 99 = human (Cloudflare's scale) |
| `X-Bot-Class` | The combined verdict, e.g. `browser`, `spoofed-browser`, `datacenter-browser`, `corporate-proxy`, `verified-bot`, `bad-ip` (full list in `bot.rs`) |
| `X-Bot-Signals` | The two layers behind it: fingerprint class and IP kind, e.g. `tls-mismatch,datacenter` |
| `X-IP-Country`, `X-IP-ASN`, `X-IP-Threat` | IP reputation, once known |
| `X-JA4` | TLS ClientHello fingerprint, stable across extension shuffling |
| `X-JA3` | Legacy TLS fingerprint (MD5), kept for existing threat feeds |
| `X-H2-Fingerprint` | Akamai-style HTTP/2 fingerprint: `SETTINGS\|WINDOW_UPDATE\|PRIORITY\|pseudo-header order` |

The score checks the `User-Agent` against the TLS and HTTP/2 layers: a client
that says "Chrome" must also handshake and speak HTTP/2 like Chrome. Nothing is
blocked yet; the verdict is only forwarded and logged.

What each engine's handshake looks like changes when a browser drops or adds
cipher suites: Firefox did between 153 ESR and 161, and now offers the same ones
as Chrome, so only HTTP/2 tells the two apart. A browser the list does not know
yet scores as `tls-mismatch`, so the list (`Engine::ja4_ciphers` in `bot.rs`,
`crates/security/data/ja4.txt`) has to follow the browsers: check it against
current Chrome, Firefox (release and ESR) and Safari whenever they release.

A browser claim is also held against the headers browsers add by themselves
(`Sec-Fetch-*`: Chrome from 80, Firefox from 90, Safari from 17, over HTTPS).
An antivirus or a company's proxy changes the TLS stack and leaves them alone,
so with them a foreign stack may have a browser behind it, and without them it
has not: `no-browser-headers` (10; 25 when the TLS stack is the browser's and
only the headers are missing). API endpoints are exempt, and so are WebSocket
handshakes, which browsers send without them over a connection that offers
HTTP/1.1 alone.

Fingerprints and IP reputation are judged together, because each explains the
other: a foreign TLS stack is innocent behind a corporate gateway and damning
on a proxy, and a perfect browser fingerprint means little from a datacenter.
On a server network or an anonymizer, a foreign stack without a browser's
headers is a `spoofed-browser`; with them it is scored 10 (`tls-mismatch`), low
enough to be challenged and not proof enough to refuse: people behind cloud
gateways look like this. A stack that verified people were seen using from
several networks counts as a browser's.

## JA4 database

What a TLS client stack is, by its JA4: a browser engine, an HTTP library, a
command-line tool or a bot. Our own list, in `crates/security/data/ja4.txt`, each
entry noting where it came from; `ja4_database` in the config adds yours on top.
Rules see `tls.client.kind` and `tls.client.name`. A stack also counts as a
browser once the sensor has verified people using it from several networks,
which covers browsers the list does not know and people behind TLS-inspecting
proxies.

The shield uses it at the ClientHello, before the key exchange that makes up most
of a new connection's cost: a stack known not to be a browser gets at most 1000
handshakes a second from all addresses together, and during an attack a JA4 that
carries the surge is cut off there, unless browsers use it.

## Traffic counters

`stats` in the config counts every request where it ends, plus connections and
handshakes refused before any request: per site, per second and per minute,
broken down by host, path, country, ASN, IP, JA4, client, person or program, and
what the WAF did and why. Each worker thread counts into its own shard, merged
once a second, so counting costs no lock contention; each breakdown keeps its
largest values and counts the rest as "(other)", so memory stays fixed under any
flood. `stats.file` gets a JSON snapshot every second, with the shield's attack
state. The snapshot is the interface an API will be built on.

## Event log

`events` in the config keeps a record of each request as it ended: who sent it
(address, country, ASN, fingerprints, user agent), what it asked for, what the
WAF knew of it (bot score and its layers, sensor, behaviour, content inspection)
and what it did and why. It replaces `access_log` for anything but debugging.

A request's thread only copies the record's bytes into a buffer of its own:
nothing is formatted, nothing allocated, no lock is shared between threads. One
writer thread compresses the full buffers and appends them to files in
`events.dir`. If it cannot keep up, buffers are let go and counted (a line in
the log once a minute), and no request waits. A new file is begun at
`file_bytes` and the oldest removed at `max_bytes`, so disk use is fixed. With
`sample: N` one in N ordinary requests is kept, standing for N (its `weight`);
requests the WAF acted on are always kept. Up to a second of events is lost if
the process is killed.

What is kept of the request itself is what detection can later be measured
and trained on: the path and query string, the names of its headers in the
order sent and of its cookies, `Accept`, `Accept-Language`, `Accept-Encoding`,
`Content-Type` and the `Sec-Fetch-*` headers, and the response's content type.
For a request content inspection found something in, also the keywords it
scored and the first 512 bytes of the value they were in. Cookie values,
`Authorization` and request bodies are never kept, and in the query string the
value of a parameter whose name says it is a credential (`password`, `token`,
`api_key`, `session`, `code` and the like) is replaced by `*`.

`waf-events DIR` prints them as JSON lines, oldest first: `--site`, `--ip`,
`--action`, `--status`, `--path`, `--acted`, `--since 10m`, `--limit`,
`--count`, and `--follow` to wait for new ones. Each file carries its format
version and the server's name (`events.node`); fields are only added at a
record's end, so files of different versions read together.

## Under attack

What the shield does besides refusing requests, so that a flood costs it
little:
- `firewall` in the config puts its bans in nftables, so a banned client's
  packets are dropped before any connection is made.
- An HTTP/2 connection is closed when the shield drops a request on it, or
  after 50 refusals, with every request still open on it: a banned client
  cannot go on sending on a connection it already has.
- The challenge page is small (about 6 KB, 2.5 KB compressed) and loads its
  script, the large part, from a link that only works for the client it was
  given to, a few times; a flood that runs no JavaScript gets only the page.
- Requests from banned clients do not count towards an attack, so it ends once
  what is left of the flood is banned.
- During an attack, a page's own calls (fetch, XHR) from a browser the sensor's
  script ran in go through, so an open tab keeps working.
- The proxy's own answers (refusals, challenges) get at most 10 seconds to be
  read, and errors from clients that left are summed up once a minute instead of
  logged one by one.
- Connections that do not finish their TLS handshake: one counts towards the
  open-connection limits from the moment it is accepted, has to send a whole
  TLS record before any TLS state is made for it, and is reset after
  `limits.handshake_timeout_secs` (Pingora alone waits a minute, and counts
  nothing until the handshake is done). At most `limits.handshakes_max` wait at
  once; one more, and the one waiting longest is reset, so a flood of idle
  connections takes fixed memory and a visitor's handshake, done in a moment,
  still gets through. What is not TLS on a TLS port is reset at its first bytes.
- Connections the proxy turns away or cuts are reset, not closed: a close
  waits in the kernel for an answer that a flood's clients never send, until
  the kernel runs out of room for such sockets.
- Slow uploads: a request body must keep up a minimum rate, an address may
  have only so many uploads under way and so much held for inspection, and on
  HTTP/2 (where Pingora has no read timeout) a body that does not start, or
  stops while it is held, ends its connection. Each is a strike towards a ban.
- Slowloris: a new TLS connection has 15 seconds to send its first request, and
  on HTTP/1 every header 15 seconds from its first byte. Connections held open
  are capped per address, per network and in all; as the proxy fills up, idle
  ones are kept for less and less, so holding them takes a stream of new ones.
- An IPv6 client is its /64: rates, strikes, open connections and bans count
  for the subscriber, whatever address in its block it takes.
- A banned network (a /24, an IPv6 /48) is not cut off: offices and carriers'
  shared ranges are networks too. Each address in it keeps its own limits and
  bans, which the firewall drops; everyone else in it has to pass the challenge.

## IP reputation

Optional (`ip_intel` in the config), backed by [ipgeolocation.io](https://ipgeolocation.io/).
Requests only read an in-memory cache. Unknown IPs are queued; one background
worker batches them, checks Redis, asks the provider for the rest, and saves the
answers to Redis and memory. A new IP is scored on reputation from its next request on.

```sh
cp .env.example .env        # put your IPGEO_API_KEY in it
set -a; . ./.env; set +a
./target/release/waf-proxy -c config/waf.yaml --check-ip 185.220.101.1   # try a lookup
```

## Rules

Rules live in a YAML file (`rules.path` in the config) and are reloaded when it
changes. Expressions use Cloudflare's rule language, via their
[wirefilter](https://github.com/cloudflare/wirefilter) engine:

```yaml
rules:
  - id: login-bots
    expression: http.request.uri.path eq "/login" and bot.score lt 30
    action: block
    params: { status: 403 }
```

Rules read the path in its normal form, and the host in lower case: `//login`,
`/./login`, `/%6cogin` and `/a/../login` are all `/login` to a rule, as they are
to most origins (`raw.http.request.uri.path` has it as the client wrote it). API
prefixes are matched the same way.

`config/rules.example.yaml` lists every field, function and action. Matched rule
ids go to the access log and the `X-WAF-Rules` request header. To add a field,
extend `Facts` and `FIELDS` in `crates/rules/src/fields.rs`.

Actions: `block` (refuse, default 403), `allow` (skip the remaining rules),
`log` (record and continue) and `rate_limit`. Rules run in file order; `block`,
`allow` and a tripped `rate_limit` end evaluation. An unknown action name is a
load error.

### Rate limiting

The `rate_limit` action counts the requests a rule matches and refuses the ones
over the limit with `429` and `Retry-After`:

```yaml
  - id: login-attempts
    expression: http.request.uri.path eq "/login" and http.request.method eq "POST"
    action: rate_limit
    params: { requests: 5, period: 60, timeout: 600, by: [ip] }
```

`by` picks what gets its own counter: `ip`, `host`, `path`, `ja4`, `country`,
`asn`, `user_agent`, `header:<name>`, or several combined. Counters are exact,
in memory, and per proxy node.

## Branches

- `development` — all work lands here first
- `production` — stable releases, merged from `development`
