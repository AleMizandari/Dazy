# Dazy

A source-available web application firewall and reverse proxy, written in Rust on
top of Cloudflare's [Pingora](https://github.com/cloudflare/pingora).

Dazy sits in front of your sites and decides, for every request, who is asking
and what they are asking for: a person or a program, an ordinary request or an
attack. It then lets it through, challenges it, slows it down or refuses it,
following rules you write.

## What it handles

**Client fingerprinting**
- **JA3** and **JA4** TLS fingerprints, with our own database of which TLS
  stacks belong to browsers, HTTP libraries, tools and bots.
- **HTTP/2 fingerprints** (Akamai style: settings, window update, priority,
  header order).
- The `User-Agent` is checked against both: a client that says "Chrome" must
  also handshake and speak HTTP/2 like Chrome.

**Bot score** from 1 (automated) to 99 (human), built from:
- fingerprints, and the browser's own `Sec-Fetch-*` headers;
- IP reputation: country, ASN, threat score, VPN, proxy, Tor, datacenter;
- a browser sensor script that reports from inside the page (engine, GPU,
  fonts, automation traces, how the mouse and keyboard are used);
- behaviour over many requests: scanning, never loading page resources,
  ignoring cookies, machine-regular timing.

**Verified bots**: about 90 crawlers, AI bots, SEO tools, link previews and
monitors, each with a category (`search-engine`, `ai-crawler`, `seo`, ...).
Whether a request really comes from the bot it names is checked by Dazy itself,
against the address lists their operators publish (Google, Bing, OpenAI,
Perplexity, Apple, DuckDuckGo, Ahrefs, Stripe and others), or by reverse DNS. Verified bots are not challenged during an attack; ones
using a name that is not theirs score 1.

The address only decides where a visitor starts. A real person on a VPN can
prove themselves and rise; reputation alone never blocks anyone.

**Content inspection (WAAP)**: SQL injection, XSS, command injection, path
traversal, XXE, Log4Shell, Shellshock, SSRF, unsafe deserialization, template
and NoSQL injection, header injection and more, in the URL, headers, cookies
and body (JSON, XML, GraphQL, forms, multipart, gzip, nested encodings).

**Rules** in Cloudflare's rule language (through their
[wirefilter](https://github.com/cloudflare/wirefilter) engine), in a YAML file
reloaded on change:

```yaml
- id: login-bots
  expression: http.request.uri.path eq "/login" and bot.score lt 30
  action: challenge
```

Actions: `block`, `allow`, `challenge`, `rate_limit`, `log`, `cache`. Rules read
the path in its normal form, so `//login`, `/./login` and `/%6cogin` are all
`/login` to a rule.

**Rate limiting** per rule, counted by address, host, path, JA4, country, ASN,
user agent, a header, or any combination.

**DDoS shield**
- learns each site's normal traffic and notices an attack;
- finds what the flood has in common (address, network, JA4, path, user agent)
  and throttles that;
- bans into nftables, so banned packets are dropped in the kernel;
- bounds slowloris, slow uploads and idle TLS handshakes;
- counts IPv6 clients per /64, and challenges banned networks instead of
  cutting them off.

**Also**: caching (memory and disk), load balancing with health checks,
an event log of every request, and traffic counters with fixed memory.

## Challenges

When a rule says `challenge`, or the shield sees an attack, a browser gets a
small check page instead of the site:

- **Proof of work**: eight small hash puzzles. Phones get easier ones, and
  suspicious visitors and repeated failures get harder ones.
- **Browser checks**: the sensor script must run, and what it reports must fit
  the browser claimed and the connection it came over.
- **Managed** (default) passes clean browsers without a click and asks for a
  click only when something looks off. **Interactive** always asks.

A passed check gives a 30-minute pass, bound to that browser and its network,
so it cannot be copied to a botnet. Programs that cannot run JavaScript get a
plain refusal, and so do API endpoints, where no page is shown.

## Detection model

The inspection engine is a Rust port of the
[open-appsec](https://github.com/openappsec/openappsec) WAAP engine (Apache
2.0). We kept the signatures of open-appsec's basic model and fitted our own
scores on top of them:

- trained on the [WAF comparison project](https://github.com/openappsec/waf-comparison-project)
  data (over a million ordinary requests and 74,000 attacks) and
  PayloadsAllTheThings;
- fixed signatures that fired on ordinary content (layout markup, stack
  traces, template placeholders);
- one site's ordinary traffic in five is held out and never trained on;
- per-site learning adapts to each site's own traffic while it runs.

A second engine, `waap.engine: trees`, scores what the signatures find with
gradient-boosted trees (LightGBM, run in Rust) that also count how the value is
built: a command after `;`, a quote followed by `or`, a tag with an event
handler. Adding text to a value can only raise what they count, and they are
fitted to only ever rise with it, so an attack wrapped in harmless words is not
talked down. They cost about 19 µs per suspicious value.

Measured on the held-out requests (14,758 attacks, 198,746 ordinary requests),
at medium sensitivity:

| Model | Attacks caught | Ordinary requests refused | The same, as deployed |
|---|---|---|---|
| **Dazy, trees** | 99.17% | **0.28%** | **0.084%** |
| Dazy, scores | 99.16% | 0.30% | 0.137% |
| open-appsec advanced | 99.36% | 0.42% | 0.154% |
| open-appsec basic | 99.09% | 15.94% | 16.27% |

"As deployed" counts only requests to each site's own domain (the recordings
also hold requests to other companies' domains, which a site never receives),
with `waap.monitoring: [dynatrace, tealeaf]` set for the monitoring tools these
sites use. Every model is run with the same setting. For the trees that is about
1 ordinary request in 1,200.

Dazy's models were fitted on other parts of the same dataset, so this test
favours them. The open-appsec advanced model was only measured, not used: its
licence does not allow it in a WAF.

On data from sources neither engine was fitted to:

| Test set | Scores | Trees |
|---|---|---|
| SecLists attacks in queries, forms, JSON, headers and cookies (3,494) | 92.8% caught | 92.9% caught |
| Attacks padded with 1,500 characters of prose (22,901) | 96.8% caught | 96.2% caught |
| Hand-written attacks / evasions (2,178 / 621) | 94.4% / 94.2% caught | 94.9% / 96.9% caught |
| Documentation-like text: relative paths, shell commands (6,400) | 28.5% refused | 4.9% refused |
| READMEs (10,000) | 2.4% refused | 1.3% refused |
| CSIC 2010 normal traffic (36,000) | 0% refused | 0% refused |
| Hard ordinary requests: SQL, code and commands as text (123) | 16% refused | 16% refused |

Compared with Coraza and the OWASP Core Rule Set 4.25 (its content rules,
without the protocol checks), on the held-out half of an evaluation set
nothing was fitted or tuned to: 320,016 ordinary requests (URLs of 44,120 sites
from Common Crawl, Wikipedia in twelve languages, CSIC 2010, JSON bodies from
OpenAPI examples) and 15,749 attacks from gotestwaf, payloadbox and SecLists
that are in none of the training data:

| | Ordinary refused | Attacks caught |
|---|---|---|
| **Dazy, trees** | **0.12%** | **94.9%** |
| Dazy, scores | 0.13% | 94.8% |
| open-appsec basic model, Dazy's engine | 0.85% | 97.5% |
| CRS, paranoia level 1 | 0.95% | 77.0% |
| CRS, paranoia level 2 | 5.13% | 97.0% |

JSON bodies alone: 0.68% refused by Dazy, 35% by CRS at level 1. With its
threshold moved to refuse as many ordinary requests as open-appsec's model
does, Dazy's model catches as many attacks. CRS's own regression tests favour
CRS: it catches 66% of them at level 1, Dazy 32%. Stack Exchange posts, full of
SQL, shell and HTML, are refused 45% (trees) to 94% (CRS level 2) of the time;
a site like that needs its post fields excepted. How the set was built:
[`training/README.md`](training/README.md#evaluation-on-unseen-data).

How the trees were fitted and tested is in
[`training/README.md`](training/README.md).

## Battle tested

On one server (12 vCPU AMD Ryzen 9 9950X, 24 GB DDR5, 2 Gbit/s down and
10 Gbit/s up), Dazy mitigated an attack peaking at **323,000 requests per
second**, with server load never above **9%**.

![Dazy's live view during the attack](docs/images/load-test.png)

The attack lasted 123 seconds: 28.1 million requests from 3,700 addresses,
about 228,000 a second on average. The shield dropped 86% of them and
throttled another 12%, and requests were still answered in 0.1 ms at the
median and 2.5 ms at the 99th percentile.

## Quick start

```sh
cp config/waf.example.yaml config/waf.yaml
cp config/rules.example.yaml config/rules.yaml
cp .env.example .env                               # secrets, see below
cargo build --release
set -a; . ./.env; set +a
./target/release/waf-proxy -c config/waf.yaml -t   # check the config
./target/release/waf-proxy -c config/waf.yaml
```

On a server, `dazy install` runs it as a service, tunes the kernel and upgrades
without dropping connections: see [Deployment](docs/deployment.md).

The browser sensor is built separately:

```sh
cd sensor && npm install && npm run build
```

Every option is explained in `config/waf.example.yaml`; every rule field,
function and action in `config/rules.example.yaml`.

**IP reputation** (optional) needs an API key: register at
[ipgeolocation.io](https://ipgeolocation.io/), put the key in `.env` as
`IPGEO_API_KEY`, and load it before starting. See
[docs/ip-reputation.md](docs/ip-reputation.md).

## Documentation

The full documentation is in [`docs/`](docs/README.md): getting started, IP
reputation, bot detection, challenges, rules, content inspection, DDoS
protection, and operations.

## Layout

```
crates/dazy/       the installer: service, upgrades, kernel tuning
crates/proxy/      the binary: Pingora, TLS, routing, config, actions
crates/security/   fingerprints, IP reputation, sensor, behaviour, bot score, challenges
crates/shield/     DDoS protection
crates/waap/       content inspection
crates/rules/      rule engine
crates/ratelimit/  rate limiter
crates/cache/      response cache
crates/events/     event log
crates/fleet/      servers sharing bans and IP lookups
crates/stats/      traffic counters
sensor/            the browser sensor script
training/          fitting and measuring the detection model
config/            example configuration
```

## License

Dazy is free for personal, research, hobby, educational and non-profit use,
under the [PolyForm Noncommercial License 1.0.0](LICENSE). Any commercial use,
including selling it, offering it as a service, or using it to protect a
business, needs a commercial licence from the author.

Parts derived from open-appsec keep their Apache 2.0 notices: see
[NOTICE](NOTICE).
