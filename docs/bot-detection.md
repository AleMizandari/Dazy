# Bot detection

Every request gets a **bot score** from 1 (automated) to 99 (a person), on
Cloudflare's scale, and a **class** naming the verdict (`browser`,
`spoofed-browser`, `library`, `verified-bot`, `datacenter-browser`, ...; the
full list is in `crates/security/src/bot.rs`). Rules read them as `bot.score`
and `bot.class`; the origin gets them as `X-Bot-Score` and `X-Bot-Class`.

The score is built from four layers, and bots that name themselves are
checked apart: see [Verified bots](#verified-bots).

## 1. Fingerprints

Computed for every connection and sent to the origin as request headers
(copies sent by the client are removed):

| Header | What |
|---|---|
| `X-JA4` | TLS ClientHello fingerprint, stable when the browser shuffles extensions |
| `X-JA3` | The older TLS fingerprint (MD5), for existing threat feeds |
| `X-H2-Fingerprint` | Akamai-style HTTP/2 fingerprint: settings, window update, priority, pseudo-header order |

The `User-Agent` is checked against them: a client that says "Chrome" must
also handshake and speak HTTP/2 like Chrome. A browser claim is also held
against the headers browsers add by themselves (`Sec-Fetch-*`). An antivirus
or a company proxy changes the TLS stack but leaves those headers alone, so
with them a foreign stack may still have a person behind it; without them it
does not.

**JA4 database.** Dazy keeps its own list of which TLS stacks are browser
engines, HTTP libraries, command-line tools or bots, in
`crates/security/data/ja4.txt`. `ja4_database` in the config adds your own
entries on top. Rules see `tls.client.kind` and `tls.client.name`. A stack also
counts as a browser once the sensor has seen people using it from several
networks, which covers browsers the list does not know yet.

Browsers change their TLS stacks with new releases, so the list has to follow
them: check it against current Chrome, Firefox and Safari when they release.

## 2. IP reputation

Optional; see [IP reputation](ip-reputation.md). The address sets where a
visitor starts, never where it ends.

## 3. The browser sensor

Optional (`sensor` in the config). Dazy adds a script to HTML pages. It reports
raw facts from inside the browser, sealed under a key that changes with every
report. The report is checked three ways:

- against what the proxy saw itself: User-Agent and client-hint headers, TLS
  stack, language, and the time zone of the client's address;
- against itself: the page, an iframe and a worker must tell the same story,
  and the JavaScript engine, platform, GPU and fonts must fit the browser
  claimed;
- against how people behave: scripted events, clicks with no pointer
  movement, ruler-straight mouse paths, metronome typing.

The outcome moves the score:

| Outcome | Score |
|---|---|
| `verified-browser` | 90, or 95 once a person is seen using the page (lower on an address with a bad record) |
| `suspicious-client` | 15 to 40 |
| `inconsistent-client` | 3 |
| `automated-browser` | 1 |
| `no-sensor` | 20, for a client that keeps loading pages and never runs the script |

Trust stays with the browser that earned it: a clean verdict counts only for
the browser whose own pages reported, on its network, for six hours after its
last report. A visitor cookie copied to another client carries nothing over,
while anything found wrong follows the cookie. Rules read `sensor.status` and
`sensor.findings`; the origin gets `X-Bot-Sensor`.

A client that drops its cookies is still counted by its address and TLS
stack: one that loads 16 pages without a report, or keeps loading pages for
15 seconds without one, is `no-sensor` whatever cookie it shows. A client that
changes its address too looks like a new visitor every time, and gets the
score of a browser not yet heard from (80). Where that matters, a `challenge`
rule on `bot.score lt 90` lets only browsers that have proven themselves
through: a real browser passes once, without a click, and goes on. It costs
every new visitor to those pages about a second, so it is off by default
(`proven-visitors-only` in `config/rules.example.yaml`).

Set `WAF_SENSOR_SECRET` to keep sensor sessions across restarts and servers.

## 4. Behaviour

A client that looks like a browser on every single request can still give
itself away over many. Per site, Dazy remembers each client (an address, or an
IPv6 /64, with its TLS stack) and looks for:

- `scanning`: most of the pages it asks for do not exist;
- `no-resources`: page after page, never the styles, scripts and images that
  come with them;
- `ignores-cookies`: cookies the site sets never come back;
- `machine-timing`: new pages at intervals too regular for a person;
- `no-navigation`: page after page, never by following a link.

Each needs many requests before it counts. Two or more lower the score to 10
(`bot-behaviour`); one alone is left to rules, as `behaviour.findings`.
Verified crawlers and API endpoints are not recorded, and a client that passed
a challenge is believed.

## Verified bots

Search engines, AI crawlers, SEO tools, link previews and monitoring name
themselves in their User-Agent. Dazy knows about 90 of them, each with a
category, in `crates/security/data/bots.txt`:

| Category | For example |
|---|---|
| `search-engine` | Googlebot, Bingbot, YandexBot, Baiduspider, Applebot, DuckDuckBot |
| `ai-crawler` | GPTBot, ClaudeBot, CCBot, Bytespider, Meta-ExternalAgent |
| `ai-search` | OAI-SearchBot, PerplexityBot, Claude-SearchBot |
| `ai-assistant` | ChatGPT-User, Perplexity-User, Claude-User |
| `seo` | AhrefsBot, SemrushBot, MJ12bot, DotBot |
| `advertising` | AdsBot-Google, Mediapartners-Google |
| `page-preview` | facebookexternalhit, Twitterbot, Slackbot, Discordbot, WhatsApp |
| `feed-fetcher`, `monitoring`, `archiver`, `accessibility`, `webhooks`, `security`, `other` | Feedly, UptimeRobot, archive.org_bot, ... |

Anyone can write `Googlebot` in a User-Agent, so Dazy checks the address, by
itself and without the IP reputation provider:

- **Published lists.** Google, Bing, OpenAI, Perplexity, Apple, DuckDuckGo,
  Common Crawl, Ahrefs, Mistral, UptimeRobot, Pingdom, StatusCake and Stripe
  publish the addresses their bots use. Dazy fetches them in the background once a day and
  keeps them in `lists_file`; a request looks its address up in memory. A bot
  with a list is judged by it alone, and Google's crawlers each by the list of
  their own kind: Googlebot's name from an AdsBot address is not Googlebot.
- **Reverse DNS.** For bots whose operators say to (Yandex, Baidu, Ahrefs,
  Semrush, ...), and for the others until their list has arrived, the
  address's name must be under their domain and resolve back to the address.
  Each address is looked up once and remembered for a day. When DNS does not
  answer, the bot stays unverified and is asked about again five minutes later.

A name counts only where it stands apart in the User-Agent: `YandexSearch`
and `SogouMobileBrowser` are apps people use, and are not taken for bots.

| Outcome | Score | Class |
|---|---|---|
| The address is the bot's | 50 | `verified-bot` |
| The address is not the bot's | 1 | `spoofed-bot` |
| No way to tell (the bot publishes nothing) | 5 | `declared-bot` |

A verified bot is spared what the shield does to unproven clients during an
attack (the challenge and the throttling of heavy hitters), and its behaviour
is not recorded. Per-address limits still apply. On [API endpoints](#api-endpoints)
a bot that cannot be checked, such as a webhook, keeps the neutral 50 of an
API client.

Checking costs a request nothing once its address is known. Reverse lookups
are capped (`dns_per_sec`, `dns_at_once`): a flood of addresses claiming to be
Googlebot costs no more than that, and past the cap a claim stays unverified
without waiting.

Rules see `bot.name`, `bot.category` and `bot.verified`. `bot.verified` is
true for a bot Dazy verified, and for one the IP reputation provider vouches
for. Anyone can use the name of a bot that cannot be checked, so a rule that
lets a category through should ask for `bot.verified` as well:

```yaml
- id: fake-bots
  expression: bot.class eq "spoofed-bot"
  action: block
- id: no-ai-training
  expression: bot.category eq "ai-crawler"
  action: block
- id: doubtful-visitors
  expression: bot.score lt 50 and not bot.verified
  action: challenge
```

Add bots of your own with `verified_bots.file`, in the format of `bots.txt`.

## API endpoints

Mark what programs call, per site: `api: true`, or `api: ["/api/", "/graphql"]`
for path prefixes. There a script is normal, so honest automation scores a
neutral 50 (`api-client`) instead of a bot's 5. A client claiming to be a
browser is still checked against its fingerprints, and IP reputation still
applies. Rules see `http.request.is_api` and `http.request.has_authorization`.
