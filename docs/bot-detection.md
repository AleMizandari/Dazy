# Bot detection

Every request gets a **bot score** from 1 (automated) to 99 (a person), on
Cloudflare's scale, and a **class** naming the verdict (`browser`,
`spoofed-browser`, `library`, `verified-bot`, `datacenter-browser`, ...; the
full list is in `crates/security/src/bot.rs`). Rules read them as `bot.score`
and `bot.class`; the origin gets them as `X-Bot-Score` and `X-Bot-Class`.

The score is built from four layers.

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

## API endpoints

Mark what programs call, per site: `api: true`, or `api: ["/api/", "/graphql"]`
for path prefixes. There a script is normal, so honest automation scores a
neutral 50 (`api-client`) instead of a bot's 5. A client claiming to be a
browser is still checked against its fingerprints, and IP reputation still
applies. Rules see `http.request.is_api` and `http.request.has_authorization`.
