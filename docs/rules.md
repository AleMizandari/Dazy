# Rules

Rules live in a YAML file (`rules.path` in the config) and are reloaded when it
changes. Expressions use Cloudflare's rule language, through their
[wirefilter](https://github.com/cloudflare/wirefilter) engine:

```yaml
rules:
  - id: login-bots
    description: Sign-in page, for anything not clearly a person
    expression: http.request.uri.path eq "/login" and bot.score lt 50
    action: challenge
```

`config/rules.example.yaml` lists every field, function and action, with
examples of a full setup.

## Order and actions

Rules run in file order. `block`, `allow`, a tripped `rate_limit` and an
unpassed `challenge` end evaluation; the others go on to the next rule.

| Action | What it does |
|---|---|
| `block` | Refuse the request (403 by default; `status` and `body` can be set). |
| `allow` | Let it through and skip the remaining rules and content inspection. With `skip`, an [exception](#exceptions). |
| `challenge` | Show the [check page](challenges.md) to a visitor without a pass. |
| `rate_limit` | Count matching requests and refuse those over the limit with 429. |
| `log` | Record the match and continue. |
| `cache` | Change how matching responses are cached. |

Matched rule ids are recorded in the event log and sent to the origin in
`X-WAF-Rules`.

## Exceptions

A plain `allow` acts in its place: a rule above it, or the [shield](ddos-protection.md),
may have refused the request before. To let something through whatever else
would stop it, say what it skips:

```yaml
  - id: our-app
    expression: tls.ja4 eq "t13d1516h2_8daaf6152771_02713d6af862" and http.request.headers["x-app-key"][0] eq "..."
    action: allow
    params: { skip: [shield, rules, inspection] }
```

| `skip` | What the request is spared |
|---|---|
| `shield` | Request limits, an address's ban, attack challenges and throttling, strikes. It does not count towards an attack. |
| `rules` | Every rule that would block, challenge or limit it, those of all sites too. `log` and `cache` rules still act. |
| `inspection` | Content inspection, and the rules that ask what it found. |

Exceptions are decided first, wherever they stand in the file, and can ask
about anything but `waf.*`. What holds for them all the same:

- **A site's block list** (`access.block`). Its allow list (`access.allow`) skips
  everything, and wins over the block list.
- **One high limit per address**, `shield.requests.excepted_per_ip`: a
  fingerprint, a User-Agent or a path can be copied by an attacker. Ask for
  something secret as well, such as a header, where you can.
- **What happens before there is a request:** a banned address's new
  connections are dropped, and connections are limited per address, before
  anything a rule could ask about is known. Networks in `shield.allow` are spared
  that too.
- An exception from the shield that asks about more than the TLS handshake
  shows (`tls.*`, `http.host`, `ssl`) also lets the site's handshakes go on that
  the shield would have cut short by their fingerprint, since the request may
  be the one meant. In a flood that costs CPU time, so name the fingerprint
  alone where that is enough.

## What rules can read

- **The request:** host, method, URI, path, query, headers, cookies,
  user agent, referer, HTTPS or not. One header, cookie or query parameter is
  read by its name, all its values with `[*]`:
  `any(http.request.uri.args["id"][*] eq "1")`,
  `any(http.request.cookies["session"][*] contains "x")`. Parameters are decoded.
- **The client:** `bot.score`, `bot.class`, `bot.name`, `bot.category`,
  `bot.verified` (see [Verified bots](bot-detection.md#verified-bots)), `tls.ja3`, `tls.ja4`,
  `tls.client.kind`, `tls.client.name`, `http2.fingerprint`, `sensor.status`,
  `sensor.findings`, `behaviour.findings`.
- **The address:** `ip.src` and the [reputation](ip-reputation.md) fields.
- **Content inspection:** `waf.score` and `waf.threat` (`none`, `low`,
  `medium`, `high`).

A set can be long: `ip.src in {192.0.2.1 198.51.100.0/24 ...}` takes thousands
of values.

`waf-proxy --schema` prints every field with what it holds, every operator,
function and action, and every shared setting, as JSON: what the dashboard
builds its forms from.

Rules read the path in its normal form, and the host in lower case: `//login`,
`/./login`, `/%6cogin` and `/a/../login` are all `/login` to a rule, as they
are to most origins. `raw.http.request.uri.path` has it as the client wrote it.

## Rate limiting

```yaml
  - id: login-attempts
    expression: http.request.uri.path eq "/login" and http.request.method eq "POST"
    action: rate_limit
    params: { requests: 5, period: 60, timeout: 600, by: [ip] }
```

- `requests` per `period` seconds are allowed;
- `timeout`: seconds to keep refusing once over the limit;
- `by`: what gets its own counter: `ip`, `host`, `path`, `ja4`, `country`,
  `asn`, `user_agent`, `header:<name>`, or several together.

Counters are exact, kept in memory, and per server.

## Good practice

- Don't block on one weak signal. A low reputation, a datacenter address or an
  unknown TLS stack alone should challenge, not block. Block when two things
  agree, such as a bad address and a non-browser client.
- Put rate limits before challenges: refusing a flood is cheaper than showing
  it a page.
- Try a rule with `log` first, look at what it matches in the event log, then
  change the action.
