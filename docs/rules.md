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
| `allow` | Let it through and skip the remaining rules. |
| `challenge` | Show the [check page](challenges.md) to a visitor without a pass. |
| `rate_limit` | Count matching requests and refuse those over the limit with 429. |
| `log` | Record the match and continue. |
| `cache` | Change how matching responses are cached. |

Matched rule ids are recorded in the event log and sent to the origin in
`X-WAF-Rules`.

## What rules can read

- **The request:** host, method, URI, path, query, headers, cookies,
  user agent, referer, HTTPS or not.
- **The client:** `bot.score`, `bot.class`, `bot.name`, `bot.category`,
  `bot.verified` (see [Verified bots](bot-detection.md#verified-bots)), `tls.ja3`, `tls.ja4`,
  `tls.client.kind`, `tls.client.name`, `http2.fingerprint`, `sensor.status`,
  `sensor.findings`, `behaviour.findings`.
- **The address:** `ip.src` and the [reputation](ip-reputation.md) fields.
- **Content inspection:** `waf.score` and `waf.threat` (`none`, `low`,
  `medium`, `high`).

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
