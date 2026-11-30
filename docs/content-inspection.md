# Content inspection

Content inspection looks inside every request (URL, query, headers, cookies
and body) for attacks: SQL injection, cross-site scripting, command injection,
path traversal, XXE, Log4Shell, Shellshock, SSRF, unsafe deserialization,
template and NoSQL injection, header injection and more. Bodies are taken
apart first: JSON, XML, GraphQL, forms, multipart, gzip, base64 and nested
encodings.

The engine is a Rust port of [open-appsec](https://github.com/openappsec/openappsec)'s
WAAP engine (Apache 2.0). It scores what it finds, and the score decides.

## Configure

```yaml
waap:
  model: training/models/waap.data   # Dazy's model
  mode: prevent                      # off | detect (log only) | prevent (refuse with 403)
  sensitivity: medium                # low | medium | high
```

- **mode:** start with `detect` on a new site, look at what would have been
  refused in the event log, then switch to `prevent`. A site can override it:
  `waap: detect` in its entry under `sites`.
- **sensitivity:** `low` refuses only near-certain attacks, `high` anything
  suspicious. `medium` is the balance.

Rules also see inspection's verdict as `waf.score` and `waf.threat`, so you can
act on it yourself, for example challenge requests where inspection is unsure
(`waf.threat eq "low"`).

## False alarms

When an ordinary request is refused, the event log shows why: the keywords
found, where (`waf_location`, `waf_param`) and the value. Then, narrowest
first:

```yaml
waap:
  exceptions:
    - { path: "/cms/editor", location: body, param: html }   # one field of one page
    - { location: cookie, param: tracking, indicators: ["="] }
  disabled_indicators: ["os_cmd_sep_medium_acuracy"]       # one keyword, everywhere
  disabled_attack_types: ["Vulnerability Scanning"]        # one kind of attack, everywhere
```

**Learning** (on by default) also lowers false alarms by itself: once enough
different visitors have sent a keyword in a parameter over enough time, it
stops counting there. A parameter needs at least 3 different addresses per
window and about 8 hours before anything is learned. The state is kept in
`learning.state_file` across restarts.

## The model

The model file (`waap.data`) has two halves: **signatures** (what to look for)
and **scores** (how much each finding counts). Dazy's model keeps the
signatures of open-appsec's basic model, with corrections where they fired on
ordinary content, and fits its own scores from recorded traffic.

Measured on requests the model was never fitted to (14,758 attacks and
198,746 ordinary requests), at medium sensitivity:

| Model | Attacks caught | Ordinary requests refused |
|---|---|---|
| Dazy | 99.13% | 0.30% |
| open-appsec advanced | 99.36% | 0.42% |
| open-appsec basic | 99.09% | 15.94% |

The test data comes from the same collection the model was fitted on, so it
favours Dazy's model. The advanced model was only measured: its licence does
not allow it in a WAF.

To fit and measure a model yourself, see [`training/README.md`](../training/README.md).

## Cost

Inspection is the most expensive thing Dazy does per request. Under a load
larger than the machine can inspect, `budget` decides what goes first (requests
with input, and clients that look automated), and `time` limits how long one
request's body may take. Both are explained in `config/waf.example.yaml`.
