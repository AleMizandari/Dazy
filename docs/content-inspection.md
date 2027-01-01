# Content inspection

Content inspection looks inside every request (URL, query, headers, cookies
and body) for attacks: SQL injection, cross-site scripting, command injection,
path traversal, XXE, Log4Shell, Shellshock, SSRF, unsafe deserialization,
template and NoSQL injection, header injection and more. Bodies are taken
apart first: JSON, XML, GraphQL, forms, multipart, gzip, base64 and nested
encodings.

A body sent with `Content-Encoding` (gzip, deflate, Brotli or zstd, also one on
top of the other) is unpacked as the origin would unpack it. One that cannot be
read, because its encoding is not among these or it is damaged, is refused with
a 415 in `prevent` mode and let through in `detect` mode: it could hold
anything. For a program that has to send such bodies (Prometheus remote write
uses `snappy`), add an exception for its path. In `waap.time`, a compressed
body counts for four times its size, for what it unpacks to.

Messages sent over a WebSocket are not inspected, only the request that opens
it.

The engine is a Rust port of [open-appsec](https://github.com/openappsec/openappsec)'s
WAAP engine (Apache 2.0). It scores what it finds, and the score decides.

## Configure

```yaml
waap:
  model: training/models/waap.data   # Dazy's model
  engine: trees                      # trees | scores (see below)
  trees: training/models/waap-trees.json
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

### Trees

With `engine: trees`, a value the signatures found something in is scored by
gradient-boosted trees in place of the score table. They read the table's
score and what was found, and count how the value is built: its special
characters and a few patterns of how attacks are put together (a command after
`;` or `|`, a quote followed by `or`, a tag with an event handler). They never
see where the value was or what it was called.

Text added to a value can only raise what they count, and they are fitted to
only ever rise with each count, so words wrapped around an attack cannot talk
it down. A long value is read in overlapping 2 KB windows and the worst counts.
An earlier version also read shares of the value (its letters, its length);
with a paragraph around each attack it caught 19% of them.

Measured the same way, and on sets neither was fitted to (CSIC 2010's normal
traffic, READMEs, SecLists payloads in queries, forms, JSON, headers and
cookies, and every held-out attack wrapped in prose):

| | Score table | Trees |
|---|---|---|
| Ordinary requests refused, held-out sites | 0.30% | 0.28% |
| Documentation-like text refused (paths, commands) | 28.5% | 4.9% |
| READMEs refused | 2.39% | 1.32% |
| Attacks caught, held out | 99.16% | 99.17% |
| SecLists attacks caught | 92.8% | 92.9% |
| Attacks wrapped in 1,500 characters of prose | 96.8% | 96.2% |
| Benchmark attacks / evasions caught | 94.4% / 94.2% | 94.9% / 96.9% |

They cost about 19 µs per scored value, 5-10% more CPU for inspection.

To fit and measure a model yourself, see [`training/README.md`](../training/README.md).

## Cost

Inspection is the most expensive thing Dazy does per request. Under a load
larger than the machine can inspect, `budget` decides what goes first (requests
with input, and clients that look automated), and `time` limits how long one
request's body may take. Both are explained in `config/waf.example.yaml`.
