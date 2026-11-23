# WAF sensor

The script the proxy adds to HTML pages. It collects raw facts about the browser
and how the page is used, seals them, and reports to the proxy. It forms no
verdict of its own: all scoring happens on the server, where it can be checked
against what the proxy saw at the TLS and HTTP layers.

```sh
npm install
npm run build     # dist/sensor-<id>.js (8 obfuscated builds) and dist/manifest.json
npm test          # crypto against Node's implementation and the RFC vector
npm run e2e       # headless Chrome through a stand-in server
npm run demo      # http://localhost:8787, reports printed in the terminal
```

## Builds

`npm run build` produces several builds of the same script. Each is obfuscated
with a different seed and carries its own key. Nothing readable is left in them:
strings, property names and regular expressions are encoded, and the build fails
if a telltale word such as `webdriver` survives.

The server hands out a random build per page load and only accepts a report that
was sealed with that build's key, inside the session key. `dist/manifest.json`
maps builds to keys: it is a secret, kept on the server and never served.

Rebuild and restart on a schedule. Anything an attacker worked out about the old
builds stops being useful the moment they are replaced. `--plain` makes one
readable build for debugging; `--variants=N` changes how many are made.

Obfuscation buys time, not certainty. What actually stops a forged report is the
server checking it against what it saw itself.

## What the server must provide

A config per session, as base64url-encoded JSON:

| Field | |
|---|---|
| `sid` | session id, 8-128 chars of `A-Z a-z 0-9 _ -` |
| `key` | base64url of 32 random or derived bytes |
| `nonce` | any string; must come back inside the sealed report |
| `endpoint` | where to POST, default `/__waf/b` |
| `interval` | ms between heartbeats, default 30000 |
| `challenge` | optional `{ text, seed }` picked by the server |
| `gate` | challenge pages only: `{ salt, bits, n }`, the proof of work to do. The script then drives the page (`src/gate.ts`) instead of sending heartbeats |

Two ways to deliver it:

- Replace the marker `%%WAF_SENSOR_CONFIG%%` inside the script body. This is what
  the proxy does: the page gets a plain `<script src="/__waf/s.js" async>` and
  stays cacheable, and each fetch of the script carries a fresh config.
- `<script src="/__waf/s.js" data-config="...">` keeps the script itself cacheable.

## What the server receives

`POST <endpoint>` with a `text/plain` body:

```
1.<sid>.<seq>.<base64url(nonce12 | ciphertext | tag16)>
```

Two layers of ChaCha20-Poly1305 (RFC 8439), both with `<sid>.<seq>` as
associated data: the session key outside, the build's own key inside. `seq`
starts at 1 and only goes up; reject anything else.

The opened JSON:

| Field | |
|---|---|
| `v`, `kind`, `seq`, `nonce` | `kind` is `init`, `beat`, `hide`, or on a challenge page `probe` (answers to follow-up questions) and `gate` (a click) |
| `time`, `uptime`, `path` | client clock, ms on page, `location.pathname` |
| `signals` | `init` only: 34 named groups, see `src/collect.ts` |
| `callers` | `beat` only: automation traces seen in call stacks so far |
| `challenge` | `init` only: `{ canvas, math }` answers |
| `pow` | challenge pages: the `n` counters that solve the puzzles, see `src/pow.ts` |
| `click` | `gate` only: how the checkbox was clicked |
| `probes` | `probe` only: answers to the questions the server sent after the previous report, see `src/probes.ts` |
| `behaviour` | samples since the previous report, see `src/behavior.ts` |

The response may be empty, or JSON with any of `key`, `nonce`, `interval`,
`stop`. A new `key` or `nonce` applies from the next report on.

## Reports

- `init` once the page has loaded and the browser is idle.
- `beat` after 5 s, then after `interval`, then at twice the previous gap each
  time, up to 5 minutes. Only when something new was recorded and the tab is
  visible, so an idle tab sends nothing. 40 at most.
- `hide` when the tab is hidden or closed, if anything new was recorded.

Key presses are reported as timings only. Which key, and anything typed, never
leaves the browser.

## Challenge pages

On a page served by the `challenge` rule action the script works in rounds:

1. `init`: all signals plus the proof of work.
2. `probe`, twice: the server answers each report with questions picked for this
   client, different every time. They cover which features the browser has (held
   against the version it claims), whether something is listening on the DevTools
   protocol, whether its clocks agree, and whether it draws the same picture twice
   and a different one for different inputs.
3. `gate`: only if the server asks for the checkbox.

The feature table comes from MDN's compatibility data. Refresh it when browsers
ship new features, and commit the two files it writes:

    npm run features
