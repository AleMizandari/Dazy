# Challenges

A `challenge` rule, or the shield during an attack, shows a browser a small
check page instead of the site. Programs that cannot show a page (API
endpoints, anything but a page load) get a plain 403 instead. During an attack
that leaves out the paths a site declares as its API (`api:`): their programs
are not refused for the attack alone.

The check needs the `sensor` section in the config. The one `dazy install`
writes has it; in an older one, add `sensor: { bundle: sensor }`.

## What the page checks

1. **The sensor runs.** The browser must run the sensor script, and what it
   reports must fit the browser claimed and the connection it came over.
2. **Proof of work.** The browser solves eight small hash puzzles. Several
   small ones take a much more predictable time than one big one, so an
   unlucky visitor does not wait ten times longer.
3. **A click, sometimes.** In `managed` mode (the default), a browser that
   looks clean goes on by itself, and only a doubtful one is asked to tick a
   box. In `interactive` mode the box is always shown:

   ```yaml
   - id: sign-in
     expression: http.request.uri.path eq "/login" and bot.score lt 50
     action: challenge
     params: { mode: interactive }
   ```

A browser that passes gets a cookie, valid for 30 minutes by default
(`pass_secs`). It is bound to that browser (TLS stack and User-Agent), its
network (IPv4 /24, IPv6 /64) and the site, so it cannot be copied to other
machines.

## Difficulty

Each puzzle takes on average 2^bits hashes; one more bit doubles the work.

| Visitor's bot score | Extra bits |
|---|---|
| 50 or higher | 0 |
| 30 to 49 | 1 |
| below 30 | 2 |

On top of that, each failed attempt by the same visitor adds 1 bit (at most 8),
and failures from the same network and TLS stack add 1 bit per 10 (at most 2),
for everyone there. The total never goes above 23 bits.

The base is set in the config:

```yaml
sensor:
  challenge:
    pass_secs: 1800
    base_bits: 19      # desktop: about a second on a fast laptop
    mobile_bits: 17    # phones and tablets hash several times slower
    max_attempts: 3    # failures before the visitor is locked out
    lockout_secs: 300
```

Both `base_bits` and `mobile_bits` must be between 8 and 20. If phones on your
site take too long, lower them: we run 16 and 13 on our own server.

A lockout applies to that visitor only. Other people at the same address with
the same browser are not refused.
