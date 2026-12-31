# DDoS protection

The shield is the first check every connection and request meets, before TLS,
rules, bot checks or content inspection cost anything. It is on with its
defaults even when the `shield` section is left out; `shield: null` turns it
off. Every field is explained in `config/waf.example.yaml` and
`crates/shield/src/config.rs`.

## Limits

- **Connections:** new connections per second and connections held open, per
  address, per network (/24, IPv6 /48) and in all. Refused before TLS.
- **TLS handshakes:** judged at the ClientHello, before the expensive key
  exchange. A TLS stack known not to be a browser gets a limited share of
  handshakes from all addresses together.
- **Requests:** per address and per network. Over the limit is a 429, and
  repeated offences become bans that grow longer each time.
- **Connections that come to nothing:** what is sent is not TLS, the
  handshake stalls, or the client goes away in the middle of it. Each counts
  against the address like going over a limit, so a flood of them ends in
  bans. A handshake costs the server far more than the client, and cannot be
  made cheap: the address has to be kept from starting more. A browser that
  refuses your certificate, say an expired one, says so and is not counted,
  except during a flood.
- **Handshakes for a site that is not here** (the bare address, an unknown
  name) are refused at the ClientHello. During a flood of connections each one
  also costs the address patience (`attack.flagged_cost`), so one that sends
  several at once is banned within the second.
- **Probing the sensor:** its paths (`/__waf/…`) asked for in ways its script
  never does count against the address too.
- **IPv6** clients count per /64, whatever address in their block they take.
- `allow` lists networks that are never limited: your monitoring, your own
  services. For anything but an address (a fingerprint, a header, a path), or
  for one site only, use a rule: see [Exceptions](rules.md#exceptions).

## Under attack

A site is under attack when its rate jumps past 4 times its usual level (and
past a floor), or past a fixed ceiling. Then:

- limits are tightened, and visitors without a challenge pass are challenged;
- **declared APIs** (`api:` on the site) are not challenged, as an app or a
  webhook could never pass: the tightened limits, the heavy hitters' throttling
  and bans still hold there. An API that is not declared is refused with a 403;
- **heavy hitters:** whatever carries most of the surge (a TLS fingerprint, a
  User-Agent, a path, a network) is throttled by itself, which stops botnets
  spread over many addresses. A path counts for its own site only: a flood on
  one site's `/` leaves the others' alone;
- **cache busting** (`?x=<random>` so nothing is a cache hit) puts the path
  under guard, and unproven clients are challenged there;
- a page's own calls (fetch, XHR) from a browser the sensor ran in still go
  through, so an open tab keeps working;
- an address that is refused again and again and never passes the check is
  banned (`attack.patience`, 30 refusals): a botnet whose members each stay
  under every limit, or each send a short burst and move on, is then dropped
  in the kernel instead of being answered one request at a time;
- a program that carries what the flood is throttled by (its TLS fingerprint,
  User-Agent or path) and asks for something the check cannot be shown on is
  banned sooner, at its fifth refusal (`attack.flagged_cost`); a page, which a
  person may yet answer, keeps the full patience;
- requests from banned clients don't count towards the attack, so it ends once
  what is left of the flood is banned.

## Keeping a flood cheap

- `firewall` in the config puts bans in nftables, so a banned client's packets
  are dropped in the kernel before any connection is made. With
  `firewall.xdp: [eth0]`, an XDP program drops them at the network card
  instead, before the kernel allocates anything for them; each ban carries its
  own end, checked there, so one never outlasts its time. It needs a build made
  where clang was installed, and CAP_BPF.
- An HTTP/2 connection is closed when the shield drops a request on it, so a
  banned client can't go on using a connection it already has.
- The challenge page is about 2.5 KB compressed. Its script, the large part,
  loads from a link that works only for the client it was given to, so a flood
  that runs no JavaScript gets only the small page.
- Connections that are turned away are reset, not closed, so they don't pile
  up in the kernel.
- **Slowloris:** a new TLS connection has 15 seconds to send its first
  request, and on HTTP/1 every header 15 seconds from its first byte. As the
  proxy fills up, idle connections are kept for less and less time.
- **Slow uploads:** a request body must keep up a minimum rate, and each
  address may have only so many uploads under way.
- **Idle TLS handshakes:** counted from the moment the connection is accepted,
  with a deadline and a cap; past the cap, the one waiting longest is reset.
- A banned network is not cut off: offices and mobile carriers share networks.
  Each address in it keeps its own limits and bans, and everyone else there
  has to pass the challenge.
