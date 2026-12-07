# Fleet

Several Dazy servers can work as one fleet. A ban one server makes reaches
the others within a second, so an attacker stopped on one is stopped on all.
An address looked up at the IP reputation provider is looked up once for the
whole fleet, not once per server. Challenge passes work on every server.

Servers talk over their public addresses: no private network is needed, and
they can be at different providers.

## Setting up

Install Dazy on every server first (see [Deployment](deployment.md)). Then,
on the first:

```sh
dazy fleet init
```

It prints a command to run on the next server:

```sh
dazy fleet join 79.137.197.11:7700 dz1_Kq8…
```

The invitation works once, within an hour. For each further server, run
`dazy fleet invite` on any server already in the fleet.

| Command | What it does |
|---|---|
| `dazy fleet init` | starts a fleet with this server and invites the next |
| `dazy fleet invite` | invites another server |
| `dazy fleet join ADDRESS TOKEN` | joins the fleet of the server that invited this one |
| `dazy fleet status` | the other servers, which are connected, and how many bans and lookups went between them |
| `dazy fleet leave` | leaves the fleet, and tells the others |
| `dazy fleet remove ID` | takes another server out, such as one that was taken over |

Servers connect on TCP port 7700 (`--port` to change it), which must be open
between them. `dazy` opens it in `ufw` when that firewall is on; a provider's
firewall needs it opened there.

## What is shared

- **Bans.** Bans the shield makes, of an address or a network, with the time
  left on them. A server that was cut off gets every ban still in force when
  it connects again.
- **IP lookups.** Before paying the provider for an address, a server asks
  the others; an answer it pays for, it gives them.
- **Secrets.** A joining server gets `WAF_SENSOR_SECRET`, so a visitor who
  passed a challenge on one server is not challenged on another, and
  `IPGEO_API_KEY`, if the inviting server has one.

Configuration is not shared: each server keeps its own `waf.yaml`.

## Limits

A server cannot use the fleet to harm the others:

- a ban from another server is never longer than this server's longest ban
  (`shield.bans.max_secs`), and never shortens one already here;
- addresses on this server's `shield.allow` list are never banned, and neither
  are the fleet's own servers;
- past a burst of 200,000, bans from one server are taken at 5,000 a second at
  most.

What goes over the limit, and messages to a server too slow to take them, are
counted (`dazy fleet status`) and logged once a minute.

## Security

Every server has a certificate signed by the fleet's own authority, made at
`dazy fleet init`, and naming that server's id. Every connection between
servers is TLS 1.3 with both certificates checked, so nobody else can read
what they say, and no server can speak for another.

An invitation carries a one-time secret and the fingerprint of the fleet's
authority. The joining server checks the fingerprint before it says anything,
so an invitation cannot be used to lure it to a server pretending to be the
fleet; the inviting server keeps only a hash of the secret. Over the
connection the invitation opens, the new server receives the authority and the
shared secrets. A connection without a certificate can do nothing but present
an invitation, and only 8 such connections are served at a time.

A server that leaves or is removed stays on every server's list as gone, and
its certificate is refused from then on. Any server can invite, though, so
any server holds the authority's key: a server that is taken over could have
issued certificates or invitations before it was removed. After removing one,
the safe course is a new fleet: `dazy fleet leave` everywhere, then
`dazy fleet init` again.

The fleet's files are in `/var/lib/dazy/fleet`, readable by the `dazy` user
only.
