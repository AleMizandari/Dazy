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

Servers connect on TCP ports 7700 and 7701 (`--port` to change the first; the
second is always the next one), which must be open between them. `dazy` opens
them in `ufw` when that firewall is on; a provider's firewall needs them opened
there.

## What is shared

- **Bans.** Bans the shield makes, of an address or a network, with the time
  left on them. A server that was cut off gets every ban still in force when
  it connects again.
- **IP lookups.** Before paying the provider for an address, a server asks
  the others; an answer it pays for, it gives them.
- **Secrets.** A joining server gets `WAF_SENSOR_SECRET`, so a visitor who
  passed a challenge on one server is not challenged on another, and
  `IPGEO_API_KEY`, if the inviting server has one.

- **Configuration.** Sites, rules and protection settings, below.

## Shared configuration

The fleet keeps one configuration: its sites with their certificates, the
rules, and every protection setting. It is changed on any server and put in
place on all of them. What belongs to one server stays in its own
`/etc/dazy/waf.yaml`: listeners, the cache's size and folder, the event log,
stats, the admin and fleet listeners, the firewall table and `ja4_database`.
The shared settings do not choose where a server writes either: what it learned
and the bots' lists are kept in `/var/lib/dazy`, whatever path
`waap.learning.state_file` and `verified_bots.lists_file` name there.

`dazy fleet init` starts it from the first server's settings. A fleet made
before it existed starts it with `dazy config init` on one server; the others
take it within seconds.

| Command | What it does |
|---|---|
| `dazy config show` | the current settings (`--rules` for the rules, `--version N` for an earlier one) |
| `dazy config edit` | changes the settings (`--rules`: the rules) in `$EDITOR`, and saves them for the fleet |
| `dazy config apply FILE` | saves the settings (or `--rules`) from a file made from what `show` printed: its first line names the version it was made from |
| `dazy config files` | the shared files, by name, size and checksum |
| `dazy config set-file NAME PATH` | adds or replaces a file the settings name as `file:NAME`, such as a certificate or its key |
| `dazy config remove-file NAME` | removes one |
| `dazy config history` | the versions, newest first: when, who, and why (`-m` on a change) |
| `dazy config diff A [B]` | what changed between two versions |
| `dazy config rollback N` | makes version N current again, as a new version |
| `dazy config status` | the leader, and which version each server runs |

A change is checked before it is saved, by the proxy's own code: settings that
do not parse, a rule that does not compile or a certificate that does not
load are refused, and nothing changes anywhere. Each change names the version
it was made on: if someone saved another meanwhile, it is refused rather than
written over theirs. While the servers run different releases, changes are
refused until all are upgraded.

Each server puts a new version in place after checking it again with its own
local settings. The rules, the sites and the shared files are swapped in the
running proxy, which keeps everything it holds in memory: bans, counters,
what it learned, the cache. Anything else (the shield, content inspection's
model, the dashboard's way in) goes through a reload, which starts a new
process without dropping connections. A server that cannot take a version
keeps the one before and says why in `dazy config status`.

Many sites cost little: a site's origins are health-checked by one task for
all of them, and what content inspection learns of a site is kept from its
first inspected request on. Five hundred sites take about 100 MB beside what
the proxy needs anyway, and each site content inspection learns from about
3 MB more; the shared settings hold the last 100 versions, or
fewer past 64 MB, each file kept once.

Versions are agreed with Raft: one is saved once more than half of the
servers have it, so three servers go on with one lost, five with two. With
fewer than half, the configuration cannot change, but every server goes on
protecting with the one it has. If more than half are lost for good,
`dazy config force` on one that is left makes it go on alone; each other
server, once back, takes the configuration again with `dazy config reset`.

Users, their sessions, API keys and the audit log are kept the same way: see
[API](api.md).

The configuration is kept by `dazy agent` (`dazy-agent.service`), apart from
the proxy: a reload or a crash of the proxy does not interrupt it. Its files
are in `/var/lib/dazy/control`, and the version in place in
`/var/lib/dazy/shared`, readable by the `dazy` user only. Only root may change
the configuration on a server: the agent takes `dazy config` from root alone,
and other servers only over the fleet's connections, where each shows its
certificate.

## Automatic certificates

A site with `tls: { auto: true }` gets its certificate from the fleet, for all
of its hostnames, and keeps it renewed; so does the dashboard's host with the
same setting. The agent of the server leading the fleet asks an ACME
authority for it within ten minutes of the change, answers the authority's
HTTP challenge on every server (the authority may ask any of them), and saves
the certificate and its key as the shared files `auto-HOST.crt` and
`auto-HOST.key`, which every proxy takes while it runs. It renews once two
thirds of the certificate's life are over: after 60 days of Let's Encrypt's
90, and as early as the shorter lives authorities move to. If the leader is
lost, the next one carries on.

```yaml
sites:
  - hosts: [example.com, www.example.com]
    upstreams: ["10.0.0.5:80"]
    tls: { auto: true }
    force_https: true

acme:                               # all optional
  email: ops@example.com            # for the authority's notices
  authorities:                      # asked in turn until one issues;
    - directory: letsencrypt        # Let's Encrypt when left out
    - directory: zerossl            # a second one, if the first fails
      eab: { kid: "...", hmac: file:acme-eab-zerossl.key }
```

An authority is `letsencrypt`, `letsencrypt-staging`, `zerossl`, `google` or
the https address of any ACME directory. ZeroSSL and Google give an external
account binding (`eab`) with the account made on their site. Its HMAC key is
kept in a shared file, not in the settings, which every dashboard user can
read; the dashboard's Certificates page saves it so. The fleet's
account with each authority is made the first time and kept in the shared
files as `acme-account-*.json`.

The hostnames must point at the servers, and port 80 must reach them: the
challenge is HTTP. Each server needs an https listener to serve the
certificate; the configuration `dazy install` writes has one on 443. Until its first certificate, the site is served over plain
HTTP only (with `force_https`, not at all). A failure is tried again after an
hour, then two, up to a day; the dashboard's Certificates page says why (and
can ask again at once), as does `journalctl -u dazy-agent`. The same page
sets the authorities and the contact email. Wildcard
names need a DNS challenge, which this does not do: give such a site a
certificate of its own.

## Analytics

Each server counts what goes through it (`stats` in its own settings): the
last hour in memory, and, with `stats.dir`, every hour once it is over on its
disk. Its event log stays on its disk too. Nothing of it goes into the shared
configuration: when the dashboard asks a server for analytics, that server
asks the others over the fleet's connections, adds their answers to its own
and says which servers did not answer. A server answers only another member,
and only with what its proxy counted or logged.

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
