# API

Every server of a fleet answers the same API, for the dashboard and for
scripts: `/api/v1`, JSON. It runs in `dazy agent`, beside the
[shared configuration](fleet.md#shared-configuration), and reads and writes
the fleet's shared state, so a change made through one server is on all of
them within a second.

## How it is reached

The `dashboard` section of the shared settings says how:

```yaml
dashboard:
  mode: public                        # or private
  host: dash.example.com              # passkeys belong to this name
  tls: { cert: "file:dash-fullchain.pem", key: "file:dash-privkey.pem" }
  allow: ["203.0.113.0/24"]           # optional: only these may reach it
```

- **Public:** every server's proxy serves it at `host` as a site of its own,
  behind the shield. The rules and content inspection leave it alone, so that
  no rule can keep the fleet's owners out. Point `host` at the servers as you
  would a site.
- **Private:** each server's proxy serves it on a listener of its own, at the
  address in that server's own `dashboard_listen` (in `/etc/dazy/waf.yaml`),
  such as an address on a private network or VPN, and serves nothing else
  there. The public listeners neither answer for it nor show its
  certificate. Use a port above 1023, and reach it by a host name (a DNS or
  hosts-file entry for the private address): passkeys do not work at an IP
  address.

Either way the proxy is in front: the agent, which runs the API, listens on
`127.0.0.1:7702` only, and the shield and its bans apply to whoever comes. The
agent also serves the dashboard's pages, from the release the server runs
(`dashboard/README.md`); every other path is the dashboard's.

`PUT /dashboard` changes it, as an owner. The new way and the old both work
for two minutes; `POST /dashboard/confirm`, sent through the new way, keeps
it. Unconfirmed, it is undone, so nobody locks the fleet out by mistake. The
settings editor cannot change this section; `dazy config edit` as root can,
without the safety net.

## Users

There is no sign-up and no default account. The first owner is invited from
a server, as root:

```sh
dazy dashboard invite ann              # --role owner (default), admin or viewer
```

It prints a token, good once, for 24 hours. With it, the user sets a password
(12 characters or more) and a second factor: a passkey, or an authenticator
app. Signing in always takes both; there is no way to turn the second factor
off. Each user gets ten recovery codes, each good once, for a lost device.

| Command | What it does |
|---|---|
| `dazy dashboard invite NAME [--role R]` | invites a user |
| `dazy dashboard reset NAME` | starts a user over: password, second factors, sessions and keys go; a new invitation is printed |
| `dazy dashboard unlock NAME` | lets in a user locked out by failed sign-ins |
| `dazy dashboard users` | the users and their state |

Root on any server stays the final say: a lost owner is let back in with
`reset`.

| Role | May |
|---|---|
| viewer | read everything but secrets |
| admin | also change the settings, rules, shared files and bans; make API keys for themselves |
| owner | also manage users and how the dashboard is reached |

## Signing in

1. `POST /login` `{ name, password }` gives a ticket, good for five minutes,
   and the second factors the user has.
2. With it: `POST /login/totp` `{ ticket, code }`, `POST /login/recovery`
   `{ ticket, code }`, or `POST /login/passkey/start` `{ ticket }` and then
   `POST /login/passkey` with the browser's answer.

The session is a cookie, `__Host-dazy_session`: HttpOnly, Secure,
SameSite=Strict. It ends after 30 minutes unused and 12 hours in any case,
and `POST /logout` ends it at once, on every server. A request that changes
anything also needs the session's `X-Dazy-CSRF` header (`GET /me` gives it)
and must come from the dashboard's own origin.

Inviting users, making keys, changing shared files or the way in, and
changing one's own password or second factors need the password and second
factor again: `POST /me/sudo`, good for ten minutes.

Ten failed sign-ins to an account within 15 minutes lock it for 15, on every
server. Each address may try ten times a minute per server, and make 600
requests. A code, a recovery code and a passkey's answer each work once, on
any server.

Signing in costs the server a password hash, so the proxy guards it: a write
to the API without a session or an API key, such as `POST /login`, is taken
only from a browser the sensor ran in (the sign-in page runs it) or one that
passed the check; anything else gets a 403 asking to reload the page. Each
server's proxy also hands the dashboard at most 256 requests at once, and
answers the rest 503 at once, so a flood is turned away instead of queueing.

## API keys

For scripts: `POST /keys` `{ name, scopes, expires_days }` makes one, shown
once, as `dzk_<id>_<secret>`. It is sent as `Authorization: Bearer`. Its
scopes are `read`, `config`, `rules`, `bans` and `users`; a key never does
more than its user may, and loses what its user's new role does not have. A
key cannot make keys, or do what needs confirming.

## Endpoints

| Endpoint | What it does |
|---|---|
| `POST /invite/start`, `/invite/passkey`, `/invite/finish` | take an invitation |
| `POST /login`, `/login/totp`, `/login/recovery`, `/login/passkey/start`, `/login/passkey`, `/logout` | sign in and out |
| `GET /me`; `POST /me/sudo`; `PUT /me/password`; `POST /me/totp/start`, `/me/totp/finish`, `/me/recovery`, `/me/passkeys/start`, `/me/passkeys/finish`; `DELETE /me/passkeys/{id}` | one's own account |
| `GET /config`; `PUT /config/settings`, `/config/rules`; `PUT`, `DELETE /config/files/{name}`; `POST /config/check`, `/config/rollback`; `GET /config/versions`, `/config/versions/{n}` | the shared configuration |
| `GET /schema` | every setting and every part of a rule, for forms |
| `GET /fleet` | the servers, the leader, which version each runs |
| `GET`, `PUT /dashboard`; `POST /dashboard/confirm` | how the dashboard is reached |
| `GET /certificates`; `POST /certificates/retry` `{ host }` | the automatic certificates the leader could not obtain, why and when it tries again (by first hostname); asking for one again now |
| `GET`, `POST /users`; `PUT /users/{name}/role`; `POST /users/{name}/reset`, `/users/{name}/unlock`; `DELETE /users/{name}` | users |
| `GET`, `POST /keys`; `DELETE /keys/{id}` | API keys |
| `GET /audit?limit=&before=&actor=&action=` | the audit log, newest first |
| `PUT /config` `{ settings, rules, message }` | settings and rules saved as one version |
| `GET /me/sessions`; `DELETE /me/sessions/{id}` | one's own sessions, and ending one |
| `POST /dashboard/undo` | goes back to the way in before a change, at once |
| `GET /bans?offset=&limit=`; `POST /bans/lift` `{ ip, network }` | how many bans are in force (`total`), and a page of them, longest left first (100, at most 1,000; 0 only counts): why, by which server, for how long; lifting one on every server |
| `GET /origins` | each site's origins and whether their health checks pass, as this server sees them |
| `POST /cache/purge` `{ site, everything \| urls \| prefix \| tags }` | empties a site's cache on every server |
| `GET`, `PUT /cache/development` `{ site, on }` | sites whose requests skip the cache, for three hours |
| `PUT /config/files` `{ files: { name: base64 }, message }` | several shared files saved as one version: a certificate and its key together |
| `GET /analytics?site=&range=live\|hour\|day\|week&server=` | the traffic of a site, or of all sites, added up over every server (or one): totals, a chart's points, the busiest second (`peak`), the largest values of each breakdown, response times; `missing` names the servers that did not answer |
| `GET /analytics/events?site=&range=&server=&f=field:value&f=field:!value&before=&limit=` | the events of the stretch that match the filters, newest first, with how many there were and step by step; `before` (milliseconds) is where the last page ended |

A purge, a lifted ban and development mode reach every server through the
shared state: a server that was away catches up when it is back. `GET /config`
describes each shared file that is a certificate: whom it is for, its names,
its issuer and until when. A rollback brings back an older version's settings,
rules and files, but keeps how the dashboard is reached as it is now.

A change to the configuration names the version it starts from in
`If-Match`, as `GET /config`'s `ETag` gives it: if another was saved since,
it is refused with 412 rather than written over it. A change the proxy
cannot take (a rule that does not compile, say) is refused with 422 and
saves nothing. Errors are `{ "error": "..." }`.

## Audit log

Every change and every sign-in, failed ones too, is recorded with who (a
user, `key:<id>`, or `root@<server>`), from which address, through which
server, when, and whether it worked; a change to the configuration names its
version, so `dazy config diff` shows what changed. The last 10,000 entries
are kept, by every server.

## What is stored

Passwords as Argon2id hashes; sessions, API keys and recovery codes as
SHA-256 hashes; passkeys as their public keys. Authenticator apps' secrets
are kept as they are, since codes are checked against them: like the rest of
the fleet's files, they are readable by the `dazy` user only.
