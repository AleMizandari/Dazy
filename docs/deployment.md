# Deployment

`dazy` installs Dazy on a Linux server as a systemd service: bare metal or a
virtual machine, no containers. It checks the machine, tunes the kernel, keeps
the proxy running, and upgrades it without dropping connections.

It needs systemd, Linux 5.4 or later and glibc 2.35 or later (Debian 12,
Ubuntu 22.04, RHEL 10 and newer); it is tested on Debian 12 and Ubuntu 24.04.

## Install

From a release:

```sh
curl -fsSL https://raw.githubusercontent.com/AleMizandari/Dazy/development/install.sh | sudo sh
```

The script downloads the release for the machine's processor, checks its
SHA-256 sum, and runs `dazy install` from it. Or build one yourself:

```sh
cargo build --release -p waf-proxy -p dazy
(cd sensor && npm ci && npm run build)        # the challenge and bot checks
(cd dashboard && npm ci && npm run build)     # the dashboard
scripts/package.sh target/release release
sudo release/dazy install
```

`dazy install`:

1. checks the machine (`dazy doctor`): kernel, memory, disk, ports 80 and 443,
   nftables, clock;
2. creates the `dazy` user and the folders below;
3. writes a starter configuration and fresh secrets, if there are none;
4. tunes the kernel and the network card;
5. checks the configuration with the new release, starts it, and enables it at
   boot.

The starter configuration protects a placeholder site. Set your own in
`/etc/dazy/waf.yaml`, then run `dazy reload`.

| Path | What is there |
|---|---|
| `/etc/dazy/waf.yaml` | the configuration |
| `/etc/dazy/env` | secrets, readable by root only |
| `/opt/dazy/releases/` | the current release and the one before |
| `/var/lib/dazy/` | learned state and the event log |
| `/var/cache/dazy/` | the response cache |

The release holds the proxy and the model; paths in the configuration that do
not start with `/` (`model/waap.data`) are read from the release.

## Commands

| Command | What it does |
|---|---|
| `dazy install` | installs, or upgrades to the release it came with |
| `dazy reload` | applies a changed configuration |
| `dazy rollback` | goes back to the release from before the last upgrade |
| `dazy status` | release, state, uptime, restarts |
| `dazy doctor` | checks the machine without changing it |
| `dazy tune` | applies the kernel settings again (also done at every boot) |
| `dazy config …` | the fleet's shared settings ([Fleet](fleet.md#shared-configuration)) |
| `dazy dashboard …` | users of the dashboard and the API ([API](api.md)) |
| `dazy uninstall` | removes Dazy and puts the kernel settings back; `--purge` also removes configuration and data |

Logs: `journalctl -u 'dazy@*'`; the shared configuration's: `journalctl -u dazy-agent`.

## Upgrades without dropped connections

Two slots, `a` and `b`, each a systemd unit (`dazy@a`, `dazy@b`). One serves.
An install, reload or rollback starts the other slot, which takes the
listening sockets over from the first; the first finishes the requests it has
and exits. No connection is refused in between.

Before anything is switched, the new release reads the configuration; a
configuration it refuses changes nothing. If the new instance fails while
taking over, the release from before keeps serving, or is started again.

Bans, rate counters and other state in memory start empty in the new
instance, as after a restart.

## Staying up

- A crashed proxy is started again after a second.
- A proxy that stops responding is killed and started again after 30 seconds:
  it reports to systemd's watchdog.
- `GET /health` on the admin listener (`127.0.0.1:9900` in the starter
  configuration) answers without a token while the proxy is alive. A check
  from outside, such as a DNS provider's, should ask for a page of the site
  itself.

## Kernel tuning

`dazy tune` sizes these from the machine's memory and processors and writes
what the kernel accepts to `/etc/sysctl.d/90-dazy.conf`:

- file and port limits, for hundreds of thousands of connections;
- backlogs for connections waiting to be accepted, and SYN cookies;
- shorter waits for half-closed and unanswered connections;
- the connection tracking table, when the machine tracks connections;
- BBR congestion control, where the kernel has it;
- one network card queue per processor, or packets steered across processors
  when the card has one queue.

A container or an old kernel refuses some of these; they are listed and left
as they were. The values from before the first tuning are kept and put back
by `dazy uninstall`.

Tuning raises what one machine takes. It does not help when a provider cuts
the address off upstream during a flood: that needs a provider that filters
floods, or more than one server: see [Fleet](fleet.md).
