# Dazy documentation

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Build, configure and run Dazy, and keep it running |
| [Deployment](deployment.md) | Installing on a server with `dazy`: service, upgrades without downtime, kernel tuning |
| [Fleet](fleet.md) | Several servers as one: shared bans, IP lookups, challenge passes and configuration |
| [API](api.md) | The dashboard's API: users, passkeys, sessions, API keys, the audit log |
| [IP reputation](ip-reputation.md) | Setting up the ipgeolocation.io key for address reputation |
| [Bot detection](bot-detection.md) | Fingerprints, the browser sensor, behaviour, and the bot score |
| [Challenges](challenges.md) | The check page, proof of work, and how difficulty is set |
| [Rules](rules.md) | Writing rules, actions and rate limits |
| [Content inspection](content-inspection.md) | Attack detection in requests, and the model |
| [DDoS protection](ddos-protection.md) | The shield and what it does under attack |
| [Operations](operations.md) | Load balancing, caching, the event log and traffic counters |

Every option is also explained where it is set: `config/waf.example.yaml` for
the proxy, `config/rules.example.yaml` for rules.
