# Dashboard

The fleet's dashboard: sites, rules, bans, versions and people, over the API
(`docs/api.md`). Svelte 5 and Vite; the settings and rules are edited as YAML
documents, so their comments stay, and each deploy is one version.

## Working on it

```sh
cargo run -p waf-api --example dev     # the API on 127.0.0.1:7702, with sample sites and a week of made-up traffic
cd dashboard && npm install && npm run dev
```

The example prints an invitation: open `https://localhost:5173/invite#<token>`,
set a password and an authenticator app, and sign in. Nothing is kept when it
stops. `npm run check` type-checks, `npm test` tests the rule builder's
expressions, and `npm run build` writes `dist/`; `npx vite preview` serves the
build under the policy the API serves it with.

The analytics pages read `/analytics` and `/analytics/events`; their charts
are plain SVG (`src/components/analytics`).

## In a release

`scripts/package.sh` puts `dist/` in the release as `dashboard/`, and each
server's agent serves it beside the API, behind the proxy.
