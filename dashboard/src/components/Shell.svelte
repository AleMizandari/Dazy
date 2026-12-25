<script lang="ts">
  // Every page but signing in: the sidebar, for the fleet or for one site,
  // and the top bar with where one is and what waits to be deployed.
  import type { Snippet } from "svelte";
  import { get } from "../lib/api";
  import { config } from "../lib/config.svelte";
  import { navigate, route } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import { allSites } from "../lib/sites";
  import { capitalize } from "../lib/format";
  import Icon from "./Icon.svelte";
  import ReviewDialog from "./ReviewDialog.svelte";

  let { crumbs, site, children }: { crumbs: [string | null, string][]; site?: string; children: Snippet } = $props();

  const sites = $derived(allSites());
  const current = $derived(site ? sites.find((s) => s.name === site) : undefined);
  const base = $derived(site ? `/sites/${encodeURIComponent(site)}` : "");
  let switching = $state(false);
  let reviewing = $state(false);
  let servers = $state(1);

  const fleetNav: [string, string, string][] = [
    ["/sites", "globe", "Sites"],
    ["/analytics", "activity", "Analytics"],
    ["/fleet", "network", "Fleet"],
    ["/certificates", "lock", "Certificates"],
    ["/versions", "history", "Versions"],
    ["/audit", "file", "Audit log"],
  ];
  const accessNav: [string, string, string][] = [
    ["/team", "users", "Team"],
    ["/keys", "key", "API keys"],
    ["/access", "lock", "Dashboard access"],
  ];
  // a section's link opens its analytics; the section stays lit on all its tabs
  const siteNav = $derived<[string, string, string, string?][]>([
    [base, "grid", "Overview"],
    [`${base}/analytics`, "activity", "Analytics"],
    [`${base}/waf`, "shield", "WAF", `${base}/waf/analytics`],
    [`${base}/ddos`, "zap", "DDoS", `${base}/ddos/analytics`],
    [`${base}/bots`, "bot", "Bot Protection", `${base}/bots/analytics`],
    [`${base}/caching`, "database", "Caching", `${base}/caching/analytics`],
    [`${base}/origins`, "server", "Origins"],
    [`${base}/tls`, "lock", "SSL/TLS"],
    [`${base}/settings`, "sliders", "Settings"],
  ]);

  const active = (href: string) => (href === base ? route.path === base : route.path === href || route.path.startsWith(`${href}/`));
  const changes = $derived(config.changes.length);
  const mayDeploy = $derived(session.may("config") || session.may("rules"));

  async function review() {
    reviewing = true;
    try {
      const fleet = await get("/fleet");
      servers = 1 + (fleet.others?.length ?? 0);
    } catch {
      servers = 1;
    }
  }

  async function signOut() {
    await session.signOut();
    config.user = "";
    navigate("/sign-in");
  }
</script>

{#snippet item([href, icon, label, to]: [string, string, string, string?])}
  <a href={to ?? href} class="nav" class:active={active(href)}><Icon name={icon} />{label}</a>
{/snippet}

<div class="shell">
  <aside>
    <a href="/sites" class="logo"><span class="mark"><Icon name="mark" size={14} /></span>Dazy</a>
    {#if site}
      <div class="gap16"></div>
      <a href="/sites" class="back"><Icon name="chevron-left" />All sites</a>
      <div class="switcher">
        <button class="site" onclick={(e) => (e.stopPropagation(), (switching = !switching))}><Icon name="globe" /><span class="grow">{current?.title ?? site}</span><Icon name="chevron-down" /></button>
        {#if switching}
          <div class="sites">
            {#each sites as s}
              <a href="/sites/{encodeURIComponent(s.name)}{route.path.slice(base.length)}" class:on={s.name === site}>{s.title}</a>
            {/each}
          </div>
        {/if}
      </div>
      <div class="gap12"></div>
      {#each siteNav as entry}{@render item(entry)}{/each}
    {:else}
      <div class="gap20"></div>
      {#each fleetNav as entry}{@render item(entry)}{/each}
      <span class="heading">Access</span>
      {#each accessNav as entry}{@render item(entry)}{/each}
    {/if}
    <div class="grow"></div>
    <div class="user">
      <a href="/account" class="avatar">{session.me?.name.charAt(0).toUpperCase()}</a>
      <a href="/account" class="who grow">
        <span class="name">{session.me?.name}</span>
        <span class="role">{capitalize(session.me?.role ?? "")}</span>
      </a>
      <button class="btn icon" aria-label="Sign out" title="Sign out" onclick={signOut}><Icon name="logout" /></button>
    </div>
  </aside>
  <main>
    <header>
      <nav class="crumbs grow">
        {#each crumbs as [href, label], i}
          {#if i > 0}<span class="slash">/</span>{/if}
          {#if href && i < crumbs.length - 1}<a {href} class="muted">{label}</a>{:else}<span class:here={i === crumbs.length - 1}>{label}</span>{/if}
        {/each}
      </nav>
      {#if config.dirty && mayDeploy}
        <span class="dot"></span>
        <span class="muted">{changes || 1} unsaved change{changes === 1 || changes === 0 ? "" : "s"}</span>
        <button class="btn ghost" onclick={() => config.discard()}>Discard</button>
        <button class="btn primary" onclick={review}>Review &amp; deploy</button>
      {/if}
    </header>
    {#if config.error}<div class="content"><div class="banner error"><p>{config.error}</p></div></div>{/if}
    {@render children()}
  </main>
</div>

{#if reviewing}<ReviewDialog {servers} onclose={() => (reviewing = false)} />{/if}

<svelte:window onclick={() => (switching = false)} />

<style>
  .shell {
    display: flex;
    min-height: 100vh;
  }
  aside {
    position: sticky;
    top: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    width: 240px;
    height: 100vh;
    flex-shrink: 0;
    padding: 16px 12px;
    border-right: 1px solid var(--border);
    background: var(--surface);
  }
  main {
    flex: 1;
    min-width: 0;
  }
  .logo {
    display: flex;
    align-items: center;
    gap: 10px;
    padding-left: 10px;
    font-size: 15px;
    line-height: 23px;
    font-weight: 600;
  }
  .mark {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: 6px;
    background: var(--text);
    color: white;
  }
  .gap12 {
    height: 12px;
  }
  .gap16 {
    height: 16px;
  }
  .gap20 {
    height: 20px;
  }
  .back {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 0 8px 10px;
    font-size: 12px;
    line-height: 18px;
    color: var(--muted);
  }
  .switcher {
    position: relative;
  }
  .site {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    height: 36px;
    padding: 0 10px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
    font-weight: 500;
    text-align: left;
    cursor: pointer;
  }
  .site span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sites {
    position: absolute;
    top: 40px;
    left: 0;
    right: 0;
    z-index: 20;
    max-height: 320px;
    overflow-y: auto;
    padding: 4px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--surface);
    box-shadow: 0 8px 24px rgb(0 0 0 / 0.12);
  }
  .sites a {
    display: block;
    padding: 6px 10px;
    border-radius: 6px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sites a:hover,
  .sites a.on {
    background: var(--subtle);
  }
  .nav {
    display: flex;
    align-items: center;
    gap: 10px;
    height: 32px;
    padding: 0 10px;
    border-radius: 6px;
    color: var(--muted);
  }
  .nav:hover {
    color: var(--text);
  }
  .nav.active {
    background: var(--subtle);
    color: var(--text);
    font-weight: 500;
  }
  .heading {
    padding: 12px 0 6px 10px;
    font-size: 11px;
    line-height: 16px;
    font-weight: 500;
    color: var(--muted);
  }
  .user {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 0 0 10px;
    border-top: 1px solid var(--border);
  }
  .avatar {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    flex-shrink: 0;
    border-radius: 14px;
    background: var(--primary-bg);
    color: var(--primary);
    font-size: 12px;
    font-weight: 600;
  }
  .who {
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .name {
    line-height: 18px;
    font-weight: 500;
  }
  .role {
    font-size: 12px;
    line-height: 16px;
    color: var(--muted);
  }
  header {
    position: sticky;
    top: 0;
    z-index: 10;
    display: flex;
    align-items: center;
    gap: 12px;
    height: 56px;
    padding: 0 40px;
    border-bottom: 1px solid var(--border);
    background: var(--bg);
  }
  .crumbs {
    display: flex;
    align-items: center;
    gap: 8px;
    overflow: hidden;
    white-space: nowrap;
  }
  .slash {
    color: var(--border);
  }
  .here {
    font-weight: 500;
  }
  .dot {
    width: 6px;
    height: 6px;
    border-radius: 3px;
    background: #ea580c;
  }
  @media (max-width: 760px) {
    aside {
      display: none;
    }
    header {
      padding: 0 16px;
    }
  }
</style>
