<script lang="ts">
  import { onMount } from "svelte";
  import { message } from "../../lib/api";
  import { config } from "../../lib/config.svelte";
  import { ops } from "../../lib/ops.svelte";
  import { rulesOf } from "../../lib/rules";
  import { session } from "../../lib/session.svelte";
  import { SiteSettings, wafMode } from "../../lib/sites";
  import { capitalize, left, now } from "../../lib/format";
  import CertBadge from "../../components/CertBadge.svelte";
  import Icon from "../../components/Icon.svelte";
  import PurgeDialog from "../../components/PurgeDialog.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site }: { site: string } = $props();
  const s = $derived(new SiteSettings(site));
  const raw = $derived(s.site?.raw);
  const base = $derived(`/sites/${encodeURIComponent(site)}`);
  let purging = $state(false);
  let error = $state("");

  onMount(() => {
    ops.loadOrigins();
    ops.loadDevelopment().catch(() => {});
  });

  const mode = $derived(wafMode(raw));
  const sensitivity = $derived(s.waap("sensitivity") ?? config.get(["waap", "sensitivity"]) ?? "medium");
  const botRules = $derived.by(() => {
    void config.rev;
    const bots = raw?.bots ?? {};
    const made = [bots.spoofed, bots.likely_automated, bots.automation, bots.not_a_browser, ...Object.values(bots.categories ?? {}), ...Object.values(bots.behaviour ?? {})].filter((r) => r && r !== "allow").length;
    return made + rulesOf(site, "bots").filter((r) => r.enabled !== false).length;
  });
  const health = $derived(ops.origins[site]);
  const healthy = $derived(health?.filter((o) => o.healthy).length);
  const development = $derived(ops.development[site]);
  const writable = $derived(session.may("config"));

  async function setDevelopment(on: boolean) {
    error = "";
    try {
      await ops.setDevelopment(site, on);
    } catch (e) {
      error = message(e);
    }
  }
</script>

<SitePage {site} page="Overview">
  <div class="content">
    <div class="header">
      <div>
        <h1>{s.site?.title}</h1>
        <p class="muted">{s.site?.hosts.join(", ")}</p>
      </div>
      <a class="btn" href="https://{s.site?.hosts.find((h) => !h.startsWith('*.')) ?? s.site?.title}/" target="_blank" rel="noreferrer noopener">Visit</a>
    </div>
    {#if raw?.paused}<div class="banner"><p>Protection is paused: requests go to the origin without rules, bot checks or content inspection. The shield still turns floods away.</p></div>{/if}
    <div class="card">
      <a class="row link" href="{base}/waf"><span class="muted"><Icon name="shield" /></span><span class="grow">WAF</span><span class="badge {mode === 'prevent' ? 'success' : mode === 'detect' ? 'warning' : ''}">{capitalize(mode)}{mode !== "off" ? ` · ${capitalize(sensitivity)}` : ""}</span><span class="muted"><Icon name="chevron-right" /></span></a>
      <a class="row link" href="{base}/ddos"><span class="muted"><Icon name="zap" /></span><span class="grow">DDoS</span><span class="badge {config.get(['shield']) === null ? '' : 'success'}">{config.get(["shield"]) === null ? "Off" : "On"}</span><span class="muted"><Icon name="chevron-right" /></span></a>
      <a class="row link" href="{base}/bots"><span class="muted"><Icon name="bot" /></span><span class="grow">Bot Protection</span><span class="badge {botRules ? 'success' : ''}">{botRules ? `${raw?.bots?.challenge === "interactive" ? "Interactive" : "Challenge"} · ${botRules} rule${botRules === 1 ? "" : "s"}` : "No rules"}</span><span class="muted"><Icon name="chevron-right" /></span></a>
      <a class="row link" href="{base}/caching"><span class="muted"><Icon name="database" /></span><span class="grow">Caching</span><span class="badge {raw?.cache?.enabled === false || config.get(['cache']) === null ? '' : 'success'}">{raw?.cache?.enabled === false || config.get(["cache"]) === null ? "Off" : development ? "Development mode" : "On"}</span><span class="muted"><Icon name="chevron-right" /></span></a>
      <a class="row link" href="{base}/origins"><span class="muted"><Icon name="server" /></span><span class="grow">Origins</span>{#if health}<span class="badge {healthy === health.length ? 'success' : healthy ? 'warning' : 'danger'}">{healthy === health.length ? `${healthy} healthy` : `${healthy} of ${health.length} healthy`}</span>{:else}<span class="badge">{raw?.upstreams?.length ?? 0} origin{raw?.upstreams?.length === 1 ? "" : "s"}</span>{/if}<span class="muted"><Icon name="chevron-right" /></span></a>
      <a class="row link" href="{base}/tls"><span class="muted"><Icon name="lock" /></span><span class="grow">SSL/TLS</span><CertBadge site={raw} /><span class="muted"><Icon name="chevron-right" /></span></a>
    </div>
    <h2>Quick actions</h2>
    <div class="card">
      <div class="row">
        <div class="label"><span>Development mode</span><span class="desc">{development ? `Skipping the cache for ${left(development.until - now())} more` : "Skip the cache for 3 hours"}</span></div>
        <Toggle on={!!development} disabled={!writable} label="Development mode" onchange={setDevelopment} />
      </div>
      <div class="row">
        <div class="label"><span>Purge cache</span></div>
        <button class="btn" disabled={!writable} onclick={() => (purging = true)}>Purge…</button>
      </div>
      <div class="row">
        <div class="label"><span>Pause protection</span><span class="desc">Pass traffic straight to the origin</span></div>
        <Toggle on={!!raw?.paused} disabled={!writable} label="Pause protection" onchange={(on) => s.set(["paused"], on || undefined, "Pause protection", "Overview")} />
      </div>
    </div>
    {#if error}<p class="error-text">{error}</p>{/if}
  </div>
</SitePage>

{#if purging}<PurgeDialog {site} title={s.site?.title ?? site} onclose={() => (purging = false)} />{/if}
