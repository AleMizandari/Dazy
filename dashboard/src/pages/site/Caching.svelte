<script lang="ts">
  import RangeBar from "../../components/analytics/RangeBar.svelte";
  import CacheAnalytics from "../../components/analytics/CacheAnalytics.svelte";
  import { onMount } from "svelte";
  import { message } from "../../lib/api";
  import { config } from "../../lib/config.svelte";
  import { ops } from "../../lib/ops.svelte";
  import { session } from "../../lib/session.svelte";
  import { SiteSettings } from "../../lib/sites";
  import { cache as cd, compression as zd } from "../../lib/defaults";
  import { short } from "../../lib/expression";
  import { capitalize, left, now, span, spans } from "../../lib/format";
  import Choice from "../../components/Choice.svelte";
  import Chips from "../../components/Chips.svelte";
  import Icon from "../../components/Icon.svelte";
  import NumberInput from "../../components/NumberInput.svelte";
  import PurgeDialog from "../../components/PurgeDialog.svelte";
  import Row from "../../components/Row.svelte";
  import RuleTable from "../../components/RuleTable.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Tabs from "../../components/Tabs.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site, tab = "settings" }: { site: string; tab?: string } = $props();
  const s = $derived(new SiteSettings(site));
  const base = $derived(`/sites/${encodeURIComponent(site)}/caching`);
  const writable = $derived(session.may("config"));
  const on = $derived(config.get(["cache"]) !== null);
  let purging = $state(false);
  let search = $state("");
  let error = $state("");

  const get = (key: keyof typeof cd) => s.get(["cache", key], cd[key]);
  // a value left out is the default, and is shown as it
  const set = (key: string, value: unknown, label: string, show?: (x: any) => string) => s.set(["cache", key], value, label, "Caching", show && ((x) => show(x ?? cd[key as keyof typeof cd])));
  const zget = (key: keyof typeof zd) => s.get(["compression", key], zd[key]);
  const zset = (key: string, value: unknown, label: string) => s.set(["compression", key], value, label, "Caching");
  const development = $derived(ops.development[site]);

  onMount(() => {
    ops.loadDevelopment().catch(() => {});
  });

  async function setDevelopment(v: boolean) {
    error = "";
    try {
      await ops.setDevelopment(site, v);
    } catch (e) {
      error = message(e);
    }
  }

  function then(params: any): string[] {
    const p = params ?? {};
    const out: string[] = [];
    if (p.bypass) out.push("Bypass");
    if (p.ttl !== undefined) out.push(p.ttl === 0 ? "Never keep" : `Keep ${span(p.ttl).replace(" minutes", " min").replace(" minute", " min")}`);
    if (p.browser_ttl !== undefined) out.push(`Browsers ${span(p.browser_ttl)}`);
    const key = p.key ?? {};
    const parts = [key.device && "device", key.query && "query", key.headers?.length && "headers", key.cookies?.length && "cookies"].filter(Boolean);
    if (parts.length) out.push(`Key: ${parts.join(", ")}`);
    if (p.bypass_cookies?.length) out.push(`Skip for ${p.bypass_cookies.join(", ")}`);
    return out.length ? out : ["As the origin says"];
  }
</script>

<SitePage {site} page="Caching">
  <div class="content">
    <div class="header">
      <h1>Caching</h1>
      <div class="actions">{#if tab === "analytics"}<RangeBar />{/if}<button class="btn" disabled={!writable} onclick={() => (purging = true)}>Purge cache</button></div>
    </div>
    <Tabs current={tab === "settings" ? base : `${base}/${tab}`} tabs={[[`${base}/analytics`, "Analytics"], [base, "Settings"], [`${base}/rules`, "Cache rules"]]} />
    {#if !on}<div class="banner"><p>The cache is off on every server (<code>cache: null</code> in each server's own settings).</p></div>{/if}

    {#if tab === "analytics"}
      <CacheAnalytics {site} />
    {:else if tab === "settings"}
      <div class="card">
        <Row label="Cache this site"><Toggle disabled={!writable} on={get("enabled")} onchange={(v) => set("enabled", v ? undefined : false, "Cache this site")} /></Row>
        <Row label="Development mode" desc={development ? `Skipping the cache for ${left(development.until - now())} more` : "Skip the cache for 3 hours"}>
          <Toggle disabled={!writable} on={!!development} onchange={setDevelopment} />
        </Row>
        <Row label="Query string">
          <Segmented disabled={!writable} options={[["full", "Full"], ["sorted", "Sorted"], ["ignore", "Ignore"]]} value={get("query")} onchange={(v) => set("query", v === "full" ? undefined : v, "Query string", capitalize)} />
        </Row>
        <Row label="Static files without headers">
          <Choice width={140} disabled={!writable} options={spans([0, 600, 3600, 7200, 86400, 7 * 86400], get("static_ttl_secs"))} value={get("static_ttl_secs")} onchange={(v) => set("static_ttl_secs", v === cd.static_ttl_secs ? undefined : v, "Static files without headers", span)} />
        </Row>
        <Row label="Serve stale while refreshing">
          <Choice width={140} disabled={!writable} options={spans([0, 30, 60, 300, 3600], get("stale_while_revalidate_secs"))} value={get("stale_while_revalidate_secs")} onchange={(v) => set("stale_while_revalidate_secs", v === cd.stale_while_revalidate_secs ? undefined : v, "Serve stale while refreshing", span)} />
        </Row>
        <Row label="Serve stale when origin is down">
          <Choice width={140} disabled={!writable} options={spans([0, 3600, 86400, 7 * 86400], get("stale_if_error_secs"))} value={get("stale_if_error_secs")} onchange={(v) => set("stale_if_error_secs", v === cd.stale_if_error_secs ? undefined : v, "Serve stale when origin is down", span)} />
        </Row>
        <Row label="Skip for cookies" desc="Signed-in visitors are neither served nor stored">
          <Chips mono disabled={!writable} values={get("bypass_cookies")} placeholder="wordpress_logged_in_*" onchange={(v) => set("bypass_cookies", v.length ? v : undefined, "Skip for cookies")} />
        </Row>
        <Row label="Ignored parameters" desc="Left out of the cache key">
          <Chips mono shown={3} disabled={!writable} values={get("ignore_query_params")} placeholder="utm_*" onchange={(v) => set("ignore_query_params", v, "Ignored parameters")} />
        </Row>
      </div>
      <h2>Compression</h2>
      <div class="card">
        <Row label="Compress responses" desc="Brotli or gzip, for text"><Toggle disabled={!writable} on={zget("enabled")} onchange={(v) => zset("enabled", v ? undefined : false, "Compress responses")} /></Row>
        <Row label="Brotli level">
          <NumberInput min={0} max={11} width={56} value={zget("brotli_level")} onchange={(v) => zset("brotli_level", v, "Brotli level on the fly")} /><span class="unit">on the fly</span>
          <NumberInput min={0} max={11} width={56} value={zget("brotli_level_cached")} onchange={(v) => zset("brotli_level_cached", v, "Brotli level, cached")} /><span class="unit">cached</span>
        </Row>
        <Row label="Gzip level"><NumberInput min={1} max={9} width={56} value={zget("gzip_level")} onchange={(v) => zset("gzip_level", v, "Gzip level")} /></Row>
      </div>
      {#if error}<p class="error-text">{error}</p>{/if}
    {:else}
      <div class="spread">
        <input class="input" style="width: 280px" placeholder="Search rules" bind:value={search} />
        {#if session.may("rules")}<a class="btn primary" href="/sites/{encodeURIComponent(site)}/rules/cache/new"><Icon name="plus" />Create rule</a>{/if}
      </div>
      <RuleTable {site} list="cache" {search} heads={["Matches", "Then"]}>
        {#snippet cells(rule)}
          <td><div class="expr" title={rule.expression}>{short(rule.expression)}</div></td>
          <td><span class="badges">{#each then(rule.params) as t}<span class="badge">{t}</span>{/each}</span></td>
        {/snippet}
      </RuleTable>
      <p class="note">The first cache rule that matches decides; responses that set a cookie or are private are never kept.</p>
    {/if}
  </div>
</SitePage>

{#if purging}<PurgeDialog {site} title={s.site?.title ?? site} onclose={() => (purging = false)} />{/if}
