<script lang="ts">
  import { message } from "../lib/api";
  import { BARS, change, chart, choice, compact, country, kind, live, ms, percent, reason, report, size, top, type Report } from "../lib/analytics.svelte";
  import { navigate } from "../lib/router.svelte";
  import { allSites } from "../lib/sites";
  import Bars from "../components/analytics/Bars.svelte";
  import RangeBar from "../components/analytics/RangeBar.svelte";
  import Tiles from "../components/analytics/Tiles.svelte";
  import TopList from "../components/analytics/TopList.svelte";
  import { BLUE, ORANGE } from "../components/analytics/axis";
  import Icon from "../components/Icon.svelte";
  import Shell from "../components/Shell.svelte";

  let r = $state<Report | null>(null);
  let error = $state("");
  $effect(() => {
    void choice.range, choice.server;
    return live(async () => {
      try {
        r = await report();
        error = "";
      } catch (e) {
        error = message(e);
      }
    });
  });

  const titles = $derived(Object.fromEntries(allSites().map((s) => [s.name, s.title])));
  // the sites as configured first; requests to no configured site last
  const sites = $derived(r ? Object.entries(r.sites).filter(([name]) => !name.startsWith("(")).sort((a, b) => b[1].requests - a[1].requests) : []);
  const mitigated = $derived(r ? kind(r, "mitigated") : 0);
  const graph = $derived(
    r &&
      chart(r, BARS[choice.range], [
        ["Passed", BLUE, (r, p) => p.requests - (p.kinds[r.kinds.indexOf("mitigated")] ?? 0)],
        ["Mitigated", ORANGE, (r, p) => p.kinds[r.kinds.indexOf("mitigated")] ?? 0],
      ]),
  );
  const servers = $derived(r ? Object.entries(r.servers).map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count) : []);
</script>

<Shell crumbs={[[null, "Analytics"]]}>
  <div class="content">
    <div class="header">
      <div><h1>Analytics</h1><p class="muted">All sites</p></div>
      <RangeBar />
    </div>
    {#if error}<div class="banner error"><p>{error}</p></div>{/if}
    {#if r?.missing?.length}<div class="banner"><p>Not counted: {r.missing.map((m) => `${m.server} (${m.error})`).join(", ")}</p></div>{/if}
    {#if r && graph}
      <Tiles
        tiles={[
          { label: "Requests", value: compact(r.requests), note: change(r.requests, r.previous?.requests) && `${change(r.requests, r.previous?.requests)} on the ${choice.range === "week" ? "week" : "day"} before` },
          { label: "Bandwidth", value: size(r.bytes), note: change(r.bytes, r.previous?.bytes) },
          { label: "Unique visitors", value: compact(r.unique_ips), note: "distinct addresses" },
          { label: "Mitigated", value: compact(mitigated), note: `${percent(mitigated, r.requests)} of requests` },
          { label: "Served from cache", value: percent(r.cached_bytes, r.bytes), note: `${size(r.cached_bytes)} from cache` },
        ]}
      />
      <Bars title="Requests" series={graph.series} times={graph.times} range={choice.range} />

      <h2>Sites</h2>
      <div class="card">
        <table class="table">
          <thead><tr><th>Site</th><th class="end">Requests</th><th class="end">Mitigated</th><th class="end">Bandwidth</th><th class="end">Cached</th><th class="end">Time p95</th><th class="end"></th></tr></thead>
          <tbody>
            {#each sites as [name, s] (name)}
              <tr class="link" onclick={() => navigate(`/sites/${encodeURIComponent(name)}/analytics`)}>
                <td><a href="/sites/{encodeURIComponent(name)}/analytics">{titles[name] ?? name}</a></td>
                <td class="end num">{compact(s.requests)}</td>
                <td class="end num">{compact(s.mitigated)}</td>
                <td class="end num">{size(s.bytes)}</td>
                <td class="end num">{percent(s.cached, s.cacheable)}</td>
                <td class="end num">{ms(s.took_p95)}</td>
                <td class="end muted"><Icon name="chevron-right" /></td>
              </tr>
            {:else}
              <tr><td colspan="7" class="empty">No traffic yet.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>

      <div class="grid">
        <TopList title="Countries" counts={top(r, "country")} label={country} />
        <TopList title="Servers" counts={servers} more={false} />
        <TopList title="Refused before a site was known" unit="Connections" counts={top(r, "refused")} label={reason} tone="red" />
      </div>
    {:else if !error}
      <p class="muted">Loading…</p>
    {/if}
  </div>
</Shell>

<style>
  .header {
    align-items: flex-start;
  }
  .header p {
    margin: 4px 0 0;
  }
  h2 {
    margin: 8px 0 0;
    font-size: 15px;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 16px;
  }
  .num {
    font-variant-numeric: tabular-nums;
  }
</style>
