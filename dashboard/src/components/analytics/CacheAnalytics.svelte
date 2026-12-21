<script lang="ts">
  import { message } from "../../lib/api";
  import { BARS, chart, choice, compact, kind, live, ms, percent, report, size, top, words, type Report } from "../../lib/analytics.svelte";
  import Bars from "./Bars.svelte";
  import Tiles from "./Tiles.svelte";
  import Times from "./Times.svelte";
  import TopList from "./TopList.svelte";
  import { BLUE, GREEN, ORANGE } from "./axis";

  let { site }: { site: string } = $props();
  let r = $state<Report | null>(null);
  let error = $state("");
  $effect(() => {
    void choice.range, choice.server, site;
    return live(async () => {
      try {
        r = await report(site);
        error = "";
      } catch (e) {
        error = message(e);
      }
    });
  });

  const base = $derived(`/sites/${encodeURIComponent(site)}`);
  const cached = $derived(r ? kind(r, "cached") : 0);
  const graph = $derived(
    r &&
      chart(r, BARS[choice.range], [
        ["Cached", BLUE, (r, p) => p.kinds[r.kinds.indexOf("cached")] ?? 0],
        ["Not cached", ORANGE, (r, p) => p.kinds[r.kinds.indexOf("uncached")] ?? 0],
        ["Dynamic", GREEN, (r, p) => p.kinds[r.kinds.indexOf("dynamic")] ?? 0],
      ]),
  );
</script>

{#if error}<div class="banner error"><p>{error}</p></div>{/if}
{#if r && graph}
  <Tiles
    tiles={[
      { label: "Hit ratio", value: percent(cached, cached + kind(r, "uncached")), note: "of cacheable requests" },
      { label: "Served from cache", value: compact(cached), note: "requests" },
      { label: "Bandwidth from cache", value: size(r.cached_bytes), note: `${percent(r.cached_bytes, r.bytes)} of ${size(r.bytes)}` },
      { label: "Sent to origin", value: compact(kind(r, "uncached") + kind(r, "dynamic")), note: "requests" },
      { label: "Origin p95", value: ms(r.origin_ms.p95), note: "to first byte" },
    ]}
  />
  <Bars title="Requests by cache status" series={graph.series} times={graph.times} range={choice.range} />
  <div class="grid">
    <TopList title="Cache status" counts={top(r, "cache")} label={words} rows={7} more={false} />
    <TopList title="Most missed" unit="Misses" counts={top(r, "miss_path")} link={[`${base}/rules/cache/new`, "Add a cache rule"]} />
    <TopList title="Most served from cache" unit="Hits" counts={top(r, "hit_path")} />
  </div>
  <Times rows={[["Served from cache", r.cached_ms], ["Sent to origin", r.sent_ms], ["Origin, to first byte", r.origin_ms]]} />
{:else if !error}
  <p class="muted">Loading…</p>
{/if}

<style>
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 16px;
  }
</style>
