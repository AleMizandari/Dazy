<script lang="ts">
  import { message } from "../../lib/api";
  import { BARS, chart, choice, compact, kind, live, network, percent, report, top, VISITORS, words, type Count, type Report } from "../../lib/analytics.svelte";
  import Bars from "./Bars.svelte";
  import Tiles from "./Tiles.svelte";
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
  const actions = $derived(Object.fromEntries(top(r, "action").map((c) => [c.value, c.count])));
  const issued = $derived(actions["challenge"] ?? 0);
  const passed = $derived(actions["challenge-passed"] ?? 0);
  const failed = $derived(actions["challenge-denied"] ?? 0);
  const outcomes = $derived<Count[]>(
    [
      { value: "Passed", count: passed },
      { value: "Not completed", count: Math.max(0, issued - passed - failed) },
      { value: "Failed", count: failed },
      { value: "Refused, too many", count: actions["challenge-refused"] ?? 0 },
      { value: "Throttled", count: actions["challenge-throttled"] ?? 0 },
    ].filter((c) => c.count > 0),
  );
  // the bands from the lowest score up
  const scores = $derived(["1-9", "10-29", "30-69", "70-99"].map((value) => ({ value, count: top(r, "score").find((c) => c.value === value)?.count ?? 0 })).filter((c) => c.count > 0));
  const behaviours = $derived.by(() => {
    const sum: Record<string, number> = {};
    for (const c of top(r, "behaviour")) for (const finding of c.value.split("+")) sum[finding] = (sum[finding] ?? 0) + c.count;
    return Object.entries(sum).map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count);
  });
  const graph = $derived(
    r &&
      chart(r, BARS[choice.range], [
        ["Humans", BLUE, (r, p) => p.kinds[r.kinds.indexOf("human")] ?? 0],
        ["Automated", ORANGE, (r, p) => p.kinds[r.kinds.indexOf("automated")] ?? 0],
        ["Verified bots", GREEN, (r, p) => p.kinds[r.kinds.indexOf("verified")] ?? 0],
      ]),
  );
  const visitors = $derived(r ? kind(r, "human") + kind(r, "automated") + kind(r, "verified") : 0);
</script>

{#if error}<div class="banner error"><p>{error}</p></div>{/if}
{#if r && graph}
  <Tiles
    tiles={[
      { label: "Humans", value: percent(kind(r, "human"), visitors), note: `${compact(kind(r, "human"))} requests` },
      { label: "Automated", value: percent(kind(r, "automated"), visitors), note: `${compact(kind(r, "automated"))} requests` },
      { label: "Verified bots", value: percent(kind(r, "verified"), visitors), note: `${compact(kind(r, "verified"))} requests` },
      { label: "Challenged", value: compact(issued), note: "challenges shown" },
      { label: "Challenges solved", value: percent(passed, issued), note: `${compact(passed)} passed` },
    ]}
  />
  <Bars title="Visitors" series={graph.series} times={graph.times} range={choice.range} />
  <div class="grid">
    <TopList title="Visitor types" counts={top(r, "visitor")} label={(v) => VISITORS[v] ?? words(v)} more={false} />
    <TopList title="Challenge outcomes" unit="Challenges" counts={outcomes} more={false} />
    <TopList title="Browser sensor" unit="Checks" counts={top(r, "sensor")} label={words} />
    <TopList title="Verified bots" counts={top(r, "bot_name")} link={[`${base}/bots/verified`, "Choose what bots may do"]} />
    <TopList title="Bot categories" counts={top(r, "bot_category")} label={words} />
    <TopList title="Behaviour" counts={behaviours} label={words} tone="amber" />
    <TopList title="Automated TLS clients" counts={top(r, "auto_client")} label={(v) => (v === "unknown" ? "Unknown" : v === "(other)" ? "Other" : v)} />
    <TopList title="Automated networks" counts={top(r, "auto_asn")} label={network} link={[`${base}/analytics/events`, "View events"]} />
    <TopList title="Bot score" counts={scores} label={(v) => v.replace("-", "–")} more={false} />
  </div>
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
