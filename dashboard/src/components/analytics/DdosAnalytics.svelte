<script lang="ts">
  import { get, message } from "../../lib/api";
  import { BARS, chart, choice, compact, kind, live, network, reason, report, top, type Report } from "../../lib/analytics.svelte";
  import Bars from "./Bars.svelte";
  import Tiles from "./Tiles.svelte";
  import TopList from "./TopList.svelte";
  import { BLUE, ORANGE, tickLabel } from "./axis";

  let { site }: { site: string } = $props();
  let r = $state<Report | null>(null);
  // connections refused before TLS: no site is known for them
  let refused = $state<Report | null>(null);
  let banned = $state<number | null>(null);
  let error = $state("");
  $effect(() => {
    void choice.range, choice.server, site;
    return live(async () => {
      try {
        [r, refused] = await Promise.all([report(site), report("(network)")]);
        banned = (await get("/bans?limit=0").catch(() => null))?.total ?? null;
        error = "";
      } catch (e) {
        error = message(e);
      }
    });
  });

  const base = $derived(`/sites/${encodeURIComponent(site)}`);
  const graph = $derived(
    r &&
      chart(
        r,
        BARS[choice.range],
        [
          ["Passed", BLUE, (r, p) => p.requests - (p.kinds[r.kinds.indexOf("shield")] ?? 0)],
          ["Throttled or dropped", ORANGE, (r, p) => p.kinds[r.kinds.indexOf("shield")] ?? 0],
        ],
        choice.range === "live",
      ),
  );
  // live, the chart is per second; otherwise each bar's count, and the rate worked out
  const step = $derived(graph && graph.times.length > 1 ? graph.times[1] - graph.times[0] : 1);
  const totals = $derived(graph ? graph.times.map((_, i) => graph.series[0].values[i] + graph.series[1].values[i]) : []);
  const rate = (n: number) => (choice.range === "live" ? n : n / step);
  const peak = $derived(totals.length ? Math.max(...totals) : 0);
  const peakAt = $derived(graph && peak ? tickLabel(graph.times[totals.indexOf(peak)], choice.range, true) : "");
  const perSecond = (n: number) => `${n >= 10 || Number.isInteger(n) ? Math.round(n).toLocaleString() : n.toFixed(1)}/s`;
  const UPLOADS = ["upload-limit", "body-stalled", "body-too-slow"];
  const window = $derived(({ live: "last 2 min", hour: "last hour", day: "last 24 hours", week: "last 7 days" })[choice.range]);
</script>

{#if error}<div class="banner error"><p>{error}</p></div>{/if}
{#if r && graph}
  <Tiles
    tiles={[
      { label: choice.range === "live" ? "Requests now" : "Requests per second", value: perSecond(rate(totals.at(-2) ?? 0)), note: choice.range === "live" ? "the last second" : "on average, the last bar" },
      { label: `Peak, ${window}`, value: perSecond(rate(peak)), note: peakAt && `at ${peakAt}` },
      { label: "Throttled or dropped", value: compact(kind(r, "shield")), note: "by the shield" },
      { label: "Connections refused", value: compact((refused?.refused ?? 0) + r.refused), note: "before TLS, every site" },
      { label: "Banned now", value: banned === null ? "—" : String(banned), note: "addresses and networks" },
    ]}
  />
  <Bars title={choice.range === "live" ? "Requests per second" : "Requests"} series={graph.series} times={graph.times} range={choice.range} />
  <div class="grid">
    <TopList title="Why the shield stepped in" counts={top(r, "shield")} label={reason} tone="amber" />
    <TopList title="Refused connections" unit="Connections" counts={top(refused, "refused")} label={reason} tone="red" />
    <TopList title="Uploads" counts={top(r, "action").filter((c) => UPLOADS.includes(c.value))} label={reason} tone="amber" more={false} />
    <TopList title="Addresses" counts={top(r, "shield_ip")} link={[`${base}/ddos/access`, "Ban an address"]} />
    <TopList title="Networks" counts={top(r, "shield_asn")} label={network} />
    <TopList title="TLS fingerprints" counts={top(r, "shield_ja4")} />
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
