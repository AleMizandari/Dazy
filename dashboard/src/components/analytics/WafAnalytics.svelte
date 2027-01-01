<script lang="ts">
  import { message } from "../../lib/api";
  import { BARS, chart, choice, compact, kind, live, part, percent, report, ruleName, top, words, type Report } from "../../lib/analytics.svelte";
  import { rulesOf, type List } from "../../lib/rules";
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
  const all = $derived((["custom", "rate_limits", "bots", "cache"] as List[]).flatMap((l) => rulesOf(site, l)));
  const described = $derived(Object.fromEntries(all.map((rule) => [rule.id, rule.description ?? rule.id])));
  const actionOf = $derived(Object.fromEntries(all.map((rule) => [rule.id, rule.action])));
  const SHORT = ["busy", "busy-refused", "over-time", "too-large", "unreadable", "partly-read"];
  const NOT_FULLY: Record<string, string> = { busy: "Busy, skipped", "busy-refused": "Busy, refused", "over-time": "Over the time limit", "too-large": "Body too large", unreadable: "Body in an unreadable encoding", "partly-read": "Body partly read" };
  const inspected = $derived(top(r, "inspection").find((c) => c.value === "inspected")?.count ?? 0);
  const shortOf = $derived(top(r, "inspection").filter((c) => SHORT.includes(c.value)));
  const blockingRules = $derived(top(r, "rule").filter((c) => ["block", "rate_limit"].includes(actionOf[c.value] ?? "")).length);
  const graph = $derived(
    r &&
      chart(r, BARS[choice.range], [
        ["Inspection", BLUE, (r, p) => p.kinds[r.kinds.indexOf("waf")] ?? 0],
        ["Custom rules", ORANGE, (r, p) => p.kinds[r.kinds.indexOf("rules")] ?? 0],
        ["Logged", GREEN, (r, p) => p.kinds[r.kinds.indexOf("logged")] ?? 0],
      ]),
  );
</script>

{#if error}<div class="banner error"><p>{error}</p></div>{/if}
{#if r && graph}
  <Tiles
    tiles={[
      { label: "Inspected", value: compact(inspected), note: `${percent(inspected, r.requests)} of requests` },
      { label: "Blocked by inspection", value: compact(kind(r, "waf")), note: percent(kind(r, "waf"), r.requests) },
      { label: "Blocked by rules", value: compact(kind(r, "rules")), note: `${blockingRules} rule${blockingRules === 1 ? "" : "s"}` },
      { label: "Logged only", value: compact(kind(r, "logged")), note: "rules set to Log" },
      { label: "Not fully inspected", value: compact(shortOf.reduce((n, c) => n + c.count, 0)), note: "busy, time or size limit", warn: shortOf.length > 0 },
    ]}
  />
  <Bars title="Mitigated" series={graph.series} times={graph.times} range={choice.range} />
  <div class="grid">
    <TopList title="Attack types" unit="Blocked" counts={top(r, "attack")} />
    <TopList title="Rules matched" unit="Matches" counts={top(r, "rule")} label={(v) => (v === "(other)" ? "Other" : ruleName(v, described))} extra={(v) => words(actionOf[v] ?? "")} link={[`${base}/waf/rules`, "Open custom rules"]} />
    <TopList title="Attacked paths" unit="Blocked" counts={top(r, "attack_path")} link={[`${base}/analytics/events`, "View events"]} />
    <TopList title="Attackers" unit="Blocked" counts={top(r, "attack_ip")} link={[`${base}/analytics/events`, "View events"]} />
    <TopList title="Found in" unit="Blocked" counts={top(r, "found_in")} label={part} />
    <TopList title="Not fully inspected" counts={shortOf} label={(v) => NOT_FULLY[v] ?? v} tone="amber" link={[`${base}/waf`, "Tune limits in Settings"]} more={false} />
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
