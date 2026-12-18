<script lang="ts">
  import { message } from "../../lib/api";
  import { action, ACTIONS, BARS, change, chart, choice, compact, country, events, live, ms, network, report, size, top, why, type EventsPage, type Report } from "../../lib/analytics.svelte";
  import { rulesOf, type List } from "../../lib/rules";
  import { session } from "../../lib/session.svelte";
  import { SiteSettings } from "../../lib/sites";
  import Area from "../../components/analytics/Area.svelte";
  import Bars from "../../components/analytics/Bars.svelte";
  import EventDetail from "../../components/analytics/EventDetail.svelte";
  import RangeBar from "../../components/analytics/RangeBar.svelte";
  import Tiles from "../../components/analytics/Tiles.svelte";
  import Times from "../../components/analytics/Times.svelte";
  import TopList from "../../components/analytics/TopList.svelte";
  import { ORANGE } from "../../components/analytics/axis";
  import Icon from "../../components/Icon.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Tabs from "../../components/Tabs.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site, tab = "traffic" }: { site: string; tab?: string } = $props();
  const base = $derived(`/sites/${encodeURIComponent(site)}/analytics`);
  const s = $derived(new SiteSettings(site));

  // Traffic
  let r = $state<Report | null>(null);
  let error = $state("");
  $effect(() => {
    if (tab !== "traffic") return;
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
  const graph = $derived(r && chart(r, BARS[choice.range], [["Requests", "", (_, p) => p.requests]]));

  // Events
  const FIELDS: [string, string][] = [
    ["action", "Action"],
    ["host", "Host"],
    ["path", "Path"],
    ["ip", "IP address"],
    ["country", "Country"],
    ["asn", "ASN"],
    ["status", "Status"],
    ["method", "Method"],
    ["attack", "Attack type"],
    ["rule", "Rule"],
    ["visitor", "Visitor"],
    ["bot_name", "Bot"],
    ["client", "TLS client"],
    ["ja4", "JA4"],
    ["cache", "Cache"],
  ];
  const fieldName = (f: string) => FIELDS.find(([k]) => k === f)?.[1] ?? f;
  let filters = $state<string[]>(["action:!passed"]);
  // What the shield refuses in a flood is kept summed up, one event a window
  // per network (its weight), and left out unless asked for: it would bury
  // the requests the WAF and the rules acted on.
  let ddos = $state(false);
  const searched = $derived(ddos ? filters : [...filters, "shield:"]);
  let page = $state<EventsPage | null>(null);
  let older = $state<any[]>([]);
  let selected = $state<any | null>(null);
  let adding = $state(false);
  let draft = $state({ field: "host", not: false, value: "" });
  let loadingMore = $state(false);
  $effect(() => {
    if (tab !== "events") return;
    void choice.range, choice.server, site, searched.length, searched.join();
    return live(async () => {
      try {
        page = await events(site, searched);
        older = [];
        error = "";
      } catch (e) {
        error = message(e);
      }
    });
  });
  const shown = $derived(page ? [...page.events, ...older] : []);
  const eventsChart = $derived(
    page && {
      times: page.steps.map((_, i) => (page!.from + i * page!.step) / 1000),
      series: [{ name: "Events", color: ORANGE, values: page.steps }],
    },
  );
  const described = $derived(Object.fromEntries((["custom", "rate_limits", "bots", "cache"] as List[]).flatMap((l) => rulesOf(site, l)).map((rule) => [rule.id, rule.description ?? rule.id])));

  async function more() {
    const last = shown[shown.length - 1];
    if (!last) return;
    loadingMore = true;
    try {
      const next = await events(site, searched, last.time);
      older = [...older, ...next.events];
      if (page) page.more = next.more;
    } catch (e) {
      error = message(e);
    } finally {
      loadingMore = false;
    }
  }

  function addFilter() {
    if (!draft.value.trim()) return;
    filters = [...filters, `${draft.field}:${draft.not ? "!" : ""}${draft.value.trim()}`];
    adding = false;
    draft = { field: "host", not: false, value: "" };
  }

  function filterText(f: string): string {
    const [field, ...rest] = f.split(":");
    const value = rest.join(":");
    const not = value.startsWith("!");
    const shownValue = field === "action" ? action(value.replace(/^!/, "")).toLowerCase() : value.replace(/^!/, "");
    return `${fieldName(field)} is ${not ? "not " : ""}${shownValue}`;
  }

  const time = (ms: number) => new Date(ms).toLocaleTimeString([], { hour12: false });
  const tone = (a: string) => ACTIONS[a]?.[1] ?? "";
</script>

<SitePage {site} page="Analytics">
  <div class="content">
    <div class="header">
      <h1>Analytics</h1>
      <RangeBar />
    </div>
    <Tabs current={tab === "traffic" ? base : `${base}/${tab}`} tabs={[[base, "Traffic"], [`${base}/events`, "Events"]]} />
    {#if error}<div class="banner error"><p>{error}</p></div>{/if}

    {#if tab === "traffic"}
      {#if r && graph}
        <Tiles
          tiles={[
            { label: "Requests", value: compact(r.requests), note: change(r.requests, r.previous?.requests) },
            { label: "Page views", value: compact(r.pages), note: change(r.pages, r.previous?.pages) },
            { label: "Bandwidth", value: size(r.bytes), note: change(r.bytes, r.previous?.bytes) },
            { label: "Unique visitors", value: compact(r.unique_ips), note: "distinct addresses" },
            { label: "Response time p95", value: ms(r.took_ms.p95), note: `origin ${ms(r.origin_ms.p95)}` },
          ]}
        />
        <Area title="Requests" values={graph.series[0].values} times={graph.times} range={choice.range} />
        <div class="grid">
          <TopList title="Paths" counts={top(r, "path")} />
          <TopList title="Status codes" counts={top(r, "status")} />
          <TopList title="Hosts" counts={top(r, "host")} />
          <TopList title="Countries" counts={top(r, "country")} label={country} />
          <TopList title="Networks" counts={top(r, "asn")} label={network} />
          <TopList title="User agents" counts={top(r, "user_agent")} />
          <TopList title="Protocols" counts={top(r, "protocol")} />
          <TopList title="Methods" counts={top(r, "method")} />
          <TopList title="TLS clients" counts={top(r, "client")} label={(v) => (v === "unknown" ? "Unknown" : v === "(other)" ? "Other" : v)} />
        </div>
        <Times rows={[["Total, at the edge", r.took_ms], ["Origin, to first byte", r.origin_ms]]} />
      {:else if !error}
        <p class="muted">Loading…</p>
      {/if}
    {:else}
      <div class="filters">
        {#each filters as f, i (f)}
          <span class="chip">{filterText(f)}<button aria-label="Remove filter {filterText(f)}" onclick={() => (filters = filters.filter((_, j) => j !== i))}><Icon name="x" size={12} /></button></span>
        {/each}
        {#if adding}
          <form class="adding" onsubmit={(e) => (e.preventDefault(), addFilter())}>
            <select class="select" bind:value={draft.field} aria-label="Field">{#each FIELDS as [k, label]}<option value={k}>{label}</option>{/each}</select>
            <select class="select" bind:value={draft.not} aria-label="Is or is not"><option value={false}>is</option><option value={true}>is not</option></select>
            {#if draft.field === "action"}
              <select class="select" bind:value={draft.value} aria-label="Value"><option value="" disabled>Choose</option>{#each Object.entries(ACTIONS) as [k, [label]]}<option value={k}>{label}</option>{/each}</select>
            {:else}
              <input class="input" placeholder={draft.field === "path" ? "/admin/*" : "Value"} aria-label="Value" bind:value={draft.value} />
            {/if}
            <button class="btn primary">Add</button>
            <button class="btn ghost" type="button" onclick={() => (adding = false)}>Cancel</button>
          </form>
        {:else}
          <button class="btn ghost" onclick={() => (adding = true)}><Icon name="plus" />Add filter</button>
        {/if}
        <span class="grow"></span>
        <span class="ddos"><Toggle on={ddos} label="Include DDoS refusals" onchange={(on) => (ddos = on)} /><span class="small">Include DDoS refusals</span></span>
        {#if page}<span class="muted small">{page.total.toLocaleString()} event{page.total === 1 ? "" : "s"}{page.partial ? ", at least" : ""}</span>{/if}
      </div>
      {#if page && eventsChart}
        <div class="events" class:open={selected}>
          <div class="stack">
            <Bars title="Events over time" series={eventsChart.series} times={eventsChart.times} range={choice.range} height={120} />
            <div class="card">
              <table class="table">
                <thead><tr><th>Time</th><th>Action</th><th>Client</th><th>Request</th><th>Why</th></tr></thead>
                <tbody>
                  <!-- not keyed: in a flood, many share their time, address and path -->
                  {#each shown as e}
                    {@const [what, detail] = why(e, described)}
                    <tr class="link" class:selected={selected === e} onclick={() => (selected = e)}>
                      <td class="num">{time(e.time)}</td>
                      <td><span class="badge {tone(e.action)}">{action(e.action)}</span>{#if e.weight > 1}<span class="muted small" title="This event stands for {e.weight.toLocaleString()} requests"> ×{compact(e.weight)}</span>{/if}</td>
                      <td><div>{e.ip ?? "—"}</div><div class="muted small">{e.country ? country(e.country) : ""}</div></td>
                      <td class="request" title="{e.method} {e.path}{e.query ? `?${e.query}` : ''}">{e.method} {e.path}{e.query ? `?${e.query}` : ""}</td>
                      <td><div>{what}</div><div class="muted small">{detail}</div></td>
                    </tr>
                  {:else}
                    <tr><td colspan="5" class="empty">No events match.</td></tr>
                  {/each}
                </tbody>
              </table>
              {#if page.more}<button class="older" disabled={loadingMore} onclick={more}>Load older events</button>{/if}
            </div>
          </div>
          {#if selected}
            <EventDetail event={selected} {site} {described} writable={session.may("config")} onclose={() => (selected = null)} settings={s} />
          {/if}
        </div>
      {:else if !error}
        <p class="muted">Loading…</p>
      {/if}
    {/if}
  </div>
</SitePage>

<style>
  .header {
    align-items: flex-start;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 16px;
  }
  .ddos {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 10px;
    border-radius: 6px;
    background: var(--subtle);
    font-size: 13px;
  }
  .chip button {
    display: inline-flex;
    padding: 0;
    border: none;
    background: none;
    color: var(--muted);
    cursor: pointer;
  }
  .adding {
    display: flex;
    gap: 6px;
  }
  .adding .input {
    width: 180px;
  }
  .grow {
    flex: 1;
  }
  .events {
    display: grid;
    gap: 16px;
    align-items: start;
  }
  .events.open {
    grid-template-columns: minmax(0, 1fr) 380px;
  }
  .stack {
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-width: 0;
  }
  .request {
    max-width: 220px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .num {
    font-variant-numeric: tabular-nums;
  }
  .older {
    margin: 12px 16px;
    padding: 0;
    border: none;
    background: none;
    color: var(--primary);
    font: inherit;
    cursor: pointer;
  }
  @media (max-width: 1100px) {
    .events.open {
      grid-template-columns: 1fr;
    }
  }
</style>
