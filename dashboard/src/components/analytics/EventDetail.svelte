<script lang="ts">
  // One event in full: the request, its client, what the bot checks and the
  // WAF made of it, and what can be done about it.
  import { action, ACTIONS, country, network, part, VISITORS, ruleName } from "../../lib/analytics.svelte";
  import { navigate } from "../../lib/router.svelte";
  import type { SiteSettings } from "../../lib/sites";
  import Icon from "../Icon.svelte";

  let { event: e, site, described, writable, settings, onclose }: { event: any; site: string; described: Record<string, string>; writable: boolean; settings: SiteSettings; onclose: () => void } = $props();
  let done = $state("");
  const base = $derived(`/sites/${encodeURIComponent(site)}`);
  const attacks = $derived((e.attacks || "").split(",").filter(Boolean));
  const rules = $derived((e.rules || "").split(",").filter(Boolean));
  const when = $derived(new Date(e.time));
  const took = (us: number | null) => (us === null || us === undefined ? "—" : us >= 1000 ? `${Math.round(us / 1000)} ms` : `${us} µs`);
  // the query as it reads, where it decodes
  const decoded = (q: string) => {
    try {
      return decodeURIComponent(q.replace(/\+/g, " "));
    } catch {
      return q;
    }
  };
  const quote = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

  function createRule() {
    const expression = e.ip ? `ip.src in {${e.ip}}` : `http.request.uri.path eq ${quote(e.path)}`;
    navigate(`${base}/rules/custom/new?expression=${encodeURIComponent(expression)}`);
  }

  function addException() {
    const q = new URLSearchParams({ exception: e.path, part: e.waf_location || "", name: e.waf_param || "" });
    navigate(`${base}/waf/exceptions?${q}`);
  }

  function blockIp() {
    const list: any[] = settings.get(["access", "block"]) ?? [];
    if (list.some((x) => (typeof x === "string" ? x : x.ip) === e.ip)) return void (done = `${e.ip} is on the block list already.`);
    settings.set(["access", "block"], [...list, { ip: e.ip, note: "From analytics" }], "Always block", "IP access", (x) => `${x?.length ?? 0} address${x?.length === 1 ? "" : "es"}`);
    done = `${e.ip} is on the block list. Deploy to apply it.`;
  }
</script>

<aside class="card detail">
  <div class="head">
    <div>
      <span class="badge {ACTIONS[e.action]?.[1] ?? ''}">{action(e.action)}</span>
      <h3>{e.method} {e.path}</h3>
      <p class="muted small">{when.toLocaleTimeString([], { hour12: false })} · {when.toLocaleDateString([], { day: "numeric", month: "short" })}{e.node ? ` · ${e.node}` : ""}</p>
    </div>
    <button class="btn icon" aria-label="Close" onclick={onclose}><Icon name="x" /></button>
  </div>
  <section>
    <h4>Request</h4>
    <dl>
      <dt>Host</dt><dd>{e.host || "—"}</dd>
      {#if e.query}<dt>Query</dt><dd class="mono">{decoded(e.query)}</dd>{/if}
      <dt>Status</dt><dd>{e.status || "—"}</dd>
      <dt>Protocol</dt><dd>{e.tls ? "https" : "http"}/{e.http2 ? "2" : "1.1"}</dd>
      <dt>Took</dt><dd>{took(e.took_us)}{e.origin_us === null || e.origin_us === undefined ? ", not sent to origin" : `, origin ${took(e.origin_us)}`}</dd>
      {#if e.cache}<dt>Cache</dt><dd>{e.cache}</dd>{/if}
    </dl>
  </section>
  <section>
    <h4>Client</h4>
    <dl>
      <dt>Address</dt><dd>{e.ip ?? "—"}</dd>
      <dt>Location</dt><dd>{[e.country && country(e.country), e.asn && network(`AS${e.asn}`)].filter(Boolean).join(" · ") || "—"}</dd>
      <dt>IP risk</dt><dd>{e.threat ?? 0} of 100</dd>
      {#if e.ja4}<dt>JA4</dt><dd class="mono">{e.ja4}</dd>{/if}
      {#if e.client}<dt>TLS client</dt><dd>{e.client}</dd>{/if}
      {#if e.user_agent}<dt>User agent</dt><dd class="mono">{e.user_agent}</dd>{/if}
    </dl>
  </section>
  <section>
    <h4>Bot</h4>
    <dl>
      <dt>Visitor</dt><dd>{VISITORS[e.visitor] ?? (e.visitor || "—")}</dd>
      <dt>Bot score</dt><dd>{e.bot_score ?? "—"}</dd>
      {#if e.bot_name}<dt>Says it is</dt><dd>{e.bot_name}{e.bot_category ? ` · ${e.bot_category}` : ""}</dd>{/if}
      {#if e.signals}<dt>Signals</dt><dd>{e.signals.replace(/\+/g, ", ")}</dd>{/if}
      {#if e.sensor}<dt>Sensor</dt><dd>{e.sensor}{e.sensor_findings ? `: ${e.sensor_findings.replace(/\+/g, ", ")}` : ""}</dd>{/if}
      {#if e.behaviour}<dt>Behaviour</dt><dd>{e.behaviour.replace(/\+/g, ", ")}</dd>{/if}
    </dl>
  </section>
  <section>
    <h4>WAF</h4>
    <dl>
      <dt>Attack</dt><dd>{attacks.length ? `${attacks.join(", ")}${e.waf_score ? ` · ${e.waf_score}% sure` : ""}` : "none found"}</dd>
      {#if e.waf_location}<dt>Found in</dt><dd>{part(e.waf_location)}{e.waf_param ? ` · ${e.waf_param}` : ""}</dd>{/if}
      {#if e.waf_value}<dt>Matched</dt><dd class="mono">{e.waf_value}</dd>{/if}
      <dt>Rules</dt><dd>{rules.length ? rules.map((id: string) => ruleName(id, described)).join(", ") : "none matched"}</dd>
      {#if e.shield}<dt>Shield</dt><dd>{e.shield}</dd>{/if}
    </dl>
  </section>
  {#if writable}
    <div class="actions">
      <button class="btn" onclick={createRule}><Icon name="plus" />Create rule</button>
      {#if attacks.length}<button class="btn" onclick={addException}>Add exception</button>{/if}
      {#if e.ip}<button class="btn danger" onclick={blockIp}>Block IP</button>{/if}
    </div>
    {#if done}<p class="small muted done">{done}</p>{/if}
  {/if}
</aside>

<style>
  .detail {
    position: sticky;
    top: 16px;
    max-height: calc(100vh - 32px);
    overflow: auto;
  }
  .head {
    display: flex;
    justify-content: space-between;
    padding: 16px;
  }
  h3 {
    margin: 8px 0 2px;
    font-size: 15px;
    word-break: break-all;
  }
  .head p {
    margin: 0;
  }
  section {
    padding: 12px 16px;
    border-top: 1px solid var(--border);
  }
  h4 {
    margin: 0 0 8px;
    font-size: 14px;
    font-weight: 500;
  }
  dl {
    display: grid;
    grid-template-columns: 96px 1fr;
    gap: 6px 12px;
    margin: 0;
    font-size: 13px;
  }
  dt {
    color: var(--muted);
  }
  dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 12px 16px;
    border-top: 1px solid var(--border);
  }
  .done {
    margin: 0;
    padding: 0 16px 12px;
  }
</style>
