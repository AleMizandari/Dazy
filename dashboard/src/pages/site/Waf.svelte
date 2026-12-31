<script lang="ts">
  import { config } from "../../lib/config.svelte";
  import { session } from "../../lib/session.svelte";
  import { fleet, setFleet, SiteSettings } from "../../lib/sites";
  import { attackTypes, waap as defaults } from "../../lib/defaults";
  import { bytes, capitalize, parseBytes } from "../../lib/format";
  import Choice from "../../components/Choice.svelte";
  import Chips from "../../components/Chips.svelte";
  import Icon from "../../components/Icon.svelte";
  import Menu from "../../components/Menu.svelte";
  import Modal from "../../components/Modal.svelte";
  import NumberInput from "../../components/NumberInput.svelte";
  import Row from "../../components/Row.svelte";
  import RuleCells from "../../components/RuleCells.svelte";
  import { rulesOf } from "../../lib/rules";
  import RuleTable from "../../components/RuleTable.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Tabs from "../../components/Tabs.svelte";
  import Toggle from "../../components/Toggle.svelte";
  import RangeBar from "../../components/analytics/RangeBar.svelte";
  import WafAnalytics from "../../components/analytics/WafAnalytics.svelte";

  let { site, tab = "settings" }: { site: string; tab?: string } = $props();
  const s = $derived(new SiteSettings(site));
  const base = $derived(`/sites/${encodeURIComponent(site)}/waf`);
  const on = $derived(!!config.get(["waap"]));
  const writable = $derived(session.may("config"));
  let search = $state("");
  let dialog = $state<"" | "budget" | "time" | "senders">("");
  let editing = $state<{ index: number; path: string; location: string; param: string; indicators: string[] } | null>(null);

  // a site's value that is the fleet's is left out, so that the site follows the fleet
  function setOwn(field: string, value: unknown, label: string, show?: (x: any) => string) {
    const fleetValue = fleet(["waap", field], (defaults as Record<string, unknown>)[field] ?? []);
    s.setWaap(field, JSON.stringify(value) === JSON.stringify(fleetValue) ? undefined : value, label, show && ((x) => show(x ?? fleetValue)));
  }

  const mode = $derived(s.waap("mode") ?? fleet(["waap", "mode"], defaults.mode));
  const sensitivity = $derived(s.waap("sensitivity") ?? fleet(["waap", "sensitivity"], defaults.sensitivity));
  const maxBody = $derived(s.waap("max_body_bytes") ?? fleet(["waap", "max_body_bytes"], defaults.max_body_bytes));
  const beyond = $derived(s.waap("beyond_limit") ?? fleet(["waap", "beyond_limit"], defaults.beyond_limit));
  const disabledTypes = $derived<string[]>(s.waap("disabled_attack_types") ?? fleet(["waap", "disabled_attack_types"], []));
  const exceptions = $derived<any[]>(s.waap("exceptions") ?? fleet(["waap", "exceptions"], []));
  const ownExceptions = $derived(s.waap("exceptions") !== undefined);
  const indicators = $derived<string[]>(s.waap("disabled_indicators") ?? fleet(["waap", "disabled_indicators"], []));
  const monitoring = $derived<string[]>(s.waap("monitoring") ?? fleet(["waap", "monitoring"], []));
  const budget = $derived(fleet(["waap", "budget"], {}));
  const time = $derived(fleet(["waap", "time"], {}));
  const senders = $derived<any[]>(fleet(["waap", "learning", "source_identifiers"], []));
  const senderNames: Record<string, string> = { source_ip: "Client IP", header: "Header", cookie: "Cookie", jwt: "Token claim", x_forwarded_for: "X-Forwarded-For" };
  // an exception may come from an event in the analytics, its request filled in
  $effect(() => {
    const asked = new URLSearchParams(location.search);
    if (tab === "exceptions" && asked.has("exception") && writable) {
      editing = { index: -1, path: asked.get("exception") ?? "", location: asked.get("part") ?? "", param: asked.get("name") ?? "", indicators: [] };
      history.replaceState(null, "", location.pathname);
    }
  });
  const parts: [string, string][] = [["", "Anywhere"], ["url", "URL"], ["url_param", "Query parameter"], ["header", "Header"], ["cookie", "Cookie"], ["body", "Body"], ["referer", "Referer"], ["referer_param", "Referer parameter"]];
  let bodyText = $state("");
  $effect(() => {
    bodyText = bytes(maxBody);
  });

  function saveExceptions(list: any[]) {
    s.setWaap("exceptions", list, "Exceptions", (v) => `${v?.length ?? 0} exception${v?.length === 1 ? "" : "s"}`);
  }

  function saveEditing() {
    if (!editing) return;
    const e: Record<string, unknown> = {};
    if (editing.path.trim()) e.path = editing.path.trim();
    if (editing.location) e.location = editing.location;
    if (editing.param.trim()) e.param = editing.param.trim();
    if (editing.indicators.length) e.indicators = editing.indicators;
    const list = structuredClone(exceptions);
    if (editing.index < 0) list.push(e);
    else list[editing.index] = e;
    saveExceptions(list);
    editing = null;
  }
</script>

<SitePage {site} page="WAF">
  <div class="content">
    <div class="header"><h1>WAF</h1>{#if tab === "analytics"}<RangeBar />{/if}</div>
    <Tabs current={tab === "settings" ? base : `${base}/${tab}`} tabs={[[`${base}/analytics`, "Analytics"], [base, "Settings"], [`${base}/rules`, "Custom rules"], [`${base}/exceptions`, "Exceptions"]]} />
    {#if !on && tab !== "rules"}
      <div class="banner"><p>Content inspection is off for the whole fleet: its settings have no <code>waap</code> section with a model.</p></div>
    {/if}

    {#if tab === "analytics"}
      <WafAnalytics {site} />
    {:else if tab === "settings"}
      <div class="card">
        <Row label="Mode">
          <Segmented disabled={!on || !writable} options={[["off", "Off"], ["detect", "Detect"], ["prevent", "Prevent"]]} value={mode} onchange={(v) => setOwn("mode", v, "Mode", capitalize)} />
        </Row>
        <Row label="Sensitivity">
          <Segmented disabled={!on || !writable} options={[["low", "Low"], ["medium", "Medium"], ["high", "High"]]} value={sensitivity} onchange={(v) => setOwn("sensitivity", v, "Sensitivity", capitalize)} />
        </Row>
        <Row label="Engine" fleet desc={fleet(["waap", "trees"]) ? "" : "Trees need the trees' file in the fleet's waap section"}>
          <Choice
            width={160}
            disabled={!on || !writable}
            options={fleet(["waap", "trees"]) ? [["scores", "Scores"], ["trees", "Trees"]] : [["scores", "Scores"]]}
            value={fleet(["waap", "engine"], defaults.engine)}
            onchange={(v) => setFleet(["waap", "engine"], v, "Engine", "WAF", capitalize)}
          />
        </Row>
        <Row label="Body inspection" desc="Larger bodies are">
          <input
            class="input"
            style="width: 96px"
            disabled={!on || !writable}
            bind:value={bodyText}
            onchange={() => {
              const n = parseBytes(bodyText);
              if (n > 0) setOwn("max_body_bytes", n, "Body inspection", bytes);
              else bodyText = bytes(maxBody);
            }}
          />
          <Choice width={120} disabled={!on || !writable} options={[["scan", "Scanned"], ["pass", "Passed"], ["block", "Refused"]]} value={beyond} onchange={(v) => setOwn("beyond_limit", v, "Larger bodies", (x) => ({ scan: "Scanned", pass: "Passed", block: "Refused" })[x as string] ?? x)} />
        </Row>
        <Row label="Learn from traffic" fleet>
          <Toggle disabled={!on || !writable} on={fleet(["waap", "learning", "enabled"], true)} onchange={(v) => setFleet(["waap", "learning", "enabled"], v, "Learn from traffic", "WAF")} />
        </Row>
      </div>
      <h2>Attack types</h2>
      <p class="muted small">Switched off, requests of that kind are let through to the site.</p>
      <div class="card">
        {#each attackTypes as [name, label, desc]}
          <Row {label} {desc}>
            <Toggle
              disabled={!on || !writable}
              on={!disabledTypes.includes(name)}
              {label}
              onchange={(v) => {
                const next = v ? disabledTypes.filter((t) => t !== name) : [...disabledTypes, name];
                setOwn("disabled_attack_types", next, "Attack types left alone", (x) => (x?.length ? x.join(", ") : "none"));
              }}
            />
          </Row>
        {/each}
      </div>
      <h2>Advanced</h2>
      <div class="card">
        <Row label="Inspection budget" fleet onclick={writable && on ? () => (dialog = "budget") : undefined}><span class="muted">{budget.per_second ? `${budget.per_second} / s` : "Unlimited"}</span></Row>
        <Row label="Time limit per request" fleet onclick={writable && on ? () => (dialog = "time") : undefined}><span class="muted">{time.per_request_ms ?? defaults.time.per_request_ms} ms</span></Row>
        <Row label="Sender identification" fleet onclick={writable && on ? () => (dialog = "senders") : undefined}><span class="muted">{senders.length ? senders.map((x) => senderNames[x.source] ?? x.source).join(", ") : "Client IP"}</span></Row>
      </div>
    {:else if tab === "rules"}
      <div class="spread">
        <input class="input" style="width: 280px" placeholder="Search rules" bind:value={search} />
        {#if session.may("rules")}<a class="btn primary" href="/sites/{encodeURIComponent(site)}/rules/custom/new"><Icon name="plus" />Create rule</a>{/if}
      </div>
      {#if rulesOf(site, "all").length}
        <div class="heading"><h2>All sites</h2><p class="muted small">Run first, on every site. Changing one here changes it everywhere.</p></div>
        <RuleTable {site} list="all" {search} numbered heads={["Expression", "Action"]}>
          {#snippet cells(rule)}<RuleCells {rule} />{/snippet}
        </RuleTable>
        <div class="heading"><h2>{s.site?.title ?? site}</h2><p class="muted small">Run after those. A rule that skips others is decided before both.</p></div>
      {/if}
      <RuleTable {site} list="custom" {search} numbered heads={["Expression", "Action"]}>
        {#snippet cells(rule)}<RuleCells {rule} />{/snippet}
      </RuleTable>
      <p class="note">Rules run top to bottom. Allow rules that skip something are decided first, wherever they stand.</p>
    {:else}
      <div class="spread">
        <input class="input" style="width: 280px" placeholder="Search exceptions" bind:value={search} />
        {#if writable && on}<button class="btn primary" onclick={() => (editing = { index: -1, path: "", location: "", param: "", indicators: [] })}><Icon name="plus" />Add exception</button>{/if}
      </div>
      <div class="card">
        <table class="table">
          <thead><tr><th>Path</th><th>Part</th><th>Name</th><th>Ignore</th><th class="end"></th></tr></thead>
          <tbody>
            {#each exceptions as e, index}
              {#if !search || JSON.stringify(e).includes(search)}
                <tr>
                  <td>{e.path ?? "Any path"}</td>
                  <td class="muted">{parts.find(([p]) => p === (e.location ?? ""))?.[1]}</td>
                  <td class="mono">{e.param ?? ""}</td>
                  <td>{#if e.indicators?.length}<span class="badges">{#each e.indicators as i}<span class="badge mono">{i}</span>{/each}</span>{:else}<span class="badge">All findings</span>{/if}</td>
                  <td class="end">
                    {#if writable}
                      <Menu
                        items={[
                          { label: "Edit", action: () => (editing = { index, path: e.path ?? "", location: e.location ?? "", param: e.param ?? "", indicators: e.indicators ?? [] }) },
                          { label: "Delete", danger: true, action: () => saveExceptions(exceptions.filter((_, i) => i !== index)) },
                        ]}
                      />
                    {/if}
                  </td>
                </tr>
              {/if}
            {:else}
              <tr><td colspan="5" class="empty">No exceptions.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if !ownExceptions && exceptions.length}<p class="note">These are the fleet's. Changing them here gives this site its own list.</p>{/if}
      <div class="section"><h2>Ignored indicators</h2></div>
      <div class="card padded">
        <div class="left"><Chips mono disabled={!writable} values={indicators} onchange={(v) => s.setWaap("disabled_indicators", v, "Ignored indicators")} placeholder="os_cmd_sep_medium_acuracy" /></div>
      </div>
      <h2>Monitoring products</h2>
      <div class="card">
        {#each [["dynatrace", "Dynatrace"], ["tealeaf", "Tealeaf"]] as [id, label]}
          <Row {label}>
            <Toggle disabled={!on || !writable} on={monitoring.includes(id)} {label} onchange={(v) => s.setWaap("monitoring", v ? [...monitoring, id] : monitoring.filter((m) => m !== id), "Monitoring products")} />
          </Row>
        {/each}
      </div>
      <p class="note">Their browser scripts report to the site in forms that look like attacks: a report is let be when its address and form are the product's.</p>
    {/if}
  </div>
</SitePage>

{#if editing}
  <Modal title={editing.index < 0 ? "Add exception" : "Edit exception"} onclose={() => (editing = null)}>
    <div class="field"><label for="path">Path</label><input id="path" class="input" placeholder="Any path" bind:value={editing.path} /><span class="hint">Requests whose path starts with this.</span></div>
    <div class="fields">
      <div class="field"><span class="label">Part</span><Choice width={180} options={parts} value={editing.location} onchange={(v) => editing && (editing.location = v)} /></div>
      <div class="field"><label for="param">Name</label><input id="param" class="input mono" placeholder="Any" bind:value={editing.param} /></div>
    </div>
    <div class="field"><span class="label">Ignore</span><div class="left"><Chips mono values={editing.indicators} onchange={(v) => editing && (editing.indicators = v)} placeholder="Indicator" /></div><span class="hint">Only these indicators; none named: everything found there.</span></div>
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (editing = null)}>Cancel</button>
      <button class="btn primary" disabled={!editing?.path.trim() && !editing?.location && !editing?.param.trim()} onclick={saveEditing}>Save</button>
    {/snippet}
  </Modal>
{/if}

{#if dialog === "budget"}
  <Modal title="Inspection budget" onclose={() => (dialog = "")}>
    <p class="muted">Under a load larger than the servers can inspect, the requests that carry input or look automated go first.</p>
    <Row label="Requests a second" desc="0: no limit"><NumberInput value={budget.per_second ?? 0} width={96} onchange={(v) => setFleet(["waap", "budget", "per_second"], v, "Inspection budget", "WAF")} /></Row>
    <Row label="Reserve for suspicious ones"><NumberInput value={budget.reserve_per_second ?? 0} width={96} onchange={(v) => setFleet(["waap", "budget", "reserve_per_second"], v, "Inspection reserve", "WAF")} /></Row>
    <Row label="Past both"><Choice width={150} options={[["pass", "Pass uninspected"], ["refuse", "Refuse (503)"]]} value={budget.when_exhausted ?? "pass"} onchange={(v) => setFleet(["waap", "budget", "when_exhausted"], v, "When the budget is spent", "WAF")} /></Row>
    {#snippet footer()}<button class="btn primary" onclick={() => (dialog = "")}>Done</button>{/snippet}
  </Modal>
{:else if dialog === "time"}
  <Modal title="Time limit per request" onclose={() => (dialog = "")}>
    <Row label="Milliseconds per request"><NumberInput value={time.per_request_ms ?? 250} width={96} onchange={(v) => setFleet(["waap", "time", "per_request_ms"], v, "Time limit per request", "WAF", (x) => `${x} ms`)} /></Row>
    <Row label="And per megabyte of body"><NumberInput value={time.per_megabyte_ms ?? 100} width={96} onchange={(v) => setFleet(["waap", "time", "per_megabyte_ms"], v, "Time per megabyte", "WAF", (x) => `${x} ms`)} /></Row>
    <Row label="When it runs out"><Choice width={150} options={[["refuse", "Refuse (413)"], ["pass", "Pass the rest"]]} value={time.when_exceeded ?? "refuse"} onchange={(v) => setFleet(["waap", "time", "when_exceeded"], v, "When the time runs out", "WAF")} /></Row>
    {#snippet footer()}<button class="btn primary" onclick={() => (dialog = "")}>Done</button>{/snippet}
  </Modal>
{:else if dialog === "senders"}
  <Modal title="Sender identification" width={520} onclose={() => (dialog = "")}>
    <p class="muted">How learning tells senders apart, first match first. Without any, each client address is one sender: right unless the sites sit behind a CDN or a proxy.</p>
    {#each senders as sender, i}
      <div class="inline">
        <Choice width={160} options={Object.entries(senderNames)} value={sender.source} onchange={(v) => setFleet(["waap", "learning", "source_identifiers", i, "source"], v, "Sender identification", "WAF")} />
        <input class="input grow" placeholder={sender.source === "x_forwarded_for" ? "10.0.0.0/8" : sender.source === "jwt" ? "sub" : "X-User-Id"} value={(sender.values ?? []).join(", ")} disabled={sender.source === "source_ip"} onchange={(e) => setFleet(["waap", "learning", "source_identifiers", i, "values"], e.currentTarget.value.split(",").map((v) => v.trim()).filter(Boolean), "Sender identification", "WAF")} />
        <button class="btn icon" aria-label="Remove" onclick={() => setFleet(["waap", "learning", "source_identifiers"], senders.filter((_, j) => j !== i).length ? senders.filter((_, j) => j !== i) : undefined, "Sender identification", "WAF")}><Icon name="x" /></button>
      </div>
    {/each}
    <button class="btn ghost" style="align-self: flex-start" onclick={() => setFleet(["waap", "learning", "source_identifiers"], [...senders, { source: "header", values: [] }], "Sender identification", "WAF")}><Icon name="plus" />Add</button>
    {#snippet footer()}<button class="btn primary" onclick={() => (dialog = "")}>Done</button>{/snippet}
  </Modal>
{/if}

<style>
  .heading {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .left :global(.chips) {
    justify-content: flex-start;
  }
</style>
