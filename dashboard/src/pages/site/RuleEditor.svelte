<script lang="ts">
  import { message, post } from "../../lib/api";
  import { config } from "../../lib/config.svelte";
  import { COUNTED_BY, folded, isCopyable, SKIPS } from "../../lib/expression";
  import { navigate } from "../../lib/router.svelte";
  import { newId, rulesOf, rulesWith, saveRules, takenIds, type List, type Rule } from "../../lib/rules";
  import { session } from "../../lib/session.svelte";
  import { findSite } from "../../lib/sites";
  import { spans } from "../../lib/format";
  import Chips from "../../components/Chips.svelte";
  import Choice from "../../components/Choice.svelte";
  import ConditionBuilder from "../../components/ConditionBuilder.svelte";
  import NumberInput from "../../components/NumberInput.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site, list, id }: { site: string; list: List; id: string } = $props();
  const lists: Record<List, { page: string; href: string; noun: string }> = {
    custom: { page: "WAF", href: "waf/rules", noun: "rule" },
    all: { page: "WAF", href: "waf/rules", noun: "rule" },
    rate_limits: { page: "DDoS", href: "ddos/rate-limiting", noun: "rate limit" },
    bots: { page: "Bot Protection", href: "bots/rules", noun: "rule" },
    cache: { page: "Caching", href: "caching/rules", noun: "cache rule" },
  };
  // the page is made again for each rule: what it starts from is read once
  // svelte-ignore state_referenced_locally
  const kind = lists[list];
  // svelte-ignore state_referenced_locally
  const back = `/sites/${encodeURIComponent(site)}/${kind.href}`;
  // svelte-ignore state_referenced_locally
  const isNew = id === "new";
  // svelte-ignore state_referenced_locally
  const existing = isNew ? undefined : rulesOf(site, list).find((r) => r.id === id);
  const writable = session.may("rules");
  // the rules of all sites are of every kind: a rate limit is edited as one
  // svelte-ignore state_referenced_locally
  const form: List = list !== "all" ? list : existing?.action === "rate_limit" ? "rate_limits" : existing?.action === "cache" ? "cache" : "custom";
  // svelte-ignore state_referenced_locally
  let target = $state<List>(list);

  const p = structuredClone(existing?.params ?? {});
  let name = $state(existing?.description ?? existing?.id ?? "");
  // a new rule may come with its expression, from an event in the analytics
  let expression = $state(existing?.expression ?? new URLSearchParams(location.search).get("expression") ?? "");
  // svelte-ignore state_referenced_locally
  let action = $state(existing?.action ?? (form === "rate_limits" ? "rate_limit" : form === "cache" ? "cache" : "block"));
  // svelte-ignore state_referenced_locally
  let status = $state<number>(p.status ?? (form === "rate_limits" ? 429 : 403));
  let body = $state<string>(p.body ?? "Forbidden");
  let mode = $state<string>(p.mode ?? "managed");
  let requests = $state<number>(p.requests ?? 100);
  let period = $state<number>(p.period ?? 60);
  let by = $state<string[]>(p.by ?? ["ip"]);
  let timeout = $state<number>(p.timeout ?? 0);
  let logOnly = $state<boolean>(p.log_only ?? false);
  let bypass = $state<boolean>(p.bypass ?? false);
  let ttl = $state<number | null>(p.ttl ?? null);
  let browserTtl = $state<number | null>(p.browser_ttl ?? null);
  let device = $state<boolean>(p.key?.device ?? false);
  let skipCookies = $state<string[]>(p.bypass_cookies ?? []);
  // svelte-ignore state_referenced_locally
  let responding = $state(status !== 403 || body !== "Forbidden");
  let skip = $state<string[]>(existing?.action === "allow" ? (p.skip ?? []) : SKIPS.map((s) => s.skip));
  // an Allow from before there was a choice acts in its place among the rules
  const inPlace = existing?.action === "allow" && !p.skip;
  let problem = $state("");
  let error = $state("");
  let busy = $state(false);

  function params(test: boolean): any {
    if (form === "rate_limits") {
      const out: any = { requests, period };
      if (by.length !== 1 || by[0] !== "ip") out.by = by;
      if (timeout) out.timeout = timeout;
      if (status !== 429) out.status = status;
      if (test || logOnly) out.log_only = true;
      return out;
    }
    if (form === "cache") {
      if (bypass) return { bypass: true };
      const out: any = { ...p };
      delete out.bypass;
      if (ttl === null) delete out.ttl;
      else out.ttl = ttl;
      if (browserTtl === null) delete out.browser_ttl;
      else out.browser_ttl = browserTtl;
      out.key = { ...(p.key ?? {}), device: device || undefined };
      if (!out.key.device) delete out.key.device;
      if (!Object.keys(out.key).length) delete out.key;
      if (skipCookies.length) out.bypass_cookies = skipCookies;
      else delete out.bypass_cookies;
      return Object.keys(out).length ? out : undefined;
    }
    if (test || action === "log") return undefined;
    if (action === "allow") return skip.length ? { skip: SKIPS.map((s) => s.skip).filter((s) => skip.includes(s)) } : undefined;
    if (action === "block") return status === 403 && body === "Forbidden" ? undefined : { status, body: body.endsWith("\n") ? body : `${body}\n` };
    if (action === "challenge") return mode === "managed" ? undefined : { mode };
  }

  async function save(test = false) {
    error = "";
    if (!name.trim()) return void (error = "Give it a name.");
    if (!expression.trim()) return void (error = "Say which requests it is for.");
    if (problem) return void (error = problem);
    if (action === "allow" && !skip.length && !inPlace) return void (error = "Choose what to skip.");
    if (form === "cache" && !params(test)) return void (error = "Say how long to keep it, or choose Bypass.");
    const taken = takenIds(site, target, existing);
    const rule: Rule = {
      id: existing && !taken.includes(existing.id) ? existing.id : newId(name, taken),
      description: name.trim(),
      expression: expression.trim(),
      action: test && form !== "rate_limits" ? "log" : action,
    };
    const ps = params(test);
    if (ps) rule.params = ps;
    if (existing?.enabled === false) rule.enabled = false;
    const others = rulesOf(site, list).filter((r) => r.id !== existing?.id);
    const saved: [List, Rule[]][] =
      existing && target === list ? [[list, rulesOf(site, list).map((r) => (r.id === existing.id ? rule : r))]] : [[target, [...rulesOf(site, target), rule]], ...(existing ? [[list, others] as [List, Rule[]]] : [])];
    busy = true;
    try {
      // the proxy reads the rules as they would be: a mistake shows here, not on deploy
      const checked = await post("/config/check", { settings: config.current("settings"), rules: rulesWith(site, saved) });
      if (!checked.ok) throw new Error(checked.error);
      for (const [to, rules] of saved) saveRules(site, to, rules);
      navigate(back);
    } catch (e) {
      error = folded(message(e));
    } finally {
      busy = false;
    }
  }

  const title = isNew ? `Create ${kind.noun}` : writable ? `Edit ${kind.noun}` : kind.noun.charAt(0).toUpperCase() + kind.noun.slice(1);
  // not keeping it at all is Bypass; browsers can be told not to
  const ttlOptions = (current: number | null, never: boolean): [number | null, string][] => [[null, "As the origin says"], ...spans([...(never ? [0] : []), 60, 600, 3600, 86400, 30 * 86400], current ?? undefined).map(([s, l]) => [s, s === 0 ? "Never" : l] as [number, string])];
</script>

<SitePage {site} page={title} crumbs={[[back, kind.page], [null, title]]}>
  <div class="content narrow">
    <h1>{title}</h1>
    {#if !isNew && !existing}
      <div class="banner"><p>There is no such rule.</p><a class="btn" href={back}>Back</a></div>
    {:else}
      <div class="field">
        <label for="name">Name</label>
        <input id="name" class="input" bind:value={name} disabled={!writable} />
      </div>
      {#if list === "custom" || (list === "all" && form === "custom")}
        <div class="field"><span class="label">For</span><Choice width={200} disabled={!writable} options={[["custom", `${findSite(site)?.title ?? site} only`], ["all", "All sites"]]} value={target} onchange={(v) => (target = v)} /></div>
      {/if}
      <ConditionBuilder {expression} onchange={(e, wrong) => ((expression = e), (problem = wrong), (error = ""))} />

      {#if form === "rate_limits"}
        <div class="card padded">
          <span class="label">Limit</span>
          <div class="fields">
            <div class="field"><span class="label">Requests</span><NumberInput min={1} width={90} value={requests} onchange={(v) => (requests = v)} /></div>
            <div class="field"><span class="label">Per</span><Choice width={130} options={spans([10, 60, 600, 3600], period)} value={period} onchange={(v) => (period = v)} /></div>
            <div class="field">
              <span class="label">Counted by</span>
              <div class="left">
                <Chips values={by.map((b) => COUNTED_BY.find(([k]) => k === b)?.[1] ?? b)} placeholder="IP, Country, header:x-api-key" onchange={(v) => (by = v.map((x) => COUNTED_BY.find(([, l]) => l.toLowerCase() === x.toLowerCase())?.[0] ?? x))} check={(x) => (COUNTED_BY.some(([k, l]) => l.toLowerCase() === x.toLowerCase() || k === x) || /^header:[a-z0-9-]+$/i.test(x) ? "" : "IP, Host, Path, JA4, Country, ASN, User agent or header:<name>")} />
              </div>
            </div>
          </div>
        </div>
        <div class="card padded">
          <span class="label">Then</span>
          <div class="fields">
            <div class="field"><span class="label">Respond with</span><Choice width={200} options={[[429, "429 Too many requests"], [403, "403 Forbidden"], [503, "503 Unavailable"]]} value={status} onchange={(v) => (status = v)} /></div>
            <div class="field"><span class="label">Keep refusing for</span><Choice width={150} options={spans([0, 60, 600, 3600], timeout)} value={timeout} onchange={(v) => (timeout = v)} /></div>
          </div>
          <label class="check"><input type="checkbox" bind:checked={logOnly} />Only log what would be refused</label>
        </div>
      {:else if form === "cache"}
        <div class="card padded">
          <span class="label">Then</span>
          <div><Segmented options={[[false, "Cache"], [true, "Bypass"]]} value={bypass} onchange={(v) => (bypass = v)} /></div>
          {#if !bypass}
            <div class="fields">
              <div class="field"><span class="label">Keep</span><Choice width={170} options={ttlOptions(ttl, false)} value={ttl} onchange={(v) => (ttl = v)} /></div>
              <div class="field"><span class="label">Browsers keep</span><Choice width={170} options={ttlOptions(browserTtl, true)} value={browserTtl} onchange={(v) => (browserTtl = v)} /></div>
            </div>
            <div class="spread"><span>A copy per kind of device</span><Toggle on={device} onchange={(v) => (device = v)} /></div>
            <div class="field"><span class="label">Skip for cookies</span><div class="left"><Chips mono values={skipCookies} placeholder="session" onchange={(v) => (skipCookies = v)} /></div></div>
          {:else}
            <span class="hint">These requests neither use the cache nor fill it.</span>
          {/if}
        </div>
      {:else}
        <div class="card padded">
          <span class="label">Then</span>
          <div class="fields">
            <div class="field"><span class="label">Action</span><Choice width={160} options={[["block", "Block"], ["challenge", "Challenge"], ["allow", "Allow"], ["log", "Log"]]} value={action} onchange={(v) => (action = v)} /></div>
            {#if action === "block" && responding}
              <div class="field"><span class="label">Status</span><NumberInput min={400} max={599} width={90} value={status} onchange={(v) => (status = v)} /></div>
              <div class="field"><label for="body">Response body</label><input id="body" class="input" bind:value={body} /></div>
            {:else if action === "challenge"}
              <div class="field"><span class="label">Style</span><Segmented options={[["managed", "Managed"], ["interactive", "Interactive"]]} value={mode} onchange={(v) => (mode = v)} /></div>
            {/if}
          </div>
          {#if action === "block" && !responding}
            <div><button class="btn ghost" onclick={() => (responding = true)}>Change the response</button></div>
          {:else if action === "allow"}
            <div class="field">
              <span class="label">Skip</span>
              {#each SKIPS as s}
                <label class="check skip"><input type="checkbox" value={s.skip} bind:group={skip} /><span>{s.label}<span class="hint">{s.about}</span></span></label>
              {/each}
            </div>
            {#if inPlace && !skip.length}
              <span class="hint">With nothing ticked, it acts in its place: only the rules below it and the attack scan are skipped.</span>
            {:else if isCopyable(expression)}
              <span class="hint">Fingerprints can be copied. Add a secret header to be safe.</span>
            {/if}
          {/if}
        </div>
      {/if}

      {#if error}<p class="error-text">{error}</p>{/if}
      <div class="actions">
        <a class="btn ghost" href={back}>Cancel</a>
        {#if writable}
          {#if form !== "cache"}<button class="btn" disabled={busy} onclick={() => save(true)} title="Saves it to record matches, without acting on them">Test with Log</button>{/if}
          <button class="btn primary" disabled={busy} onclick={() => save()}>Save rule</button>
        {/if}
      </div>
      <p class="note">Saved rules wait with the other changes until they are deployed.</p>
    {/if}
  </div>
</SitePage>

<style>
  .skip {
    align-items: flex-start;
  }
  .skip input {
    margin-top: 3px;
  }
  .skip .hint {
    display: block;
  }
  .left :global(.chips) {
    justify-content: flex-start;
  }
</style>
