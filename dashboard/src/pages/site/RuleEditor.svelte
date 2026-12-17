<script lang="ts">
  import { message, post } from "../../lib/api";
  import { config } from "../../lib/config.svelte";
  import { COUNTED_BY } from "../../lib/expression";
  import { navigate } from "../../lib/router.svelte";
  import { newId, rulesOf, rulesWith, saveRules, type List, type Rule } from "../../lib/rules";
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

  const p = structuredClone(existing?.params ?? {});
  let name = $state(existing?.description ?? existing?.id ?? "");
  // a new rule may come with its expression, from an event in the analytics
  let expression = $state(existing?.expression ?? new URLSearchParams(location.search).get("expression") ?? "");
  // svelte-ignore state_referenced_locally
  let action = $state(existing?.action ?? (list === "rate_limits" ? "rate_limit" : list === "cache" ? "cache" : "block"));
  // svelte-ignore state_referenced_locally
  let status = $state<number>(p.status ?? (list === "rate_limits" ? 429 : 403));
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
  let place = $state<"first" | "last">("last");
  let error = $state("");
  let busy = $state(false);

  function params(test: boolean): any {
    if (list === "rate_limits") {
      const out: any = { requests, period };
      if (by.length !== 1 || by[0] !== "ip") out.by = by;
      if (timeout) out.timeout = timeout;
      if (status !== 429) out.status = status;
      if (test || logOnly) out.log_only = true;
      return out;
    }
    if (list === "cache") {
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
    if (test || action === "log" || action === "allow") return undefined;
    if (action === "block") return status === 403 && body === "Forbidden" ? undefined : { status, body: body.endsWith("\n") ? body : `${body}\n` };
    if (action === "challenge") return mode === "managed" ? undefined : { mode };
  }

  async function save(test = false) {
    error = "";
    if (!name.trim()) return void (error = "Give it a name.");
    if (!expression.trim()) return void (error = "Say which requests it is for.");
    if (list === "cache" && !params(test)) return void (error = "Say how long to keep it, or choose Bypass.");
    const all = structuredClone(rulesOf(site, list));
    // ids are one site's across its four lists, and the fleet's rules
    const lists: List[] = ["custom", "rate_limits", "bots", "cache"];
    const taken = [...lists.flatMap((l) => rulesOf(site, l)), ...(config.rules(["rules"]) ?? [])].map((r: Rule) => r.id).concat("new").filter((x) => x !== existing?.id);
    const rule: Rule = {
      id: existing?.id ?? newId(name, taken),
      description: name.trim(),
      expression: expression.trim(),
      action: test && list !== "rate_limits" ? "log" : action,
    };
    const ps = params(test);
    if (ps) rule.params = ps;
    if (existing?.enabled === false) rule.enabled = false;
    const index = all.findIndex((r) => r.id === existing?.id);
    if (index >= 0) all[index] = rule;
    else if (place === "first") all.unshift(rule);
    else all.push(rule);
    busy = true;
    try {
      // the proxy reads the rules as they would be: a mistake shows here, not on deploy
      const checked = await post("/config/check", { settings: config.current("settings"), rules: rulesWith(site, list, all) });
      if (!checked.ok) throw new Error(checked.error);
      saveRules(site, list, all);
      navigate(back);
    } catch (e) {
      error = message(e);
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
      <ConditionBuilder {expression} onchange={(e) => (expression = e)} />

      {#if list === "rate_limits"}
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
      {:else if list === "cache"}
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
            {#if action === "block"}
              <div class="field"><span class="label">Status</span><NumberInput min={400} max={599} width={90} value={status} onchange={(v) => (status = v)} /></div>
              <div class="field"><label for="body">Response body</label><input id="body" class="input" bind:value={body} /></div>
            {:else if action === "challenge"}
              <div class="field"><span class="label">Style</span><Segmented options={[["managed", "Managed"], ["interactive", "Interactive"]]} value={mode} onchange={(v) => (mode = v)} /></div>
            {/if}
          </div>
          {#if action === "allow"}<span class="hint">Lets the request through: the rules after it and content inspection are skipped.</span>{/if}
        </div>
      {/if}

      {#if isNew}
        <div class="card padded">
          <div class="spread">
            <div class="stack" style="gap: 2px"><span class="label">Place</span><span class="hint">Rules run top to bottom</span></div>
            <Choice width={140} options={[["first", "First"], ["last", "Last"]]} value={place} onchange={(v) => (place = v)} />
          </div>
        </div>
      {/if}
      {#if error}<p class="error-text">{error}</p>{/if}
      <div class="actions">
        <a class="btn ghost" href={back}>Cancel</a>
        {#if writable}
          {#if list !== "cache"}<button class="btn" disabled={busy} onclick={() => save(true)} title="Saves it to record matches, without acting on them">Test with Log</button>{/if}
          <button class="btn primary" disabled={busy} onclick={() => save()}>Save rule</button>
        {/if}
      </div>
      <p class="note">Saved rules wait with the other changes until they are deployed.</p>
    {/if}
  </div>
</SitePage>

<style>
  .left :global(.chips) {
    justify-content: flex-start;
  }
</style>
