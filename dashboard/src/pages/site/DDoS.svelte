<script lang="ts">
  import RangeBar from "../../components/analytics/RangeBar.svelte";
  import DdosAnalytics from "../../components/analytics/DdosAnalytics.svelte";
  import { onMount } from "svelte";
  import { get, message, post } from "../../lib/api";
  import { config } from "../../lib/config.svelte";
  import { session } from "../../lib/session.svelte";
  import { fleet, setFleet, SiteSettings } from "../../lib/sites";
  import { shield as d } from "../../lib/defaults";
  import { COUNTED_BY, short } from "../../lib/expression";
  import { capitalize, isNetwork, left, span } from "../../lib/format";
  import Choice from "../../components/Choice.svelte";
  import Icon from "../../components/Icon.svelte";
  import Modal from "../../components/Modal.svelte";
  import NumberInput from "../../components/NumberInput.svelte";
  import Row from "../../components/Row.svelte";
  import RuleTable from "../../components/RuleTable.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Tabs from "../../components/Tabs.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site, tab = "settings" }: { site: string; tab?: string } = $props();
  const s = $derived(new SiteSettings(site));
  const base = $derived(`/sites/${encodeURIComponent(site)}/ddos`);
  const on = $derived(config.get(["shield"]) !== null);
  const writable = $derived(session.may("config"));
  let dialog = $state<"" | "handshakes" | "memory">("");
  let servers = $state(1);

  const v = (path: string[], fallback: number | boolean) => fleet(["shield", ...path], fallback);
  const set = (path: string[], value: unknown, label: string, show?: (x: any) => string) => {
    // a rate is read whole: one half written alone leaves the other missing
    const other = ({ per_sec: "burst", burst: "per_sec" } as Record<string, string>)[path[path.length - 1]];
    const half = other && [...path.slice(0, -1), other];
    if (half && value !== undefined && config.get(["shield", ...half]) === undefined) config.set(["shield", ...half], defaultOf(half), { label, where: "All sites · DDoS" }, { untracked: true });
    setFleet(["shield", ...path], value, label, "DDoS", show);
  };

  // Protection levels: the limits as a whole, the default being medium
  const levels: Record<string, number> = { low: 2, medium: 1, high: 0.5 };
  const limits = [
    ["requests", "per_ip", "per_sec"],
    ["requests", "per_ip", "burst"],
    ["requests", "per_network", "per_sec"],
    ["requests", "per_network", "burst"],
    ["connections", "per_ip", "per_sec"],
    ["connections", "per_ip", "burst"],
    ["connections", "max_open_per_ip"],
  ];
  const defaultOf = (path: string[]) => path.reduce((o: any, k) => o[k], d) as number;
  const levelOf = (read: (path: string[]) => number) => Object.keys(levels).find((name) => limits.every((path) => read(path) === defaultOf(path) * levels[name])) ?? "custom";
  const level = $derived(levelOf((path) => v(path, defaultOf(path)) as number));
  function setLevel(name: string) {
    if (name === "custom") return;
    for (const path of limits) config.set(["shield", ...path], name === "medium" ? undefined : defaultOf(path) * levels[name], { label: "Protection level", where: "All sites · DDoS" }, { untracked: true });
    const deployed = levelOf((path) => config.deployed(["shield", ...path]) ?? defaultOf(path));
    if (deployed === name) config.forget("shield.level");
    else config.note({ key: "shield.level", label: "Protection level", where: "All sites · DDoS", from: capitalize(deployed), to: capitalize(name), kind: "changed" });
  }

  // IP access: the site's own lists
  let adding = $state({ allow: "", block: "" });
  let accessError = $state("");
  const entries = (kind: "allow" | "block"): { ip: string; note?: string }[] => (s.get(["access", kind]) ?? []).map((e: any) => (typeof e === "string" ? { ip: e } : e));
  function saveAccess(kind: "allow" | "block", list: { ip: string; note?: string }[]) {
    s.set(["access", kind], list.length ? list.map((e) => (e.note ? e : e.ip)) : undefined, kind === "allow" ? "Always allow" : "Always block", "IP access", (x) => `${x?.length ?? 0} address${x?.length === 1 ? "" : "es"}`);
    if (!s.get(["access", "allow"]) && !s.get(["access", "block"])) s.set(["access"], undefined, "IP access", "IP access");
  }
  function addEntry(kind: "allow" | "block") {
    const [ip, ...note] = adding[kind].trim().split(/\s+/);
    if (!isNetwork(ip ?? "")) return void (accessError = "An address or network, then a note if you like: 10.0.0.0/8 Own services");
    if (entries(kind).some((e) => e.ip === ip)) return void (accessError = `${ip} is there already`);
    accessError = "";
    saveAccess(kind, [...entries(kind), { ip, note: note.join(" ") || undefined }]);
    adding[kind] = "";
  }

  let bans = $state<any[] | null>(null);
  let bansError = $state("");
  // an attack leaves hundreds of thousands: the next ones come as the end of the list is reached
  const BANS_PAGE = 100;
  let bansTotal = $state(0);
  let bansAsked = $state(0);
  let loadingBans = false;
  async function loadBans() {
    if (loadingBans) return;
    loadingBans = true;
    try {
      const page = await get(`/bans?offset=${bansAsked}&limit=${BANS_PAGE}`);
      bansAsked += BANS_PAGE;
      bansTotal = page.total;
      const listed = new Set(bans?.map(banKey));
      bans = [...(bans ?? []), ...page.bans.filter((b: any) => !listed.has(banKey(b)))];
      bansError = "";
    } catch (e) {
      bansError = message(e);
    } finally {
      loadingBans = false;
    }
  }
  const banKey = (ban: any) => `${ban.ip}/${ban.prefix}`;
  function atEnd(row: HTMLElement) {
    const seen = new IntersectionObserver(([entry]) => entry.isIntersecting && loadBans(), { rootMargin: "400px" });
    seen.observe(row);
    return { destroy: () => seen.disconnect() };
  }
  async function lift(ban: any) {
    try {
      await post("/bans/lift", { ip: ban.ip, network: ban.network });
      bans = bans?.filter((b) => b !== ban) ?? null;
      bansTotal -= 1;
      bansAsked -= 1;
    } catch (e) {
      bansError = message(e);
    }
  }
  const why = (ban: any) =>
    ban.why === "fleet"
      ? "Banned elsewhere in the fleet"
      : ban.why === "unproven"
        ? "Kept failing the challenge in an attack"
        : ban.why === "manual"
          ? "By hand"
          : (({ rate: "Over the request limit", "net-rate": "Network over limit", "conn-rate": "Too many connections", "net-conn-rate": "Network: too many connections", "slow-body": "Slow request bodies", uploads: "Too many uploads at once", "sensor-misuse": "Probing the sensor", handshake: "Unfinished TLS handshakes", "cache-miss-rate": "Busting the cache", "too-many-conns": "Too many open connections" }) as Record<string, string>)[ban.reason] ?? `${ban.level + 1} strike${ban.level ? "s" : ""}`;

  onMount(() => {
    if (tab === "access") loadBans();
    if (tab === "rate-limiting") get("/fleet").then((f) => (servers = 1 + (f.others?.length ?? 0))).catch(() => {});
  });

  const per = (secs: number) => (secs === 1 ? "s" : secs === 60 ? "min" : secs === 3600 ? "h" : span(secs));
</script>

<SitePage {site} page="DDoS">
  <div class="content">
    <div class="header"><h1>DDoS</h1>{#if tab === "analytics"}<RangeBar />{/if}</div>
    <Tabs current={tab === "settings" ? base : `${base}/${tab}`} tabs={[[`${base}/analytics`, "Analytics"], [base, "Settings"], [`${base}/rate-limiting`, "Rate limiting"], [`${base}/access`, "IP access"]]} />

    {#if tab === "analytics"}
      <DdosAnalytics {site} />
    {:else if tab === "settings"}
      {#if !on}<div class="banner"><p>The shield is off for the fleet (<code>shield: null</code>).</p></div>{/if}
      <p class="note">The shield works before a request's site is known, on connections and addresses: these settings are the same for every site.</p>
      <div class="card">
        <Row label="Protection level" fleet>
          <Segmented disabled={!on || !writable} options={[["low", "Low"], ["medium", "Medium"], ["high", "High"], ["custom", "Custom"]]} value={level} onchange={setLevel} />
        </Row>
        <Row label="During an attack" fleet>
          <Choice width={160} disabled={!on || !writable} options={[[true, "Challenge"], [false, "Limits only"]]} value={v(["attack", "challenge"], true)} onchange={(x) => set(["attack", "challenge"], x ? undefined : false, "During an attack", (y) => (y === false ? "Limits only" : "Challenge"))} />
        </Row>
        <Row label="Throttle attack sources" fleet desc="Fingerprints, agents and networks carrying the surge">
          <Toggle disabled={!on || !writable} on={v(["heavy_hitters", "enabled"], true) as boolean} onchange={(x) => set(["heavy_hitters", "enabled"], x, "Throttle attack sources")} />
        </Row>
      </div>
      <h2>Limits</h2>
      <div class="card">
        {#each [["Requests per IP", "requests", "per_ip"], ["Requests per network", "requests", "per_network"], ["New connections per IP", "connections", "per_ip"]] as [label, group, scope]}
          <Row {label} fleet>
            <NumberInput value={v([group, scope, "per_sec"], defaultOf([group, scope, "per_sec"])) as number} onchange={(x) => set([group, scope, "per_sec"], x, `${label}, a second`)} /><span class="unit">/ s</span>
            <NumberInput value={v([group, scope, "burst"], defaultOf([group, scope, "burst"])) as number} onchange={(x) => set([group, scope, "burst"], x, `${label}, burst`)} /><span class="unit">burst</span>
          </Row>
        {/each}
        <Row label="Open connections per IP" fleet>
          <NumberInput value={v(["connections", "max_open_per_ip"], d.connections.max_open_per_ip) as number} min={1} onchange={(x) => set(["connections", "max_open_per_ip"], x, "Open connections per IP")} />
        </Row>
      </div>
      <h2>Bans</h2>
      <div class="card">
        <Row label="Ban after" fleet>
          <NumberInput value={v(["bans", "strikes"], d.bans.strikes) as number} min={1} onchange={(x) => set(["bans", "strikes"], x, "Strikes before a ban")} /><span class="unit">strikes in</span>
          <NumberInput value={v(["bans", "strike_window_secs"], d.bans.strike_window_secs) as number} min={1} onchange={(x) => set(["bans", "strike_window_secs"], x, "Strike window", (y) => `${y} s`)} /><span class="unit">s</span>
        </Row>
        <Row label="Ban length" fleet>
          <NumberInput value={Math.round((v(["bans", "base_secs"], d.bans.base_secs) as number) / 60)} min={1} onchange={(x) => set(["bans", "base_secs"], x * 60, "Ban length", (y) => span(y))} /><span class="unit">min, doubling to</span>
          <NumberInput value={Math.round((v(["bans", "max_secs"], d.bans.max_secs) as number) / 3600)} min={1} onchange={(x) => set(["bans", "max_secs"], x * 3600, "Longest ban", (y) => span(y))} /><span class="unit">h</span>
        </Row>
        <Row label="Ban whole networks" fleet>
          <Toggle disabled={!on || !writable} on={v(["bans", "ban_networks"], true) as boolean} onchange={(x) => set(["bans", "ban_networks"], x, "Ban whole networks")} />
        </Row>
      </div>
      <h2>Attack detection</h2>
      <div class="card">
        <Row label="Traffic jump" fleet><NumberInput value={v(["attack", "multiple"], d.attack.multiple) as number} min={1} onchange={(x) => set(["attack", "multiple"], x, "Traffic jump", (y) => `${y} × usual`)} /><span class="unit">× usual</span></Row>
        <Row label="Ignore below" fleet><NumberInput value={v(["attack", "floor"], d.attack.floor) as number} onchange={(x) => set(["attack", "floor"], x, "Ignore below", (y) => `${y} req / s`)} /><span class="unit">req / s</span></Row>
        <Row label="Always an attack above" fleet><NumberInput value={v(["attack", "ceiling"], d.attack.ceiling) as number} onchange={(x) => set(["attack", "ceiling"], x, "Always an attack above", (y) => `${y} req / s`)} /><span class="unit">req / s</span></Row>
        <Row label="Tighten limits by" fleet><NumberInput value={v(["attack", "tighten_factor"], d.attack.tighten_factor) as number} min={1} onchange={(x) => set(["attack", "tighten_factor"], x, "Tighten limits by", (y) => `${y} ×`)} /><span class="unit">×</span></Row>
      </div>
      <h2>Advanced</h2>
      <div class="card">
        <Row label="Handshakes" fleet onclick={writable && on ? () => (dialog = "handshakes") : undefined}><span class="muted">{fleet(["shield", "handshakes", "per_tool_fingerprint"]) === null ? "No limit" : `${v(["handshakes", "per_tool_fingerprint", "per_sec"], d.handshakes.per_tool_fingerprint.per_sec)} / s per tool`}</span></Row>
        <Row label="Cache-busting guard" fleet desc="Misses on what should be cached, from one address or many on one path">
          <Toggle disabled={!on || !writable} on={v(["cache_misses", "enabled"], true) as boolean} onchange={(x) => set(["cache_misses", "enabled"], x, "Cache-busting guard")} />
        </Row>
        <Row label="Memory" fleet onclick={writable && on ? () => (dialog = "memory") : undefined}><span class="muted">{Math.round((v(["capacity", "clients"], d.capacity.clients) as number) / 1000)}k clients</span></Row>
      </div>
    {:else if tab === "rate-limiting"}
      <div class="spread">
        <span></span>
        {#if session.may("rules")}<a class="btn primary" href="/sites/{encodeURIComponent(site)}/rules/rate_limits/new"><Icon name="plus" />Create rate limit</a>{/if}
      </div>
      <RuleTable {site} list="rate_limits" heads={["Matches", "Limit", "Counted by", "Then"]}>
        {#snippet cells(rule)}
          {@const p = rule.params ?? {}}
          <td><div class="expr" title={rule.expression}>{short(rule.expression)}</div></td>
          <td>{p.requests} / {per(p.period ?? 60)}</td>
          <td class="muted">{(p.by ?? ["ip"]).map((b: string) => COUNTED_BY.find(([k]) => k === b)?.[1] ?? b.replace("header:", "Header ")).join(", ")}</td>
          <td>{#if p.log_only}<span class="badge">Log only</span>{:else}<span class="badge">{p.status ?? 429}{p.timeout ? ` for ${span(p.timeout).replace("minutes", "min").replace("minute", "min")}` : ""}</span>{/if}</td>
        {/snippet}
      </RuleTable>
      <p class="note">Counted on each server: with {servers} server{servers === 1 ? "" : "s"}, up to {servers}× the limit gets through.</p>
    {:else}
      <div class="two">
        {#each [["allow", "Always allow"], ["block", "Always block"]] as [kind, title]}
          {@const k = kind as "allow" | "block"}
          <div class="stack">
            <h2>{title}</h2>
            <div class="card">
              {#if writable}
                <form class="row" onsubmit={(e) => (e.preventDefault(), addEntry(k))}>
                  <input class="input grow" placeholder="IP or network" bind:value={adding[k]} />
                  <button class="btn">Add</button>
                </form>
              {/if}
              {#each entries(k) as entry, i}
                <div class="row">
                  <span class="grow"><code>{entry.ip}</code>{#if entry.note}<span class="small muted">&nbsp; {entry.note}</span>{/if}</span>
                  {#if writable}<button class="btn icon" aria-label="Remove" onclick={() => saveAccess(k, entries(k).filter((_, j) => j !== i))}><Icon name="x" /></button>{/if}
                </div>
              {:else}
                <div class="row muted">None.</div>
              {/each}
            </div>
          </div>
        {/each}
      </div>
      {#if accessError}<p class="error-text">{accessError}</p>{/if}
      <p class="note">Allowed addresses skip every rule and content inspection on this site; blocked ones get 403. The shield's limits still apply to both.</p>
      <div class="section"><h2>Bans in force</h2>{#if bans}<span class="small muted">{bansTotal.toLocaleString()} active</span>{/if}</div>
      <div class="card">
        <table class="table">
          <thead><tr><th>Address</th><th>Why</th><th>Banned on</th><th>Ends in</th><th class="end"></th></tr></thead>
          <tbody>
            {#each bans ?? [] as ban}
              <tr>
                <td><code>{ban.ip}{ban.prefix !== 32 && ban.prefix !== 128 ? `/${ban.prefix}` : ""}</code></td>
                <td class="muted">{why(ban)}</td>
                <td class="muted">{ban.by}</td>
                <td>{left(ban.left_secs)}</td>
                <td class="end">{#if session.may("bans")}<button class="btn ghost" onclick={() => lift(ban)}>Lift</button>{/if}</td>
              </tr>
            {:else}
              <tr><td colspan="5" class="empty">{bans ? "No bans." : "Loading…"}</td></tr>
            {/each}
            {#if bans && bansAsked < bansTotal && !bansError}
              {#key bansAsked}<tr use:atEnd><td colspan="5" class="empty">Loading…</td></tr>{/key}
            {/if}
          </tbody>
        </table>
      </div>
      {#if bansError}<p class="error-text">{bansError}</p>{/if}
      <p class="note">Bans are the shield's, for every site; a server shares its bans with the others, and lifting one lifts it everywhere.</p>
    {/if}
  </div>
</SitePage>

{#if dialog === "handshakes"}
  <Modal title="Handshakes" onclose={() => (dialog = "")}>
    <p class="muted">TLS handshakes of one fingerprint the database knows is not a browser (a library, a tool), all addresses together. A quarter of it during an attack.</p>
    <Row label="A second"><NumberInput width={96} value={v(["handshakes", "per_tool_fingerprint", "per_sec"], d.handshakes.per_tool_fingerprint.per_sec) as number} onchange={(x) => set(["handshakes", "per_tool_fingerprint", "per_sec"], x, "Handshakes per tool", (y) => `${y} / s`)} /></Row>
    <Row label="Burst"><NumberInput width={96} value={v(["handshakes", "per_tool_fingerprint", "burst"], d.handshakes.per_tool_fingerprint.burst) as number} onchange={(x) => set(["handshakes", "per_tool_fingerprint", "burst"], x, "Handshake burst per tool")} /></Row>
    {#snippet footer()}<button class="btn primary" onclick={() => (dialog = "")}>Done</button>{/snippet}
  </Modal>
{:else if dialog === "memory"}
  <Modal title="Memory" onclose={() => (dialog = "")}>
    <p class="muted">Clients the shield keeps count of at once, about a hundred bytes each; past that, the least recently seen are forgotten.</p>
    <Row label="Clients"><NumberInput width={110} min={1000} value={v(["capacity", "clients"], d.capacity.clients) as number} onchange={(x) => set(["capacity", "clients"], x, "Clients remembered")} /></Row>
    {#snippet footer()}<button class="btn primary" onclick={() => (dialog = "")}>Done</button>{/snippet}
  </Modal>
{/if}
