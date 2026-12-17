<script lang="ts">
  import RangeBar from "../../components/analytics/RangeBar.svelte";
  import BotAnalytics from "../../components/analytics/BotAnalytics.svelte";
  import { config } from "../../lib/config.svelte";
  import { session } from "../../lib/session.svelte";
  import { fleet, setFleet, SiteSettings } from "../../lib/sites";
  import { behaviour as behaviourDefaults, behaviourFindings, botCategories, challenge as c, ipIntel } from "../../lib/defaults";
  import { capitalize, span, spans } from "../../lib/format";
  import ActionPick from "../../components/ActionPick.svelte";
  import Choice from "../../components/Choice.svelte";
  import Chips from "../../components/Chips.svelte";
  import Icon from "../../components/Icon.svelte";
  import Modal from "../../components/Modal.svelte";
  import NumberInput from "../../components/NumberInput.svelte";
  import Row from "../../components/Row.svelte";
  import RuleCells from "../../components/RuleCells.svelte";
  import RuleTable from "../../components/RuleTable.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Tabs from "../../components/Tabs.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site, tab = "challenge" }: { site: string; tab?: string } = $props();
  const s = $derived(new SiteSettings(site));
  const base = $derived(`/sites/${encodeURIComponent(site)}/bots`);
  const writable = $derived(session.may("config"));
  let preview = $state(false);

  const bot = (path: string[]) => s.get(["bots", ...path]);
  const setBot = (path: string[], value: unknown, label: string, section = "Bot Protection", show?: (x: any) => string) => {
    s.set(["bots", ...path], value, label, section, show ?? ((x) => capitalize(String(x ?? "allow"))));
    const bots = s.get(["bots"]);
    if (bots && Object.keys(bots).length === 0) s.set(["bots"], undefined, label, section);
  };
  const sensorOn = $derived(!!config.get(["sensor"]));
  const challengeSettings = $derived(fleet(["sensor", "challenge"], {}));
  const difficulty = $derived(({ 17: "easy", 19: "normal", 21: "hard" } as Record<number, string>)[challengeSettings.base_bits ?? c.base_bits] ?? "custom");
  const setDifficulty = (name: string) => {
    const bits = { easy: 17, normal: 19, hard: 21 }[name as "easy"];
    if (!bits) return;
    config.set(["sensor", "challenge", "mobile_bits"], bits === 19 ? undefined : bits - 2, { label: "Difficulty", where: "All sites · Bot Protection" }, { untracked: true });
    setFleet(["sensor", "challenge", "base_bits"], bits === 19 ? undefined : bits, "Difficulty", "Bot Protection", (x) => ({ 17: "Easy", 21: "Hard" })[x as 17] ?? "Normal");
  };
  const verifiedOn = $derived(config.get(["verified_bots"]) !== null);
  const behaviourOn = $derived(config.get(["behaviour"]) !== null);
  const intelOn = $derived(!!config.get(["ip_intel"]));
  const api = $derived(s.get(["api"]));
  let apiText = $state("");
  $effect(() => {
    apiText = api === true ? "All of it" : Array.isArray(api) ? api.join(", ") : "";
  });
  function saveApi() {
    const text = apiText.trim();
    const value = /^all( of it)?$/i.test(text) || text === "true" ? true : text ? text.split(/[,\s]+/).filter(Boolean) : undefined;
    if (Array.isArray(value) && value.some((p) => !p.startsWith("/"))) return void (apiText = Array.isArray(api) ? api.join(", ") : "");
    s.set(["api"], value, "API paths", "Bot Protection", (x) => (x === true ? "All of it" : x?.join(", ") ?? "none"));
  }
  const threshold = $derived(bot(["reputation", "threat_score"]));
</script>

<SitePage {site} page="Bot Protection">
  <div class="content">
    <div class="header"><h1>Bot Protection</h1>{#if tab === "analytics"}<RangeBar />{/if}</div>
    <Tabs
      current={tab === "challenge" ? base : `${base}/${tab}`}
      tabs={[[`${base}/analytics`, "Analytics"], [base, "Challenge"], [`${base}/verified`, "Verified bots"], [`${base}/behaviour`, "Behaviour"], [`${base}/reputation`, "IP reputation"], [`${base}/rules`, "Bot rules"]]}
    />

    {#if tab === "analytics"}
      <BotAnalytics {site} />
    {:else if tab === "challenge"}
      {#if !sensorOn}<div class="banner"><p>The browser sensor and the challenge need the fleet's <code>sensor</code> section, with the built script.</p></div>{/if}
      <div class="card">
        <Row label="Browser sensor" desc="Checks visitors from inside the browser">
          <Toggle disabled={!sensorOn || !writable} on={bot(["sensor"]) ?? true} onchange={(v) => setBot(["sensor"], v ? undefined : false, "Browser sensor", "Bot Protection", (x) => (x === false ? "Off" : "On"))} />
        </Row>
        <Row label="Challenge style" desc="For the challenges this site's settings give">
          <Segmented disabled={!writable} options={[["managed", "Managed"], ["interactive", "Interactive"]]} value={bot(["challenge"]) ?? "managed"} onchange={(v) => setBot(["challenge"], v === "managed" ? undefined : v, "Challenge style", "Bot Protection", (x) => capitalize(x ?? "managed"))} />
        </Row>
        <Row label="Difficulty" fleet>
          <Segmented disabled={!sensorOn || !writable} options={[["easy", "Easy"], ["normal", "Normal"], ["hard", "Hard"]]} value={difficulty} onchange={setDifficulty} />
        </Row>
        <Row label="Pass lasts" fleet>
          <Choice width={140} disabled={!sensorOn || !writable} options={spans([900, 1800, 3600, 6 * 3600, 86400], challengeSettings.pass_secs ?? c.pass_secs)} value={challengeSettings.pass_secs ?? c.pass_secs} onchange={(v) => setFleet(["sensor", "challenge", "pass_secs"], v, "Pass lasts", "Bot Protection", span)} />
        </Row>
        <Row label="Lock out after" fleet>
          <NumberInput min={1} value={challengeSettings.max_attempts ?? c.max_attempts} onchange={(v) => setFleet(["sensor", "challenge", "max_attempts"], v, "Failed tries before a lockout", "Bot Protection")} />
          <span class="unit">failed tries for</span>
          <Choice width={140} disabled={!sensorOn || !writable} options={spans([60, 300, 900, 3600], challengeSettings.lockout_secs ?? c.lockout_secs)} value={challengeSettings.lockout_secs ?? c.lockout_secs} onchange={(v) => setFleet(["sensor", "challenge", "lockout_secs"], v, "Lockout", "Bot Protection", span)} />
        </Row>
        <Row label="Challenge page"><button class="btn" onclick={() => (preview = true)}><Icon name="eye" />Preview</button></Row>
      </div>
    {:else if tab === "verified"}
      <div class="card">
        <Row label="Verify bots" fleet desc="Check each bot’s address against its operator’s list">
          <Toggle disabled={!writable} on={verifiedOn} onchange={(v) => setFleet(["verified_bots"], v ? undefined : null, "Verify bots", "Bot Protection")} />
        </Row>
        <Row label="Bots that fake their name">
          <ActionPick disabled={!writable} value={bot(["spoofed"])} onchange={(v) => setBot(["spoofed"], v, "Bots that fake their name")} />
        </Row>
      </div>
      <h2>By category</h2>
      <div class="card">
        <table class="table">
          <thead><tr><th>Category</th><th>Examples</th><th class="end">Action</th></tr></thead>
          <tbody>
            {#each botCategories as [id, label, examples]}
              <tr>
                <td>{label}</td>
                <td class="muted">{examples}</td>
                <td class="end"><ActionPick disabled={!writable} value={bot(["categories", id])} onchange={(v) => setBot(["categories", id], v, label)} /></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="note">A bot's name can be anyone's: Allow lets a category go on to the other checks, and a verified bot is spared the challenge during an attack.</p>
    {:else if tab === "behaviour"}
      <div class="card">
        <Row label="Watch behaviour" fleet desc="Patterns over many requests from one client">
          <Toggle disabled={!writable} on={behaviourOn} onchange={(v) => setFleet(["behaviour"], v ? undefined : null, "Watch behaviour", "Bot Protection")} />
        </Row>
        <Row label="Forget a client after" fleet>
          <Choice width={140} disabled={!behaviourOn || !writable} options={spans([600, 1800, 3600, 6 * 3600], fleet(["behaviour", "idle_secs"], behaviourDefaults.idle_secs))} value={fleet(["behaviour", "idle_secs"], behaviourDefaults.idle_secs)} onchange={(v) => setFleet(["behaviour", "idle_secs"], v, "Forget a client after", "Bot Protection", span)} />
        </Row>
      </div>
      <h2>Findings</h2>
      <div class="card">
        <table class="table">
          <thead><tr><th>Finding</th><th>Means</th><th class="end">Action</th></tr></thead>
          <tbody>
            {#each behaviourFindings as [id, label, means]}
              <tr>
                <td>{label}</td>
                <td class="muted">{means}</td>
                <td class="end"><ActionPick disabled={!writable} value={bot(["behaviour", id])} onchange={(v) => setBot(["behaviour", id], v, label)} /></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else if tab === "reputation"}
      <div class="card">
        <Row label="Look up addresses" fleet desc={intelOn ? "" : "Needs IPGEO_API_KEY on every server"}>
          <span class="badge">ipgeolocation.io</span>
          <Toggle disabled={!writable} on={intelOn} onchange={(v) => setFleet(["ip_intel"], v ? {} : undefined, "Look up addresses", "Bot Protection")} />
        </Row>
        <Row label="Lookups at most" fleet>
          <NumberInput width={80} value={fleet(["ip_intel", "max_lookups_per_minute"], ipIntel.max_lookups_per_minute)} onchange={(v) => setFleet(["ip_intel", "max_lookups_per_minute"], v, "Lookups at most", "Bot Protection", (x) => `${x} / min`)} />
          <span class="unit">/ min</span>
        </Row>
      </div>
      <h2>Act on</h2>
      <div class="card">
        <table class="table">
          <thead><tr><th>Address is</th><th class="end">Action</th></tr></thead>
          <tbody>
            <tr><td>Known attacker</td><td class="end"><ActionPick disabled={!writable} value={bot(["reputation", "attacker"])} onchange={(v) => setBot(["reputation", "attacker"], v, "Known attacker")} /></td></tr>
            <tr>
              <td>
                <span class="inline">Threat score above
                  <NumberInput max={100} value={threshold?.above ?? 70} onchange={(v) => setBot(["reputation", "threat_score"], { above: v, action: threshold?.action ?? "challenge" }, "Threat score above", "Bot Protection", (x) => (x ? `${x.above}: ${capitalize(x.action)}` : "Allow"))} />
                </span>
              </td>
              <td class="end"><ActionPick disabled={!writable} value={threshold?.action} onchange={(v) => setBot(["reputation", "threat_score"], v ? { above: threshold?.above ?? 70, action: v } : undefined, "Threat score above", "Bot Protection", (x) => (x ? `${x.above}: ${capitalize(x.action)}` : "Allow"))} /></td>
            </tr>
            {#each [["tor", "Tor exit"], ["proxy", "Open proxy"], ["vpn", "VPN"], ["datacenter", "Datacenter"]] as [id, label]}
              <tr><td>{label}</td><td class="end"><ActionPick disabled={!writable} value={bot(["reputation", id])} onchange={(v) => setBot(["reputation", id], v, label)} /></td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if !intelOn}<p class="note">Without lookups, these never match.</p>{/if}
      <h2>Countries</h2>
      <div class="card">
        {#each [["block", "Block"], ["challenge", "Challenge"]] as [kind, label]}
          <Row {label}>
            <Chips
              values={bot(["countries", kind]) ?? []}
              placeholder="Two letters: KP"
              disabled={!writable}
              check={(v) => (/^[A-Za-z]{2}$/.test(v) ? "" : "A country's two letters")}
              onchange={(v) => setBot(["countries", kind], v.length ? v.map((x) => x.toUpperCase()) : undefined, `Countries to ${kind}`, "Bot Protection", (x) => x?.join(", ") ?? "none")}
            />
          </Row>
        {/each}
      </div>
    {:else}
      <div class="card">
        <Row label="Likely automated" desc="Bot score below 30">
          <ActionPick disabled={!writable} value={bot(["likely_automated"])} onchange={(v) => setBot(["likely_automated"], v, "Likely automated")} />
        </Row>
        <Row label="Automation detected" desc="Webdriver, headless browser">
          <ActionPick disabled={!writable} value={bot(["automation"])} onchange={(v) => setBot(["automation"], v, "Automation detected")} />
        </Row>
        <Row label="Not a browser on pages" desc="Libraries and tools by TLS fingerprint">
          <ActionPick disabled={!writable} value={bot(["not_a_browser"])} onchange={(v) => setBot(["not_a_browser"], v, "Not a browser on pages")} />
        </Row>
        <Row label="API paths">
          <input class="input" style="width: 156px" placeholder="/api/, /graphql" disabled={!writable} bind:value={apiText} onchange={saveApi} />
          <span class="unit">scored as programs</span>
        </Row>
      </div>
      <div class="section">
        <h2>Custom rules</h2>
        {#if session.may("rules")}<a class="btn primary" href="/sites/{encodeURIComponent(site)}/rules/bots/new"><Icon name="plus" />Create rule</a>{/if}
      </div>
      <RuleTable {site} list="bots" heads={["Expression", "Action"]}>
        {#snippet cells(rule)}<RuleCells {rule} />{/snippet}
      </RuleTable>
      <p class="note">These run before the settings above, so they can make exceptions to them.</p>
    {/if}
  </div>
</SitePage>

{#if preview}
  <Modal title="Challenge page" width={560} onclose={() => (preview = false)}>
    <div class="preview">
      <p class="title">{s.site?.title}</p>
      <p class="muted">Checking your browser before going on.</p>
      <div class="widget"><span class="spinner"></span><span class="grow">Checking…</span><span class="small muted">Dazy</span></div>
      <p class="small muted">{bot(["challenge"]) === "interactive" ? "Every visitor ticks the box." : "Most visitors pass without doing anything; a doubtful browser is asked to tick a box."} A pass lasts {span(challengeSettings.pass_secs ?? c.pass_secs)}.</p>
    </div>
  </Modal>
{/if}

<style>
  .preview {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 32px;
    border-radius: 8px;
    background: var(--bg);
  }
  .title {
    font-size: 20px;
    font-weight: 600;
  }
  .widget {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 320px;
    height: 68px;
    padding: 0 16px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--surface);
  }
  .spinner {
    width: 20px;
    height: 20px;
    border: 2px solid var(--border);
    border-top-color: var(--primary);
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
</style>
