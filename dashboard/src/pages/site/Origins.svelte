<script lang="ts">
  import { onMount } from "svelte";
  import { ops } from "../../lib/ops.svelte";
  import { session } from "../../lib/session.svelte";
  import { fleet, SiteSettings, upstreamAddr, upstreamWeight } from "../../lib/sites";
  import { upstream as d } from "../../lib/defaults";
  import Choice from "../../components/Choice.svelte";
  import Icon from "../../components/Icon.svelte";
  import Menu from "../../components/Menu.svelte";
  import Modal from "../../components/Modal.svelte";
  import NumberInput from "../../components/NumberInput.svelte";
  import Row from "../../components/Row.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site }: { site: string } = $props();
  const s = $derived(new SiteSettings(site));
  const writable = $derived(session.may("config"));
  const origins = $derived<any[]>(s.get(["upstreams"], []));
  const total = $derived(origins.reduce((sum, o) => sum + upstreamWeight(o), 0));
  const health = $derived(ops.origins[site]);
  let editing = $state<{ index: number; addr: string; weight: number } | null>(null);
  let error = $state("");

  onMount(() => ops.loadOrigins());

  /// Health is kept by resolved address: an origin named by host name shows as unknown.
  const healthOf = (addr: string) => health?.find((h) => h.address === addr)?.healthy;
  const up = (key: keyof typeof d) => s.get(["upstream", key], fleet(["upstream", key], d[key]));
  const setUp = (key: string, value: unknown, label: string, unit = "") => s.set(["upstream", key], value, label, "Origins", (x) => (x === undefined ? "default" : `${x}${unit}`));

  function saveOrigins(list: any[]) {
    s.set(["upstreams"], list, "Origins", "Origins", (x) => (x ?? []).map(upstreamAddr).join(", "));
  }

  function saveEditing() {
    if (!editing) return;
    const addr = editing.addr.trim();
    if (!/^([^\s:/]+|\[[0-9a-fA-F:]+\]):\d+$/.test(addr)) return void (error = "An origin is host:port.");
    const entry = editing.weight === 1 ? addr : { addr, weight: editing.weight };
    const list = structuredClone(origins);
    if (editing.index < 0) list.push(entry);
    else list[editing.index] = entry;
    saveOrigins(list);
    editing = null;
    error = "";
  }
</script>

<SitePage {site} page="Origins">
  <div class="content">
    <div class="header">
      <h1>Origins</h1>
      {#if writable}<button class="btn primary" onclick={() => (editing = { index: -1, addr: "", weight: 1 })}><Icon name="plus" />Add origin</button>{/if}
    </div>
    <div class="card">
      <table class="table">
        <thead><tr><th>Address</th><th>Weight</th><th>Share</th><th>Health</th><th class="end"></th></tr></thead>
        <tbody>
          {#each origins as origin, i}
            {@const addr = upstreamAddr(origin)}
            {@const weight = upstreamWeight(origin)}
            {@const healthy = healthOf(addr)}
            <tr>
              <td><code>{addr}</code></td>
              <td>{weight}</td>
              <td class="muted">{total ? Math.round((weight / total) * 100) : 0}%</td>
              <td>{#if weight === 0}<span class="badge">Idle</span>{:else if healthy === undefined}<span class="badge">Unknown</span>{:else if healthy}<span class="badge success">Healthy</span>{:else}<span class="badge danger">Down</span>{/if}</td>
              <td class="end">
                {#if writable}
                  <Menu
                    items={[
                      { label: "Edit", action: () => (editing = { index: i, addr, weight }) },
                      { label: "Remove", danger: true, hidden: origins.length === 1, action: () => saveOrigins(origins.filter((_, j) => j !== i)) },
                    ]}
                  />
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if ops.originsFrom}<p class="note">Health as {ops.originsFrom} sees it, by its last checks.</p>{/if}
    <div class="card">
      <Row label="Load balancing">
        <Choice width={200} disabled={!writable} options={[["round_robin", "Round robin"], ["random", "Random"], ["ip_hash", "Same origin per client"]]} value={s.get(["load_balancing"], "round_robin")} onchange={(v) => s.set(["load_balancing"], v === "round_robin" ? undefined : v, "Load balancing", "Origins")} />
      </Row>
      <Row label="Connect over">
        <Segmented disabled={!writable} options={[[false, "HTTP"], [true, "HTTPS"]]} value={s.get(["upstream_tls"], false)} onchange={(v) => s.set(["upstream_tls"], v || undefined, "Connect over", "Origins", (x) => (x ? "HTTPS" : "HTTP"))} />
      </Row>
      <Row label="Send client details" desc="Bot score and fingerprints as X-* headers">
        <Toggle disabled={!writable} on={up("forward_fingerprints") as boolean} onchange={(v) => s.set(["upstream", "forward_fingerprints"], v, "Send client details", "Origins")} />
      </Row>
    </div>
    <h2>Timeouts</h2>
    <div class="card">
      <Row label="Connect"><NumberInput width={80} min={1} value={up("connect_timeout_ms") as number} onchange={(v) => setUp("connect_timeout_ms", v, "Connect timeout", " ms")} /><span class="unit">ms</span></Row>
      <Row label="Read"><NumberInput width={56} min={1} value={up("read_timeout_secs") as number} onchange={(v) => setUp("read_timeout_secs", v, "Read timeout", " s")} /><span class="unit">s</span></Row>
      <Row label="Write"><NumberInput width={56} min={1} value={up("write_timeout_secs") as number} onchange={(v) => setUp("write_timeout_secs", v, "Write timeout", " s")} /><span class="unit">s</span></Row>
      <Row label="Retry on another origin"><NumberInput width={56} max={10} value={up("connect_retries") as number} onchange={(v) => setUp("connect_retries", v, "Retries")} /><span class="unit">time{up("connect_retries") === 1 ? "" : "s"}</span></Row>
      <Row label="Health check every"><NumberInput width={56} min={1} value={up("health_check_interval_secs") as number} onchange={(v) => setUp("health_check_interval_secs", v, "Health check interval", " s")} /><span class="unit">s</span></Row>
    </div>
  </div>
</SitePage>

{#if editing}
  <Modal title={editing.index < 0 ? "Add origin" : "Edit origin"} onclose={() => ((editing = null), (error = ""))}>
    <div class="fields">
      <div class="field" style="grid-column: span 2"><label for="addr">Address</label><input id="addr" class="input mono" placeholder="10.0.0.12:443" bind:value={editing.addr} /></div>
      <div class="field"><label for="weight">Weight</label><input id="weight" class="input" type="number" min="0" max="1000" bind:value={editing.weight} /></div>
    </div>
    <span class="hint">A weight of 0 keeps it configured but idle.</span>
    {#if error}<p class="error-text">{error}</p>{/if}
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (editing = null)}>Cancel</button>
      <button class="btn primary" onclick={saveEditing}>Save</button>
    {/snippet}
  </Modal>
{/if}
