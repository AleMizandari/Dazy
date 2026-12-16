<script lang="ts">
  import { onMount } from "svelte";
  import { get, message, post } from "../lib/api";
  import { config } from "../lib/config.svelte";
  import { changesBetween, type Part } from "../lib/sections";
  import { session } from "../lib/session.svelte";
  import { ago } from "../lib/format";
  import DiffBlock from "../components/DiffBlock.svelte";
  import Modal from "../components/Modal.svelte";
  import Shell from "../components/Shell.svelte";

  interface Version {
    version: number;
    author: string;
    time: number;
    message: string;
  }
  let versions = $state<Version[]>([]);
  let selected = $state<number | null>(null);
  let detail = $state<{ from: string; via: string; parts: Part[]; files: string[] } | null>(null);
  let error = $state("");
  let rolling = $state<number | null>(null);
  let audit: any[] = [];

  async function load() {
    try {
      versions = await get("/config/versions");
      audit = await get("/audit?action=config&limit=1000").catch(() => []);
      if (selected === null && versions.length) await show(versions[0].version);
    } catch (e) {
      error = message(e);
    }
  }

  async function show(version: number) {
    selected = version;
    detail = null;
    const now = await get(`/config/versions/${version}`);
    const before = versions.some((v) => v.version === version - 1) ? await get(`/config/versions/${version - 1}`) : { settings: "", rules: "", files: {} };
    const entry = audit.find((e) => e.target === `version ${version}`);
    const files = [...new Set([...Object.keys(now.files), ...Object.keys(before.files)])].filter((f) => now.files[f]?.sha256 !== before.files[f]?.sha256);
    detail = { from: entry?.from ?? "", via: entry?.via ?? "", parts: changesBetween(before, now), files };
  }

  async function rollBack(version: number) {
    try {
      await post("/config/rollback", { version }, { ifMatch: `"v${config.version}"` });
      rolling = null;
      await config.load();
      selected = null;
      await load();
    } catch (e) {
      error = message(e);
      rolling = null;
    }
  }

  onMount(load);
  const current = $derived(versions[0]?.version);
  const target = $derived(selected === current ? (versions.find((v) => v.version === (selected ?? 0) - 1)?.version ?? null) : selected);
</script>

<Shell crumbs={[[null, "Versions"]]}>
  <div class="content">
    <h1>Versions</h1>
    {#if error}<p class="error-text">{error}</p>{/if}
    <div class="layout">
      <div class="card list">
        {#each versions as v}
          <button class="item" class:on={v.version === selected} onclick={() => show(v.version)}>
            <span class="num muted">v{v.version}</span>
            <span class="grow">
              <span class="msg">{v.message || "No note"}</span>
              <span class="small muted">{v.author} · {ago(v.time)}</span>
            </span>
            {#if v.version === current}<span class="small current">Current</span>{/if}
          </button>
        {/each}
      </div>
      {#if selected !== null}
        {@const v = versions.find((x) => x.version === selected)}
        <div class="card padded">
          <div class="spread">
            <div>
              <p class="here">v{v?.version} · {v?.message || "No note"}</p>
              <p class="small muted">{v?.author}{detail?.from ? ` from ${detail.from}` : ""}{detail?.via ? ` via ${detail.via}` : ""}</p>
            </div>
            {#if target !== null && session.may("config") && session.may("rules")}<button class="btn" onclick={() => (rolling = target)}>Roll back to v{target}</button>{/if}
          </div>
          {#if !detail}
            <p class="muted">Loading…</p>
          {:else}
            {#each detail.parts as part}
              <div class="stack" style="gap: 8px">
                <span class="small muted">{part.where}</span>
                <DiffBlock lines={part.lines} />
              </div>
            {/each}
            {#if detail.files.length}<p class="small muted">Shared files: {detail.files.join(", ")}</p>{/if}
            {#if !detail.parts.length && !detail.files.length}<p class="muted">Nothing changed but the files' layout.</p>{/if}
          {/if}
        </div>
      {/if}
    </div>
  </div>
</Shell>

{#if rolling !== null}
  <Modal title="Roll back to v{rolling}" onclose={() => (rolling = null)}>
    <p>The settings, rules and shared files of v{rolling} become a new version, on every server.</p>
    {#if config.dirty}<p class="danger-text">Your unsaved changes are lost.</p>{/if}
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (rolling = null)}>Cancel</button>
      <button class="btn primary" onclick={() => rollBack(rolling!)}>Roll back</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .layout {
    display: grid;
    grid-template-columns: minmax(260px, 2fr) 3fr;
    gap: 24px;
    align-items: start;
  }
  @media (max-width: 900px) {
    .layout {
      grid-template-columns: 1fr;
    }
  }
  .item {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 12px 16px;
    border: none;
    background: none;
    text-align: left;
    cursor: pointer;
  }
  .item + .item {
    border-top: 1px solid var(--border);
  }
  .item.on {
    background: var(--subtle);
  }
  .item .grow {
    display: flex;
    flex-direction: column;
  }
  .num {
    width: 28px;
    font-size: 12px;
  }
  .msg {
    font-weight: 500;
  }
  .current {
    color: var(--success);
    font-weight: 500;
  }
  .here {
    font-weight: 500;
  }
</style>
