<script lang="ts">
  import { onMount } from "svelte";
  import { get, message } from "../lib/api";
  import { ago } from "../lib/format";
  import Shell from "../components/Shell.svelte";

  interface Entry {
    time: number;
    actor: string;
    from: string;
    via: string;
    action: string;
    target: string;
    ok: boolean;
    detail: string;
  }
  let entries = $state<Entry[]>([]);
  let actor = $state("");
  let action = $state("");
  let more = $state(false);
  let error = $state("");
  const PAGE = 100;

  async function load(append = false) {
    try {
      const query = new URLSearchParams({ limit: String(PAGE) });
      if (actor.trim()) query.set("actor", actor.trim());
      if (action.trim()) query.set("action", action.trim());
      if (append && entries.length) query.set("before", String(entries[entries.length - 1].time));
      const page: Entry[] = await get(`/audit?${query}`);
      entries = append ? [...entries, ...page] : page;
      more = page.length === PAGE;
      error = "";
    } catch (e) {
      error = message(e);
    }
  }

  onMount(() => load());
</script>

<Shell crumbs={[[null, "Audit log"]]}>
  <div class="content">
    <h1>Audit log</h1>
    <form class="inline" onsubmit={(e) => (e.preventDefault(), load())}>
      <input class="input" style="width: 180px" placeholder="Who" bind:value={actor} />
      <input class="input" style="width: 180px" placeholder="Action, e.g. config" bind:value={action} />
      <button class="btn">Filter</button>
    </form>
    <div class="card">
      <table class="table">
        <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>From</th></tr></thead>
        <tbody>
          {#each entries as e}
            <tr>
              <td class="muted" title={new Date(e.time * 1000).toLocaleString()}>{ago(e.time)}</td>
              <td>{e.actor}</td>
              <td><span class="inline"><code>{e.action}</code>{#if !e.ok}<span class="badge danger">Refused</span>{/if}</span></td>
              <td><span title={e.detail}>{e.target}{e.detail ? ` · ${e.detail}` : ""}</span></td>
              <td class="muted">{e.from || "local"}{e.via ? ` · ${e.via}` : ""}</td>
            </tr>
          {:else}
            <tr><td colspan="5" class="empty">{error || "Nothing yet."}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if more}<button class="btn" style="align-self: center" onclick={() => load(true)}>Older</button>{/if}
  </div>
</Shell>
