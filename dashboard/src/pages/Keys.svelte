<script lang="ts">
  import { onMount } from "svelte";
  import { del, get, message, post } from "../lib/api";
  import { session } from "../lib/session.svelte";
  import { ago, until } from "../lib/format";
  import Choice from "../components/Choice.svelte";
  import Icon from "../components/Icon.svelte";
  import Modal from "../components/Modal.svelte";
  import Shell from "../components/Shell.svelte";

  interface Key {
    id: string;
    name: string;
    user: string;
    scopes: string[];
    expires: number | null;
    last_used: number;
  }
  let keys = $state<Key[]>([]);
  let error = $state("");
  let creating = $state(false);
  let draft = $state({ name: "", scopes: ["read"] as string[], days: 90 as number | null });
  let made = $state<string | null>(null);
  const may = $derived(session.me?.may_give_keys ?? []);

  async function load() {
    try {
      keys = await get("/keys");
    } catch (e) {
      error = message(e);
    }
  }

  async function create() {
    error = "";
    try {
      const answer = await post("/keys", { name: draft.name.trim(), scopes: draft.scopes, expires_days: draft.days });
      made = answer.token;
      creating = false;
      draft = { name: "", scopes: ["read"], days: 90 };
      await load();
    } catch (e) {
      error = message(e);
    }
  }

  async function revoke(id: string) {
    try {
      await del(`/keys/${id}`);
      await load();
    } catch (e) {
      error = message(e);
    }
  }

  onMount(load);
</script>

<Shell crumbs={[[null, "API keys"]]}>
  <div class="content">
    <div class="header">
      <h1>API keys</h1>
      {#if session.me?.csrf}<button class="btn primary" onclick={() => (creating = true)}><Icon name="plus" />Create key</button>{/if}
    </div>
    {#if error}<p class="error-text">{error}</p>{/if}
    <div class="card">
      <table class="table">
        <thead><tr><th>Name</th><th>Key</th><th>Owner</th><th>Permissions</th><th>Expires</th><th>Last used</th><th class="end"></th></tr></thead>
        <tbody>
          {#each keys as key (key.id)}
            <tr>
              <td>{key.name}</td>
              <td class="mono muted">dzk_{key.id}…</td>
              <td>{key.user}</td>
              <td><span class="badges">{#each key.scopes as s}<span class="badge">{s}</span>{/each}</span></td>
              <td class="muted">{until(key.expires)}</td>
              <td class="muted">{key.last_used ? ago(key.last_used) : "never"}</td>
              <td class="end">{#if key.user === session.me?.name || session.may("users")}<button class="btn ghost" onclick={() => revoke(key.id)}>Revoke</button>{/if}</td>
            </tr>
          {:else}
            <tr><td colspan="7" class="empty">No keys.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    <p class="note">Sent as <code>Authorization: Bearer dzk_…</code>. A key never does more than its owner may, and cannot make keys.</p>
  </div>
</Shell>

{#if creating}
  <Modal title="Create key" onclose={() => (creating = false)}>
    <div class="field"><label for="name">Name</label><input id="name" class="input" placeholder="Deploy bot" bind:value={draft.name} /></div>
    <div class="field">
      <span class="label">Permissions</span>
      {#each ["read", "config", "rules", "bans", "users"] as scope}
        <label class="check" class:muted={!may.includes(scope)}>
          <input type="checkbox" disabled={!may.includes(scope)} checked={draft.scopes.includes(scope)} onchange={(e) => (draft.scopes = e.currentTarget.checked ? [...draft.scopes, scope] : draft.scopes.filter((s) => s !== scope))} />{scope}
        </label>
      {/each}
    </div>
    <div class="field"><span class="label">Expires</span><Choice width={372} options={[[30, "In 30 days"], [90, "In 90 days"], [365, "In a year"], [null, "Never"]]} value={draft.days} onchange={(v) => (draft.days = v)} /></div>
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (creating = false)}>Cancel</button>
      <button class="btn primary" disabled={!draft.name.trim() || !draft.scopes.length} onclick={create}>Create</button>
    {/snippet}
  </Modal>
{/if}

{#if made}
  <Modal title="Your new key" width={520} onclose={() => (made = null)}>
    <p>Copy it now: it is not shown again.</p>
    <div class="secret">{made}</div>
    {#snippet footer()}
      <button class="btn" onclick={() => navigator.clipboard.writeText(made!)}>Copy</button>
      <button class="btn primary" onclick={() => (made = null)}>Done</button>
    {/snippet}
  </Modal>
{/if}
