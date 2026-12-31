<script lang="ts">
  import { COMMON, FIELDS, type Field } from "../lib/expression";
  import Icon from "./Icon.svelte";
  import { focus } from "../lib/focus";

  let { value, onchange }: { value: string; onchange: (name: string) => void } = $props();
  let open = $state(false);
  let search = $state("");
  let opened = $state("");
  const wanted = $derived(search.trim().toLowerCase());
  const found = $derived(FIELDS.filter((f) => `${f.label} ${f.name} ${f.group}`.toLowerCase().includes(wanted)));
  const groups = [...new Set(FIELDS.map((f) => f.group))].map((group) => ({ group, fields: FIELDS.filter((f) => f.group === group) }));
  const current = $derived(FIELDS.find((f) => f.name === value));
</script>

<svelte:window onclick={() => (open = false)} />

{#snippet option(field: Field)}
  <button role="option" aria-selected={field.name === value} title={field.name} onclick={() => ((open = false), onchange(field.name))}>
    <span class="grow">{field.label}</span>
    {#if field.name === value}<span class="mark tick"><Icon name="check" /></span>{/if}
  </button>
{/snippet}

<div class="picker">
  <button class="select" onclick={(e) => (e.stopPropagation(), (open = !open), (search = opened = ""))}>{current?.label ?? value}</button>
  {#if open}
    <div class="list" role="listbox" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={(e) => e.key === "Escape" && (open = false)}>
      <input class="input" placeholder="Search {FIELDS.length} fields" bind:value={search} use:focus />
      {#if wanted}
        {#each found as field}{@render option(field)}{:else}<span class="group">No field matches.</span>{/each}
      {:else}
        <span class="group">Common</span>
        {#each COMMON as field}{@render option(field)}{/each}
        <span class="group">All {FIELDS.length} fields</span>
        {#each groups as { group, fields }}
          <button aria-expanded={opened === group} onclick={() => (opened = opened === group ? "" : group)}>
            <span class="grow">{group} · {fields.length}</span>
            <span class="mark muted"><Icon name={opened === group ? "chevron-down" : "chevron-right"} /></span>
          </button>
          {#if opened === group}<div class="inside">{#each fields as field}{@render option(field)}{/each}</div>{/if}
        {/each}
      {/if}
    </div>
  {/if}
</div>

<style>
  .picker {
    position: relative;
  }
  .select {
    width: 140px;
    text-align: left;
  }
  .list {
    position: absolute;
    top: 36px;
    left: 0;
    z-index: 30;
    width: 240px;
    max-height: 560px;
    overflow-y: auto;
    padding: 6px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--surface);
    box-shadow: 0 8px 24px rgb(0 0 0 / 0.12);
  }
  .list .input {
    width: 100%;
    margin-bottom: 4px;
  }
  .group {
    display: block;
    padding: 8px 8px 4px;
    font-size: 11px;
    color: var(--muted);
  }
  .list button {
    display: flex;
    width: 100%;
    height: 30px;
    align-items: center;
    padding: 0 8px;
    border: none;
    border-radius: 6px;
    background: none;
    text-align: left;
    cursor: pointer;
  }
  .list button:hover,
  .list button[aria-selected="true"] {
    background: var(--subtle);
  }
  .inside {
    padding-left: 12px;
  }
  .mark {
    display: flex;
  }
  .tick {
    color: var(--primary);
  }
</style>
