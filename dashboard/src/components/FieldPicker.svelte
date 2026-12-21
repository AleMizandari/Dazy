<script lang="ts">
  import { FIELDS } from "../lib/expression";
  import Icon from "./Icon.svelte";
  import { focus } from "../lib/focus";

  let { value, onchange }: { value: string; onchange: (name: string) => void } = $props();
  let open = $state(false);
  let search = $state("");
  const groups = $derived(
    [...new Set(FIELDS.map((f) => f.group))].map((group) => ({ group, fields: FIELDS.filter((f) => f.group === group && f.label.toLowerCase().includes(search.toLowerCase())) })).filter((g) => g.fields.length),
  );
  const current = $derived(FIELDS.find((f) => f.name === value));
</script>

<svelte:window onclick={() => (open = false)} />

<div class="picker">
  <button class="select" onclick={(e) => (e.stopPropagation(), (open = !open), (search = ""))}>{current?.label ?? value}</button>
  {#if open}
    <div class="list" role="listbox" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={(e) => e.key === "Escape" && (open = false)}>
      <input class="input" placeholder="Search fields" bind:value={search} use:focus />
      {#each groups as { group, fields }}
        <span class="group">{group}</span>
        {#each fields as field}
          <button role="option" aria-selected={field.name === value} onclick={() => ((open = false), onchange(field.name))}>
            <span class="grow">{field.label}</span>
            {#if field.name === value}<span class="tick"><Icon name="check" /></span>{/if}
          </button>
        {/each}
      {/each}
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
    width: 196px;
    max-height: 420px;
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
  .tick {
    color: var(--primary);
  }
</style>
