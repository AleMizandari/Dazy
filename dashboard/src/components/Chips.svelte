<script lang="ts">
  // A list of short values: each removable, and one more added by typing it.
  import Icon from "./Icon.svelte";
  import { focus } from "../lib/focus";

  let {
    values,
    onchange,
    placeholder = "Add",
    check = () => "",
    shown = 0,
    mono = false,
    open = false,
    disabled = false,
  }: { values: string[]; onchange: (values: string[]) => void; placeholder?: string; check?: (value: string) => string; shown?: number; mono?: boolean; open?: boolean; disabled?: boolean } = $props();

  let adding = $state(false);
  let draft = $state("");
  let error = $state("");
  let all = $state(false);
  const visible = $derived(shown && !all ? values.slice(0, shown) : values);

  function add() {
    const value = draft.trim();
    if (!value) return void (adding = false);
    error = values.includes(value) ? "Already there" : check(value);
    if (error) return;
    onchange([...values, value]);
    draft = "";
    adding = false;
  }
</script>

{#if open}
  <input
    class="input wide"
    bind:value={draft}
    {placeholder}
    onkeydown={(e) => {
      if (e.key === "Enter" || e.key === ",") {
        e.preventDefault();
        add();
      }
    }}
    onblur={() => draft.trim() && add()}
  />
{/if}
<div class="chips" class:open>
  {#each visible as value}
    <span class="badge" class:mono>{value}{#if !disabled}<button aria-label="Remove {value}" onclick={() => onchange(values.filter((v) => v !== value))}><Icon name="x" size={12} /></button>{/if}</span>
  {/each}
  {#if shown && values.length > shown && !all}
    <button class="badge more" onclick={() => (all = true)}>+{values.length - shown}</button>
  {/if}
  {#if !open && adding}
    <input
      class="input"
      bind:value={draft}
      {placeholder}
      onkeydown={(e) => {
        if (e.key === "Enter") add();
        if (e.key === "Escape") adding = false;
      }}
      onblur={add}
      use:focus
    />
  {:else if !open && !disabled}
    <button class="btn ghost" onclick={() => ((adding = true), (error = ""))}><Icon name="plus" />Add</button>
  {/if}
  {#if error}<span class="error-text">{error}</span>{/if}
</div>

<style>
  .chips {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: 6px;
  }
  .badge {
    color: var(--text);
    font-weight: 400;
  }
  .badge.mono {
    font-family: var(--mono);
  }
  .badge button {
    display: inline-flex;
    padding: 0;
    border: none;
    background: none;
    color: var(--muted);
    cursor: pointer;
  }
  .more {
    border: none;
    cursor: pointer;
  }
  .input {
    width: 180px;
    height: 28px;
  }
  .input.wide {
    width: 100%;
    height: 32px;
  }
  .chips.open {
    justify-content: flex-start;
  }
</style>
