<script lang="ts">
  // The "…" of a row: what can be done to it.
  import Icon from "./Icon.svelte";

  let { items }: { items: { label: string; action: () => void; danger?: boolean; hidden?: boolean }[] } = $props();
  let open = $state(false);
</script>

<svelte:window onclick={() => (open = false)} />

<div class="menu">
  <button
    class="btn icon"
    aria-label="More"
    aria-expanded={open}
    onclick={(e) => {
      e.stopPropagation();
      open = !open;
    }}><Icon name="more" /></button>
  {#if open}
    <div class="list" role="menu">
      {#each items.filter((i) => !i.hidden) as item}
        <button role="menuitem" class:danger-text={item.danger} onclick={item.action}>{item.label}</button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .menu {
    position: relative;
  }
  .list {
    position: absolute;
    right: 0;
    top: 32px;
    z-index: 20;
    min-width: 160px;
    padding: 4px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--surface);
    box-shadow: 0 8px 24px rgb(0 0 0 / 0.12);
  }
  .list button {
    display: block;
    width: 100%;
    height: 32px;
    padding: 0 10px;
    border: none;
    border-radius: 6px;
    background: none;
    text-align: left;
    cursor: pointer;
  }
  .list button:hover {
    background: var(--subtle);
  }
</style>
