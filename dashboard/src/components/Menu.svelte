<script lang="ts">
  // The "…" of a row: what can be done to it. The list is placed against the
  // window, not the row, so a card that clips its table does not clip it.
  import Icon from "./Icon.svelte";

  let { items }: { items: { label: string; action: () => void; danger?: boolean; hidden?: boolean }[] } = $props();
  let open = $state(false);
  let button: HTMLButtonElement;
  let at = $state({ top: 0, right: 0 });
  const shown = $derived(items.filter((i) => !i.hidden));

  // below the button, or above it when the window has no room for it there
  function place() {
    const r = button.getBoundingClientRect();
    const height = shown.length * 32 + 10;
    const up = r.bottom + 4 + height > innerHeight && r.top - 4 - height >= 0;
    at = { top: up ? r.top - 4 - height : r.bottom + 4, right: innerWidth - r.right };
  }

  // a list left in place while the page moves would point at another row
  $effect(() => {
    if (!open) return;
    const close = () => (open = false);
    const escape = (e: KeyboardEvent) => e.key === "Escape" && close();
    addEventListener("scroll", close, true);
    addEventListener("resize", close);
    addEventListener("keydown", escape);
    return () => {
      removeEventListener("scroll", close, true);
      removeEventListener("resize", close);
      removeEventListener("keydown", escape);
    };
  });
</script>

<svelte:window onclick={() => (open = false)} />

<div class="menu">
  <button
    bind:this={button}
    class="btn icon"
    aria-label="More"
    aria-expanded={open}
    onclick={(e) => {
      e.stopPropagation();
      if (!open) place();
      open = !open;
    }}><Icon name="more" /></button>
  {#if open}
    <div class="list" role="menu" style:top="{at.top}px" style:right="{at.right}px">
      {#each shown as item}
        <button role="menuitem" class:danger-text={item.danger} onclick={item.action}>{item.label}</button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .list {
    position: fixed;
    z-index: 60;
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
