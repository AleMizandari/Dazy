<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";

  let { title, onclose, width = 420, children, footer }: { title: string; onclose: () => void; width?: number; children: Snippet; footer?: Snippet } = $props();
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && onclose()} />

<div class="overlay" role="presentation" onmousedown={(e) => e.target === e.currentTarget && onclose()}>
  <div class="modal" role="dialog" aria-modal="true" aria-label={title} style:width="{width}px">
    <div class="spread">
      <h3>{title}</h3>
      <button class="btn icon" aria-label="Close" onclick={onclose}><Icon name="x" /></button>
    </div>
    <div class="stack">{@render children()}</div>
    {#if footer}<div class="actions">{@render footer()}</div>{/if}
  </div>
</div>

<style>
  .overlay {
    position: fixed;
    inset: 0;
    z-index: 50;
    display: flex;
    align-items: flex-start;
    justify-content: center;
    padding: 12vh 16px 16px;
    background: rgb(17 24 39 / 0.4);
    overflow-y: auto;
  }
  .modal {
    max-width: 100%;
    display: flex;
    flex-direction: column;
    gap: 20px;
    padding: 20px 24px 24px;
    border-radius: 12px;
    background: var(--surface);
    box-shadow: 0 12px 32px rgb(0 0 0 / 0.16);
  }
</style>
