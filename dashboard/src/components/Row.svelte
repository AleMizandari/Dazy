<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";

  let {
    label,
    desc = "",
    fleet = false,
    onclick,
    children,
  }: { label: string; desc?: string; fleet?: boolean; onclick?: () => void; children?: Snippet } = $props();
</script>

{#snippet body()}
  <div class="label">
    <span class="inline">{label}{#if fleet}<span class="badge" title="The same for every site">All sites</span>{/if}</span>
    {#if desc}<span class="desc">{desc}</span>{/if}
  </div>
  <div class="control">
    {@render children?.()}
    {#if onclick}<span class="muted"><Icon name="chevron-right" /></span>{/if}
  </div>
{/snippet}

{#if onclick}
  <div class="row link" role="button" tabindex="0" {onclick} onkeydown={(e) => e.key === "Enter" && onclick()}>{@render body()}</div>
{:else}
  <div class="row">{@render body()}</div>
{/if}
