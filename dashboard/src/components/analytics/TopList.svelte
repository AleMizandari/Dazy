<script lang="ts">
  // A breakdown: its largest values, each over a bar as long as its share.
  import type { Count } from "../../lib/analytics.svelte";
  import { compact } from "../../lib/analytics.svelte";

  let {
    title,
    unit = "Requests",
    counts,
    label = (v: string) => (v === "(other)" ? "Other" : v),
    extra,
    tone = "blue",
    rows = 6,
    link,
    more = true,
  }: {
    title: string;
    unit?: string;
    counts: Count[];
    label?: (value: string) => string;
    extra?: (value: string) => string;
    tone?: "blue" | "amber" | "red";
    rows?: number;
    link?: [string, string];
    more?: boolean;
  } = $props();
  let all = $state(false);
  const named = $derived(counts.filter((c) => c.value !== "(other)"));
  const other = $derived(counts.find((c) => c.value === "(other)"));
  const shown = $derived(all ? named : named.slice(0, rows - (other ? 1 : 0)));
  // what is not shown counts as other
  const rest = $derived((other?.count ?? 0) + named.slice(shown.length).reduce((n, c) => n + c.count, 0));
  const max = $derived(Math.max(1, ...shown.map((c) => c.count), rest));
</script>

<div class="card top">
  <div class="head"><span class="title">{title}</span><span class="muted small">{unit}</span></div>
  {#each shown as c (c.value)}
    <div class="item" title={c.value}>
      <span class="fill {tone}" style:width="{(100 * c.count) / max}%"></span>
      <span class="name">{label(c.value)}</span>
      {#if extra}<span class="muted extra">{extra(c.value)}</span>{/if}
      <span class="count">{compact(c.count)}</span>
    </div>
  {:else}
    <div class="muted none">Nothing yet.</div>
  {/each}
  {#if rest > 0 && shown.length}
    <div class="item"><span class="fill {tone}" style:width="{(100 * rest) / max}%"></span><span class="name">Other</span><span class="count">{compact(rest)}</span></div>
  {/if}
  {#if more && !all && named.length > shown.length}<button class="link" onclick={() => (all = true)}>Show all</button>{/if}
  {#if link}<a class="link" href={link[0]}>{link[1]}</a>{/if}
</div>

<style>
  .top {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 16px 8px 12px;
  }
  .head {
    display: flex;
    justify-content: space-between;
    padding: 0 8px 8px;
  }
  .title {
    font-weight: 500;
  }
  .item {
    position: relative;
    display: flex;
    align-items: center;
    gap: 8px;
    height: 30px;
    padding: 0 8px;
    font-size: 13px;
  }
  .fill {
    position: absolute;
    inset: 0 auto 0 0;
    min-width: 4px;
    border-radius: 4px;
  }
  .fill.blue {
    background: var(--primary-bg);
  }
  .fill.amber {
    background: var(--warning-bg);
  }
  .fill.red {
    background: var(--danger-bg);
  }
  .name {
    position: relative;
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .extra,
  .count {
    position: relative;
  }
  .count {
    font-variant-numeric: tabular-nums;
  }
  .none {
    padding: 8px;
  }
  .link {
    align-self: flex-start;
    margin: 6px 8px 0;
    padding: 0;
    border: none;
    background: none;
    color: var(--primary);
    font: inherit;
    font-size: 13px;
    cursor: pointer;
  }
</style>
