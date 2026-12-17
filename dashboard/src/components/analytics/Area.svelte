<script lang="ts">
  // One series over time, as a line over a wash of its colour.
  import { compact } from "../../lib/analytics.svelte";
  import { BLUE, marks, tickLabel, ticks } from "./axis";

  let { title, values, times, range, height = 180 }: { title: string; values: number[]; times: number[]; range: string; height?: number } = $props();
  let width = $state(800);
  let hover = $state<number | null>(null);

  const left = 36;
  const bottom = 22;
  const above = 8;
  const scale = $derived(ticks(Math.max(...values, 0)));
  const plot = $derived({ w: Math.max(width - left, 10), h: height - bottom - above });
  const x = (i: number) => left + (values.length > 1 ? (i / (values.length - 1)) * plot.w : plot.w / 2);
  const y = (v: number) => above + plot.h - (v / scale.max) * plot.h;
  const line = $derived(values.map((v, i) => `${i ? "L" : "M"}${x(i)},${y(v)}`).join(" "));
  const area = $derived(values.length ? `${line} L${x(values.length - 1)},${y(0)} L${x(0)},${y(0)} Z` : "");

  function move(e: MouseEvent) {
    const box = (e.currentTarget as SVGElement).getBoundingClientRect();
    const i = Math.round(((e.clientX - box.left - left) / plot.w) * (values.length - 1));
    hover = i >= 0 && i < values.length ? i : null;
  }
</script>

<div class="chart card">
  <div class="head"><span class="title">{title}</span></div>
  <div class="plot" bind:clientWidth={width}>
    <svg {width} {height} role="img" aria-label={title} onmousemove={move} onmouseleave={() => (hover = null)}>
      {#each scale.ticks as t}
        <line x1={left} x2={width} y1={y(t)} y2={y(t)} class="grid" />
        <text x={left - 8} y={y(t) + 4} class="tick" text-anchor="end">{compact(t)}</text>
      {/each}
      <path d={area} fill={BLUE} opacity="0.1" />
      <path d={line} fill="none" stroke={BLUE} stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
      {#if hover !== null}
        <line x1={x(hover)} x2={x(hover)} y1={above} y2={y(0)} class="cross" />
        <circle cx={x(hover)} cy={y(values[hover])} r="4" fill={BLUE} stroke="var(--surface)" stroke-width="2" />
      {/if}
      {#each marks(range) as f}
        {@const i = Math.min(times.length - 1, Math.round(f * (times.length - 1)))}
        {#if times.length}
          <text x={x(i)} y={height - 4} class="tick" text-anchor={f === 0 ? "start" : f === 1 ? "end" : "middle"}>{f === 1 ? "Now" : tickLabel(times[i], range)}</text>
        {/if}
      {/each}
    </svg>
    {#if hover !== null}
      <div class="tip" style:left="{Math.min(x(hover), width - 150)}px">
        <div class="muted">{tickLabel(times[hover], range, true)}</div>
        <div>{values[hover].toLocaleString()} requests</div>
      </div>
    {/if}
  </div>
</div>

<style>
  .chart {
    padding: 20px 20px 16px;
  }
  .head {
    margin-bottom: 12px;
  }
  .title {
    font-weight: 500;
  }
  .plot {
    position: relative;
  }
  svg {
    display: block;
  }
  .grid {
    stroke: var(--subtle);
  }
  .cross {
    stroke: var(--border);
  }
  .tick {
    fill: var(--muted);
    font-size: 11px;
  }
  .tip {
    position: absolute;
    top: 0;
    min-width: 140px;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
    box-shadow: 0 4px 12px rgb(0 0 0 / 0.08);
    font-size: 12px;
    pointer-events: none;
    transform: translateX(8px);
  }
</style>
