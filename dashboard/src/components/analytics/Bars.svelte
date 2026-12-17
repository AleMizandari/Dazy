<script lang="ts">
  // Stacked columns over time, one stack per step, with what each held on hover.
  import { compact } from "../../lib/analytics.svelte";
  import { marks, tickLabel, ticks, type Series } from "./axis";

  let { title, series, times, range, height = 180, format = compact }: { title: string; series: Series[]; times: number[]; range: string; height?: number; format?: (n: number) => string } = $props();
  let width = $state(800);
  let hover = $state<number | null>(null);

  const left = 36;
  const bottom = 22;
  const above = 8;
  const totals = $derived(times.map((_, i) => series.reduce((sum, s) => sum + (s.values[i] ?? 0), 0)));
  const scale = $derived(ticks(Math.max(...totals, 0)));
  const plot = $derived({ w: Math.max(width - left, 10), h: height - bottom - above });
  const slot = $derived(plot.w / Math.max(times.length, 1));
  const bar = $derived(Math.max(1, Math.min(24, slot - 2)));
  const y = (v: number) => above + plot.h - (v / scale.max) * plot.h;

  /// A segment from `from` to `to`, its top end rounded when it is the stack's top.
  function segment(x: number, from: number, to: number, top: boolean): string {
    const y0 = y(from);
    const y1 = y(to);
    const r = top ? Math.min(4, bar / 2, (y0 - y1) / 2) : 0;
    return `M${x},${y0} V${y1 + r} Q${x},${y1} ${x + r},${y1} H${x + bar - r} Q${x + bar},${y1} ${x + bar},${y1 + r} V${y0} Z`;
  }

  const stacks = $derived(
    times.map((_, i) => {
      let at = 0;
      const shown = series.filter((s) => (s.values[i] ?? 0) > 0);
      return shown.map((s, j) => {
        const from = at;
        at += s.values[i];
        // a 2px gap below every segment but the first, taken out of its height
        const gap = j > 0 && y(from) - y(at) > 3 ? (2 * scale.max) / plot.h : 0;
        return { color: s.color, d: segment(left + i * slot + (slot - bar) / 2, from + gap, at, j === shown.length - 1) };
      });
    }),
  );

  function move(e: MouseEvent) {
    const box = (e.currentTarget as SVGElement).getBoundingClientRect();
    const i = Math.floor((e.clientX - box.left - left) / slot);
    hover = i >= 0 && i < times.length ? i : null;
  }
</script>

<div class="chart card">
  <div class="head">
    <span class="title">{title}</span>
    {#if series.length > 1}
      <span class="legend">{#each series as s}<span class="key"><span class="swatch" style:background={s.color}></span>{s.name}</span>{/each}</span>
    {/if}
  </div>
  <div class="plot" bind:clientWidth={width}>
    <svg {width} {height} role="img" aria-label={title} onmousemove={move} onmouseleave={() => (hover = null)}>
      {#each scale.ticks as t}
        <line x1={left} x2={width} y1={y(t)} y2={y(t)} class="grid" />
        <text x={left - 8} y={y(t) + 4} class="tick" text-anchor="end">{format(t)}</text>
      {/each}
      {#each stacks as stack, i}
        {#each stack as s}<path d={s.d} fill={s.color} opacity={hover === null || hover === i ? 1 : 0.55} />{/each}
      {/each}
      {#each marks(range) as f}
        {@const i = Math.min(times.length - 1, Math.round(f * (times.length - 1)))}
        {#if times.length}
          <text x={left + i * slot + slot / 2} y={height - 4} class="tick" text-anchor={f === 0 ? "start" : f === 1 ? "end" : "middle"}>{f === 1 ? "Now" : tickLabel(times[i], range)}</text>
        {/if}
      {/each}
    </svg>
    {#if hover !== null}
      <div class="tip" style:left="{Math.min(left + hover * slot + slot / 2, width - 150)}px">
        <div class="muted">{tickLabel(times[hover], range, true)}</div>
        {#each series as s}<div class="line"><span class="swatch" style:background={s.color}></span><span class="grow">{s.name}</span><span>{(s.values[hover] ?? 0).toLocaleString()}</span></div>{/each}
      </div>
    {/if}
  </div>
</div>

<style>
  .chart {
    padding: 20px 20px 16px;
  }
  .head {
    display: flex;
    justify-content: space-between;
    margin-bottom: 12px;
  }
  .title {
    font-weight: 500;
  }
  .legend {
    display: flex;
    gap: 16px;
    color: var(--muted);
    font-size: 13px;
  }
  .key,
  .line {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .swatch {
    width: 8px;
    height: 8px;
    border-radius: 2px;
  }
  .plot {
    position: relative;
  }
  svg {
    display: block;
  }
  .grid {
    stroke: var(--subtle);
    stroke-width: 1;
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
  .line {
    gap: 8px;
  }
  .grow {
    flex: 1;
  }
</style>
