<script lang="ts">
  // The headline numbers, side by side.
  let { tiles }: { tiles: { label: string; value: string; note?: string; warn?: boolean }[] } = $props();
</script>

<div class="card tiles">
  {#each tiles as t}
    <div class="tile">
      <span class="muted small">{t.label}</span>
      <span class="value">{t.value}</span>
      <span class="small" class:muted={!t.warn} class:warn={t.warn}>{t.note ?? ""}</span>
    </div>
  {/each}
</div>

<style>
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  }
  .tile {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 20px;
  }
  .tile + .tile {
    border-left: 1px solid var(--border);
  }
  .value {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.01em;
    font-variant-numeric: tabular-nums;
  }
  .warn {
    color: var(--warning);
  }
  @media (max-width: 720px) {
    .tile + .tile {
      border-left: none;
      border-top: 1px solid var(--border);
    }
  }
</style>
