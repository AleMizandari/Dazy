<script lang="ts">
  // Response times: the median and the slow end, for each part of the way.
  import { ms, type Quantiles } from "../../lib/analytics.svelte";

  let { rows }: { rows: [string, Quantiles][] } = $props();
</script>

<div class="card">
  <table class="table">
    <thead><tr><th>Response time</th><th class="end">p50</th><th class="end">p95</th><th class="end">p99</th></tr></thead>
    <tbody>
      {#each rows as [label, q]}
        <tr><td>{label}</td><td class="end num">{ms(q.p50)}</td><td class="end num">{ms(q.p95)}</td><td class="end num">{ms(q.p99)}</td></tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .num {
    font-variant-numeric: tabular-nums;
  }
</style>
