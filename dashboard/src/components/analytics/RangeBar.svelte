<script lang="ts">
  // How far back the analytics look, and on which servers.
  import { onMount, type Snippet } from "svelte";
  import { get } from "../../lib/api";
  import { choice, RANGES } from "../../lib/analytics.svelte";
  import Choice from "../Choice.svelte";
  import Segmented from "../Segmented.svelte";

  let { children }: { children?: Snippet } = $props();
  let servers = $state<string[]>([]);

  onMount(async () => {
    try {
      const fleet = await get("/fleet");
      servers = [fleet.server.name, ...fleet.others.map((o: any) => o.name).filter(Boolean)];
    } catch {}
  });
</script>

<div class="range">
  <Segmented options={RANGES} value={choice.range} onchange={(v) => (choice.range = v)} />
  {@render children?.()}
  <Choice width={160} options={[["", "All servers"], ...servers.map((s) => [s, s] as [string, string])]} value={choice.server} onchange={(v) => (choice.server = v)} />
</div>

<style>
  .range {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
</style>
