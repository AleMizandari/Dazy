<script lang="ts">
  // A select of a few values, each with its label.
  let { options, value, onchange, width = 120, disabled = false }: { options: [any, string][]; value: any; onchange: (value: any) => void; width?: number; disabled?: boolean } = $props();
  const index = $derived(options.findIndex(([v]) => v === value));
</script>

<select class="select" style:width="{width}px" {disabled} value={index} onchange={(e) => onchange(options[Number(e.currentTarget.value)][0])}>
  {#if index < 0}<option value={-1} disabled>{String(value ?? "—")}</option>{/if}
  {#each options as [, label], i}
    <option value={i}>{label}</option>
  {/each}
</select>
