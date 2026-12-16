<script lang="ts">
  let { options, value, onchange, disabled = false }: { options: [any, string][]; value: any; onchange: (value: any) => void; disabled?: boolean } = $props();
</script>

<div class="segmented" role="radiogroup">
  {#each options as [option, label]}
    <button role="radio" aria-checked={option === value} class:active={option === value} {disabled} onclick={() => onchange(option)}>{label}</button>
  {/each}
</div>

<style>
  .segmented {
    display: inline-flex;
    gap: 2px;
    padding: 2px;
    border-radius: 7px;
    background: var(--subtle);
  }
  button {
    height: 28px;
    padding: 0 12px;
    border: none;
    border-radius: 5px;
    background: none;
    color: var(--muted);
    font-weight: 500;
    cursor: pointer;
  }
  button.active {
    background: var(--surface);
    color: var(--text);
    filter: drop-shadow(0 1px 1px rgb(0 0 0 / 0.08));
  }
  button:disabled {
    cursor: default;
  }
</style>
