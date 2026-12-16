<script lang="ts">
  // A whole number, saved when it is a valid one.
  let { value, onchange, min = 0, max = Number.MAX_SAFE_INTEGER, width = 72, step = 1 }: { value: number; onchange: (value: number) => void; min?: number; max?: number; width?: number; step?: number } = $props();
  let invalid = $state(false);
</script>

<input
  class="input"
  type="number"
  style:width="{width}px"
  class:invalid
  {min}
  {max}
  {step}
  value={value}
  onchange={(e) => {
    const n = Number(e.currentTarget.value);
    invalid = e.currentTarget.value === "" || !Number.isFinite(n) || n < min || n > max;
    if (!invalid) onchange(n);
  }}
/>

<style>
  .invalid {
    border-color: var(--danger);
  }
  input::-webkit-inner-spin-button {
    display: none;
  }
  input {
    appearance: textfield;
    -moz-appearance: textfield;
  }
</style>
