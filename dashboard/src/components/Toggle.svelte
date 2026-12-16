<script lang="ts">
  let { on, onchange, disabled = false, label = "" }: { on: boolean; onchange: (on: boolean) => void; disabled?: boolean; label?: string } = $props();
</script>

<button class="toggle" class:on role="switch" aria-checked={on} aria-label={label} {disabled} onclick={() => onchange(!on)}></button>

<style>
  .toggle {
    position: relative;
    width: 32px;
    height: 18px;
    flex-shrink: 0;
    padding: 0;
    border: none;
    border-radius: 9px;
    background: var(--border);
    cursor: pointer;
    transition: background 0.15s;
  }
  .toggle::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    background: white;
    box-shadow: 0 1px 1px rgb(0 0 0 / 0.12);
    transition: transform 0.15s;
  }
  .on {
    background: var(--primary);
  }
  .on::after {
    transform: translateX(14px);
  }
  .toggle:disabled {
    opacity: 0.5;
    cursor: default;
  }
</style>
