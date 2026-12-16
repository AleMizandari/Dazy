<script lang="ts">
  // The design's icons, coloured by the text around them.
  const icons = import.meta.glob("../icons/*.svg", { eager: true, query: "?url", import: "default" }) as Record<string, string>;

  let { name, size = 16 }: { name: string; size?: number } = $props();
  const url = $derived(icons[`../icons/${name}.svg`]);
</script>

<span class="icon" style:--url="url({url})" style:width="{size}px" style:height="{size}px" aria-hidden="true"></span>

<style>
  .icon {
    display: inline-block;
    flex-shrink: 0;
    background: currentColor;
    mask: var(--url) center / contain no-repeat;
  }
</style>
