<script lang="ts">
  // Each tab is a page of its own: a link.
  let { tabs, current }: { tabs: [string, string][]; current: string } = $props();
</script>

<nav class="tabs">
  {#each tabs as [href, label]}
    <a {href} class:active={href === current}>{label}</a>
  {/each}
</nav>

<style>
  .tabs {
    display: flex;
    gap: 20px;
    border-bottom: 1px solid var(--border);
  }
  a {
    display: flex;
    align-items: center;
    height: 40px;
    padding: 0 4px;
    margin-bottom: -1px;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    font-weight: 500;
  }
  a.active {
    border-color: var(--text);
    color: var(--text);
  }
</style>
