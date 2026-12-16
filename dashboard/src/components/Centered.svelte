<script lang="ts">
  // Signing in and taking an invitation: alone in the middle of the page.
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";

  let { title, children }: { title: string; children: Snippet } = $props();
</script>

<div class="page">
  <div class="box">
    <div class="logo"><span class="mark"><Icon name="mark" size={14} /></span>Dazy</div>
    <h1>{title}</h1>
    {@render children()}
  </div>
</div>

<style>
  .page {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    padding: 24px 16px;
  }
  .box {
    display: flex;
    flex-direction: column;
    gap: 16px;
    width: 360px;
    max-width: 100%;
  }
  .logo {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 15px;
    font-weight: 600;
  }
  .mark {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 26px;
    height: 26px;
    border-radius: 6px;
    background: var(--text);
    color: white;
  }
</style>
