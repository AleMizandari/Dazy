<script lang="ts">
  // Signing in and taking an invitation: alone in the middle of the page.
  import type { Snippet } from "svelte";
  import Logo from "./Logo.svelte";

  let { title, children }: { title: string; children: Snippet } = $props();
</script>

<div class="page">
  <div class="box">
    <div class="logo"><Logo height={26} /></div>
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
</style>
