<script lang="ts">
  // A page of one site: the site's sidebar, and a word if there is no such site.
  import type { Snippet } from "svelte";
  import { findSite } from "../lib/sites";
  import Shell from "./Shell.svelte";

  let { site, page, crumbs = [], children }: { site: string; page: string; crumbs?: [string | null, string][]; children: Snippet } = $props();
  const found = $derived(findSite(site));
  const base = $derived(`/sites/${encodeURIComponent(site)}`);
</script>

<Shell site={site} crumbs={[[base, found?.title ?? site], ...(crumbs.length ? crumbs : [[null, page] as [string | null, string]])]}>
  {#if found}
    {@render children()}
  {:else}
    <div class="content"><div class="banner"><p>There is no site {site}.</p><a href="/sites" class="btn">All sites</a></div></div>
  {/if}
</Shell>
