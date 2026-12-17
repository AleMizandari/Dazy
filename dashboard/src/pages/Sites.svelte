<script lang="ts">
  import { navigate } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import { allSites, upstreamAddr, wafMode } from "../lib/sites";
  import { capitalize } from "../lib/format";
  import CertBadge from "../components/CertBadge.svelte";
  import Icon from "../components/Icon.svelte";
  import Shell from "../components/Shell.svelte";

  let search = $state("");
  const sites = $derived(allSites().filter((s) => !search.trim() || s.hosts.some((h) => h.includes(search.trim().toLowerCase())) || s.name.includes(search.trim().toLowerCase())));
  const tone = { prevent: "success", detect: "warning", off: "" };
</script>

<Shell crumbs={[[null, "Sites"]]}>
  <div class="content">
    <div class="header">
      <h1>Sites</h1>
      {#if session.may("config")}<a href="/sites/new" class="btn primary"><Icon name="plus" />Add site</a>{/if}
    </div>
    <input class="input" style="width: 280px" placeholder="Search sites" bind:value={search} />
    <div class="card">
      <table class="table">
        <thead><tr><th>Site</th><th>Origin</th><th>WAF</th><th>Certificate</th><th class="end"></th></tr></thead>
        <tbody>
          {#each sites as site (site.name)}
            {@const origins = site.raw.upstreams ?? []}
            {@const mode = wafMode(site.raw)}
            <tr class="link" onclick={() => navigate(`/sites/${encodeURIComponent(site.name)}`)}>
              <td>
                <a href="/sites/{encodeURIComponent(site.name)}" class="inline"><span class="muted"><Icon name="globe" /></span><span>{site.title}</span>{#if site.hosts.length > 1}<span class="small muted">+{site.hosts.length - 1} host{site.hosts.length > 2 ? "s" : ""}</span>{/if}</a>
              </td>
              <td class="muted">{upstreamAddr(origins[0])}{origins.length > 1 ? ` +${origins.length - 1}` : ""}</td>
              <td><span class="badge {tone[mode]}">{capitalize(mode)}</span></td>
              <td><CertBadge site={site.raw} plain /></td>
              <td class="end muted"><Icon name="chevron-right" /></td>
            </tr>
          {:else}
            <tr><td colspan="5" class="empty">{search ? "No site matches." : "No sites yet."}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>
</Shell>
