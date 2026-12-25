<script lang="ts">
  import type { Component } from "svelte";
  import { onSignedOut } from "./lib/api";
  import { config } from "./lib/config.svelte";
  import { match, navigate, route } from "./lib/router.svelte";
  import { session } from "./lib/session.svelte";
  import SudoDialog from "./components/SudoDialog.svelte";
  import SignIn from "./pages/SignIn.svelte";
  import Invite from "./pages/Invite.svelte";
  import Sites from "./pages/Sites.svelte";
  import AddSite from "./pages/AddSite.svelte";
  import Overview from "./pages/site/Overview.svelte";
  import Waf from "./pages/site/Waf.svelte";
  import DDoS from "./pages/site/DDoS.svelte";
  import Bots from "./pages/site/Bots.svelte";
  import Caching from "./pages/site/Caching.svelte";
  import RuleEditor from "./pages/site/RuleEditor.svelte";
  import Origins from "./pages/site/Origins.svelte";
  import Tls from "./pages/site/Tls.svelte";
  import SiteSettings from "./pages/site/Settings.svelte";
  import Fleet from "./pages/Fleet.svelte";
  import Certificates from "./pages/Certificates.svelte";
  import Versions from "./pages/Versions.svelte";
  import Audit from "./pages/Audit.svelte";
  import Team from "./pages/Team.svelte";
  import Keys from "./pages/Keys.svelte";
  import Access from "./pages/Access.svelte";
  import Account from "./pages/Account.svelte";
  import Analytics from "./pages/Analytics.svelte";
  import SiteAnalytics from "./pages/site/Analytics.svelte";

  const routes: [string, Component<any>][] = [
    ["/sites", Sites],
    ["/sites/new", AddSite],
    ["/sites/:site", Overview],
    ["/sites/:site/analytics", SiteAnalytics],
    ["/sites/:site/analytics/:tab", SiteAnalytics],
    ["/sites/:site/waf", Waf],
    ["/sites/:site/waf/:tab", Waf],
    ["/sites/:site/ddos", DDoS],
    ["/sites/:site/ddos/:tab", DDoS],
    ["/sites/:site/bots", Bots],
    ["/sites/:site/bots/:tab", Bots],
    ["/sites/:site/caching", Caching],
    ["/sites/:site/caching/:tab", Caching],
    ["/sites/:site/rules/:list/:id", RuleEditor],
    ["/sites/:site/origins", Origins],
    ["/sites/:site/tls", Tls],
    ["/sites/:site/settings", SiteSettings],
    ["/analytics", Analytics],
    ["/fleet", Fleet],
    ["/certificates", Certificates],
    ["/versions", Versions],
    ["/audit", Audit],
    ["/team", Team],
    ["/keys", Keys],
    ["/access", Access],
    ["/account", Account],
  ];

  const page = $derived.by(() => {
    for (const [pattern, component] of routes) {
      const params = match(pattern, route.path);
      if (params) return { component, params };
    }
    return null;
  });
  const open = $derived(route.path === "/sign-in" || route.path === "/invite");

  onSignedOut(() => {
    session.me = null;
    if (!open) navigate("/sign-in", true);
  });

  session.load();

  $effect(() => {
    if (!session.known) return;
    if (!session.me && !open) navigate("/sign-in", true);
    else if (session.me && (route.path === "/" || route.path === "/sign-in" || !page && !open)) navigate("/sites", true);
    // a draft is its author's: kept through signing in again, not handed to someone else
    if (session.me && (!config.ready || config.user !== session.me.name) && !config.error) {
      config.user = session.me.name;
      config.load();
    }
  });

  addEventListener("beforeunload", (e) => {
    if (config.dirty) e.preventDefault();
  });
</script>

{#if route.path === "/invite"}
  <Invite />
{:else if route.path === "/sign-in"}
  <SignIn />
{:else if session.me && config.ready && page}
  {#key route.path}
    <page.component {...page.params} />
  {/key}
{:else if config.error}
  <div class="content"><div class="banner error"><p>{config.error}</p></div></div>
{/if}

<SudoDialog />
