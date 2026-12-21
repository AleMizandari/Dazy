<script lang="ts">
  import { config } from "../../lib/config.svelte";
  import { navigate } from "../../lib/router.svelte";
  import { rulesOf, saveRules, type List } from "../../lib/rules";
  import { session } from "../../lib/session.svelte";
  import { allSites, SiteSettings } from "../../lib/sites";
  import Chips from "../../components/Chips.svelte";
  import Choice from "../../components/Choice.svelte";
  import Modal from "../../components/Modal.svelte";
  import Row from "../../components/Row.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site }: { site: string } = $props();
  const s = $derived(new SiteSettings(site));
  const writable = $derived(session.may("config"));
  const others = $derived(allSites().filter((x) => x.name !== site));
  let copying = $state(false);
  let target = $state("");
  let deleting = $state(false);
  let confirmText = $state("");
  let apiText = $state("");
  const api = $derived(s.get(["api"]));
  $effect(() => {
    apiText = api === true ? "All of it" : Array.isArray(api) ? api.join(", ") : "";
  });

  const used = $derived(new Set(others.flatMap((x) => x.hosts)));
  const LISTS: List[] = ["custom", "rate_limits", "bots", "cache"];

  function setHosts(hosts: string[]) {
    if (!hosts.length) return;
    // the rules file knows the site by its name: it stays what it was
    if (!s.get(["name"]) && hosts[0] !== s.site?.hosts[0]) s.set(["name"], site, "Name", "Settings");
    s.set(["hosts"], hosts, "Hostnames", "Settings");
  }

  function setDefault(on: boolean) {
    if (on) for (const other of allSites().filter((x) => x.name !== site && x.raw.default)) new SiteSettings(other.name).set(["default"], undefined, "Default site", "Settings");
    s.set(["default"], on || undefined, "Default site", "Settings");
  }

  function saveApi() {
    const text = apiText.trim();
    const value = /^all( of it)?$/i.test(text) || text === "true" ? true : text ? text.split(/[,\s]+/).filter(Boolean) : undefined;
    if (Array.isArray(value) && value.some((p) => !p.startsWith("/"))) return;
    s.set(["api"], value, "API paths", "Settings", (x) => (x === true ? "All of it" : x?.join(", ") ?? "none"));
  }

  function copy() {
    const to = new SiteSettings(target);
    for (const key of ["waap", "bots", "access", "cache", "compression", "upstream", "api", "force_https"]) {
      const value = s.get([key]);
      to.set([key], value === undefined ? undefined : structuredClone(value), `${key} from ${s.site?.title}`, "Settings");
    }
    for (const list of LISTS) saveRules(target, list, structuredClone(rulesOf(site, list)));
    copying = false;
    navigate(`/sites/${encodeURIComponent(target)}`);
  }

  function remove() {
    const index = s.site!.index;
    const title = s.site!.title;
    config.set(["sites", index], undefined, { label: title, where: "Sites" }, { untracked: true });
    for (const list of LISTS) saveRules(site, list, []);
    // a site added in this draft and removed again is no change at all
    const added = config.changes.some((c) => c.key === `site:${site}` && c.kind === "added");
    config.note({ key: `site:${site}`, label: title, where: "Sites", kind: "removed" }, `site:${site}:`);
    if (added) config.forget(`site:${site}`);
    navigate("/sites");
  }
</script>

<SitePage {site} page="Settings">
  <div class="content">
    <h1>Settings</h1>
    <div class="card">
      <Row label="Hostnames">
        <Chips disabled={!writable} values={s.get(["hosts"], [])} onchange={setHosts} placeholder="www.example.com" check={(h) => (!/^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(h) ? "Not a host name" : used.has(h) ? "Another site has it" : "")} />
      </Row>
      <Row label="Default site" desc="Also serves unknown hostnames">
        <Toggle disabled={!writable} on={!!s.get(["default"])} onchange={setDefault} />
      </Row>
      <Row label="API paths" desc="Called by programs, not browsers">
        <input class="input" style="width: 170px" placeholder="/api/, /graphql" disabled={!writable} bind:value={apiText} onchange={saveApi} />
      </Row>
    </div>
    {#if writable}
      <h2>Danger zone</h2>
      <div class="card">
        <Row label="Copy settings to another site" desc="Its WAF, bot, access, caching and origin settings, and its rules">
          <button class="btn" disabled={!others.length} onclick={() => ((target = others[0]?.name ?? ""), (copying = true))}>Copy…</button>
        </Row>
        <Row label="Delete site" desc="Stops serving its hostnames">
          <button class="btn danger" onclick={() => ((confirmText = ""), (deleting = true))}>Delete site</button>
        </Row>
      </div>
    {/if}
  </div>
</SitePage>

{#if copying}
  <Modal title="Copy settings" onclose={() => (copying = false)}>
    <p class="muted">The site you choose gets {s.site?.title}'s settings and rules in place of its own. Its hostnames, origins and certificate stay.</p>
    <Choice width={300} options={others.map((x) => [x.name, x.title])} value={target} onchange={(v) => (target = v)} />
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (copying = false)}>Cancel</button>
      <button class="btn primary" onclick={copy}>Copy</button>
    {/snippet}
  </Modal>
{/if}

{#if deleting}
  <Modal title="Delete {s.site?.title}" onclose={() => (deleting = false)}>
    <p>Its hostnames stop being served once this is deployed, and its rules go too.</p>
    <div class="field"><label for="confirm">Type the site's first hostname</label><input id="confirm" class="input" bind:value={confirmText} /></div>
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (deleting = false)}>Cancel</button>
      <button class="btn primary" style="background: var(--danger); border-color: var(--danger)" disabled={confirmText !== s.site?.title} onclick={remove}>Delete</button>
    {/snippet}
  </Modal>
{/if}
