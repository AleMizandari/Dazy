<script lang="ts">
  import { message } from "../lib/api";
  import { config } from "../lib/config.svelte";
  import { certificateFiles, keyFiles, safeName, uncovered, upload } from "../lib/files";
  import { navigate } from "../lib/router.svelte";
  import { saveRules, rulesOf, type List } from "../lib/rules";
  import { allSites, nameOf } from "../lib/sites";
  import Chips from "../components/Chips.svelte";
  import Choice from "../components/Choice.svelte";
  import Icon from "../components/Icon.svelte";
  import Segmented from "../components/Segmented.svelte";
  import Shell from "../components/Shell.svelte";

  let hosts = $state<string[]>([]);
  let origins = $state([{ addr: "", weight: 1 }]);
  let balancing = $state("round_robin");
  let tlsToOrigin = $state(false);
  let certMode = $state<"auto" | "upload" | "shared" | "none">("auto");
  let certFile = $state(certificateFiles()[0] ?? "");
  let keyFile = $state(keyFiles()[0] ?? "");
  let uploads = $state<{ cert: File | null; key: File | null }>({ cert: null, key: null });
  let start = $state<"recommended" | "copy" | "empty">("recommended");
  let copyFrom = $state(allSites()[0]?.name ?? "");
  let error = $state("");
  let busy = $state(false);

  const used = $derived(new Set(allSites().flatMap((s) => s.hosts)));
  // the shared certificate that serves the hostnames, and the key named like it
  $effect(() => {
    const fits = certificateFiles().find((f) => hosts.length && !uncovered(f, hosts).length);
    if (!fits) return;
    certFile = fits;
    const key = fits.replace("fullchain", "privkey");
    if (keyFiles().includes(key)) keyFile = key;
  });
  const sensor = $derived(!!config.get(["sensor"]));
  const startHint = $derived(
    start === "recommended"
      ? `WAF in Prevent, DDoS on${sensor ? ", bot challenge on login pages" : ""}`
      : start === "copy"
        ? "Its WAF, bot, access, caching and origin settings, and its rules"
        : "Only what the fleet does for every site",
  );

  function checkHost(host: string): string {
    if (!/^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host)) return "Not a host name";
    return used.has(host) ? "Another site has it" : "";
  }

  async function add() {
    error = "";
    const addrs = origins.filter((o) => o.addr.trim());
    if (!hosts.length) return void (error = "Add a hostname.");
    if (!addrs.length) return void (error = "Add an origin.");
    // a site is known by its first hostname, or the name it kept when that changed
    if (allSites().some((s) => s.name === hosts[0])) return void (error = `Another site is called ${hosts[0]}: put another hostname first.`);
    if (addrs.some((o) => !/^[^\s:]+:\d+$/.test(o.addr.trim()) && !/^\[[0-9a-f:]+\]:\d+$/i.test(o.addr.trim()))) return void (error = "An origin is host:port.");
    busy = true;
    try {
      let tls: { auto: true } | { cert: string; key: string } | undefined;
      if (certMode === "auto") {
        if (hosts.some((h) => h.startsWith("*."))) throw new Error("An automatic certificate cannot cover a wildcard: upload one.");
        tls = { auto: true };
      } else if (certMode === "upload") {
        if (!uploads.cert || !uploads.key) throw new Error("Choose the certificate and its key.");
        const base = safeName(hosts[0]);
        await upload([[`${base}-fullchain.pem`, uploads.cert], [`${base}-privkey.pem`, uploads.key]]);
        tls = { cert: `file:${base}-fullchain.pem`, key: `file:${base}-privkey.pem` };
      } else if (certMode === "shared") {
        if (!certFile || !keyFile) throw new Error("Choose the certificate and its key.");
        const missing = uncovered(certFile, hosts);
        if (missing.length) throw new Error(`${certFile} is not for ${missing.join(", ")}.`);
        tls = { cert: `file:${certFile}`, key: `file:${keyFile}` };
      }
      const site: Record<string, unknown> = {
        hosts,
        upstreams: addrs.map((o) => (o.weight === 1 ? o.addr.trim() : { addr: o.addr.trim(), weight: o.weight })),
      };
      if (balancing !== "round_robin") site.load_balancing = balancing;
      if (tlsToOrigin) site.upstream_tls = true;
      if (tls) Object.assign(site, { tls, force_https: true });
      const source = allSites().find((s) => s.name === copyFrom);
      if (start === "copy" && source) {
        for (const key of ["waap", "bots", "access", "cache", "compression", "upstream", "api", "paused"]) if (source.raw[key] !== undefined) site[key] = structuredClone(source.raw[key]);
      } else if (start === "recommended" && config.get(["waap"])) {
        site.waap = "prevent";
      }
      const name = nameOf(site);
      const sites = allSites();
      config.set(["sites", sites.length], site, { label: hosts[0], where: "Sites" }, { untracked: true });
      config.note({ key: `site:${name}`, label: hosts[0], where: "Sites", kind: "added" });
      if (start === "copy" && source) {
        for (const list of ["custom", "rate_limits", "bots", "cache"] as List[]) saveRules(name, list, structuredClone(rulesOf(source.name, list)));
      } else if (start === "recommended" && sensor) {
        saveRules(name, "bots", [{ id: "login-pages", description: "Login pages", expression: 'http.request.uri.path eq "/login" and bot.score lt 50', action: "challenge" }]);
      }
      navigate(`/sites/${encodeURIComponent(name)}`);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

<Shell crumbs={[["/sites", "Sites"], [null, "Add site"]]}>
  <div class="content narrow">
    <h1>Add site</h1>
    <div class="card padded">
      <div class="field">
        <span class="label">Hostnames</span>
        <Chips open values={hosts} onchange={(v) => (hosts = v.map((h) => h.toLowerCase()))} placeholder="Add a hostname" check={checkHost} />
        <span class="hint">Exact names or *.example.com</span>
      </div>
    </div>
    <div class="card padded">
      <span class="label">Origins</span>
      {#each origins as origin, i}
        <div class="inline">
          <input class="input grow" placeholder="10.0.0.12:443" bind:value={origin.addr} />
          <input class="input num" type="number" min="0" max="1000" title="Weight" bind:value={origin.weight} />
          <button class="btn icon" aria-label="Remove" disabled={origins.length === 1} onclick={() => origins.splice(i, 1)}><Icon name="x" /></button>
        </div>
      {/each}
      <button class="btn ghost" style="align-self: flex-start" onclick={() => origins.push({ addr: "", weight: 1 })}><Icon name="plus" />Add origin</button>
      <div class="fields">
        <div class="field">
          <span class="label">Load balancing</span>
          <Choice width={200} options={[["round_robin", "Round robin"], ["random", "Random"], ["ip_hash", "Same origin per client"]]} value={balancing} onchange={(v) => (balancing = v)} />
        </div>
        <div class="field">
          <span class="label">Connect over</span>
          <div><Segmented options={[[false, "HTTP"], [true, "HTTPS"]]} value={tlsToOrigin} onchange={(v) => (tlsToOrigin = v)} /></div>
        </div>
      </div>
    </div>
    <div class="card padded">
      <span class="label">Certificate</span>
      <div><Segmented options={[["auto", "Automatic"], ["upload", "Upload"], ["shared", "Shared file"], ["none", "None"]]} value={certMode} onchange={(v) => (certMode = v)} /></div>
      {#if certMode === "auto"}
        <span class="hint">The fleet obtains one from Let's Encrypt, or the authorities in its <span class="mono">acme</span> settings, and renews it. The hostnames must point at the servers first.</span>
      {:else if certMode === "upload"}
        <div class="fields">
          <div class="field"><label for="cert">Certificate</label><input id="cert" type="file" accept=".pem,.crt" onchange={(e) => (uploads.cert = e.currentTarget.files?.[0] ?? null)} /></div>
          <div class="field"><label for="key">Private key</label><input id="key" type="file" accept=".pem,.key" onchange={(e) => (uploads.key = e.currentTarget.files?.[0] ?? null)} /></div>
        </div>
        <span class="hint">PEM files: the certificate with its chain, and its key. They are saved as shared files at once, and need your password again.</span>
      {:else if certMode === "shared"}
        <div class="fields">
          <div class="field"><span class="label">Certificate</span><Choice width={260} options={certificateFiles().map((f) => [f, f])} value={certFile} onchange={(v) => (certFile = v)} /></div>
          <div class="field"><span class="label">Private key</span><Choice width={260} options={keyFiles().map((f) => [f, f])} value={keyFile} onchange={(v) => (keyFile = v)} /></div>
        </div>
      {:else}
        <span class="hint">Plain HTTP only, until it has one.</span>
      {/if}
    </div>
    <div class="card padded">
      <span class="label">Start with</span>
      <div class="inline">
        <Segmented options={[["recommended", "Recommended"], ["copy", "Copy a site"], ["empty", "Empty"]]} value={start} onchange={(v) => (start = v)} />
        {#if start === "copy"}<Choice width={220} options={allSites().map((s) => [s.name, s.title])} value={copyFrom} onchange={(v) => (copyFrom = v)} />{/if}
      </div>
      <span class="hint">{startHint}</span>
    </div>
    {#if error}<p class="error-text">{error}</p>{/if}
    <div class="actions">
      <a href="/sites" class="btn ghost">Cancel</a>
      <button class="btn primary" disabled={busy} onclick={add}>Add site</button>
    </div>
  </div>
</Shell>
