<script lang="ts">
  import { message } from "../../lib/api";
  import { config } from "../../lib/config.svelte";
  import { safeName, upload } from "../../lib/files";
  import { session } from "../../lib/session.svelte";
  import { certificateOf, fileName, SiteSettings } from "../../lib/sites";
  import CertBadge from "../../components/CertBadge.svelte";
  import Modal from "../../components/Modal.svelte";
  import Row from "../../components/Row.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site }: { site: string } = $props();
  const s = $derived(new SiteSettings(site));
  const raw = $derived(s.site?.raw);
  const cert = $derived(certificateOf(raw));
  const writable = $derived(session.may("config"));
  let replacing = $state(false);
  let files = $state<{ cert: File | null; key: File | null }>({ cert: null, key: null });
  let error = $state("");
  let busy = $state(false);
  let sni = $state("");
  $effect(() => {
    sni = s.get(["upstream_sni"], "");
  });

  async function replace() {
    if (!files.cert || !files.key) return void (error = "Choose the certificate and its key.");
    busy = true;
    error = "";
    try {
      // the same names when the files are shared ones, so every site that uses them gets the new pair
      const certName = fileName(raw?.tls?.cert) ?? `${safeName(s.site!.title)}-fullchain.pem`;
      const keyName = fileName(raw?.tls?.key) ?? `${safeName(s.site!.title)}-privkey.pem`;
      await upload(certName, files.cert);
      await upload(keyName, files.key);
      if (fileName(raw?.tls?.cert) !== certName || fileName(raw?.tls?.key) !== keyName) {
        s.set(["tls"], { cert: `file:${certName}`, key: `file:${keyName}` }, "Certificate", "SSL/TLS", (x) => (x ? fileName(x.cert) ?? x.cert : "none"));
      }
      replacing = false;
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

<SitePage {site} page="SSL/TLS">
  <div class="content">
    <h1>SSL/TLS</h1>
    <div class="card">
      <Row label="Certificate" desc={cert ? `CN ${cert.subject ?? "—"} · ${cert.issuer ?? "unknown issuer"}` : raw?.tls ? `On each server's disk: ${raw.tls.cert}` : "None: the site is served over plain HTTP"}>
        {#if raw?.tls}<CertBadge site={raw} />{/if}
        {#if writable}<button class="btn" onclick={() => (replacing = true)}>{raw?.tls ? "Replace" : "Add"}</button>{/if}
      </Row>
      {#if cert}
        <Row label="Covers"><span class="badges">{#each cert.names.length ? cert.names : [cert.subject] as name}<span class="badge">{name}</span>{/each}</span></Row>
      {/if}
      {#if raw?.tls}
        <Row label="Files"><span class="mono muted">{fileName(raw.tls.cert) ?? raw.tls.cert}&nbsp; {fileName(raw.tls.key) ?? raw.tls.key}</span></Row>
      {/if}
    </div>
    {#if cert && !s.site?.hosts.every((h) => cert.names.some((n) => n === h || (n.startsWith("*.") && h.split(".").slice(1).join(".") === n.slice(2))))}
      <div class="banner"><p>The certificate does not cover all of the site's hostnames: {s.site?.hosts.filter((h) => !cert.names.some((n) => n === h || (n.startsWith("*.") && h.split(".").slice(1).join(".") === n.slice(2)))).join(", ")}.</p></div>
    {/if}
    <div class="card">
      <Row label="Always use HTTPS" desc="Redirect plain HTTP">
        <Toggle disabled={!writable} on={s.get(["force_https"], false)} onchange={(v) => s.set(["force_https"], v || undefined, "Always use HTTPS", "SSL/TLS")} />
      </Row>
      <Row label="HTTPS to origin">
        <Toggle disabled={!writable} on={s.get(["upstream_tls"], false)} onchange={(v) => s.set(["upstream_tls"], v || undefined, "HTTPS to origin", "SSL/TLS")} />
      </Row>
      <Row label="Origin name (SNI)">
        <input class="input" style="width: 170px" placeholder={s.site?.hosts[0]} disabled={!writable} bind:value={sni} onchange={() => s.set(["upstream_sni"], sni.trim() || undefined, "Origin name (SNI)", "SSL/TLS", (x) => x ?? "the first hostname")} />
      </Row>
    </div>
  </div>
</SitePage>

{#if replacing}
  <Modal title={raw?.tls ? "Replace certificate" : "Add certificate"} onclose={() => (replacing = false)}>
    <div class="field"><label for="cert">Certificate</label><input id="cert" type="file" accept=".pem,.crt" onchange={(e) => (files.cert = e.currentTarget.files?.[0] ?? null)} /><span class="hint">PEM: the certificate, then its chain.</span></div>
    <div class="field"><label for="key">Private key</label><input id="key" type="file" accept=".pem,.key" onchange={(e) => (files.key = e.currentTarget.files?.[0] ?? null)} /></div>
    <p class="small muted">The files are saved at once as shared files{raw?.tls && fileName(raw.tls.cert) ? ", in place of the ones there: every site using them gets the new pair" : ""}. It needs your password again.</p>
    {#if error}<p class="error-text">{error}</p>{/if}
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (replacing = false)}>Cancel</button>
      <button class="btn primary" disabled={busy} onclick={replace}>Save</button>
    {/snippet}
  </Modal>
{/if}
