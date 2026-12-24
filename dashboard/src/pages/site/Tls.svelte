<script lang="ts">
  import { onMount } from "svelte";
  import { message, post } from "../../lib/api";
  import { date, failures, renewsAt, type Failure } from "../../lib/certificates";
  import { until } from "../../lib/format";
  import { config } from "../../lib/config.svelte";
  import { safeName, upload } from "../../lib/files";
  import { session } from "../../lib/session.svelte";
  import { autoFile, certificateOf, fileName, SiteSettings } from "../../lib/sites";
  import CertBadge from "../../components/CertBadge.svelte";
  import Modal from "../../components/Modal.svelte";
  import Row from "../../components/Row.svelte";
  import Segmented from "../../components/Segmented.svelte";
  import SitePage from "../../components/SitePage.svelte";
  import Toggle from "../../components/Toggle.svelte";

  let { site }: { site: string } = $props();
  const s = $derived(new SiteSettings(site));
  const raw = $derived(s.site?.raw);
  const cert = $derived(certificateOf(raw));
  const writable = $derived(session.may("config"));
  const auto = $derived(!!raw?.tls?.auto);
  const wildcard = $derived(!!s.site?.hosts.some((h) => h.startsWith("*.")));
  const renews = $derived(auto ? renewsAt(raw) : null);
  const mode = $derived(auto ? "auto" : "upload");
  // Upload only takes effect once the files are saved: until then the automatic one stays
  function choose(v: "auto" | "upload") {
    if (v === "upload" && auto) replacing = true;
    if (v === "auto" && !auto) s.set(["tls"], { auto: true }, "Certificate", "SSL/TLS", (x) => (x?.auto ? "automatic" : x ? fileName(x.cert) ?? x.cert : "none"));
  }
  let failed = $state<Failure | null>(null);
  const loadFailure = async () => {
    failed = (await failures().catch(() => ({}) as Record<string, Failure>))[s.site?.hosts[0] ?? ""] ?? null;
  };
  onMount(loadFailure);
  async function retry() {
    try {
      await post("/certificates/retry", { host: s.site!.hosts[0] });
      failed = null;
      setTimeout(loadFailure, 15_000);
    } catch (e) {
      error = message(e);
    }
  }
  const certDesc = $derived(
    cert
      ? `CN ${cert.subject ?? "—"} · ${cert.issuer ?? "unknown issuer"}${auto ? " · renewed by the fleet" : ""}`
      : auto && failed
        ? `${failed.error}. Trying again ${until(failed.retry_at)}.`
        : auto
          ? "Asked of the authority within ten minutes. The hostnames must point at the servers, and port 80 reach them."
          : raw?.tls
            ? `On each server's disk: ${raw.tls.cert}`
            : "None: the site is served over plain HTTP",
  );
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
      const certName = (auto ? null : fileName(raw?.tls?.cert)) ?? `${safeName(s.site!.title)}-fullchain.pem`;
      const keyName = (auto ? null : fileName(raw?.tls?.key)) ?? `${safeName(s.site!.title)}-privkey.pem`;
      await upload([[certName, files.cert], [keyName, files.key]]);
      if (auto || fileName(raw?.tls?.cert) !== certName || fileName(raw?.tls?.key) !== keyName) {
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
      <Row
        label="Certificate"
        desc={mode === "auto"
          ? "Obtained and renewed by the fleet, from the authorities on the Certificates page"
          : wildcard
            ? "You upload the certificate and its key: automatic ones are not for wildcard hostnames"
            : "You upload the certificate and its key, and replace it before it expires"}
      >
        <Segmented disabled={!writable || (wildcard && !auto)} options={[["auto", "Automatic"], ["upload", "Upload"]]} value={mode} onchange={choose} />
      </Row>
      <Row label="Status" desc={certDesc}>
        {#if raw?.tls}<CertBadge site={raw} failed={!!failed} />{/if}
        {#if writable && auto && failed}<button class="btn" onclick={retry}>Try now</button>{/if}
        {#if writable && !auto}<button class={raw?.tls ? "btn" : "btn primary"} onclick={() => (replacing = true)}>{raw?.tls ? "Replace" : "Upload"}</button>{/if}
      </Row>
      {#if cert}
        <Row label="Covers"><span class="badges">{#each cert.names.length ? cert.names : [cert.subject] as name}<span class="badge">{name}</span>{/each}</span></Row>
      {:else if auto}
        <Row label="Will cover"><span class="badges">{#each s.site?.hosts ?? [] as name}<span class="badge">{name}</span>{/each}</span></Row>
      {/if}
      {#if renews}
        <Row label="Renews"><span class="muted">{until(renews).replace(/^in/, "In")}, on {date(renews)}</span></Row>
      {/if}
      {#if raw?.tls && (cert || !auto)}
        <Row label="Files"><span class="mono muted">{#if auto}{autoFile(s.site?.hosts[0])}&nbsp; {autoFile(s.site?.hosts[0])?.replace(/\.crt$/, ".key")}{:else}{fileName(raw.tls.cert) ?? raw.tls.cert}&nbsp; {fileName(raw.tls.key) ?? raw.tls.key}{/if}</span></Row>
      {/if}
    </div>
    {#if error && !replacing}<p class="error-text">{error}</p>{/if}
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
  <Modal title={raw?.tls && !auto ? "Replace certificate" : "Upload a certificate"} onclose={() => (replacing = false)}>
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
