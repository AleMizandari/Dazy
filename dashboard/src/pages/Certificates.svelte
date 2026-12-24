<script lang="ts">
  import { onMount } from "svelte";
  import { message, post } from "../lib/api";
  import { AUTHORITIES, authorities, authorityName, date, failures, renewsAt, wanted, type Authority, type Failure } from "../lib/certificates";
  import { config } from "../lib/config.svelte";
  import { safeName, upload } from "../lib/files";
  import { until } from "../lib/format";
  import { session } from "../lib/session.svelte";
  import { certificateOf } from "../lib/sites";
  import CertBadge from "../components/CertBadge.svelte";
  import Choice from "../components/Choice.svelte";
  import Icon from "../components/Icon.svelte";
  import Modal from "../components/Modal.svelte";
  import Row from "../components/Row.svelte";
  import Shell from "../components/Shell.svelte";

  const writable = $derived(session.may("config"));
  const certificates = $derived(wanted());
  const asked = $derived(authorities());
  let failed = $state<Record<string, Failure>>({});
  let error = $state("");
  let email = $state("");
  $effect(() => {
    email = config.get(["acme", "email"]) ?? "";
  });

  async function load() {
    try {
      failed = await failures();
    } catch (e) {
      error = message(e);
    }
  }
  onMount(load);

  async function retry(first: string) {
    error = "";
    try {
      await post("/certificates/retry", { host: first });
      delete failed[first];
      setTimeout(load, 15_000);
    } catch (e) {
      error = message(e);
    }
  }

  function describe(w: (typeof certificates)[number]): string {
    const cert = certificateOf(w.raw);
    const others = w.hosts.slice(1);
    const also = others.length ? `and ${others.join(", ")} · ` : w.site ? "" : "The dashboard · ";
    if (cert) {
      const renews = renewsAt(w.raw);
      return `${also}${cert.issuer ?? "unknown issuer"}${renews ? ` · renews on ${date(renews)}` : ""}`;
    }
    const failure = failed[w.first];
    return failure ? `${also}${failure.error} · again ${until(failure.retry_at)}` : `${also}Asked of the authority within ten minutes`;
  }

  const ordinal = (i: number) => ["1st", "2nd", "3rd"][i] ?? `${i + 1}th`;
  const show = (list: Authority[] | undefined) => (list?.length ? list.map((a) => authorityName(a.directory)).join(", ") : "Let’s Encrypt");

  function setAuthorities(list: Authority[]) {
    config.set(["acme", "authorities"], list.length ? list : undefined, { label: "Certificate authorities", where: "Certificates", show });
  }

  function setEmail() {
    const value = email.trim();
    config.set(["acme", "email"], value || undefined, { label: "Contact email", where: "Certificates", show: (v) => v ?? "none" });
  }

  let adding = $state(false);
  let directory = $state("zerossl");
  let custom = $state("");
  let eab = $state({ kid: "", hmac: "" });
  let addError = $state("");
  let busy = $state(false);
  const needsEab = $derived(directory === "zerossl" || directory === "google");

  // the HMAC key is saved as a shared file at once: the settings, which every
  // dashboard user can read, only name it
  async function add() {
    const chosen = directory === "custom" ? custom.trim() : directory;
    if (directory === "custom" && !chosen.startsWith("https://")) return void (addError = "An ACME directory is an https address.");
    if (needsEab && (!eab.kid.trim() || !eab.hmac.trim())) return void (addError = `${authorityName(chosen)} needs the EAB key id and HMAC key from your account there.`);
    if (asked.list.some((a) => a.directory === chosen)) return void (addError = "It is asked already.");
    const authority: Authority = { directory: chosen };
    if (eab.kid.trim() && eab.hmac.trim()) {
      const name = `acme-eab-${safeName(directory === "custom" ? new URL(chosen).host : chosen)}.key`;
      busy = true;
      try {
        await upload([[name, new File([eab.hmac.trim()], name)]]);
      } catch (e) {
        return void (addError = message(e));
      } finally {
        busy = false;
      }
      authority.eab = { kid: eab.kid.trim(), hmac: `file:${name}` };
    }
    setAuthorities([...asked.list, authority]);
    adding = false;
    eab = { kid: "", hmac: "" };
    custom = addError = "";
  }
</script>

<Shell crumbs={[[null, "Certificates"]]}>
  <div class="content">
    <h1>Certificates</h1>
    <h2>Sites with an automatic certificate</h2>
    <div class="card">
      {#each certificates as w}
        <Row label={w.first} desc={describe(w)}>
          <CertBadge site={w.raw} failed={!!failed[w.first]} />
          {#if failed[w.first] && writable}<button class="btn ghost" onclick={() => retry(w.first)}>Try now</button>{/if}
        </Row>
      {:else}
        <Row label="None yet" desc="Turn on Automatic certificate on a site's SSL/TLS page, or choose it when adding a site." />
      {/each}
    </div>
    <h2>Certificate authorities</h2>
    <div class="card">
      <Row label="Contact email" desc="Given to the authorities for their expiry notices; optional">
        <input class="input" style="width: 260px" type="email" placeholder="ops@example.com" disabled={!writable} bind:value={email} onchange={setEmail} />
      </Row>
      {#each asked.list as authority, i}
        <Row label={authorityName(authority.directory)} desc={i === 0 ? `Asked first${authority.eab ? " · account bound with its EAB key" : " · no account needed"}` : `Asked when the ones before fail${authority.eab ? " · account bound with its EAB key" : ""}`}>
          <span class="badge">{ordinal(i)}</span>
          {#if writable && !asked.implicit}<button class="btn ghost" onclick={() => setAuthorities(asked.list.filter((_, j) => j !== i))}>Remove</button>{/if}
        </Row>
      {/each}
      {#if writable}
        <Row label="Add an authority" desc={asked.implicit ? "Let’s Encrypt is asked when none is set: add one as a second, in case it fails" : ""}>
          <button class="btn ghost" onclick={() => (adding = true)}><Icon name="plus" />Add</button>
        </Row>
      {/if}
    </div>
    {#if error}<p class="error-text">{error}</p>{/if}
    <p class="note">Changes here are deployed with the other settings. The fleet's leader asks for each certificate and renews it two thirds into its life; the hostnames must point at the servers, and port 80 reach them.</p>
  </div>
</Shell>

{#if adding}
  <Modal title="Add an authority" onclose={() => (adding = false)}>
    <div class="field">
      <span class="label">Authority</span>
      <Choice width={372} options={[...AUTHORITIES.filter(([d]) => !asked.list.some((a) => a.directory === d)), ["custom", "Another ACME directory"]]} value={directory} onchange={(v) => (directory = v)} />
    </div>
    {#if directory === "custom"}
      <div class="field"><label for="directory">Directory address</label><input id="directory" class="input" placeholder="https://acme.example.com/directory" bind:value={custom} /></div>
    {/if}
    {#if needsEab || directory === "custom"}
      <div class="field"><label for="kid">EAB key id</label><input id="kid" class="input mono" bind:value={eab.kid} /></div>
      <div class="field"><label for="hmac">EAB HMAC key</label><input id="hmac" class="input mono" type="password" autocomplete="off" bind:value={eab.hmac} /><span class="hint">{needsEab ? `From your ${authorityName(directory)} account's ACME settings.` : "If the authority asks for one."} Saved as a hidden shared file when you add it.</span></div>
    {/if}
    {#if addError}<p class="error-text">{addError}</p>{/if}
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (adding = false)}>Cancel</button>
      <button class="btn primary" disabled={busy} onclick={add}>Add</button>
    {/snippet}
  </Modal>
{/if}
