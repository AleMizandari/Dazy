<script lang="ts">
  import { onMount } from "svelte";
  import { del, get, message, post, put } from "../lib/api";
  import { session } from "../lib/session.svelte";
  import { create, supported } from "../lib/webauthn";
  import { ago } from "../lib/format";
  import Authenticator from "../components/Authenticator.svelte";
  import Icon from "../components/Icon.svelte";
  import Modal from "../components/Modal.svelte";
  import RecoveryCodes from "../components/RecoveryCodes.svelte";
  import Shell from "../components/Shell.svelte";

  let sessions = $state<any[]>([]);
  let error = $state("");
  let dialog = $state<"" | "password" | "totp" | "codes" | "passkey">("");
  let password = $state({ one: "", two: "" });
  let enrol = $state<{ totp_secret: string; otpauth: string; enrol: string } | null>(null);
  let codes = $state<string[]>([]);
  let passkeyName = $state("");
  let busy = $state(false);
  let app: Authenticator | undefined = $state();
  const me = $derived(session.me);

  async function act(work: () => Promise<void>) {
    busy = true;
    error = "";
    try {
      await work();
      await session.load();
      sessions = await get("/me/sessions");
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  const savePassword = () =>
    act(async () => {
      await put("/me/password", { password: password.one });
      password = { one: "", two: "" };
      dialog = "";
    });

  const startTotp = () =>
    act(async () => {
      enrol = await post("/me/totp/start");
      dialog = "totp";
    });

  const finishTotp = (code: string) =>
    act(async () => {
      try {
        // a wrong code is a 401 too: it is not the session ending
        await post("/me/totp/finish", { enrol: enrol!.enrol, code }, { anonymous: true });
        dialog = "";
      } catch (e) {
        app?.clear();
        throw e;
      }
    });

  const newCodes = () =>
    act(async () => {
      codes = (await post("/me/recovery")).recovery_codes;
      dialog = "codes";
    });

  const addPasskey = () =>
    act(async () => {
      const started = await post("/me/passkeys/start");
      const credential = await create(started.options);
      await post("/me/passkeys/finish", { state: started.state, credential, name: passkeyName.trim() }, { anonymous: true });
      passkeyName = "";
      dialog = "";
    });

  onMount(() => act(async () => {}));
</script>

<Shell crumbs={[[null, "My account"]]}>
  <div class="content">
    <h1>My account</h1>
    {#if error}<p class="error-text">{error}</p>{/if}
    <div class="card">
      <div class="row"><div class="label"><span>Password</span></div><button class="btn" onclick={() => (dialog = "password")}>Change</button></div>
      <div class="row">
        <div class="label"><span>Authenticator app</span></div>
        {#if me?.totp}<span class="badge success">On</span>{/if}
        <button class="btn" disabled={busy} onclick={startTotp}>{me?.totp ? "Replace" : "Set up"}</button>
      </div>
      <div class="row">
        <div class="label"><span>Recovery codes</span><span class="desc">{me?.recovery_codes_left} of 10 left</span></div>
        <button class="btn" disabled={busy} onclick={newCodes}>New codes</button>
      </div>
    </div>
    <div class="section">
      <h2>Passkeys</h2>
      {#if supported()}<button class="btn ghost" onclick={() => (dialog = "passkey")}><Icon name="plus" />Add passkey</button>{/if}
    </div>
    <div class="card">
      <table class="table">
        <thead><tr><th>Name</th><th>Added</th><th class="end"></th></tr></thead>
        <tbody>
          {#each me?.passkeys ?? [] as passkey (passkey.id)}
            <tr>
              <td>{passkey.name}</td>
              <td class="muted">{ago(passkey.created)}</td>
              <td class="end"><button class="btn icon" aria-label="Remove {passkey.name}" disabled={busy || (!me?.totp && me?.passkeys.length === 1)} title={!me?.totp && me?.passkeys.length === 1 ? "Your only second factor" : "Remove"} onclick={() => act(() => del(`/me/passkeys/${encodeURIComponent(passkey.id)}`))}><Icon name="trash" /></button></td>
            </tr>
          {:else}
            <tr><td colspan="3" class="empty">No passkeys.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    <h2>Sessions</h2>
    <div class="card">
      <table class="table">
        <thead><tr><th>Where</th><th>Through</th><th>Last active</th><th class="end"></th></tr></thead>
        <tbody>
          {#each sessions as s (s.id)}
            <tr>
              <td><span class="inline">{s.from}{#if s.this}<span class="badge primary">This one</span>{/if}</span></td>
              <td class="muted">{s.via || "—"}</td>
              <td class="muted">{ago(s.seen)}</td>
              <td class="end">{#if !s.this}<button class="btn ghost" disabled={busy} onclick={() => act(() => del(`/me/sessions/${s.id}`))}>Sign out</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>
</Shell>

{#if dialog === "password"}
  <Modal title="Change password" onclose={() => (dialog = "")}>
    <div class="field"><label for="p1">New password</label><input id="p1" class="input" type="password" autocomplete="new-password" bind:value={password.one} /></div>
    <div class="field"><label for="p2">Again</label><input id="p2" class="input" type="password" autocomplete="new-password" bind:value={password.two} /><span class="hint">At least 12 characters. Your other sessions stay signed in.</span></div>
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (dialog = "")}>Cancel</button>
      <button class="btn primary" disabled={busy || password.one.length < 12 || password.one !== password.two} onclick={savePassword}>Change</button>
    {/snippet}
  </Modal>
{:else if dialog === "totp" && enrol}
  <Modal title="Authenticator app" onclose={() => (dialog = "")}>
    <Authenticator bind:this={app} otpauth={enrol.otpauth} secret={enrol.totp_secret} disabled={busy} oncode={finishTotp} />
    {#if error}<p class="error-text">{error}</p>{/if}
  </Modal>
{:else if dialog === "codes"}
  <Modal title="Recovery codes" onclose={() => (dialog = "")}>
    <RecoveryCodes {codes} />
    {#snippet footer()}<button class="btn primary" onclick={() => (dialog = "")}>Done</button>{/snippet}
  </Modal>
{:else if dialog === "passkey"}
  <Modal title="Add passkey" onclose={() => (dialog = "")}>
    <div class="field"><label for="pk">Name</label><input id="pk" class="input" placeholder="MacBook Touch ID" bind:value={passkeyName} /></div>
    {#if error}<p class="error-text">{error}</p>{/if}
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (dialog = "")}>Cancel</button>
      <button class="btn primary" disabled={busy} onclick={addPasskey}><Icon name="fingerprint" />Add</button>
    {/snippet}
  </Modal>
{/if}
