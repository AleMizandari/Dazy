<script lang="ts">
  import { message, post } from "../lib/api";
  import { navigate, route } from "../lib/router.svelte";
  import { create, supported } from "../lib/webauthn";
  import Authenticator from "../components/Authenticator.svelte";
  import Centered from "../components/Centered.svelte";
  import Icon from "../components/Icon.svelte";
  import RecoveryCodes from "../components/RecoveryCodes.svelte";
  import Segmented from "../components/Segmented.svelte";

  let token = $state(route.hash);
  let started = $state<{ name: string; role: string; totp_secret: string; otpauth: string; enrol: string } | null>(null);
  let password = $state("");
  let again = $state("");
  let factor = $state<"app" | "passkey">("app");
  let codes = $state<string[] | null>(null);
  let error = $state("");
  let busy = $state(false);
  let app: Authenticator | undefined = $state();
  const passwordProblem = $derived(password.length < 12 ? "At least 12 characters" : password !== again ? "The two differ" : "");

  async function attempt(work: () => Promise<void>) {
    busy = true;
    error = "";
    try {
      await work();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  const start = () =>
    attempt(async () => {
      started = await post("/invite/start", { token: token.trim() }, { anonymous: true });
    });

  const finishWithCode = (code: string) =>
    attempt(async () => {
      try {
        codes = (await post("/invite/finish", { token: token.trim(), password, enrol: started!.enrol, code }, { anonymous: true })).recovery_codes;
      } catch (e) {
        app?.clear();
        throw e;
      }
    });

  const finishWithPasskey = () =>
    attempt(async () => {
      const options = await post("/invite/passkey", { token: token.trim() }, { anonymous: true });
      const credential = await create(options.options);
      codes = (await post("/invite/finish", { token: token.trim(), password, passkey: { state: options.state, credential, name: "First passkey" } }, { anonymous: true })).recovery_codes;
    });

  if (route.hash) start();
</script>

{#if codes}
  <Centered title="You’re in">
    <RecoveryCodes {codes} />
    <button class="btn primary wide" onclick={() => navigate("/sign-in", true)}>Sign in</button>
  </Centered>
{:else if !started}
  <Centered title="Take your invitation">
    <form class="stack" onsubmit={(e) => (e.preventDefault(), start())}>
      <div class="field">
        <label for="token">Invitation</label>
        <input id="token" class="input mono" autocomplete="off" bind:value={token} />
        <span class="hint">The token from <code>dazy dashboard invite</code>, or from the owner who invited you.</span>
      </div>
      {#if error}<p class="error-text">{error}</p>{/if}
      <button class="btn primary wide" disabled={busy || !token.trim()}>Continue</button>
    </form>
    <a href="/sign-in" class="small muted">Sign in instead</a>
  </Centered>
{:else}
  <Centered title="Welcome, {started.name}">
    <p class="muted">You are invited as {started.role}. Choose a password, and a second factor: signing in always takes both.</p>
    <div class="field">
      <label for="password">Password</label>
      <input id="password" class="input" type="password" autocomplete="new-password" bind:value={password} />
    </div>
    <div class="field">
      <label for="again">The password again</label>
      <input id="again" class="input" type="password" autocomplete="new-password" bind:value={again} />
      {#if password && again && passwordProblem}<span class="error-text">{passwordProblem}</span>{:else}<span class="hint">At least 12 characters.</span>{/if}
    </div>
    {#if supported()}
      <div><Segmented options={[["app", "Authenticator app"], ["passkey", "Passkey"]]} value={factor} onchange={(v) => (factor = v)} /></div>
    {/if}
    {#if passwordProblem}
      <p class="small muted">Then set up your second factor.</p>
    {:else if factor === "app"}
      <Authenticator bind:this={app} otpauth={started.otpauth} secret={started.totp_secret} disabled={busy} oncode={finishWithCode} />
    {:else}
      <button class="btn primary wide" disabled={busy} onclick={finishWithPasskey}><Icon name="fingerprint" />Make a passkey</button>
    {/if}
    {#if error}<p class="error-text">{error}</p>{/if}
  </Centered>
{/if}
