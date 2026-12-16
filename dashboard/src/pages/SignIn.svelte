<script lang="ts">
  import { message, post } from "../lib/api";
  import { navigate } from "../lib/router.svelte";
  import { session } from "../lib/session.svelte";
  import { sign, supported } from "../lib/webauthn";
  import Centered from "../components/Centered.svelte";
  import CodeBoxes from "../components/CodeBoxes.svelte";
  import Icon from "../components/Icon.svelte";

  let name = $state("");
  let password = $state("");
  let ticket = $state("");
  let factors = $state<string[]>([]);
  let recovery = $state(false);
  let code = $state("");
  let error = $state("");
  let busy = $state(false);
  let boxes: CodeBoxes | undefined = $state();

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

  const first = () =>
    attempt(async () => {
      const answer = await post("/login", { name: name.trim(), password }, { anonymous: true });
      ticket = answer.ticket;
      factors = answer.factors;
      password = "";
    });

  async function done(answer: { csrf: string }) {
    await session.signedIn(answer.csrf);
    navigate("/sites", true);
  }

  const withCode = (code: string) =>
    attempt(async () => {
      try {
        await done(await post("/login/totp", { ticket, code }, { anonymous: true }));
      } catch (e) {
        boxes?.clear();
        throw e;
      }
    });

  const withRecovery = () => attempt(async () => done(await post("/login/recovery", { ticket, code: code.trim() }, { anonymous: true })));

  const withPasskey = () =>
    attempt(async () => {
      const started = await post("/login/passkey/start", { ticket }, { anonymous: true });
      const credential = await sign(started.options);
      await done(await post("/login/passkey", { ticket, state: started.state, credential }, { anonymous: true }));
    });
</script>

{#if !ticket}
  <Centered title="Sign in">
    <form class="stack" onsubmit={(e) => (e.preventDefault(), first())}>
      <div class="field">
        <label for="name">Name</label>
        <input id="name" class="input" autocomplete="username" autocapitalize="off" bind:value={name} />
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" class="input" type="password" autocomplete="current-password" bind:value={password} />
      </div>
      {#if error}<p class="error-text">{error}</p>{/if}
      <button class="btn primary wide" disabled={busy || !name || !password}>Sign in</button>
    </form>
    <a href="/invite" class="small muted">Have an invitation?</a>
  </Centered>
{:else}
  <Centered title="Confirm it’s you">
    {#if factors.includes("passkey") && supported()}
      <button class="btn primary wide" disabled={busy} onclick={withPasskey}><Icon name="fingerprint" />Use passkey</button>
      {#if factors.includes("totp") || factors.includes("recovery")}<div class="or"><span>or</span></div>{/if}
    {/if}
    {#if recovery}
      <form class="field" onsubmit={(e) => (e.preventDefault(), withRecovery())}>
        <label for="recovery">Recovery code</label>
        <input id="recovery" class="input mono" autocomplete="off" bind:value={code} />
        <button class="btn primary wide" disabled={busy || !code.trim()}>Continue</button>
      </form>
      {#if factors.includes("totp")}<button class="link" onclick={() => (recovery = false)}>Use the authenticator app</button>{/if}
    {:else if factors.includes("totp")}
      <div class="field">
        <span class="label">Authenticator code</span>
        <CodeBoxes bind:this={boxes} disabled={busy} oncomplete={withCode} />
      </div>
      {#if factors.includes("recovery")}<button class="link" onclick={() => (recovery = true)}>Use a recovery code</button>{/if}
    {:else if factors.includes("recovery")}
      <button class="link" onclick={() => (recovery = true)}>Use a recovery code</button>
    {/if}
    {#if error}<p class="error-text">{error}</p>{/if}
  </Centered>
{/if}

<style>
  .or {
    display: flex;
    align-items: center;
    gap: 12px;
    color: var(--muted);
    font-size: 12px;
  }
  .or::before,
  .or::after {
    content: "";
    flex: 1;
    border-top: 1px solid var(--border);
  }
  .link {
    align-self: flex-start;
    padding: 0;
    border: none;
    background: none;
    color: var(--muted);
    font-size: 12px;
    cursor: pointer;
  }
  .link:hover {
    color: var(--text);
  }
</style>
