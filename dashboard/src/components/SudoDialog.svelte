<script lang="ts">
  import { message, post } from "../lib/api";
  import { session } from "../lib/session.svelte";
  import { sudo } from "../lib/sudo.svelte";
  import { sign, supported } from "../lib/webauthn";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let password = $state("");
  let code = $state("");
  let error = $state("");
  let busy = $state(false);
  const me = $derived(session.me);

  async function confirm(withPasskey: boolean) {
    busy = true;
    error = "";
    try {
      let passkey;
      if (withPasskey) {
        const started = await post("/me/sudo/passkey", {}, { noSudo: true });
        passkey = { state: started.state, credential: await sign(started.options) };
      }
      await post("/me/sudo", { password, code: withPasskey ? undefined : code, passkey }, { noSudo: true, anonymous: true });
      password = code = "";
      sudo.done();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

{#if sudo.open}
  <Modal title="Confirm it’s you" onclose={() => sudo.cancel()} width={380}>
    <p class="muted">This needs your password and second factor again. It holds for ten minutes.</p>
    <div class="field">
      <label for="sudo-password">Password</label>
      <input id="sudo-password" class="input" type="password" autocomplete="current-password" bind:value={password} />
    </div>
    {#if me?.passkeys.length && supported()}
      <button class="btn primary wide" disabled={busy || !password} onclick={() => confirm(true)}><Icon name="fingerprint" />Use passkey</button>
    {/if}
    {#if me?.totp}
      <form class="field" onsubmit={(e) => (e.preventDefault(), confirm(false))}>
        <label for="sudo-code">Authenticator code</label>
        <div class="inline">
          <input id="sudo-code" class="input grow mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6" bind:value={code} />
          <button class="btn" disabled={busy || !password || code.length !== 6}>Confirm</button>
        </div>
      </form>
    {/if}
    {#if error}<p class="error-text">{error}</p>{/if}
  </Modal>
{/if}
