<script lang="ts">
  import { onMount } from "svelte";
  import { del, get, message, post, put } from "../lib/api";
  import { session } from "../lib/session.svelte";
  import { ago, capitalize, now } from "../lib/format";
  import Choice from "../components/Choice.svelte";
  import Icon from "../components/Icon.svelte";
  import Menu from "../components/Menu.svelte";
  import Modal from "../components/Modal.svelte";
  import Shell from "../components/Shell.svelte";

  interface User {
    name: string;
    role: string;
    active: boolean;
    totp: boolean;
    passkeys: number;
    invited_until: number | null;
    locked_until: number | null;
    last_seen: number | null;
  }
  let users = $state<User[]>([]);
  let error = $state("");
  let inviting = $state(false);
  let invite = $state({ name: "", role: "admin" });
  let token = $state<{ name: string; token: string } | null>(null);
  let removing = $state<string | null>(null);
  const owner = $derived(session.may("users"));
  const roles: [string, string][] = [["viewer", "Viewer"], ["admin", "Admin"], ["owner", "Owner"]];

  async function load() {
    try {
      users = await get("/users");
    } catch (e) {
      error = message(e);
    }
  }

  async function act(work: () => Promise<void>) {
    error = "";
    try {
      await work();
      await load();
    } catch (e) {
      error = message(e);
    }
  }

  const sendInvite = () =>
    act(async () => {
      const answer = await post("/users", { name: invite.name.trim(), role: invite.role });
      inviting = false;
      token = { name: answer.name, token: answer.token };
      invite = { name: "", role: "admin" };
    });

  const link = (t: string) => `${location.origin}/invite#${t}`;
  onMount(load);
</script>

<Shell crumbs={[[null, "Team"]]}>
  <div class="content">
    <div class="header">
      <h1>Team</h1>
      {#if owner}<button class="btn primary" onclick={() => (inviting = true)}><Icon name="plus" />Invite</button>{/if}
    </div>
    {#if error}<p class="error-text">{error}</p>{/if}
    <div class="card">
      <table class="table">
        <thead><tr><th>Name</th><th>Role</th><th>Second factor</th><th>Last seen</th><th class="end"></th></tr></thead>
        <tbody>
          {#each users as user (user.name)}
            {@const me = user.name === session.me?.name}
            <tr>
              <td><span class="inline"><span class="avatar">{user.name.charAt(0).toUpperCase()}</span>{user.name}{#if me}<span class="small muted">you</span>{/if}</span></td>
              <td>
                {#if owner && !me}
                  <Choice width={120} options={roles} value={user.role} onchange={(role) => act(() => put(`/users/${encodeURIComponent(user.name)}/role`, { role }))} />
                {:else}{capitalize(user.role)}{/if}
              </td>
              <td>
                {#if user.locked_until && user.locked_until > now()}<span class="badge danger">Locked</span>
                {:else if !user.active}<span class="badge warning">{user.invited_until && user.invited_until > now() ? `Invited · ${Math.ceil((user.invited_until - now()) / 3600)} h left` : "Invitation expired"}</span>
                {:else}<span class="badges">{#if user.passkeys}<span class="badge">Passkey</span>{/if}{#if user.totp}<span class="badge">App</span>{/if}</span>{/if}
              </td>
              <td class="muted">{user.last_seen ? ago(user.last_seen) : "—"}</td>
              <td class="end">
                {#if owner}
                  <Menu
                    items={[
                      { label: "Unlock", hidden: !(user.locked_until && user.locked_until > now()), action: () => act(() => post(`/users/${encodeURIComponent(user.name)}/unlock`)) },
                      { label: user.active ? "Start over" : "New invitation", hidden: me, action: () => act(async () => { const a = await post(`/users/${encodeURIComponent(user.name)}/reset`); token = { name: a.name, token: a.token }; }) },
                      { label: "Remove", danger: true, hidden: me, action: () => (removing = user.name) },
                    ]}
                  />
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <h2>Roles</h2>
    <div class="card">
      <div class="row"><div class="label"><span>Viewer</span><span class="desc">Sees everything except secrets</span></div></div>
      <div class="row"><div class="label"><span>Admin</span><span class="desc">Changes sites, rules, files and bans</span></div></div>
      <div class="row"><div class="label"><span>Owner</span><span class="desc">Also manages people and dashboard access</span></div></div>
    </div>
  </div>
</Shell>

{#if inviting}
  <Modal title="Invite" onclose={() => (inviting = false)}>
    <div class="field"><label for="name">Name</label><input id="name" class="input" autocapitalize="off" bind:value={invite.name} /><span class="hint">a-z, 0-9, '.', '_' and '-'; it is how they sign in.</span></div>
    <div class="field"><span class="label">Role</span><Choice width={160} options={roles} value={invite.role} onchange={(v) => (invite.role = v)} /></div>
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (inviting = false)}>Cancel</button>
      <button class="btn primary" disabled={!/^[a-z0-9._-]{1,32}$/.test(invite.name.trim())} onclick={sendInvite}>Invite</button>
    {/snippet}
  </Modal>
{/if}

{#if token}
  <Modal title="Invitation for {token.name}" width={520} onclose={() => (token = null)}>
    <p>Send them this link. It works once, for 24 hours, and is not shown again.</p>
    <div class="secret">{link(token.token)}</div>
    {#snippet footer()}
      <button class="btn" onclick={() => navigator.clipboard.writeText(link(token!.token))}>Copy link</button>
      <button class="btn primary" onclick={() => (token = null)}>Done</button>
    {/snippet}
  </Modal>
{/if}

{#if removing}
  <Modal title="Remove {removing}" onclose={() => (removing = null)}>
    <p>Their sessions end and their API keys stop working at once.</p>
    {#snippet footer()}
      <button class="btn ghost" onclick={() => (removing = null)}>Cancel</button>
      <button class="btn primary" style="background: var(--danger); border-color: var(--danger)" onclick={() => act(async () => { await del(`/users/${encodeURIComponent(removing!)}`); removing = null; })}>Remove</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .avatar {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: 12px;
    background: var(--primary-bg);
    color: var(--primary);
    font-size: 11px;
    font-weight: 600;
  }
</style>
