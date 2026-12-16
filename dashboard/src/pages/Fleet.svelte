<script lang="ts">
  import { onMount } from "svelte";
  import { get, message } from "../lib/api";
  import { config } from "../lib/config.svelte";
  import Icon from "../components/Icon.svelte";
  import Modal from "../components/Modal.svelte";
  import Shell from "../components/Shell.svelte";

  interface Server {
    id: string;
    name: string;
    address: string | null;
    role: string;
    release: string;
    applied: number | null;
    error: string | null;
    reachable: boolean;
  }
  let servers = $state<Server[]>([]);
  let error = $state("");
  let adding = $state(false);
  let removing = $state<Server | null>(null);

  onMount(async () => {
    try {
      const f = await get("/fleet");
      const role = (id: string) => (f.leader === id ? "Leader" : f.voters.includes(id) ? "Voter" : f.learners.includes(id) ? "Catching up" : "—");
      servers = [
        { ...f.server, role: role(f.server.id), reachable: true },
        ...f.others.map((o: any) => ({ id: o.id, name: o.name || "", address: o.address, role: role(o.id), release: o.release ?? "—", applied: o.applied ?? null, error: o.error ?? null, reachable: o.reachable })),
      ];
    } catch (e) {
      error = message(e);
    }
  });

  const current = $derived(config.version);
  const onCurrent = $derived(servers.filter((s) => s.applied === current).length);
  const majority = $derived(Math.floor(servers.filter((s) => s.role === "Leader" || s.role === "Voter").length / 2) + 1);
  const voters = $derived(servers.filter((s) => s.role === "Leader" || s.role === "Voter").length);
</script>

<Shell crumbs={[[null, "Fleet"]]}>
  <div class="content">
    <div class="header">
      <h1>Fleet</h1>
      <button class="btn" onclick={() => (adding = true)}><Icon name="plus" />Add server</button>
    </div>
    {#if servers.length}
      <div class="inline"><span class="badge {onCurrent === servers.length ? 'success' : 'warning'}">Version {current}</span><span class="muted">on {onCurrent} of {servers.length} server{servers.length === 1 ? "" : "s"}</span></div>
    {/if}
    <div class="card">
      <table class="table">
        <thead><tr><th>Server</th><th>Address</th><th>Role</th><th>Release</th><th>Version</th><th class="end"></th></tr></thead>
        <tbody>
          {#each servers as server}
            <tr>
              <td><div class="stack" style="gap: 0"><span>{server.name || "—"}</span><span class="mono muted">{server.id.slice(0, 8)}</span></div></td>
              <td class="mono muted">{server.address ?? "—"}</td>
              <td>{#if server.role === "Leader"}<span class="badge primary">Leader</span>{:else}{server.role}{/if}</td>
              <td>{server.release}</td>
              <td>
                {#if !server.reachable}<span class="badge danger">Unreachable</span>
                {:else}
                  <span class="inline"><span class="badge {server.applied === current ? 'success' : 'warning'}">{server.applied ?? "—"}</span>{#if server.error}<span class="small muted" title={server.error}>{server.error.length > 40 ? `${server.error.slice(0, 40)}…` : server.error}</span>{/if}</span>
                {/if}
              </td>
              <td class="end"><button class="btn icon" aria-label="Remove" title="Remove from the fleet" onclick={() => (removing = server)}><Icon name="more" /></button></td>
            </tr>
          {:else}
            <tr><td colspan="6" class="empty">{error || "Loading…"}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if voters}<p class="note">Changes need more than half of the servers: {majority} of {voters}.</p>{/if}
  </div>
</Shell>

{#if adding}
  <Modal title="Add server" width={520} onclose={() => (adding = false)}>
    <p>A server joins from its own command line. On a server of the fleet, as root:</p>
    <pre class="secret">dazy fleet invite</pre>
    <p>It prints a command with a one-time secret; run that on the new server, where Dazy is installed. It copies the configuration and shows up here.</p>
    {#snippet footer()}<button class="btn primary" onclick={() => (adding = false)}>Done</button>{/snippet}
  </Modal>
{/if}

{#if removing}
  <Modal title="Remove {removing.name || removing.id.slice(0, 8)}" width={520} onclose={() => (removing = null)}>
    <p>Servers leave the fleet from the command line, as root. On the server itself:</p>
    <pre class="secret">dazy fleet leave</pre>
    <p>Or, if it is gone for good, on any other:</p>
    <pre class="secret">dazy fleet remove {removing.id}</pre>
    {#snippet footer()}<button class="btn primary" onclick={() => (removing = null)}>Done</button>{/snippet}
  </Modal>
{/if}
