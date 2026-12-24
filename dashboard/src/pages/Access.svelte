<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { get, message, post, put } from "../lib/api";
  import { config } from "../lib/config.svelte";
  import { certificateFiles, keyFiles } from "../lib/files";
  import { session } from "../lib/session.svelte";
  import { isNetwork, now } from "../lib/format";
  import Chips from "../components/Chips.svelte";
  import Choice from "../components/Choice.svelte";
  import Row from "../components/Row.svelte";
  import Segmented from "../components/Segmented.svelte";
  import Shell from "../components/Shell.svelte";

  interface Way {
    mode: "public" | "private";
    host: string;
    tls: { auto?: boolean; cert?: string; key?: string };
    allow: string[];
  }
  let way = $state<Way>({ mode: "public", host: "", tls: { auto: true }, allow: [] });
  let saved = $state<Way | null>(null);
  let before = $state<Way | null>(null);
  let confirmBy = $state<number | null>(null);
  let clock = $state(now());
  let error = $state("");
  let info = $state("");
  let busy = $state(false);
  const owner = $derived(session.may("users"));
  const files = (refs: string[]) => refs.map((f) => [`file:${f}`, f] as [string, string]);
  const changed = $derived(JSON.stringify(way) !== JSON.stringify(saved));

  async function load() {
    const answer = await get("/dashboard");
    const current = answer.dashboard;
    if (current) {
      way = { mode: current.mode, host: current.host, tls: { ...current.tls }, allow: current.allow ?? [] };
      saved = structuredClone($state.snapshot(way));
    }
    before = answer.before;
    confirmBy = answer.confirm_by;
  }

  async function act(work: () => Promise<void>) {
    busy = true;
    error = info = "";
    try {
      await work();
      await config.load();
      await load();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }

  const save = () =>
    act(async () => {
      const answer = await put("/dashboard", way);
      if (!answer.confirm_by) info = "Saved.";
    });
  const confirm = () => act(async () => void (await post("/dashboard/confirm")));
  const undo = () => act(async () => void (await post("/dashboard/undo")));

  const tick = setInterval(() => (clock = now()), 1000);
  onDestroy(() => clearInterval(tick));
  onMount(() => load().catch((e) => (error = message(e))));
  const leftSecs = $derived(confirmBy ? Math.max(0, confirmBy - clock) : 0);
</script>

<Shell crumbs={[[null, "Dashboard access"]]}>
  <div class="content narrow">
    <h1>Dashboard access</h1>
    {#if confirmBy && before}
      <div class="banner">
        <p>Confirm from the new address within {Math.floor(leftSecs / 60)}:{String(leftSecs % 60).padStart(2, "0")}, or it goes back.</p>
        {#if owner}
          <button class="btn ghost" disabled={busy} onclick={undo}>Undo now</button>
          <button class="btn primary" disabled={busy} onclick={confirm}>Confirm</button>
        {/if}
      </div>
    {/if}
    <div class="card">
      <Row label="Reached" desc={way.mode === "private" ? "On each server's own dashboard_listen address, by its proxy" : "Through every server's proxy, behind the shield"}>
        <Segmented disabled={!owner} options={[["public", "Public"], ["private", "Private"]]} value={way.mode} onchange={(v) => (way.mode = v)} />
      </Row>
      <Row label="Hostname" desc="Passkeys belong to it">
        <input class="input" style="width: 184px" disabled={!owner} bind:value={way.host} />
      </Row>
      <Row label="Certificate" desc={way.tls.auto ? "Obtained and renewed by the fleet: the hostname must point at the servers" : ""}>
        <Segmented disabled={!owner} options={[[true, "Automatic"], [false, "Shared file"]]} value={!!way.tls.auto} onchange={(v) => (way.tls = v ? { auto: true } : { cert: "", key: "" })} />
      </Row>
      {#if !way.tls.auto}
        <Row label="Certificate file">
          <Choice width={184} disabled={!owner} options={files(certificateFiles())} value={way.tls.cert ?? ""} onchange={(v) => (way.tls.cert = v)} />
        </Row>
        <Row label="Private key">
          <Choice width={184} disabled={!owner} options={files(keyFiles())} value={way.tls.key ?? ""} onchange={(v) => (way.tls.key = v)} />
        </Row>
      {/if}
      <Row label="Allow only" desc={way.allow.length ? "" : "Anyone may reach it"}>
        <Chips mono disabled={!owner} values={way.allow} onchange={(v) => (way.allow = v)} placeholder="203.0.113.0/24" check={(x) => (isNetwork(x) ? "" : "An address or network")} />
      </Row>
    </div>
    {#if error}<p class="error-text">{error}</p>{/if}
    {#if config.dirty && changed}<p class="danger-text">Saving this loses your unsaved changes to the sites.</p>{/if}
    {#if info}<p class="small muted">{info}</p>{/if}
    {#if owner}
      <div class="actions"><button class="btn primary" disabled={busy || !changed || !way.host || (!way.tls.auto && (!way.tls.cert || !way.tls.key))} onclick={save}>Save</button></div>
      <p class="note">A change is confirmed from the new way in, by signing in there and pressing Confirm. Until then both ways work; after two minutes unconfirmed, it is undone.</p>
    {/if}
  </div>
</Shell>
