<script lang="ts">
  import { message } from "../lib/api";
  import { config } from "../lib/config.svelte";
  import { lineDiff } from "../lib/diff";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let { onclose, servers }: { onclose: () => void; servers: number } = $props();
  let note = $state("");
  let yaml = $state(false);
  let busy = $state(false);
  let error = $state("");
  const changes = $derived(config.changes);
  const diffs = $derived(
    yaml
      ? (["settings", "rules"] as const)
          .map((kind) => ({ kind, lines: lineDiff(config.printedText(kind), config.current(kind)) }))
          .filter((d) => d.lines.some((l) => l.kind !== " "))
      : [],
  );

  async function deploy() {
    busy = true;
    error = "";
    try {
      const summary = changes.length === 1 ? changes[0].label : `${changes.length} changes`;
      await config.deploy(note.trim() || summary);
      onclose();
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title="Review changes" {onclose} width={yaml ? 720 : 520}>
  <div class="card">
    {#each changes as change (change.key)}
      <div class="row">
        <div class="label">
          <span>{change.label}</span>
          <span class="desc">{change.where}</span>
        </div>
        <div class="control">
          {#if change.kind === "added"}<span class="badge success">Added</span>
          {:else if change.kind === "removed"}<span class="badge danger">Removed</span>
          {:else if change.from !== undefined}
            <span class="muted">{change.from}</span><span class="muted"><Icon name="chevron-right" /></span><span>{change.to}</span>
          {:else}<span class="badge">{change.to ?? "Changed"}</span>{/if}
        </div>
      </div>
    {:else}
      <div class="row muted">Only the files' layout changed.</div>
    {/each}
  </div>
  <button class="btn ghost" style="align-self: flex-start" onclick={() => (yaml = !yaml)}><Icon name="code" />{yaml ? "Hide YAML" : "Show YAML"}</button>
  {#each diffs as diff}
    <div class="stack">
      <span class="small muted">{diff.kind === "settings" ? "Settings" : "Rules"}</span>
      <pre class="diff">{#each diff.lines as line}<span class="line {line.kind === '+' ? 'add' : line.kind === '-' ? 'del' : ''}">{line.kind} {line.text}
</span>{/each}</pre>
    </div>
  {/each}
  <div class="field">
    <label for="note">Note</label>
    <input id="note" class="input" placeholder="What changed and why" bind:value={note} />
  </div>
  {#if error}<p class="error-text">{error}</p>{/if}
  {#snippet footer()}
    <span class="muted small grow">Goes to {servers} server{servers === 1 ? "" : "s"}</span>
    <button class="btn ghost" onclick={onclose}>Cancel</button>
    <button class="btn primary" disabled={busy} onclick={deploy}>Deploy</button>
  {/snippet}
</Modal>

<style>
  .diff {
    max-height: 320px;
    margin: 0;
    overflow: auto;
    padding: 8px 0;
    border-radius: 6px;
    background: var(--subtle);
    font: 12px/20px var(--mono);
  }
  .line {
    display: block;
    padding: 0 12px;
    white-space: pre;
  }
  .add {
    background: #e3f5e9;
  }
  .del {
    background: #fbe4e4;
  }
</style>
