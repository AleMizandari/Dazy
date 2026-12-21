<script lang="ts">
  import { message, post } from "../lib/api";
  import Modal from "./Modal.svelte";
  import Segmented from "./Segmented.svelte";

  let { site, title, onclose }: { site: string; title: string; onclose: () => void } = $props();
  let what = $state<"everything" | "urls" | "prefix" | "tags">("everything");
  let text = $state("");
  let error = $state("");
  let busy = $state(false);
  let done = $state(false);
  const lines = $derived(text.split(/[\n,]+/).map((l) => l.trim()).filter(Boolean));

  async function purge() {
    busy = true;
    error = "";
    try {
      const body: Record<string, unknown> = { site };
      if (what === "everything") body.everything = true;
      else if (what === "urls") body.urls = lines;
      else if (what === "prefix") body.prefix = lines[0];
      else body.tags = lines;
      await post("/cache/purge", body);
      done = true;
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title="Purge cache" {onclose} width={480}>
  {#if done}
    <p>Every server empties it in a moment. A server that is away does when it is back.</p>
  {:else}
    <Segmented options={[["everything", "Everything"], ["urls", "Addresses"], ["prefix", "Prefix"], ["tags", "Tags"]]} value={what} onchange={(v) => (what = v)} />
    {#if what === "everything"}
      <p class="muted">Everything {title} has in the cache, on every server.</p>
    {:else}
      <div class="field">
        <textarea class="input mono" rows="4" bind:value={text} placeholder={what === "urls" ? `https://${title}/assets/site.css` : what === "prefix" ? `https://${title}/assets/` : "product-42"}></textarea>
        <span class="hint">{what === "urls" ? "One per line, up to 30." : what === "prefix" ? "Everything under it." : "What the origin sent in Cache-Tag, one per line."}</span>
      </div>
    {/if}
    {#if error}<p class="error-text">{error}</p>{/if}
  {/if}
  {#snippet footer()}
    {#if done}<button class="btn primary" onclick={onclose}>Done</button>
    {:else}
      <button class="btn ghost" onclick={onclose}>Cancel</button>
      <button class="btn primary" disabled={busy || (what !== "everything" && !lines.length)} onclick={purge}>Purge</button>
    {/if}
  {/snippet}
</Modal>
