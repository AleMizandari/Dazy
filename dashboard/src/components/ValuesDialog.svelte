<script lang="ts">
  // The values of a condition that has many: typed, pasted or from a file.
  import { fieldOf, problemOf, valuesOf, type Condition } from "../lib/expression";
  import Modal from "./Modal.svelte";

  let { condition, title, onsave, onclose }: { condition: Condition; title: string; onsave: (value: string) => void; onclose: () => void } = $props();
  // svelte-ignore state_referenced_locally
  let text = $state(valuesOf(condition).join("\n"));
  let picker: HTMLInputElement;
  const field = $derived(fieldOf(condition.field));
  const changed = $derived({ ...condition, value: text });
  const values = $derived(valuesOf(changed));
  const problem = $derived(values.length ? problemOf({ ...changed, name: condition.name || "-" }) : "");

  /// Browsers take minutes to paste thousands of lines: a long text is put in directly.
  function paste(e: ClipboardEvent & { currentTarget: HTMLTextAreaElement }) {
    const pasted = e.clipboardData?.getData("text") ?? "";
    if (pasted.length < 5000) return;
    e.preventDefault();
    const { selectionStart, selectionEnd } = e.currentTarget;
    text = text.slice(0, selectionStart) + pasted.replace(/\r\n?/g, "\n") + text.slice(selectionEnd);
  }

  async function upload(file?: File) {
    if (file) text = [text.trim(), (await file.text()).trim()].filter(Boolean).join("\n");
    picker.value = "";
  }
</script>

<Modal {title} width={480} {onclose}>
  <div class="field">
    <label for="values">Values, one per line</label>
    <textarea id="values" class="input mono" rows="10" spellcheck="false" bind:value={text} onpaste={paste}></textarea>
    {#if problem}
      <span class="error-text">{problem}</span>
    {:else}
      <span class="hint">{values.length === 1 ? "1 value" : `${values.length.toLocaleString("en")} values`}.{field.values ? ` It can be: ${field.values.join(", ")}.` : " Paste thousands if you need to, or upload a text file."}</span>
    {/if}
  </div>
  <input type="file" accept=".txt,.csv,text/plain" hidden bind:this={picker} onchange={(e) => upload(e.currentTarget.files?.[0])} />
  {#snippet footer()}
    <button class="btn ghost" onclick={() => picker.click()}>Upload file</button>
    <button class="btn ghost" onclick={onclose}>Cancel</button>
    <button class="btn primary" disabled={!values.length || !!problem} onclick={() => onsave(values.join("\n"))}>Done</button>
  {/snippet}
</Modal>
