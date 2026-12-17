<script lang="ts">
  // When a rule matches: conditions built from fields, joined by and or or,
  // or the expression as text for anything else.
  import { expressionOf, fieldOf, OPERATORS, parseExpression, type Condition } from "../lib/expression";
  import FieldPicker from "./FieldPicker.svelte";
  import Choice from "./Choice.svelte";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";

  let { expression, onchange }: { expression: string; onchange: (expression: string) => void } = $props();

  // the expression as the rule had it: from here on the builder holds it
  // svelte-ignore state_referenced_locally
  const parsed = parseExpression(expression);
  // svelte-ignore state_referenced_locally
  let text = $state(!parsed && expression.trim() !== "");
  let conditions = $state<Condition[]>(parsed?.conditions.length ? parsed.conditions : [{ field: "http.request.uri.path", op: "eq", value: "" }]);
  let join = $state<"and" | "or">(parsed?.join ?? "and");
  // svelte-ignore state_referenced_locally
  let raw = $state(expression);

  function built() {
    const full = conditions.filter((c) => c.value.trim() || ["is", "not"].includes(c.op));
    raw = expressionOf(full, join);
    onchange(raw);
  }

  function setField(c: Condition, name: string) {
    const kind = fieldOf(name).kind;
    c.field = name;
    if (!OPERATORS[kind].some((o) => o.op === c.op)) c.op = OPERATORS[kind][0].op;
    built();
  }

  function toText() {
    text = true;
  }

  function toBuilder() {
    const back = parseExpression(raw);
    if (!back) return;
    conditions = back.conditions.length ? back.conditions : [{ field: "http.request.uri.path", op: "eq", value: "" }];
    join = back.join;
    text = false;
  }
</script>

<div class="card padded">
  <div class="spread">
    <span class="label">When requests match</span>
    {#if text}
      <button class="btn ghost" disabled={!parseExpression(raw)} title={parseExpression(raw) ? "" : "Only simple expressions open in the builder"} onclick={toBuilder}><Icon name="sliders" />Use the builder</button>
    {:else}
      <button class="btn ghost" onclick={toText}><Icon name="code" />Edit expression</button>
    {/if}
  </div>
  {#if text}
    <textarea class="input mono" rows="4" bind:value={raw} oninput={() => onchange(raw)}></textarea>
    <span class="hint">The rule language: fields, operators like eq, contains, matches and in, joined by and, or and not.</span>
  {:else}
    {#each conditions as c, i}
      {#if i > 0}
        <div><Segmented options={[["and", "And"], ["or", "Or"]]} value={join} onchange={(v) => ((join = v), built())} /></div>
      {/if}
      {@const field = fieldOf(c.field)}
      <div class="inline">
        <FieldPicker value={c.field} onchange={(name) => setField(c, name)} />
        {#if field.named}<input class="input mono" style="width: 120px" placeholder="Header name" bind:value={c.name} oninput={built} />{/if}
        <Choice width={140} options={OPERATORS[field.kind].map((o) => [o.op, o.label])} value={c.op} onchange={(op) => ((c.op = op), built())} />
        {#if !["is", "not"].includes(c.op)}
          {#if field.values && ["eq", "ne"].includes(c.op)}
            <Choice width={160} options={[["", "—"], ...field.values.map((v) => [v, v] as [string, string])]} value={c.value} onchange={(v) => ((c.value = v), built())} />
          {:else}
            <input class="input grow" class:mono={field.kind !== "int"} placeholder={["in", "not_in"].includes(c.op) ? (field.kind === "ip" ? "10.0.0.0/8, 192.0.2.1" : "DE, NL") : field.kind === "int" ? "30" : ""} bind:value={c.value} oninput={built} />
          {/if}
        {:else}<span class="grow"></span>{/if}
        <button class="btn icon" aria-label="Remove" disabled={conditions.length === 1} onclick={() => (conditions.splice(i, 1), built())}><Icon name="x" /></button>
      </div>
    {/each}
    <button class="btn ghost" style="align-self: flex-start" onclick={() => conditions.push({ field: "http.request.uri.path", op: "eq", value: "" })}><Icon name="plus" />Add condition</button>
    <div class="preview">{expressionOf(conditions.filter((c) => c.value.trim() || ["is", "not"].includes(c.op)), join) || "—"}</div>
  {/if}
</div>

<style>
  .preview {
    padding: 8px 10px;
    border-radius: 6px;
    background: var(--subtle);
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
    word-break: break-word;
  }
</style>
