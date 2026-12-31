<script lang="ts">
  // When a rule matches: conditions built from fields, joined by and or or,
  // some in groups of their own; or the expression as text for anything else.
  import { expressionOf, folded, isGroup, newCondition, parseExpression, problemIn, type Built, type Condition, type Join } from "../lib/expression";
  import ConditionRow from "./ConditionRow.svelte";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";

  /// `problem` says what the conditions still lack.
  let { expression, onchange }: { expression: string; onchange: (expression: string, problem: string) => void } = $props();

  const JOINS: [Join, string][] = [["and", "And"], ["or", "Or"]];
  const orNew = (built: Built | null): Built => (built?.items.length ? built : { join: "and", items: [newCondition()] });

  // the expression as the rule had it: from here on the builder holds it
  // svelte-ignore state_referenced_locally
  const parsed = parseExpression(expression);
  let text = $state(!parsed);
  let built = $state<Built>(orNew(parsed));
  // svelte-ignore state_referenced_locally
  let raw = $state(expression);
  const simple = $derived(built.items.length === 1 && !isGroup(built.items[0]));

  function changed() {
    raw = expressionOf(built);
    onchange(raw, problemIn(built));
  }

  function change(c: Condition, to: Partial<Condition>) {
    Object.assign(c, to);
    changed();
  }

  function remove<T>(from: T[], index: number) {
    from.splice(index, 1);
    built.items = built.items.filter((item) => !isGroup(item) || item.conditions.length);
    changed();
  }

  function add<T>(to: T[], item: T) {
    to.push(item);
    changed();
  }

  function toBuilder() {
    const back = parseExpression(raw);
    if (!back) return;
    built = orNew(back);
    text = false;
    changed();
  }
</script>

{#snippet joiner(join: Join, set: (join: Join) => void)}
  <div><Segmented options={JOINS} value={join} onchange={(v) => (set(v), changed())} /></div>
{/snippet}

<div class="card padded">
  <div class="spread">
    <span class="label">When requests match</span>
    {#if text}
      {@const known = parseExpression(raw) !== null}
      <button class="btn ghost" disabled={!known} title={known ? "" : "Only simpler expressions open in the builder"} onclick={toBuilder}><Icon name="sliders" />Use the builder</button>
    {:else}
      <button class="btn ghost" onclick={() => ((text = true), onchange(raw, ""))}><Icon name="code" />Edit expression</button>
    {/if}
  </div>
  {#if text}
    <textarea class="input mono" rows="4" aria-label="Expression" bind:value={raw} oninput={() => onchange(raw, "")}></textarea>
    <span class="hint">The rule language: fields, operators like eq, contains, matches and in, joined by and, or and not.</span>
  {:else}
    {#each built.items as item, i}
      {#if i > 0}{@render joiner(built.join, (v) => (built.join = v))}{/if}
      {#if isGroup(item)}
        <div class="group">
          {#each item.conditions as c, j}
            {#if j > 0}{@render joiner(item.join, (v) => (item.join = v))}{/if}
            <ConditionRow condition={c} onchange={(to) => change(c, to)} onremove={built.items.length > 1 || item.conditions.length > 1 ? () => remove(item.conditions, j) : undefined} />
          {/each}
          <div><button class="btn ghost" onclick={() => add(item.conditions, newCondition())}><Icon name="plus" />Add condition</button></div>
        </div>
      {:else}
        <ConditionRow condition={item} onchange={(to) => change(item, to)} onremove={simple ? undefined : () => remove(built.items, i)} />
      {/if}
    {/each}
    <div class="inline">
      <button class="btn ghost" onclick={() => add(built.items, newCondition())}><Icon name="plus" />Add condition</button>
      {#if !simple}<button class="btn ghost" onclick={() => add(built.items, { join: built.join === "and" ? "or" : "and", conditions: [newCondition()] })}><Icon name="plus" />Add group</button>{/if}
    </div>
    {#if !simple}<div class="preview">{folded(expressionOf(built))}</div>{/if}
  {/if}
</div>

<style>
  .group {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--subtle);
  }
  .group :global(.segmented) {
    background: var(--border);
  }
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
