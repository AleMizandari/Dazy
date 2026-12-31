<script lang="ts">
  // One condition: a field, how it is compared, and with what.
  import { fieldOf, hasValue, isMany, OPERATORS, valuesOf, type Condition } from "../lib/expression";
  import Choice from "./Choice.svelte";
  import FieldPicker from "./FieldPicker.svelte";
  import Icon from "./Icon.svelte";
  import ValuesDialog from "./ValuesDialog.svelte";

  let { condition: c, onchange, onremove }: { condition: Condition; onchange: (change: Partial<Condition>) => void; onremove?: () => void } = $props();
  const field = $derived(fieldOf(c.field));
  const operators = $derived(OPERATORS[field.kind]);
  const values = $derived(isMany(c.op) ? valuesOf(c) : []);
  let editing = $state(false);

  function setField(name: string) {
    const next = OPERATORS[fieldOf(name).kind];
    onchange({ field: name, name: undefined, value: "", op: next.some((o) => o.op === c.op) ? c.op : next[0].op });
  }

  function setOperator(op: string) {
    // one value of many is the first
    onchange({ op, value: isMany(c.op) && !isMany(op) ? (values[0] ?? "") : c.value });
  }
</script>

<div class="inline">
  <FieldPicker value={c.field} onchange={setField} />
  {#if field.kind === "named"}
    <input class="input mono name" placeholder="Name" aria-label="{field.label} name" value={c.name ?? ""} oninput={(e) => onchange({ name: e.currentTarget.value })} />
  {/if}
  <Choice width={140} options={operators.map((o) => [o.op, o.label])} value={c.op} onchange={setOperator} />
  {#if !hasValue(c.op)}
    <span class="grow"></span>
  {:else if isMany(c.op)}
    <button class="input grow values" class:muted={!values.length} onclick={() => (editing = true)}>
      {#if !values.length}Add values{:else if values.length === 1}{values[0]}{:else}{values.length.toLocaleString("en")} values · {values.slice(0, 5).join(", ")}{/if}
    </button>
  {:else if field.values && ["eq", "ne"].includes(c.op)}
    <Choice width={160} options={[["", "—"], ...field.values.map((v) => [v, v] as [string, string])]} value={c.value} onchange={(value) => onchange({ value })} />
    <span class="grow"></span>
  {:else}
    <input class="input grow" class:mono={field.kind !== "int"} aria-label="Value" value={c.value} oninput={(e) => onchange({ value: e.currentTarget.value })} />
  {/if}
  <button class="btn icon" aria-label="Remove" disabled={!onremove} onclick={onremove}><Icon name="x" /></button>
</div>

{#if editing}
  <ValuesDialog
    condition={c}
    title="{field.label} {operators.find((o) => o.op === c.op)?.label}"
    onsave={(value) => ((editing = false), onchange({ value }))}
    onclose={() => (editing = false)}
  />
{/if}

<style>
  .name {
    width: 120px;
  }
  .values {
    min-width: 0;
    overflow: hidden;
    text-align: left;
    text-overflow: ellipsis;
    white-space: nowrap;
    cursor: pointer;
  }
</style>
