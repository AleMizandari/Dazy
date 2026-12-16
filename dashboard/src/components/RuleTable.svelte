<script lang="ts">
  // One of a site's rule lists: in the order they run, each switched on or
  // off where it stands, and dragged into another place.
  import type { Snippet } from "svelte";
  import { navigate } from "../lib/router.svelte";
  import { rulesOf, saveRules, type List, type Rule } from "../lib/rules";
  import { short } from "../lib/expression";
  import { session } from "../lib/session.svelte";
  import Icon from "./Icon.svelte";
  import Menu from "./Menu.svelte";
  import Toggle from "./Toggle.svelte";

  let {
    site,
    list,
    search = "",
    numbered = false,
    heads,
    cells,
  }: { site: string; list: List; search?: string; numbered?: boolean; heads: string[]; cells: Snippet<[Rule]> } = $props();

  const rules = $derived(rulesOf(site, list));
  const shown = $derived(rules.filter((r) => !search.trim() || `${r.description ?? ""} ${r.id} ${r.expression}`.toLowerCase().includes(search.trim().toLowerCase())));
  const writable = $derived(session.may("rules"));
  let dragging = $state<number | null>(null);
  let over = $state<number | null>(null);
  const edit = (rule: Rule) => navigate(`/sites/${encodeURIComponent(site)}/rules/${list}/${encodeURIComponent(rule.id)}`);

  function update(change: (rules: Rule[]) => Rule[]) {
    saveRules(site, list, change(structuredClone(rules)));
  }

  function drop(to: number) {
    const from = dragging;
    dragging = over = null;
    if (from === null || from === to) return;
    update((all) => {
      const [moved] = all.splice(from, 1);
      all.splice(to, 0, moved);
      return all;
    });
  }
</script>

<div class="card">
  <table class="table">
    <thead>
      <tr>
        <th class="grip-cell"></th>
        {#if numbered}<th class="num">#</th>{/if}
        <th>Name</th>
        {#each heads as head}<th>{head}</th>{/each}
        <th class="end"></th>
      </tr>
    </thead>
    <tbody>
      {#each shown as rule (rule.id)}
        {@const index = rules.indexOf(rule)}
        <tr
          class:over={over === index && dragging !== index}
          draggable={writable && !search}
          ondragstart={() => (dragging = index)}
          ondragover={(e) => (e.preventDefault(), (over = index))}
          ondragend={() => (dragging = over = null)}
          ondrop={() => drop(index)}
        >
          <td class="grip-cell">{#if writable && !search}<span class="grip" title="Drag to reorder"><Icon name="grip" /></span>{/if}</td>
          {#if numbered}<td class="num muted">{index + 1}</td>{/if}
          <td><button class="name" onclick={() => edit(rule)}>{rule.description || rule.id}</button></td>
          {@render cells(rule)}
          <td class="end">
            <div class="inline">
              <Toggle on={rule.enabled !== false} disabled={!writable} label="On" onchange={(on) => update((all) => all.map((r) => (r.id === rule.id ? { ...r, enabled: on ? undefined : false } : r)))} />
              <Menu
                items={[
                  { label: writable ? "Edit" : "View", action: () => edit(rule) },
                  { label: "Move to the top", hidden: !writable || index === 0, action: () => update((all) => [all[index], ...all.filter((_, i) => i !== index)]) },
                  { label: "Delete", danger: true, hidden: !writable, action: () => update((all) => all.filter((r) => r.id !== rule.id)) },
                ]}
              />
            </div>
          </td>
        </tr>
      {:else}
        <tr><td colspan={heads.length + (numbered ? 4 : 3)} class="empty">{search ? "No rule matches." : "No rules yet."}</td></tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .grip-cell {
    width: 36px;
    padding-right: 0 !important;
  }
  .grip {
    color: var(--muted);
    cursor: grab;
  }
  .num {
    width: 32px;
  }
  .name {
    padding: 0;
    border: none;
    background: none;
    text-align: left;
    cursor: pointer;
  }
  .name:hover {
    text-decoration: underline;
  }
  tr.over td {
    box-shadow: inset 0 2px 0 var(--primary);
  }
</style>
