// A site's rules: four lists in the rules file, under the site's name.

import { config } from "./config.svelte";

export type List = "custom" | "rate_limits" | "bots" | "cache";

export interface Rule {
  id: string;
  description?: string;
  expression: string;
  action: string;
  params?: any;
  enabled?: boolean;
}

export function rulesOf(site: string, list: List): Rule[] {
  return config.rules(["sites", site, list]) ?? [];
}

/// Where `rules` go: a site left with no rules at all is left out.
function place(site: string, list: List, rules: Rule[]): [string[], Rule[] | undefined] {
  if (rules.length) return [["sites", site, list], rules];
  const others = Object.keys(config.rules(["sites", site]) ?? {}).filter((l) => l !== list);
  return others.length ? [["sites", site, list], undefined] : [["sites", site], undefined];
}

export function saveRules(site: string, list: List, rules: Rule[]) {
  config.setRules(...place(site, list, rules));
}

/// The rules file as it would be with `rules` saved.
export function rulesWith(site: string, list: List, rules: Rule[]): string {
  return config.rulesWith(...place(site, list, rules));
}

/// An id from a name, unlike any in `taken`.
export function newId(name: string, taken: string[]): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "rule";
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
  return id;
}
