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

export function saveRules(site: string, list: List, rules: Rule[]) {
  config.setRules(["sites", site, list], rules.length ? rules : undefined);
  const left = config.rules(["sites", site]);
  if (left && Object.keys(left).length === 0) config.setRules(["sites", site], undefined);
}

/// An id from a name, unlike any in `taken`.
export function newId(name: string, taken: string[]): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "rule";
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
  return id;
}
