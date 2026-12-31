// A site's rules: four lists in the rules file, under the site's name; and
// the rules of all sites, which run before them.

import { config } from "./config.svelte";

export type List = "custom" | "rate_limits" | "bots" | "cache" | "all";

/// The lists a site has of its own.
export const SITE_LISTS: List[] = ["custom", "rate_limits", "bots", "cache"];

export interface Rule {
  id: string;
  description?: string;
  expression: string;
  action: string;
  params?: any;
  enabled?: boolean;
}

export function rulesOf(site: string, list: List): Rule[] {
  return config.rules(list === "all" ? ["rules"] : ["sites", site, list]) ?? [];
}

/// Where `rules` go: a site left with no rules at all is left out.
function place(site: string, list: List, rules: Rule[]): [string[], Rule[] | undefined] {
  if (list === "all") return [["rules"], rules];
  if (rules.length) return [["sites", site, list], rules];
  const others = Object.keys(config.rules(["sites", site]) ?? {}).filter((l) => l !== list);
  return others.length ? [["sites", site, list], undefined] : [["sites", site], undefined];
}

export function saveRules(site: string, list: List, rules: Rule[]) {
  config.setRules(...place(site, list, rules));
}

/// The rules file as it would be with these lists saved.
export function rulesWith(site: string, lists: [List, Rule[]][]): string {
  return config.rulesWith(lists.map(([list, rules]) => place(site, list, rules)));
}

/// The ids a rule in `list` cannot have, those of `except` aside: a site's
/// rules run with all sites' ones, so an id is of one of them.
export function takenIds(site: string, list: List, except?: Rule): string[] {
  const sites = list === "all" ? Object.keys(config.rules(["sites"]) ?? {}) : [site];
  const rules = [...rulesOf(site, "all"), ...sites.flatMap((s) => SITE_LISTS.flatMap((l) => rulesOf(s, l)))];
  const ids = rules.map((r) => r.id);
  if (except) ids.splice(ids.indexOf(except.id), 1);
  return [...ids, "new"];
}

/// An id from a name, unlike any in `taken`.
export function newId(name: string, taken: string[]): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "rule";
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`;
  return id;
}
