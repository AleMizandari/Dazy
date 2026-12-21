// What changed between two versions, by site and by section, each part as
// a diff of its YAML: "shop.example.com · WAF".

import { parse, stringify } from "yaml";
import { lineDiff, type Line } from "./diff";
import { nameOf } from "./sites";

const SITE_SECTIONS: Record<string, string> = {
  hosts: "Settings",
  name: "Settings",
  default: "Settings",
  api: "Settings",
  paused: "Overview",
  waap: "WAF",
  access: "IP access",
  bots: "Bot Protection",
  cache: "Caching",
  compression: "Caching",
  upstreams: "Origins",
  load_balancing: "Origins",
  upstream: "Origins",
  upstream_tls: "Origins",
  tls: "SSL/TLS",
  force_https: "SSL/TLS",
  upstream_sni: "SSL/TLS",
};

const FLEET_SECTIONS: Record<string, string> = {
  shield: "DDoS",
  waap: "WAF",
  sensor: "Bot Protection",
  verified_bots: "Bot Protection",
  behaviour: "Bot Protection",
  ip_intel: "Bot Protection",
  upstream: "Origins",
  dashboard: "Dashboard access",
};

const LISTS: Record<string, string> = { custom: "Custom rules", rate_limits: "Rate limiting", bots: "Bot rules", cache: "Cache rules" };

export interface Part {
  where: string;
  lines: Line[];
}

const empty = (value: unknown) => value === undefined || (typeof value === "object" && value !== null && Object.keys(value).length === 0);
const yaml = (value: unknown) => (empty(value) ? "" : stringify(value, { lineWidth: 0 }).trimEnd());

function diff(where: string, before: Record<string, unknown>, after: Record<string, unknown>): Part | null {
  if (JSON.stringify(before) === JSON.stringify(after)) return null;
  return { where, lines: lineDiff(yaml(before), yaml(after), 2).filter((l) => l.text !== "" || l.kind === " ") };
}

function bySection(before: any = {}, after: any = {}, sections: Record<string, string>, fallback: string): Map<string, [any, any]> {
  const out = new Map<string, [any, any]>();
  for (const key of new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})])) {
    if (JSON.stringify(before?.[key]) === JSON.stringify(after?.[key])) continue;
    const section = sections[key] ?? fallback;
    const [b, a] = out.get(section) ?? [{}, {}];
    if (before?.[key] !== undefined) b[key] = before[key];
    if (after?.[key] !== undefined) a[key] = after[key];
    out.set(section, [b, a]);
  }
  return out;
}

const safe = (text: string) => {
  try {
    return parse(text) ?? {};
  } catch {
    return {};
  }
};

export function changesBetween(before: { settings: string; rules: string }, after: { settings: string; rules: string }): Part[] {
  const [s0, s1, r0, r1] = [safe(before.settings), safe(after.settings), safe(before.rules), safe(after.rules)];
  const parts: (Part | null)[] = [];
  const sites0 = new Map<string, any>((s0.sites ?? []).map((s: any) => [nameOf(s), s]));
  const sites1 = new Map<string, any>((s1.sites ?? []).map((s: any) => [nameOf(s), s]));
  for (const name of new Set([...sites0.keys(), ...sites1.keys()])) {
    const [a, b] = [sites0.get(name), sites1.get(name)];
    const title = (b ?? a)?.hosts?.[0] ?? name;
    if (!a || !b) {
      parts.push(diff(`${title} · ${a ? "Removed" : "Added"}`, a ?? {}, b ?? {}));
      continue;
    }
    for (const [section, [x, y]] of bySection(a, b, SITE_SECTIONS, "Settings")) parts.push(diff(`${title} · ${section}`, x, y));
  }
  const { sites: _a, ...fleet0 } = s0;
  const { sites: _b, ...fleet1 } = s1;
  for (const [section, [x, y]] of bySection(fleet0, fleet1, FLEET_SECTIONS, "Fleet settings")) parts.push(diff(`All sites · ${section}`, x, y));
  if (JSON.stringify(r0.rules ?? []) !== JSON.stringify(r1.rules ?? [])) parts.push(diff("All sites · Rules", { rules: r0.rules ?? [] }, { rules: r1.rules ?? [] }));
  for (const site of new Set([...Object.keys(r0.sites ?? {}), ...Object.keys(r1.sites ?? {})])) {
    const title = (s1.sites ?? s0.sites ?? []).find((s: any) => nameOf(s) === site)?.hosts?.[0] ?? site;
    for (const [list, label] of Object.entries(LISTS)) {
      const [x, y] = [r0.sites?.[site]?.[list], r1.sites?.[site]?.[list]];
      if (JSON.stringify(x) !== JSON.stringify(y)) parts.push(diff(`${title} · ${label}`, { [list]: x ?? [] }, { [list]: y ?? [] }));
    }
  }
  return parts.filter((p): p is Part => p !== null);
}
