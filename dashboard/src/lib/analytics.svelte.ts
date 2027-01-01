// The analytics: what the servers counted, as the API adds it up, and the
// words and numbers the pages show it with.

import { get } from "./api";

export type Range = "live" | "hour" | "day" | "week";
export const RANGES: [Range, string][] = [
  ["live", "Live"],
  ["hour", "1 hour"],
  ["day", "24 hours"],
  ["week", "7 days"],
];

export interface Point {
  at: number;
  requests: number;
  bytes: number;
  kinds: number[];
}

export interface Count {
  value: string;
  count: number;
}

export interface Quantiles {
  p50: number | null;
  p95: number | null;
  p99: number | null;
}

export interface Report {
  from: number;
  to: number;
  step: number;
  kinds: string[];
  points: Point[];
  /// The second with the most requests.
  peak: { at: number; requests: number } | null;
  requests: number;
  bytes: number;
  pages: number;
  handshakes: number;
  refused: number;
  cached_bytes: number;
  counts: Record<string, number>;
  unique_ips: number;
  took_ms: Quantiles;
  origin_ms: Quantiles;
  cached_ms: Quantiles;
  sent_ms: Quantiles;
  top: Record<string, Count[]>;
  sites: Record<string, { requests: number; bytes: number; mitigated: number; cached: number; cacheable: number; took_p95: number | null }>;
  previous: { requests: number; bytes: number; pages: number; cached_bytes: number; kinds: number[] } | null;
  servers: Record<string, number>;
  missing: { server: string; error: string }[];
}

/// Where the pages stand: the same range and server on each.
class Choice {
  range = $state<Range>("day");
  server = $state("");
}
export const choice = new Choice();

function query(params: Record<string, string | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  return q.toString();
}

export function report(site?: string): Promise<Report> {
  return get<Report>(`/analytics?${query({ site, range: choice.range, server: choice.server })}`);
}

/// Loads a report, and again every few seconds while the range is Live.
export function live(load: () => Promise<void>): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const run = async () => {
    await load();
    if (!stopped && choice.range === "live") timer = setTimeout(run, 5000);
  };
  run();
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}

export interface EventsPage {
  from: number;
  to: number;
  step: number;
  total: number;
  steps: number[];
  events: any[];
  more: boolean;
  partial: boolean;
  missing: { server: string; error: string }[];
}

export function events(site: string | undefined, filters: string[], before?: number): Promise<EventsPage> {
  const q = new URLSearchParams(query({ site, range: choice.range, server: choice.server, before: before?.toString() }));
  for (const f of filters) q.append("f", f);
  return get<EventsPage>(`/analytics/events?${q}`);
}

/// 2.41M, 61.3k, 840.
export function compact(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  const fit = (x: number, unit: string) => `${x >= 100 ? Math.round(x) : x >= 10 ? +x.toFixed(1) : +x.toFixed(2)}${unit}`;
  if (n >= 1e9) return fit(n / 1e9, "B");
  if (n >= 1e6) return fit(n / 1e6, "M");
  if (n >= 1e3) return fit(n / 1e3, "k");
  return String(Math.round(n));
}

/// 38.2 GB, 640 MB.
export function size(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${i === 0 ? n : n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}

export function percent(part: number, whole: number): string {
  if (!whole) return "—";
  const p = (100 * part) / whole;
  return p > 0 && p < 1 ? `${p.toFixed(1)}%` : `${Math.round(p)}%`;
}

export function ms(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  return n >= 1000 ? `${+(n / 1000).toFixed(1)} s` : `${n >= 10 ? Math.round(n) : +n.toFixed(1)} ms`;
}

/// "+12%" against the stretch before, or "" when it is not known.
export function change(now: number, before: number | undefined): string {
  if (!before) return "";
  const p = Math.round((100 * (now - before)) / before);
  return `${p >= 0 ? "+" : ""}${p}%`;
}

export function kind(r: Report, name: string): number {
  return r.counts[name] ?? 0;
}

/// The point's count of `name`, by the report's own order of kinds.
export function pointKind(r: Report, p: Point, name: string): number {
  const i = r.kinds.indexOf(name);
  return i < 0 ? 0 : p.kinds[i] ?? 0;
}

/// The points put together into bars of `step` seconds, every step there,
/// quiet ones too.
export function bars(r: Report, wanted: number): { at: number; points: Point[] }[] {
  const step = Math.max(r.step, Math.ceil((r.to - r.from) / wanted / r.step) * r.step);
  const first = Math.floor(r.from / step) * step;
  const out: { at: number; points: Point[] }[] = [];
  for (let at = first; at < r.to; at += step) out.push({ at, points: [] });
  for (const p of r.points) {
    const i = Math.floor((p.at - first) / step);
    if (out[i]) out[i].points.push(p);
  }
  return out;
}

export function top(r: Report | null, dim: string): Count[] {
  return r?.top[dim] ?? [];
}

const regions = (() => {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" });
  } catch {
    return null;
  }
})();

export function country(code: string): string {
  if (code === "(other)") return "Other";
  try {
    return regions?.of(code) ?? code;
  } catch {
    return code;
  }
}

/// Names of the networks most often seen; the rest are shown by number.
const NETWORKS: Record<number, string> = {
  7922: "Comcast", 3320: "Deutsche Telekom", 16509: "Amazon", 14618: "Amazon", 15169: "Google", 396982: "Google Cloud", 8075: "Microsoft",
  13335: "Cloudflare", 14061: "DigitalOcean", 24940: "Hetzner", 16276: "OVH", 49505: "Selectel", 135377: "UCloud", 16010: "Magti",
  20473: "Vultr", 63949: "Akamai Linode", 9009: "M247", 212238: "Datacamp", 45102: "Alibaba", 132203: "Tencent", 701: "Verizon",
  7018: "AT&T", 3215: "Orange", 2856: "BT", 12389: "Rostelecom", 4134: "China Telecom", 4837: "China Unicom", 32934: "Facebook",
};

export function network(value: string): string {
  if (value === "(other)") return "Other";
  const n = Number(value.replace(/^AS/, ""));
  return NETWORKS[n] ? `${value} ${NETWORKS[n]}` : value;
}

/// What the WAF did, in words, and how it is shown.
export const ACTIONS: Record<string, [string, "danger" | "warning" | "success" | ""]> = {
  passed: ["Passed", ""],
  allowed: ["Allowed", "success"],
  blocked: ["Blocked", "danger"],
  "waf-blocked": ["WAF blocked", "danger"],
  "waf-over-time": ["Over time", "danger"],
  "waf-too-large": ["Too large", "danger"],
  "waf-unreadable": ["Unreadable", "danger"],
  "waf-busy": ["Busy", "warning"],
  "waf-partly-read": ["Partly read", ""],
  "rate-limited": ["Rate limited", "warning"],
  "shield-throttled": ["Throttled", "warning"],
  "shield-dropped": ["Dropped", "danger"],
  challenge: ["Challenged", "warning"],
  "challenge-passed": ["Challenge passed", "success"],
  "challenge-denied": ["Challenge failed", "danger"],
  "challenge-refused": ["Challenge refused", "danger"],
  "challenge-throttled": ["Challenge throttled", "warning"],
  "upload-limit": ["Upload limit", "warning"],
  "body-stalled": ["Body stalled", "warning"],
  "body-too-slow": ["Body too slow", "warning"],
  sensor: ["Sensor", ""],
};

export const action = (a: string) => ACTIONS[a]?.[0] ?? a;

/// Why the shield stepped in, and why a connection was refused.
const REASONS: Record<string, string> = {
  banned: "Banned address",
  "net-banned": "Banned network",
  "conn-rate": "Connection rate",
  "net-conn-rate": "Connection rate, one network",
  "global-conn-rate": "Connection rate, everyone",
  "too-many-connections": "Too many connections",
  "ip-rate": "Request rate, one address",
  "net-rate": "Request rate, one network",
  attack: "Attack",
  "global-attack": "Attack, everyone",
  "attack-ip": "Attack, one address",
  "attack-net": "Attack, one network",
  "attack-ja4": "Attack, one fingerprint",
  "attack-ua": "Attack, one user agent",
  "attack-path": "Attack, one path",
  "attack-fingerprint": "Attack, one fingerprint",
  "handshake-rate": "Handshake rate",
  "unknown-host": "TLS for an unknown site",
  handshake: "Handshake refused",
  "handshake-timeout": "Handshake timed out",
  "handshakes-full": "Handshake queue full",
  "cache-miss-rate": "Cache misses",
  "cache-busting": "Cache busting",
  "slow-body": "Slow request body",
  uploads: "Too many uploads at once",
  "sensor-misuse": "Probing the sensor",
  "upload-limit": "Upload limit reached",
  "body-stalled": "Body stalled",
  "body-too-slow": "Body too slow",
};

export const reason = (r: string) => (r === "(other)" ? "Other" : REASONS[r] ?? r.charAt(0).toUpperCase() + r.slice(1).replace(/-/g, " "));

/// Where in a request content inspection looked.
const PARTS: Record<string, string> = { url_param: "Query string", url: "Path", body: "Request body", cookie: "Cookies", header: "Headers", referer: "Referer", referer_param: "Referer parameters" };
export const part = (p: string) => (p === "(other)" ? "Other" : PARTS[p] ?? p);

export const VISITORS: Record<string, string> = {
  human: "Human",
  "likely-human": "Likely human",
  "likely-automated": "Likely automated",
  automated: "Automated",
  "verified-bot": "Verified bot",
};

/// A label from a value written with dashes: "ai-crawler" as "AI crawler".
export function words(value: string): string {
  if (value === "(other)") return "Other";
  const text = value.replace(/[-_]/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1).replace(/\bai\b/i, "AI").replace(/^Ai\b/, "AI").replace(/\bseo\b/i, "SEO");
}

/// Columns for a chart: one per bar, each part of the stack worked out from
/// the bar's points.
export function chart(r: Report, wanted: number, parts: [string, string, (r: Report, p: Point) => number][], perSecond = false) {
  const columns = bars(r, wanted);
  const step = columns.length > 1 ? columns[1].at - columns[0].at : r.step;
  return {
    times: columns.map((c) => c.at),
    series: parts.map(([name, color, of]) => ({
      name,
      color,
      values: columns.map((c) => {
        const sum = c.points.reduce((n, p) => n + of(r, p), 0);
        return perSecond ? Math.round(sum / Math.max(step, 1)) : sum;
      }),
    })),
  };
}

/// Bars a chart has for each range.
export const BARS: Record<Range, number> = { live: 120, hour: 60, day: 48, week: 84 };

/// The rules a site made of its settings, as their pages call them.
const MADE: [string, string][] = [
  ["site.access.allow", "IP access · Allow list"],
  ["site.access.block", "IP access · Block list"],
  ["site.bots.spoofed", "Verified bots · fake name"],
  ["site.bots.category", "Verified bots · category"],
  ["site.bots.behaviour", "Behaviour"],
  ["site.reputation.threat_score", "IP reputation · threat score"],
  ["site.reputation.", "IP reputation"],
  ["site.countries.", "Countries"],
  ["site.bots.likely_automated", "Bot score · likely automated"],
  ["site.bots.automation", "Automation detected"],
  ["site.bots.not_a_browser", "Not a browser"],
];

/// A rule's name: its description in the rules, or what made it.
export function ruleName(id: string, described: Record<string, string>): string {
  if (described[id]) return described[id];
  const made = MADE.find(([prefix]) => id === prefix || id.startsWith(`${prefix}.`) || (prefix.endsWith(".") && id.startsWith(prefix)));
  return made ? made[1] : id;
}

/// Why the WAF did what it did to an event, in two lines.
export function why(e: any, described: Record<string, string>): [string, string] {
  const rule = (e.rules || "").split(",").filter(Boolean)[0];
  const attack = (e.attacks || "").split(",").filter(Boolean)[0];
  if (e.shield) return ["DDoS", reason(e.shield)];
  if (attack) return [attack, e.waf_score ? `${e.waf_score}%` : ""];
  if (e.action === "rate-limited") return ["Rate limit", rule ? ruleName(rule, described) : ""];
  if (rule?.startsWith("site.access")) return ["IP access", rule.endsWith("allow") ? "Allow list" : "Block list"];
  if (rule?.startsWith("site.bots.category") || rule === "site.bots.spoofed") return ["Verified bot", [e.bot_name, e.bot_category].filter(Boolean).join(" · ")];
  if (rule?.startsWith("site.bots.behaviour") || (e.behaviour && !rule)) return ["Behaviour", words((e.behaviour || "").split("+")[0] || "")];
  if (rule?.startsWith("site.countries")) return ["Country", country(e.country)];
  if (rule?.startsWith("site.reputation")) return ["IP reputation", `threat ${e.threat}`];
  if (rule?.startsWith("site.bots")) return [`Bot score ${e.bot_score ?? "—"}`, VISITORS[e.visitor]?.toLowerCase() ?? ""];
  if (rule) return ["Custom rule", ruleName(rule, described)];
  if (e.sensor && e.sensor !== "clean") return ["Sensor", e.sensor];
  if (e.bot_name) return ["Verified bot", [e.bot_name, e.bot_category].filter(Boolean).join(" · ")];
  if (e.action?.startsWith("challenge")) return [`Bot score ${e.bot_score ?? "—"}`, VISITORS[e.visitor]?.toLowerCase() ?? ""];
  return ["", ""];
}
