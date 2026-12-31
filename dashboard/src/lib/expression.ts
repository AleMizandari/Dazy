// The conditions the rule builder makes, as expressions in the rule
// language, and back; and how rules are shown.

export type FieldKind = "string" | "named" | "int" | "bool" | "ip" | "list";

export interface Field {
  name: string;
  label: string;
  group: string;
  /// `named` holds texts by name: a header's, a cookie's, a parameter's.
  kind: FieldKind;
  /// The values it takes, when they are few.
  values?: string[];
  /// Its values hold no spaces or commas, so that these part them too.
  words?: boolean;
}

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const CATEGORIES = ["search-engine", "ai-crawler", "ai-search", "ai-assistant", "seo", "advertising", "page-preview", "feed-fetcher", "monitoring", "archiver", "accessibility", "webhooks", "security", "other"];

export const FIELDS: Field[] = [
  { group: "Request", label: "URI path", name: "http.request.uri.path", kind: "string" },
  { group: "Request", label: "Host", name: "http.host", kind: "string", words: true },
  { group: "Request", label: "Method", name: "http.request.method", kind: "string", values: METHODS, words: true },
  { group: "Request", label: "Header", name: "http.request.headers", kind: "named" },
  { group: "Request", label: "Cookie", name: "http.request.cookies", kind: "named" },
  { group: "Request", label: "Query parameter", name: "http.request.uri.args", kind: "named" },
  { group: "Request", label: "User agent", name: "http.user_agent", kind: "string" },
  { group: "Request", label: "Referer", name: "http.referer", kind: "string" },
  { group: "Request", label: "Path and query", name: "http.request.uri", kind: "string" },
  { group: "Request", label: "Whole query", name: "http.request.uri.query", kind: "string" },
  { group: "Request", label: "Whole cookie header", name: "http.cookie", kind: "string" },
  { group: "Request", label: "Path as sent", name: "raw.http.request.uri.path", kind: "string" },
  { group: "Request", label: "Path and query as sent", name: "raw.http.request.uri", kind: "string" },
  { group: "Request", label: "HTTP version", name: "http.request.version", kind: "string", words: true },
  { group: "Request", label: "HTTPS", name: "ssl", kind: "bool" },
  { group: "Request", label: "API path", name: "http.request.is_api", kind: "bool" },
  { group: "Request", label: "Has authorization", name: "http.request.has_authorization", kind: "bool" },
  { group: "Address", label: "IP address", name: "ip.src", kind: "ip", words: true },
  { group: "Address", label: "Country", name: "ip.src.country", kind: "string", words: true },
  { group: "Address", label: "ASN", name: "ip.src.asnum", kind: "int", words: true },
  { group: "Address", label: "Threat score", name: "ip.src.threat_score", kind: "int", words: true },
  { group: "Address", label: "VPN", name: "ip.src.is_vpn", kind: "bool" },
  { group: "Address", label: "Proxy", name: "ip.src.is_proxy", kind: "bool" },
  { group: "Address", label: "Tor", name: "ip.src.is_tor", kind: "bool" },
  { group: "Address", label: "Privacy relay", name: "ip.src.is_relay", kind: "bool" },
  { group: "Address", label: "Datacenter", name: "ip.src.is_datacenter", kind: "bool" },
  { group: "Address", label: "Known attacker", name: "ip.src.is_attacker", kind: "bool" },
  { group: "Address", label: "Known bot address", name: "ip.src.is_bot", kind: "bool" },
  { group: "Address", label: "Good bot address", name: "ip.src.is_verified_bot", kind: "bool" },
  { group: "Address", label: "Reputation known", name: "ip.src.known", kind: "bool" },
  { group: "Bots", label: "Bot score", name: "bot.score", kind: "int", words: true },
  { group: "Bots", label: "Verified bot", name: "bot.verified", kind: "bool" },
  { group: "Bots", label: "Bot name", name: "bot.name", kind: "string" },
  { group: "Bots", label: "Bot category", name: "bot.category", kind: "string", values: CATEGORIES, words: true },
  { group: "Bots", label: "Client class", name: "bot.class", kind: "string", words: true },
  { group: "TLS and HTTP/2", label: "JA4 fingerprint", name: "tls.ja4", kind: "string", words: true },
  { group: "TLS and HTTP/2", label: "JA3 fingerprint", name: "tls.ja3", kind: "string", words: true },
  { group: "TLS and HTTP/2", label: "TLS client", name: "tls.client.kind", kind: "string", values: ["browser", "library", "tool", "bot", "unknown"], words: true },
  { group: "TLS and HTTP/2", label: "TLS client name", name: "tls.client.name", kind: "string" },
  { group: "TLS and HTTP/2", label: "HTTP/2 fingerprint", name: "http2.fingerprint", kind: "string" },
  { group: "Browser checks", label: "Browser check", name: "sensor.status", kind: "string", values: ["none", "pending", "clean", "odd", "suspicious", "inconsistent", "automation", "missing"], words: true },
  { group: "Browser checks", label: "Browser findings", name: "sensor.findings", kind: "list" },
  { group: "Browser checks", label: "Behaviour findings", name: "behaviour.findings", kind: "list" },
  { group: "Device", label: "Device type", name: "device.type", kind: "string", values: ["desktop", "mobile", "tablet", "other"], words: true },
  { group: "Device", label: "Operating system", name: "device.os", kind: "string", values: ["windows", "macos", "linux", "chromeos", "android", "ios", "other"], words: true },
  { group: "Device", label: "Browser", name: "device.browser", kind: "string", values: ["chrome", "safari", "firefox", "edge", "opera", "other"], words: true },
  { group: "Inspection", label: "WAF score", name: "waf.score", kind: "int", words: true },
  { group: "Inspection", label: "Threat level", name: "waf.threat", kind: "string", values: ["none", "info", "low", "medium", "high"], words: true },
  { group: "Inspection", label: "Attack type", name: "waf.attack_types", kind: "list" },
  { group: "Inspection", label: "Found in", name: "waf.location", kind: "string", words: true },
];

/// Shown before the groups.
export const COMMON = ["http.request.uri.path", "ip.src", "ip.src.country", "http.user_agent", "http.request.headers", "tls.ja4", "bot.score"].map(fieldOf);

export interface Operator {
  op: string;
  label: string;
}

const TEXT: Operator[] = [
  { op: "eq", label: "equals" },
  { op: "ne", label: "does not equal" },
  { op: "in", label: "is any of" },
  { op: "not_in", label: "is none of" },
  { op: "contains", label: "contains" },
  { op: "not_contains", label: "does not contain" },
  { op: "starts_with", label: "starts with" },
  { op: "not_starts_with", label: "does not start with" },
  { op: "ends_with", label: "ends with" },
  { op: "not_ends_with", label: "does not end with" },
  { op: "wildcard", label: "wildcard" },
  { op: "not_wildcard", label: "not wildcard" },
  { op: "matches", label: "matches regex" },
  { op: "not_matches", label: "does not match regex" },
];

export const OPERATORS: Record<FieldKind, Operator[]> = {
  string: TEXT,
  named: [...TEXT, { op: "exists", label: "exists" }, { op: "not_exists", label: "does not exist" }],
  int: [
    { op: "eq", label: "equals" },
    { op: "ne", label: "does not equal" },
    { op: "lt", label: "less than" },
    { op: "le", label: "at most" },
    { op: "gt", label: "greater than" },
    { op: "ge", label: "at least" },
    { op: "in", label: "is any of" },
    { op: "not_in", label: "is none of" },
  ],
  bool: [
    { op: "is", label: "is true" },
    { op: "not_is", label: "is false" },
  ],
  ip: [
    { op: "in", label: "is any of" },
    { op: "not_in", label: "is none of" },
  ],
  list: [
    { op: "eq", label: "includes" },
    { op: "ne", label: "does not include" },
    { op: "in", label: "includes any of" },
    { op: "not_in", label: "includes none of" },
  ],
};

export type Join = "and" | "or";

export interface Condition {
  field: string;
  op: string;
  /// Several, for `in`, are one per line.
  value: string;
  /// The header's, cookie's or parameter's.
  name?: string;
}

export interface Group {
  join: Join;
  conditions: Condition[];
}

export type Item = Condition | Group;

/// What the builder shows: conditions, and groups of them in parentheses.
export interface Built {
  join: Join;
  items: Item[];
}

export const isGroup = (item: Item): item is Group => "conditions" in item;
export const isMany = (op: string) => op === "in" || op === "not_in";
export const hasValue = (op: string) => !["is", "not_is", "exists", "not_exists"].includes(op);
export const newCondition = (): Condition => ({ field: "http.request.uri.path", op: "eq", value: "" });

export function fieldOf(name: string): Field {
  return FIELDS.find((f) => f.name === name) ?? FIELDS[0];
}

const quote = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

/// The values of a condition with many, each once.
export function valuesOf(c: Condition): string[] {
  const parts = c.value.split(fieldOf(c.field).words ? /[\s,]+/ : /\n/);
  return [...new Set(parts.map((v) => v.trim()).filter(Boolean))];
}

export function conditionText(c: Condition): string {
  const field = fieldOf(c.field);
  // countries are compared as their capital letters
  if (c.field === "ip.src.country") c = { ...c, value: c.value.toUpperCase() };
  const literal = (v: string) => (field.kind === "int" || field.kind === "ip" ? v.trim() : quote(v));
  const each = field.kind === "named" || field.kind === "list";
  // a header's name has no case, a cookie's and a parameter's do
  const name = c.field === "http.request.headers" ? (c.name ?? "").trim().toLowerCase() : (c.name ?? "").trim();
  const subject = (field.kind === "named" ? `${c.field}[${quote(name)}]` : c.field) + (each ? "[*]" : "");
  const test = (op: string) => {
    if (op === "is") return subject;
    if (op === "exists") return `${subject} ge ""`;
    if (op === "in") return `${subject} in {${valuesOf(c).map(literal).join(" ")}}`;
    if (op === "starts_with" || op === "ends_with") return `${op}(${subject}, ${literal(c.value)})`;
    return `${subject} ${op} ${literal(c.value)}`;
  };
  const text = (op: string) => (each ? `any(${test(op)})` : test(op));
  if (c.op === "ne" && each) return `not ${text("eq")}`;
  return c.op.startsWith("not_") ? `not ${text(c.op.slice(4))}` : text(c.op);
}

const joined = (parts: string[], join: Join) => parts.join(` ${join} `);

export function expressionOf({ join, items }: Built): string {
  const alone = items.length === 1;
  return joined(
    items.map((item) => {
      if (!isGroup(item)) return conditionText(item);
      const text = joined(item.conditions.map(conditionText), item.join);
      return alone || item.conditions.length === 1 ? text : `(${text})`;
    }),
    join,
  );
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isAddress(text: string): boolean {
  const range = text.split("..");
  if (range.length === 2) return range.every((end) => !end.includes("/") && isAddress(end));
  const [address, bits, more] = text.split("/");
  const v4 = address.match(IPV4);
  if (more !== undefined || (bits !== undefined && !(/^\d{1,3}$/.test(bits) && Number(bits) <= (v4 ? 32 : 128)))) return false;
  if (v4) return v4.slice(1).every((n) => Number(n) <= 255);
  return address.includes(":") && /^[0-9a-f:.]+$/i.test(address) && URL.canParse(`http://[${address}]`);
}

/// What is missing or wrong in a condition, or nothing.
export function problemOf(c: Condition): string {
  const { kind, label } = fieldOf(c.field);
  if (kind === "named" && !c.name?.trim()) return `${label}: give its name.`;
  if (!hasValue(c.op)) return "";
  const values = isMany(c.op) ? valuesOf(c) : [c.value.trim()].filter(Boolean);
  if (!values.length) return `${label}: give a value.`;
  const valid = kind === "ip" ? isAddress : kind === "int" ? (v: string) => (isMany(c.op) ? /^\d+(\.\.\d+)?$/ : /^\d+$/).test(v) : () => true;
  const wrong = values.find((v) => !valid(v));
  return wrong === undefined ? "" : `${label}: "${wrong}" is not ${kind === "ip" ? "an address or network" : "a number"}.`;
}

export function problemIn({ items }: Built): string {
  return items.flatMap((item) => (isGroup(item) ? item.conditions : [item])).map(problemOf).find(Boolean) ?? "";
}

const STRING = String.raw`"(?:[^"\\]|\\.)*"`;

type Token = { text: string; string?: string };

function tokens(text: string): Token[] | null {
  const found: Token[] = [];
  const next = new RegExp(String.raw`\s*(?:(${STRING})|([()\[\]{},]|[^\s()\[\]{},"]+))`, "y");
  text = text.trim();
  while (next.lastIndex < text.length) {
    const m = next.exec(text);
    if (!m) return null;
    if (m[1] === undefined) found.push({ text: m[2] });
    else if (/\\[^"\\]/.test(m[1].replace(/\\\\/g, ""))) return null;
    else found.push({ text: '"', string: m[1].slice(1, -1).replace(/\\(.)/g, "$1") });
  }
  return found;
}

/// Not something the builder makes.
class Other extends Error {}

class Parser {
  private at = 0;
  private tokens: Token[];

  constructor(tokens: Token[]) {
    this.tokens = tokens;
  }

  private is(text: string): boolean {
    return this.tokens[this.at]?.text === text;
  }

  private take(text: string): boolean {
    if (!this.is(text)) return false;
    this.at++;
    return true;
  }

  private need(text: string) {
    if (!this.take(text)) throw new Other();
  }

  private next(): Token {
    const token = this.tokens[this.at++];
    if (!token) throw new Other();
    return token;
  }

  private string(): string {
    const { string } = this.next();
    if (string === undefined) throw new Other();
    return string;
  }

  private list<T>(item: () => T): { join: Join; items: T[] } {
    const items = [item()];
    let join: Join | undefined;
    while (this.is("and") || this.is("or")) {
      const found = this.next().text as Join;
      if (join && join !== found) throw new Other();
      join = found;
      items.push(item());
    }
    return { join: join ?? "and", items };
  }

  all(): Built {
    const built = this.list<Item>(() => {
      if (!this.take("(")) return this.condition();
      const { join, items } = this.list(() => this.condition());
      this.need(")");
      return { join, conditions: items };
    });
    if (this.at < this.tokens.length) throw new Other();
    return built;
  }

  private condition(): Condition {
    const not = this.take("not");
    const any = this.take("any");
    if (any) this.need("(");
    const c = this.test(any);
    if (any) this.need(")");
    if (not) c.op = c.op === "eq" ? "ne" : `not_${c.op}`;
    if (!OPERATORS[fieldOf(c.field).kind].some((o) => o.op === c.op)) throw new Other();
    return c;
  }

  private test(any: boolean): Condition {
    for (const op of ["starts_with", "ends_with"]) {
      if (!this.take(op)) continue;
      this.need("(");
      const c = this.subject(any);
      this.need(",");
      c.value = this.string();
      this.need(")");
      return { ...c, op };
    }
    const c = this.subject(any);
    const { kind } = fieldOf(c.field);
    if (kind === "bool") return { ...c, op: "is" };
    const op = this.next().text;
    const value = () => {
      const { text, string } = this.next();
      if ((string === undefined) !== (kind === "int" || kind === "ip")) throw new Other();
      return string ?? text;
    };
    if (op === "in") {
      const values: string[] = [];
      this.need("{");
      while (!this.take("}")) values.push(value());
      return { ...c, op, value: values.join("\n") };
    }
    const one = value();
    if (kind === "ip" && op === "eq") return { ...c, op: "in", value: one };
    if (kind === "named" && op === "ge" && !one) return { ...c, op: "exists" };
    return { ...c, op, value: one };
  }

  private subject(any: boolean): Condition {
    const { text } = this.next();
    const field = FIELDS.find((f) => f.name === text);
    if (!field) throw new Other();
    const c: Condition = { field: field.name, op: "", value: "" };
    if (field.kind === "named") {
      this.need("[");
      c.name = this.string();
      this.need("]");
    }
    if (field.kind === "named" || field.kind === "list") {
      this.need("[");
      this.need(any ? "*" : "0");
      this.need("]");
    } else if (any) throw new Other();
    return c;
  }
}

/// What the builder shows for an expression, or null for one it cannot make:
/// then it is edited as text.
export function parseExpression(expression: string): Built | null {
  const found = tokens(expression);
  if (!found) return null;
  if (!found.length) return { join: "and", items: [] };
  try {
    return new Parser(found).all();
  } catch (e) {
    if (e instanceof Other) return null;
    throw e;
  }
}

/// An expression with its long sets of values as their number.
export function folded(expression: string): string {
  const value = new RegExp(String.raw`${STRING}|[^\s"]+`, "g");
  return expression.replace(new RegExp(String.raw`${STRING}|\{((?:${STRING}|[^"}])*)\}`, "g"), (all, set) => {
    const count = set?.match(value)?.length ?? 0;
    return count > 3 ? `{${count.toLocaleString("en")} values}` : all;
  });
}

const COPIED = /\b(tls\.|http2\.|http\.user_agent|device\.)/;
const PROOF = /^(ip\.src|http\.cookie|http\.request\.(headers|cookies|uri\.args))$/;

/// Whether it goes by a fingerprint or User-Agent, and one who copies that
/// needs no address or secret as well.
export function isCopyable(expression: string): boolean {
  if (!COPIED.test(expression)) return false;
  const built = parseExpression(expression);
  if (!built) return true;
  const proves = (item: Item): boolean => (isGroup(item) ? all(item.join, item.conditions) : PROOF.test(item.field) && item.op !== "ne" && !item.op.startsWith("not_"));
  const all = (join: Join, items: Item[]) => (join === "and" ? items.some(proves) : items.every(proves));
  return !all(built.join, built.items);
}

/// An expression as the lists show it: the long field names shortened.
export function short(expression: string): string {
  return folded(expression)
    .replace(/(starts_with|ends_with)\(([^,]+), ("[^"]*")\)/g, "$2 $1 $3")
    .replace(new RegExp(String.raw`any\(http\.request\.(headers|cookies|uri\.args)\["([^"]*)"\]\[\*\] ((?:${STRING}|[^"()])*)\)`, "g"), (_, kind, name, rest) => `${{ headers: "header", cookies: "cookie" }[kind as string] ?? "parameter"} ${name} ${rest === 'ge ""' ? "exists" : rest}`)
    .replace(/http\.request\.uri\.path/g, "path")
    .replace(/http\.request\.method/g, "method")
    .replace(/http\.user_agent/g, "user agent")
    .replace(/tls\.ja4/g, "ja4")
    .replace(/ip\.src\.country/g, "country");
}

export const ACTIONS = [
  { action: "block", label: "Block", badge: "danger" },
  { action: "challenge", label: "Challenge", badge: "warning" },
  { action: "allow", label: "Allow", badge: "success" },
  { action: "log", label: "Log", badge: "" },
] as const;

/// What an Allow rule can skip, by its names in the rules file.
export const SKIPS = [
  { skip: "shield", label: "DDoS limits", about: "Never slowed down or challenged for sending too much" },
  { skip: "rules", label: "Other rules", about: "Not blocked or challenged by your other rules or Bot Protection" },
  { skip: "inspection", label: "Attack scan", about: "Not checked for SQL injection, XSS and other attacks" },
] as const;

export function actionBadge(rule: { action: string; params?: any }): { label: string; badge: string } {
  const found = ACTIONS.find((a) => a.action === rule.action);
  if (!found) return { label: { rate_limit: "Rate limit", cache: "Cache" }[rule.action] ?? rule.action, badge: "" };
  const skip: string[] = rule.action === "allow" ? (rule.params?.skip ?? []) : [];
  if (!skip.length) return found;
  const names = SKIPS.filter((s) => skip.includes(s.skip)).map((s) => s.label.toLowerCase().replace("ddos", "DDoS"));
  return { label: `Allow · skips ${names.length === SKIPS.length ? "all" : names.join(", ")}`, badge: found.badge };
}

export const COUNTED_BY = [
  ["ip", "IP"],
  ["host", "Host"],
  ["path", "Path"],
  ["ja4", "JA4"],
  ["country", "Country"],
  ["asn", "ASN"],
  ["user_agent", "User agent"],
] as const;
