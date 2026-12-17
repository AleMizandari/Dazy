// The conditions the rule builder makes, as expressions in the rule
// language, and back; and how rules are shown.

export type FieldKind = "string" | "int" | "bool" | "ip" | "list";

export interface Field {
  name: string;
  label: string;
  group: string;
  kind: FieldKind;
  /// The values it takes, when they are few.
  values?: string[];
  /// It needs a name: a header's.
  named?: boolean;
}

export const FIELDS: Field[] = [
  { group: "Request", label: "Host", name: "http.host", kind: "string" },
  { group: "Request", label: "Method", name: "http.request.method", kind: "string", values: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] },
  { group: "Request", label: "URI path", name: "http.request.uri.path", kind: "string" },
  { group: "Request", label: "Query", name: "http.request.uri.query", kind: "string" },
  { group: "Request", label: "Header", name: "http.request.headers", kind: "string", named: true },
  { group: "Request", label: "Cookie", name: "http.cookie", kind: "string" },
  { group: "Request", label: "User agent", name: "http.user_agent", kind: "string" },
  { group: "Client", label: "Bot score", name: "bot.score", kind: "int" },
  { group: "Client", label: "Verified bot", name: "bot.verified", kind: "bool" },
  { group: "Client", label: "Bot category", name: "bot.category", kind: "string" },
  { group: "Client", label: "JA4 fingerprint", name: "tls.ja4", kind: "string" },
  { group: "Client", label: "TLS client", name: "tls.client.kind", kind: "string", values: ["browser", "library", "tool", "bot", "unknown"] },
  { group: "Address", label: "IP address", name: "ip.src", kind: "ip" },
  { group: "Address", label: "Country", name: "ip.src.country", kind: "string" },
  { group: "Address", label: "ASN", name: "ip.src.asnum", kind: "int" },
  { group: "Address", label: "Threat score", name: "ip.src.threat_score", kind: "int" },
  { group: "Inspection", label: "WAF score", name: "waf.score", kind: "int" },
  { group: "Inspection", label: "Threat level", name: "waf.threat", kind: "string", values: ["none", "info", "low", "medium", "high"] },
  { group: "Inspection", label: "Attack type", name: "waf.attack_types", kind: "list" },
];

export interface Operator {
  op: string;
  label: string;
}

export const OPERATORS: Record<FieldKind, Operator[]> = {
  string: [
    { op: "eq", label: "equals" },
    { op: "ne", label: "does not equal" },
    { op: "contains", label: "contains" },
    { op: "starts_with", label: "starts with" },
    { op: "ends_with", label: "ends with" },
    { op: "wildcard", label: "wildcard" },
    { op: "matches", label: "matches regex" },
    { op: "in", label: "is in" },
    { op: "not_in", label: "is not in" },
  ],
  int: [
    { op: "eq", label: "equals" },
    { op: "ne", label: "does not equal" },
    { op: "lt", label: "less than" },
    { op: "le", label: "at most" },
    { op: "gt", label: "greater than" },
    { op: "ge", label: "at least" },
  ],
  bool: [
    { op: "is", label: "is true" },
    { op: "not", label: "is false" },
  ],
  ip: [
    { op: "in", label: "is in" },
    { op: "not_in", label: "is not in" },
  ],
  list: [{ op: "has", label: "includes" }],
};

export interface Condition {
  field: string;
  op: string;
  value: string;
  /// A header's name.
  name?: string;
}

export function fieldOf(name: string): Field {
  return FIELDS.find((f) => f.name === name) ?? FIELDS[2];
}

const quote = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const items = (value: string) =>
  value
    .split(/[,\s]+/)
    .map((v) => v.trim())
    .filter(Boolean);

function subject(c: Condition): string {
  if (c.field === "http.request.headers") return `http.request.headers[${quote((c.name ?? "").toLowerCase())}][0]`;
  return c.field;
}

export function conditionText(c: Condition): string {
  // countries are compared as their capital letters
  if (c.field === "ip.src.country") c = { ...c, value: (c.value ?? "").toUpperCase() };
  const field = fieldOf(c.field);
  const s = subject(c);
  switch (c.op) {
    case "is":
      return s;
    case "not":
      return `not ${s}`;
    case "has":
      return `any(${c.field}[*] eq ${quote(c.value)})`;
    case "starts_with":
    case "ends_with":
      return `${c.op}(${s}, ${quote(c.value)})`;
    case "in":
    case "not_in": {
      const set = field.kind === "ip" || field.kind === "int" ? items(c.value).join(" ") : items(c.value).map(quote).join(" ");
      return `${c.op === "not_in" ? "not " : ""}${s} in {${set}}`;
    }
    default:
      return `${s} ${c.op} ${field.kind === "int" ? Number(c.value) || 0 : quote(c.value)}`;
  }
}

export function expressionOf(conditions: Condition[], join: "and" | "or"): string {
  const parts = conditions.map(conditionText);
  return parts.join(` ${join} `);
}

const unquote = (s: string) => s.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
const STRING = String.raw`"(?:[^"\\]|\\.)*"`;

/// `text` split at ` and ` and ` or ` outside quotes and brackets, and the
/// words it was split at.
function split(text: string): { parts: string[]; joins: string[] } | null {
  const parts: string[] = [];
  const joins: string[] = [];
  let depth = 0;
  let quoted = false;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i++;
      else if (c === '"') quoted = false;
      continue;
    }
    if (c === '"') quoted = true;
    else if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (depth === 0) {
      const join = text.startsWith(" and ", i) ? "and" : text.startsWith(" or ", i) ? "or" : null;
      if (join) {
        parts.push(text.slice(start, i));
        joins.push(join);
        i += join.length + 1;
        start = i + 1;
      }
    }
    if (depth < 0) return null;
  }
  if (quoted || depth !== 0) return null;
  parts.push(text.slice(start));
  return { parts, joins };
}

/// The conditions an expression the builder made is of, or null if it is
/// anything else: then it is edited as text.
export function parseExpression(expression: string): { conditions: Condition[]; join: "and" | "or" } | null {
  const text = expression.trim();
  if (!text) return { conditions: [], join: "and" };
  const pieces = split(text);
  if (!pieces || new Set(pieces.joins).size > 1) return null;
  const conditions: Condition[] = [];
  for (const part of pieces.parts) {
    const c = parseCondition(part.trim());
    if (!c) return null;
    conditions.push(c);
  }
  return { conditions, join: pieces.joins[0] === "or" ? "or" : "and" };
}

function parseCondition(text: string): Condition | null {
  let m: RegExpMatchArray | null;
  const header = String.raw`http\.request\.headers\[(${STRING})\]\[0\]`;
  const name = String.raw`([a-z0-9_.]+|${header})`;
  const fieldName = (s: string) => (s.startsWith("http.request.headers[") ? "http.request.headers" : s);
  const headerName = (s: string) => {
    const h = s.match(new RegExp(`^${header}$`));
    return h ? unquote(h[1]) : undefined;
  };
  const known = (s: string) => FIELDS.some((f) => f.name === fieldName(s));
  if ((m = text.match(new RegExp(`^any\\(waf\\.attack_types\\[\\*\\] eq (${STRING})\\)$`)))) return { field: "waf.attack_types", op: "has", value: unquote(m[1]) };
  if ((m = text.match(new RegExp(`^(starts_with|ends_with)\\(${name}, (${STRING})\\)$`))) && known(m[2]))
    return { field: fieldName(m[2]), op: m[1], value: unquote(m[m.length - 1]), name: headerName(m[2]) };
  if ((m = text.match(new RegExp(`^(not )?${name} in \\{([^}]*)\\}$`))) && known(m[2])) {
    const values = (m[m.length - 1].match(new RegExp(`${STRING}|[^\\s]+`, "g")) ?? []).map((v) => (v.startsWith('"') ? unquote(v) : v));
    return { field: fieldName(m[2]), op: m[1] ? "not_in" : "in", value: values.join(", "), name: headerName(m[2]) };
  }
  if ((m = text.match(new RegExp(`^${name} (eq|ne|lt|le|gt|ge|contains|matches|wildcard) (${STRING}|-?\\d+)$`))) && known(m[1])) {
    const value = m[m.length - 1];
    return { field: fieldName(m[1]), op: m[m.length - 2], value: value.startsWith('"') ? unquote(value) : value, name: headerName(m[1]) };
  }
  if ((m = text.match(/^(not )?([a-z0-9_.]+)$/)) && fieldOf(m[2]).name === m[2] && fieldOf(m[2]).kind === "bool") return { field: m[2], op: m[1] ? "not" : "is", value: "" };
  return null;
}

/// An expression as the lists show it: the long field names shortened.
export function short(expression: string): string {
  return expression
    .replace(/http\.request\.uri\.path/g, "path")
    .replace(/http\.request\.method/g, "method")
    .replace(/ip\.src\.country/g, "country")
    .replace(/starts_with\(([^,]+), ("[^"]*")\)/g, "$1 starts_with $2")
    .replace(/ends_with\(([^,]+), ("[^"]*")\)/g, "$1 ends_with $2");
}

export const ACTIONS = [
  { action: "block", label: "Block", badge: "danger" },
  { action: "challenge", label: "Challenge", badge: "warning" },
  { action: "allow", label: "Allow", badge: "success" },
  { action: "log", label: "Log", badge: "" },
] as const;

export function actionBadge(action: string): { label: string; badge: string } {
  return ACTIONS.find((a) => a.action === action) ?? { label: action, badge: "" };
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
