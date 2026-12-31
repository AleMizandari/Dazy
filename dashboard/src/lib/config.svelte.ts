// The fleet's shared configuration, and the changes made to it here before
// they are deployed. Both files are edited as YAML documents, so their
// comments and layout stay as they were; a deploy saves them as one version.

import { isCollection, isScalar, parseDocument, type Document } from "yaml";
import { ApiError, call } from "./api";

export type Path = (string | number)[];
type Kind = "settings" | "rules";

export interface Certificate {
  subject: string | null;
  issuer: string | null;
  names: string[];
  not_before: number;
  not_after: number;
}

export interface SharedFile {
  size: number;
  sha256: string;
  certificate: Certificate | null;
}

/// One line of the review: what changed, where, from what to what.
export interface Change {
  key: string;
  label: string;
  where: string;
  from?: string;
  to?: string;
  kind: "changed" | "added" | "removed";
}

export interface Meta {
  label: string;
  where: string;
  /// How a value is shown in the review; JSON by default.
  show?: (value: any) => string;
}

export interface SetOptions {
  key?: string;
  as?: unknown;
  before?: unknown;
  /// Not a change of its own: part of one noted otherwise (a site added).
  untracked?: boolean;
}

function read(doc: Document, path: Path): any {
  const node = doc.getIn(path, true);
  if (node === undefined || node === null) return undefined;
  if (isScalar(node)) return node.value;
  if (isCollection(node)) return node.toJSON();
  return node;
}

function same(a: unknown, b: unknown): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
}

function shown(value: unknown, show?: (value: any) => string): string {
  if (show) {
    // a value left out is the default, unless `show` names it better
    try {
      const text = show(value);
      if (text) return text;
    } catch {}
  }
  if (value === undefined || value === null) return "default";
  if (typeof value === "boolean") return value ? "On" : "Off";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "none";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

/// Sets `path` to `value`; `undefined` removes it, if it is there at all,
/// and the maps it leaves empty below the top: `per_ip: {}` is not a default.
function edit(doc: Document, path: Path, value: unknown) {
  if (value !== undefined) return doc.setIn(path, doc.createNode(value));
  if (read(doc, path.slice(0, -1)) === undefined) return;
  doc.deleteIn(path);
  for (let up = path.slice(0, -1); up.length > 1; up = up.slice(0, -1)) {
    const left = read(doc, up);
    if (!left || typeof left !== "object" || Array.isArray(left) || Object.keys(left).length) break;
    doc.deleteIn(up);
  }
}

function parse(text: string): Document {
  const doc = parseDocument(text || "{}\n");
  if (doc.errors.length) throw new Error(doc.errors[0].message);
  if (doc.contents === null) doc.contents = doc.createNode({}) as any;
  return doc;
}

class Config {
  ready = $state(false);
  /// Whose draft this is.
  user = "";
  error = $state("");
  version = $state(0);
  author = $state("");
  files = $state<Record<string, SharedFile>>({});
  /// Bumped whenever the draft changes, so that what reads it reads again.
  rev = $state(0);
  /// Settings changes; rule changes are worked out from the two files.
  private recorded = $state<Change[]>([]);
  private text = { settings: "", rules: "" };
  /// The deployed files as the draft prints them, before any change: what
  /// the draft is compared with, so that printing alone is no change.
  private printed = { settings: "", rules: "" };
  private base!: Record<Kind, Document>;
  private draft!: Record<Kind, Document>;

  async load() {
    try {
      const { body } = await call("GET", "/config");
      this.version = body.version;
      this.author = body.author;
      this.files = body.files;
      this.text = { settings: body.settings, rules: body.rules };
      this.base = { settings: parse(body.settings), rules: parse(body.rules) };
      this.reset();
      this.error = "";
      this.ready = true;
    } catch (e) {
      this.error = e instanceof Error ? e.message : String(e);
    }
  }

  private reset() {
    this.draft = { settings: parse(this.text.settings), rules: parse(this.text.rules) };
    this.printed = { settings: this.current("settings"), rules: this.current("rules") };
    this.recorded = [];
    this.rev++;
  }

  /// What the draft's settings hold at `path`.
  get(path: Path): any {
    void this.rev;
    return this.draft ? read(this.draft.settings, path) : undefined;
  }

  /// What the deployed settings hold at `path`.
  deployed(path: Path): any {
    return this.base ? read(this.base.settings, path) : undefined;
  }

  rules(path: Path): any {
    void this.rev;
    return this.draft ? read(this.draft.rules, path) : undefined;
  }

  deployedRules(path: Path): any {
    return this.base ? read(this.base.rules, path) : undefined;
  }

  /// Sets the settings at `path` (`undefined` removes it), and notes the
  /// change. What is compared with what was deployed is `value` unless
  /// `options.as` says otherwise (a field written as part of a larger value),
  /// and the deployed one is at `path` unless `options.before` gives it.
  set(path: Path, value: unknown, meta: Meta, options: SetOptions = {}) {
    this.write("settings", path, value);
    const key = options.key ?? path.join(".");
    const now = "as" in options ? options.as : value;
    const before = "before" in options ? options.before : read(this.base.settings, path);
    const others = this.recorded.filter((c) => c.key !== key);
    if (options.untracked || same(before, now)) {
      this.recorded = others;
    } else {
      const kept = this.recorded.find((c) => c.key === key);
      const from = kept?.from ?? shown(before, meta.show);
      this.recorded = [...others, { key, label: meta.label, where: meta.where, from, to: shown(now, meta.show), kind: "changed" }];
    }
    this.rev++;
  }

  /// Notes a change the settings' own diff would not name well: a site added or removed.
  note(change: Change, dropPrefix?: string) {
    this.recorded = [...this.recorded.filter((c) => c.key !== change.key && !(dropPrefix && c.key.startsWith(dropPrefix))), change];
    this.rev++;
  }

  forget(key: string) {
    this.recorded = this.recorded.filter((c) => c.key !== key);
    this.rev++;
  }

  setRules(path: Path, value: unknown) {
    this.write("rules", path, value);
    this.rev++;
  }

  /// The rules file as it would be with each value at its path; the draft stays as it is.
  rulesWith(changes: [Path, unknown][]): string {
    void this.rev;
    const doc = this.draft.rules.clone();
    for (const [path, value] of changes) edit(doc, path, value);
    return doc.toString({ lineWidth: 0 });
  }

  private write(kind: Kind, path: Path, value: unknown) {
    edit(this.draft[kind], path, value);
  }

  current(kind: Kind): string {
    void this.rev;
    return this.draft ? this.draft[kind].toString({ lineWidth: 0 }) : "";
  }

  /// The deployed file as the draft prints it.
  printedText(kind: Kind): string {
    return this.printed[kind];
  }

  /// Every change, for the review: the settings' as they were made, the
  /// rules' by comparing each site's lists, rule by rule.
  get changes(): Change[] {
    void this.rev;
    if (!this.draft) return [];
    return [...this.recorded, ...this.ruleChanges()];
  }

  get dirty(): boolean {
    void this.rev;
    return this.changes.length > 0 || this.current("settings") !== this.printed.settings || this.current("rules") !== this.printed.rules;
  }

  private ruleChanges(): Change[] {
    const lists: [string, string][] = [
      ["custom", "Custom rules"],
      ["rate_limits", "Rate limiting"],
      ["bots", "Bot rules"],
      ["cache", "Cache rules"],
    ];
    const changes: Change[] = [];
    const sites = new Set([...Object.keys(this.deployedRules(["sites"]) ?? {}), ...Object.keys(read(this.draft.rules, ["sites"]) ?? {})]);
    const groups: [string, Path][] = [["All sites", ["rules"]], ...[...sites].flatMap((site) => lists.map(([list]) => [site, ["sites", site, list]] as [string, Path]))];
    for (const [site, path] of groups) {
      const before: any[] = read(this.base.rules, path) ?? [];
      const after: any[] = read(this.draft.rules, path) ?? [];
      const listName = path[0] === "rules" ? "Rules" : lists.find(([l]) => l === path[2])![1];
      const where = `${site} · ${listName}`;
      const label = (rule: any) => rule.description || rule.id;
      for (const rule of after) {
        const old = before.find((r) => r.id === rule.id);
        if (!old) changes.push({ key: `rule:${where}:${rule.id}`, label: label(rule), where, kind: "added" });
        else if (!same(old, rule)) {
          const toggled = old.enabled !== false && rule.enabled === false ? "Turned off" : old.enabled === false && rule.enabled !== false ? "Turned on" : "";
          changes.push({ key: `rule:${where}:${rule.id}`, label: label(rule), where, kind: "changed", to: toggled || undefined });
        }
      }
      for (const rule of before.filter((r) => !after.some((a) => a.id === r.id))) {
        changes.push({ key: `rule:${where}:${rule.id}`, label: label(rule), where, kind: "removed" });
      }
      const order = (list: any[]) => list.map((r) => r.id).filter((id) => before.some((b) => b.id === id) && after.some((a) => a.id === id));
      if (!same(order(before), order(after))) changes.push({ key: `order:${where}`, label: "Order", where, kind: "changed" });
    }
    return changes;
  }

  discard() {
    this.reset();
  }

  /// Saves the draft as one version. Refused if another was saved meanwhile.
  async deploy(message: string) {
    const settings = this.current("settings");
    const rules = this.current("rules");
    const body: Record<string, string> = { message };
    if (settings !== this.printed.settings) body.settings = settings;
    if (rules !== this.printed.rules) body.rules = rules;
    if (!body.settings && !body.rules) return;
    try {
      // the version by its number: a proxy on the way may have made the ETag a weak one
      await call("PUT", "/config", { body, ifMatch: `"v${this.version}"` });
    } catch (e) {
      if (e instanceof ApiError && e.status === 412) throw new Error("Someone deployed another version meanwhile. Discard your changes to start from it.");
      throw e;
    }
    await this.load();
  }

  /// After a change saved outside the draft (a shared file): takes the new
  /// version as the base, keeping the draft when its settings and rules are
  /// the ones the draft started from.
  async rebase() {
    const { body } = await call("GET", "/config");
    if (body.settings !== this.text.settings || body.rules !== this.text.rules) return this.load();
    this.version = body.version;
    this.files = body.files;
  }
}

export const config = new Config();
