// The sites of the shared settings, and reading and writing one site's
// settings by its name, which stays when sites are added or removed.

import { config, type Meta, type Path } from "./config.svelte";

export interface Site {
  index: number;
  name: string;
  /// Its first host: what it is shown as.
  title: string;
  hosts: string[];
  raw: any;
}

export function nameOf(raw: any): string {
  return raw?.name ?? raw?.hosts?.[0] ?? "default";
}

function list(raw: any[] | undefined): Site[] {
  return (raw ?? []).map((site, index) => ({ index, name: nameOf(site), title: site.hosts?.[0] ?? nameOf(site), hosts: site.hosts ?? [], raw: site }));
}

export function allSites(): Site[] {
  return list(config.get(["sites"]));
}

export function deployedSites(): Site[] {
  return list(config.deployed(["sites"]));
}

export function findSite(name: string): Site | undefined {
  return allSites().find((s) => s.name === name);
}

/// A site's settings, by its name.
export class SiteSettings {
  constructor(public name: string) {}

  get site(): Site | undefined {
    return findSite(this.name);
  }

  private deployedIndex(): number {
    return deployedSites().find((s) => s.name === this.name)?.index ?? -1;
  }

  get(path: Path, fallback?: unknown): any {
    const site = this.site;
    const value = site ? config.get(["sites", site.index, ...path]) : undefined;
    return value === undefined ? fallback : value;
  }

  deployed(path: Path): any {
    const index = this.deployedIndex();
    return index < 0 ? undefined : config.deployed(["sites", index, ...path]);
  }

  set(path: Path, value: unknown, label: string, section: string, show?: (value: any) => string) {
    const site = this.site;
    if (!site) return;
    const isNew = this.deployedIndex() < 0;
    config.set(["sites", site.index, ...path], value, { label, where: `${site.title} · ${section}`, show } satisfies Meta, {
      key: `site:${this.name}:${path.join(".")}`,
      before: this.deployed(path),
      untracked: isNew,
    });
  }

  /// A field of the site's content inspection, which may be written as a
  /// mode alone (`waap: detect`) or as the settings that differ.
  waap(field: string): any {
    const waap = this.get(["waap"]);
    if (typeof waap === "string") return field === "mode" ? waap : undefined;
    return waap?.[field];
  }

  setWaap(field: string, value: unknown, label: string, show?: (value: any) => string) {
    const site = this.site;
    if (!site) return;
    const current = this.get(["waap"]);
    const waap: Record<string, unknown> = typeof current === "string" ? { mode: current } : { ...(current ?? {}) };
    if (value === undefined) delete waap[field];
    else waap[field] = value;
    const keys = Object.keys(waap);
    const written = keys.length === 0 ? undefined : keys.length === 1 && keys[0] === "mode" ? waap.mode : waap;
    const deployed = this.deployed(["waap"]);
    const before = typeof deployed === "string" ? (field === "mode" ? deployed : undefined) : deployed?.[field];
    config.set(["sites", site.index, "waap"], written, { label, where: `${site.title} · WAF`, show }, { key: `site:${this.name}:waap.${field}`, as: value, before, untracked: this.deployedIndex() < 0 });
  }
}

/// A fleet-wide setting: the same for every site.
export function setFleet(path: Path, value: unknown, label: string, section: string, show?: (value: any) => string) {
  config.set(path, value, { label, where: `All sites · ${section}`, show });
}

export function fleet(path: Path, fallback?: unknown): any {
  const value = config.get(path);
  return value === undefined ? fallback : value;
}

/// What content inspection does on a site, all told: off without a `waap` section.
export function wafMode(raw: any): "off" | "detect" | "prevent" {
  if (!config.get(["waap"])) return "off";
  const own = typeof raw?.waap === "string" ? raw.waap : raw?.waap?.mode;
  return own ?? config.get(["waap", "mode"]) ?? "prevent";
}

export function upstreamAddr(upstream: any): string {
  return typeof upstream === "string" ? upstream : upstream?.addr ?? "";
}

export function upstreamWeight(upstream: any): number {
  return typeof upstream === "string" ? 1 : upstream?.weight ?? 1;
}

/// The name of a shared file a setting names as `file:NAME`.
export function fileName(reference: string | undefined): string | null {
  return reference?.startsWith("file:") ? reference.slice(5) : null;
}

/// The shared file the fleet keeps an automatic certificate for `host` in.
export function autoFile(host: string | undefined): string | null {
  return host ? `auto-${host}.crt` : null;
}

/// The site's certificate, as `GET /config` describes the shared file.
export function certificateOf(raw: any) {
  const name = raw?.tls?.auto ? autoFile(raw?.hosts?.[0]) : fileName(raw?.tls?.cert);
  return name ? (config.files[name]?.certificate ?? null) : null;
}
