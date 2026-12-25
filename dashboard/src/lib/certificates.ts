// The fleet's automatic certificates: which sites have one, how it stands,
// and the authorities they come from.
import { get } from "./api";
import { config } from "./config.svelte";
import { allSites, certificateOf } from "./sites";

export interface Failure {
  error: string;
  retry_at: number;
  failures: number;
}

export interface Wanted {
  /// The name it is kept under: the site's first hostname.
  first: string;
  hosts: string[];
  /// The site's name, or none for the dashboard's own.
  site: string | null;
  /// In the form `certificateOf` and `CertBadge` read.
  raw: any;
}

export function wanted(): Wanted[] {
  const out: Wanted[] = allSites()
    .filter((s) => s.raw?.tls?.auto)
    .map((s) => ({ first: s.hosts[0], hosts: s.hosts, site: s.name, raw: s.raw }));
  const dashboard = config.get(["dashboard"]);
  if (dashboard?.tls?.auto && dashboard.host) out.push({ first: dashboard.host, hosts: [dashboard.host], site: null, raw: { hosts: [dashboard.host], tls: { auto: true } } });
  return out;
}

export async function failures(): Promise<Record<string, Failure>> {
  return (await get("/certificates")).failures ?? {};
}

/// When the fleet renews a certificate: two thirds into its life.
export function renewsAt(raw: any): number | null {
  const cert = certificateOf(raw);
  return cert?.not_before && cert?.not_after ? cert.not_before + Math.floor(((cert.not_after - cert.not_before) * 2) / 3) : null;
}

export function date(time: number): string {
  return new Date(time * 1000).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
}

export interface Authority {
  directory: string;
  eab?: { kid: string; hmac: string };
}

export const AUTHORITIES: [string, string][] = [
  ["letsencrypt", "Let’s Encrypt"],
  ["zerossl", "ZeroSSL"],
  ["google", "Google Trust Services"],
  ["letsencrypt-staging", "Let’s Encrypt (staging)"],
];

export function authorityName(directory: string): string {
  return AUTHORITIES.find(([d]) => d === directory)?.[1] ?? directory;
}

/// The authorities asked, in turn; Let's Encrypt when none are set.
export function authorities(): { list: Authority[]; implicit: boolean } {
  const set: Authority[] | undefined = config.get(["acme", "authorities"]);
  return set?.length ? { list: set, implicit: false } : { list: [{ directory: "letsencrypt" }], implicit: true };
}
