// How times, lengths and sizes are written on the pages.

export function now(): number {
  return Math.floor(Date.now() / 1000);
}

/// "2 min ago", "yesterday", "3 months ago".
export function ago(time: number | null | undefined): string {
  if (!time) return "—";
  const s = now() - time;
  if (s < 60) return "now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 2 * 86400) return "yesterday";
  if (s < 30 * 86400) return `${Math.floor(s / 86400)} days ago`;
  if (s < 365 * 86400) {
    const months = Math.floor(s / (30 * 86400));
    return months === 1 ? "a month ago" : `${months} months ago`;
  }
  return new Date(time * 1000).toLocaleDateString();
}

/// "4 h 12 min", "48 min", "30 s".
export function left(secs: number): string {
  if (secs < 60) return `${secs} s`;
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (h >= 48) return `${Math.floor(h / 24)} days`;
  return h ? (m ? `${h} h ${m} min` : `${h} h`) : `${m} min`;
}

/// A length of time as a select offers it: "30 minutes", "1 day".
export function span(secs: number): string {
  if (secs === 0) return "none";
  if (secs % 86400 === 0) return secs === 86400 ? "1 day" : `${secs / 86400} days`;
  if (secs % 3600 === 0) return secs === 3600 ? "1 hour" : `${secs / 3600} hours`;
  if (secs % 60 === 0) return secs === 60 ? "1 minute" : `${secs / 60} minutes`;
  return `${secs} seconds`;
}

export function spans(list: number[], current?: number): [number, string][] {
  const all = current === undefined || list.includes(current) ? list : [...list, current].sort((a, b) => a - b);
  return all.map((s) => [s, span(s)]);
}

/// "in 80 days", "in 6 h".
export function until(time: number | null | undefined): string {
  if (!time) return "never";
  const s = time - now();
  if (s <= 0) return "expired";
  if (s < 3600) return `in ${Math.ceil(s / 60)} min`;
  if (s < 86400) return `in ${Math.floor(s / 3600)} h`;
  return `in ${Math.floor(s / 86400)} days`;
}

export function bytes(n: number): string {
  if (n >= 1 << 30 && n % (1 << 30) === 0) return `${n / (1 << 30)} GB`;
  if (n >= 1 << 20 && n % (1 << 20) === 0) return `${n / (1 << 20)} MB`;
  if (n >= 1 << 10 && n % (1 << 10) === 0) return `${n / (1 << 10)} KB`;
  return `${n} B`;
}

/// "1 MB", "512 KB", "2000000" as a number of bytes, or NaN.
export function parseBytes(text: string): number {
  const m = text.trim().match(/^(\d+(?:\.\d+)?)\s*(b|kb|k|mb|m|gb|g)?$/i);
  if (!m) return NaN;
  const unit = (m[2] ?? "b").toLowerCase()[0];
  return Math.round(Number(m[1]) * ({ b: 1, k: 1 << 10, m: 1 << 20, g: 1 << 30 } as Record<string, number>)[unit]);
}

export function daysLeft(notAfter: number): number {
  return Math.floor((notAfter - now()) / 86400);
}

export const capitalize = (s: string | undefined | null) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");

/// An IP address, or a network as address/prefix.
export function isNetwork(text: string): boolean {
  const [ip, prefix, ...rest] = text.split("/");
  if (rest.length || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) return v4.slice(1).every((o) => +o <= 255) && (prefix === undefined || +prefix <= 32);
  if (!ip.includes(":") || !/^[0-9a-fA-F:.]+$/.test(ip)) return false;
  try {
    new URL(`http://[${ip}]/`);
  } catch {
    return false;
  }
  return prefix === undefined || +prefix <= 128;
}
