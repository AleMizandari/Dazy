// Shared files: certificates and keys the settings name as `file:NAME`.

import { put } from "./api";
import { config } from "./config.svelte";

export function safeName(text: string): string {
  return text.replace(/^\*\./, "wildcard.").replace(/[^A-Za-z0-9._-]+/g, "-");
}

async function base64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(text);
}

/// Saves the files under their names as shared files: one version of its
/// own, saved at once, which the draft then starts from. A certificate and
/// its key go together, so that the proxy never reads one without the other.
export async function upload(files: [string, File][]) {
  const body: Record<string, string> = {};
  for (const [name, file] of files) body[name] = await base64(file);
  await put("/config/files", { files: body, message: `${files.map(([name]) => name).join(", ")} uploaded` }, { ifMatch: `"v${config.version}"` });
  await config.rebase();
}

export function certificateFiles(): string[] {
  return Object.entries(config.files)
    .filter(([, f]) => f.certificate)
    .map(([name]) => name);
}

/// Private keys for certificates: not the fleet's own ACME accounts and EAB keys.
export function keyFiles(): string[] {
  return Object.entries(config.files)
    .filter(([name, f]) => !f.certificate && !name.startsWith("acme-"))
    .map(([name]) => name);
}

/// Does a certificate for `names` serve `host`.
export function covers(names: string[], host: string): boolean {
  return names.some((name) => name === host || (name.startsWith("*.") && !host.startsWith("*.") && host.slice(host.indexOf(".")) === name.slice(1)));
}

/// The hosts a shared certificate file does not serve.
export function uncovered(file: string, hosts: string[]): string[] {
  const names = config.files[file]?.certificate?.names ?? [];
  return hosts.filter((host) => !covers(names, host));
}
