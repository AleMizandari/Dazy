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

/// Saves `file` as the shared file `name`: a version of its own, saved at
/// once, which the draft then starts from.
export async function upload(name: string, file: File) {
  await put(`/config/files/${encodeURIComponent(name)}`, { base64: await base64(file), message: `${name} uploaded` }, { ifMatch: `"v${config.version}"` });
  await config.rebase();
}

export function certificateFiles(): string[] {
  return Object.entries(config.files)
    .filter(([, f]) => f.certificate)
    .map(([name]) => name);
}

export function keyFiles(): string[] {
  return Object.entries(config.files)
    .filter(([, f]) => !f.certificate)
    .map(([name]) => name);
}
