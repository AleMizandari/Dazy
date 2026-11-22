// ChaCha20-Poly1305 (RFC 8439) in plain JavaScript.
//
// Not WebCrypto on purpose: `crypto.subtle` does not exist on plain-HTTP pages,
// and a single hook on `importKey` would hand over the key.

function rotl(v: number, c: number): number {
    return (v << c) | (v >>> (32 - c));
}

function quarter(x: Uint32Array, a: number, b: number, c: number, d: number): void {
    x[a] = (x[a]! + x[b]!) | 0; x[d] = rotl(x[d]! ^ x[a]!, 16);
    x[c] = (x[c]! + x[d]!) | 0; x[b] = rotl(x[b]! ^ x[c]!, 12);
    x[a] = (x[a]! + x[b]!) | 0; x[d] = rotl(x[d]! ^ x[a]!, 8);
    x[c] = (x[c]! + x[d]!) | 0; x[b] = rotl(x[b]! ^ x[c]!, 7);
}

function le32(b: Uint8Array, i: number): number {
    return (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;
}

/// One 64-byte keystream block.
function block(key: Uint8Array, nonce: Uint8Array, counter: number): Uint8Array {
    const s = new Uint32Array(16);
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) s[4 + i] = le32(key, i * 4);
    s[12] = counter;
    for (let i = 0; i < 3; i++) s[13 + i] = le32(nonce, i * 4);

    const x = new Uint32Array(s);
    for (let i = 0; i < 10; i++) {
        quarter(x, 0, 4, 8, 12); quarter(x, 1, 5, 9, 13); quarter(x, 2, 6, 10, 14); quarter(x, 3, 7, 11, 15);
        quarter(x, 0, 5, 10, 15); quarter(x, 1, 6, 11, 12); quarter(x, 2, 7, 8, 13); quarter(x, 3, 4, 9, 14);
    }
    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++) {
        const v = (x[i]! + s[i]!) | 0;
        out[i * 4] = v; out[i * 4 + 1] = v >>> 8; out[i * 4 + 2] = v >>> 16; out[i * 4 + 3] = v >>> 24;
    }
    return out;
}

function leToBig(b: Uint8Array): bigint {
    let hex = '';
    for (let i = b.length - 1; i >= 0; i--) hex += b[i]!.toString(16).padStart(2, '0');
    return hex ? BigInt('0x' + hex) : 0n;
}

function poly1305(key: Uint8Array, msg: Uint8Array): Uint8Array {
    const r = leToBig(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
    const s = leToBig(key.subarray(16, 32));
    const p = (1n << 130n) - 5n;
    let acc = 0n;
    for (let i = 0; i < msg.length; i += 16) {
        const chunk = msg.subarray(i, Math.min(i + 16, msg.length));
        acc = ((acc + leToBig(chunk) + (1n << BigInt(8 * chunk.length))) * r) % p;
    }
    let tag = (acc + s) & ((1n << 128n) - 1n);
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
        out[i] = Number(tag & 0xffn);
        tag >>= 8n;
    }
    return out;
}

/// Returns `nonce | ciphertext | tag`. `aad` is authenticated but not encrypted.
export function seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
    const out = new Uint8Array(12 + plaintext.length + 16);
    out.set(nonce, 0);
    const ct = out.subarray(12, 12 + plaintext.length);
    for (let off = 0, counter = 1; off < plaintext.length; off += 64, counter++) {
        const ks = block(key, nonce, counter);
        const n = Math.min(64, plaintext.length - off);
        for (let i = 0; i < n; i++) ct[off + i] = plaintext[off + i]! ^ ks[i]!;
    }

    const pad = (n: number) => (16 - (n % 16)) % 16;
    const mac = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
    mac.set(aad, 0);
    mac.set(ct, aad.length + pad(aad.length));
    // both lengths as 64-bit little-endian; ours always fit in 32 bits
    const view = new DataView(mac.buffer);
    view.setUint32(mac.length - 16, aad.length, true);
    view.setUint32(mac.length - 8, ct.length, true);

    const oneTimeKey = block(key, nonce, 0).subarray(0, 32);
    out.set(poly1305(oneTimeKey, mac), 12 + plaintext.length);
    return out;
}

export function toBase64Url(bytes: Uint8Array): string {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array {
    const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

/// 53-bit string hash (cyrb53), as 14 hex chars. For fingerprint parts, not for security.
export function hash53(str: string, seed = 0): string {
    let h1 = 0xdeadbeef ^ seed;
    let h2 = 0x41c6ce57 ^ seed;
    for (let i = 0; i < str.length; i++) {
        const ch = str.charCodeAt(i);
        h1 = Math.imul(h1 ^ ch, 2654435761);
        h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, '0');
}
