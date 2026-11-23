import { ERROR, INIT, NA, SKIPPED } from './signals/utils';

export type SignalValue<T> = T | typeof ERROR | typeof INIT | typeof NA | typeof SKIPPED;

/// Handed to the sensor by the proxy, per session.
export interface Config {
    /// Opaque session id; sent back in clear so the server can find the key.
    sid: string;
    /// base64url of the 32-byte key for this session.
    key: string;
    /// Server nonce, echoed inside the sealed payload.
    nonce: string;
    /// Where reports are POSTed. Same origin as the page.
    endpoint?: string;
    /// Milliseconds between heartbeats.
    interval?: number;
    /// Inputs the server picked; the answers depend on the real browser and GPU.
    challenge?: { text: string; seed: number };
    /// Present on a challenge page: the visitor is held until the server is satisfied.
    gate?: Puzzle;
}

/// A proof of work: `n` puzzles of `bits` difficulty over the server's salt.
export interface Puzzle {
    salt: string;
    bits: number;
    n: number;
}
