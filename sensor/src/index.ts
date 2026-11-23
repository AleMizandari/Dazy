import { Recorder } from './behavior';
import { solve } from './challenge';
import { collect } from './collect';
import { fromBase64Url, seal, toBase64Url } from './crypto';
import { runGate } from './gate';
import { callers, watchCallers } from './signals/callers';
import type { Config } from './types';

const WIRE_VERSION = 1;
const DEFAULT_ENDPOINT = '/__waf/b';
const DEFAULT_INTERVAL_MS = 30_000;
/// The first heartbeat comes early: it carries the first real interaction.
const FIRST_BEAT_MS = 5000;
/// A tab left open all day should not report forever.
const MAX_BEATS = 40;
/// Each heartbeat waits twice as long as the one before, up to this.
const MAX_INTERVAL_MS = 300_000;

// Must be read while the script is executing; it is null afterwards.
const ownTag = document.currentScript as HTMLScriptElement | null;

/// Passed in by the wrapper the build puts around this script. The proxy writes the
/// page's config there; left as it is, the config is read from the tag's
/// `data-config` instead. Either way it is base64url-encoded JSON.
declare const __WAF_C__: string;
const INLINE_CONFIG = __WAF_C__;

/// Baked into this build of the script and different in every build. Reports are
/// sealed under it before they are sealed under the session key, so a report can
/// only be produced by code taken from the exact build the server handed out.
declare const __VARIANT_KEY__: string;
const VARIANT_KEY = fromBase64Url(__VARIANT_KEY__);

function parseConfig(encoded: string | undefined): Config | null {
    try {
        const cfg = JSON.parse(new TextDecoder().decode(fromBase64Url(encoded ?? ''))) as Config;
        const valid = /^[A-Za-z0-9_-]{8,128}$/.test(cfg.sid) && fromBase64Url(cfg.key).length === 32 && typeof cfg.nonce === 'string';
        return valid ? cfg : null;
    } catch {
        return null;
    }
}

function whenReady(run: () => void): void {
    const idle = () => {
        const ric = (window as any).requestIdleCallback as ((cb: () => void, o: { timeout: number }) => void) | undefined;
        // Collection must never compete with the page's own startup work
        if (ric) ric(run, { timeout: 2000 });
        else setTimeout(run, 50);
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', idle, { once: true });
    else idle();
}

function main(): void {
    const cfg = parseConfig(INLINE_CONFIG) ?? parseConfig(ownTag?.dataset.config);
    if (!cfg) return;

    const endpoint = cfg.endpoint ?? DEFAULT_ENDPOINT;
    const started = Date.now();
    const recorder = new Recorder();
    recorder.start();
    watchCallers();

    // The server may replace these in any response, so a captured key soon stops working.
    let key = fromBase64Url(cfg.key);
    let nonce = cfg.nonce;
    let interval = cfg.interval ?? DEFAULT_INTERVAL_MS;
    let seq = 0;
    let beats = 0;
    let stopped = false;
    let initSent = false;

    /// `version.sid.seq.sealed`. The session id and sequence number are readable so the
    /// server can find the key, and are authenticated so they cannot be swapped.
    const pack = (kind: string, extra: Record<string, unknown>): string => {
        seq += 1;
        const payload = {
            v: WIRE_VERSION,
            kind,
            seq,
            nonce,
            time: Date.now(),
            uptime: Date.now() - started,
            path: location.pathname,
            ...extra,
        };
        const encoder = new TextEncoder();
        const aad = encoder.encode(`${cfg.sid}.${seq}`);
        const nonce12 = () => crypto.getRandomValues(new Uint8Array(12));
        const inner = seal(VARIANT_KEY, nonce12(), aad, encoder.encode(JSON.stringify(payload)));
        const sealed = seal(key, nonce12(), aad, inner);
        return `${WIRE_VERSION}.${cfg.sid}.${seq}.${toBase64Url(sealed)}`;
    };

    const post = async (kind: string, extra: Record<string, unknown>): Promise<any> => {
        try {
            const res = await fetch(endpoint, {
                method: 'POST',
                body: pack(kind, extra),
                headers: { 'Content-Type': 'text/plain' },
                credentials: 'same-origin',
                cache: 'no-store',
                keepalive: true,
            });
            if (!res.ok) return null;
            const reply = await res.json();
            if (typeof reply.key === 'string' && fromBase64Url(reply.key).length === 32) key = fromBase64Url(reply.key);
            if (typeof reply.nonce === 'string') nonce = reply.nonce;
            if (typeof reply.interval === 'number' && reply.interval >= 1000) interval = reply.interval;
            if (reply.stop === true) stopped = true;
            return reply;
        } catch {
            // A failed report is the server's signal; the page must not notice.
            return null;
        }
    };

    // A heartbeat is only sent when there is something new to say. An idle tab costs
    // the server nothing, and a busy one reports less and less often.
    let reportedCalls = 0;
    const beat = (delay: number, next: number): void => {
        setTimeout(async () => {
            if (stopped || beats >= MAX_BEATS) return;
            const seen = callers();
            const news = recorder.pending > 0 || seen.calls !== reportedCalls;
            if (news && document.visibilityState === 'visible') {
                beats += 1;
                reportedCalls = seen.calls;
                await post('beat', { behaviour: recorder.flush(), callers: seen });
                beat(Math.min(next, MAX_INTERVAL_MS), Math.min(next * 2, MAX_INTERVAL_MS));
            } else {
                beat(next, next);
            }
        }, delay);
    };

    const firstReport = async (): Promise<Record<string, unknown>> => {
        const t0 = performance.now();
        const signals = await collect();
        const challenge = cfg.challenge ? solve(cfg.challenge) : undefined;
        return { signals, challenge, collectMs: Math.round(performance.now() - t0), behaviour: recorder.flush() };
    };

    if (cfg.gate) {
        // A challenge page: nothing else is waiting to load, and the visitor is
        runGate(cfg.gate, post, recorder, firstReport);
        return;
    }

    whenReady(async () => {
        await post('init', await firstReport());
        initSent = true;
        beat(Math.min(FIRST_BEAT_MS, interval), interval);
    });

    // Leaving or backgrounding the page: hand over what was recorded since the last beat.
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState !== 'hidden' || stopped || !initSent || recorder.pending === 0) return;
        try {
            navigator.sendBeacon?.(endpoint, pack('hide', { behaviour: recorder.flush() }));
        } catch {
            // same as above
        }
    });
}

main();
