import type { Recorder } from './behavior';
import { fromBase64Url } from './crypto';
import { work } from './pow';
import { runProbes } from './probes';
import type { Puzzle } from './types';

// Runs the page a visitor is held on until the server lets them through. The page
// itself is plain HTML that shows one of a few states; this only switches between
// them, does the work the server asks for, and reports what happened.

type Send = (kind: string, extra: Record<string, unknown>) => Promise<any>;

const root = document.documentElement;
const show = (state: string) => root.setAttribute('data-s', state);

/// A pass that the browser does not keep would reload this page for ever.
function reloadedTooOften(): boolean {
    try {
        const now = Date.now();
        const recent = (JSON.parse(sessionStorage.getItem('_wr') ?? '[]') as number[]).filter(t => now - t < 60_000);
        recent.push(now);
        sessionStorage.setItem('_wr', JSON.stringify(recent));
        return recent.length > 3;
    } catch {
        return false;
    }
}

export function runGate(first: Puzzle, send: Send, recorder: Recorder, report: () => Promise<Record<string, unknown>>): void {
    const box = document.getElementById('cb');
    let puzzle = first;
    let moves = 0;
    let pointer = '';
    let shownAt = 0;
    let waiting = false;

    const solve = () => work(fromBase64Url(puzzle.salt), puzzle.bits, puzzle.n);

    const next = async (reply: any): Promise<void> => {
        const step = reply?.gate;
        if (!step) return show('error');
        if (step.s === 'probe') {
            // the server has more questions before it decides
            await next(await send('probe', { probes: await runProbes(step.p) }));
        } else if (step.s === 'pass') {
            if (!navigator.cookieEnabled || reloadedTooOften()) return show('error');
            show('success');
            setTimeout(() => location.reload(), 600);
        } else if (step.s === 'denied') {
            show('denied');
        } else {
            puzzle = step;
            show(step.s === 'retry' ? 'retry' : 'verify');
            shownAt = performance.now();
            waiting = true;
        }
    };

    const listen = (type: string, handler: (e: any) => void) =>
        window.addEventListener(type, handler, { passive: true, capture: true });
    // Only movement that goes somewhere counts: a pointer placed on the same spot
    // again and again has not travelled.
    let lastX = -1;
    let lastY = -1;
    listen('mousemove', (e: MouseEvent) => {
        if (e.clientX === lastX && e.clientY === lastY) return;
        lastX = e.clientX;
        lastY = e.clientY;
        moves += 1;
    });
    listen('pointerdown', (e: PointerEvent) => (pointer = e.pointerType));

    box?.addEventListener('click', async (e: MouseEvent) => {
        if (!waiting) return;
        waiting = false;
        const rect = box.getBoundingClientRect();
        const click = {
            trusted: e.isTrusted,
            // Space or Enter on the focused box arrives as a click without a position
            key: e.detail === 0,
            pointer,
            moves,
            x: e.clientX - rect.left,
            y: e.clientY - rect.top,
            w: rect.width,
            h: rect.height,
            after: Math.round(performance.now() - shownAt),
        };
        show('checking');
        try {
            await next(await send('gate', { click, behaviour: recorder.flush(), pow: await solve() }));
        } catch {
            show('error');
        }
    });

    (async () => {
        try {
            const [pow, rest] = [await solve(), await report()];
            await next(await send('init', { ...rest, pow }));
        } catch {
            show('error');
        }
    })();
}
