// Records how the page is being used, as raw samples. No verdict is formed here:
// the numbers go to the server, which does the judging.
//
// Privacy: key presses are recorded as timings only. Which key was pressed, and
// anything typed into the page, never leaves the browser.

const MAX_MOUSE = 300;
const MAX_CLICKS = 40;
const MAX_KEYS = 80;
const MAX_SCROLL = 60;
const MAX_TOUCH = 120;

export interface Behaviour {
    /// Milliseconds since the sensor started; all sample times use the same clock.
    t: number;
    /// Cumulative since the page loaded.
    counts: Record<string, number>;
    firstInteraction: number | null;
    /// Flat triples: time, x, y.
    mouse: number[];
    /// Flat: time, x, y, trusted (1/0).
    clicks: number[];
    /// Flat pairs: time of key down, hold duration.
    keys: number[];
    /// Flat pairs: time, deltaY.
    scroll: number[];
    /// Flat: time, x, y, phase (0 start, 1 move, 2 end).
    touch: number[];
}

/// Keeps the newest samples: what happened just before a click matters most.
function push(buffer: number[], max: number, width: number, ...values: number[]): void {
    buffer.push(...values);
    if (buffer.length > max * width) buffer.splice(0, (max * width) / 2);
}

export class Recorder {
    private readonly origin = performance.now();
    private counts: Record<string, number> = {
        mousemove: 0, click: 0, keydown: 0, keyup: 0, wheel: 0,
        touchstart: 0, touchmove: 0, touchend: 0,
        // events not produced by a real input device
        untrusted: 0,
        // events that arrived while the tab was not visible
        hidden: 0,
    };
    private firstInteraction: number | null = null;
    private mouse: number[] = [];
    private clicks: number[] = [];
    private keys: number[] = [];
    private scroll: number[] = [];
    private touch: number[] = [];
    /// Key down times by physical key, to measure holds. Never sent.
    private down = new Map<string, number>();
    private fresh = 0;

    private now(): number {
        return Math.round(performance.now() - this.origin);
    }

    private seen(event: Event): number {
        const t = this.now();
        this.counts[event.type] = (this.counts[event.type] ?? 0) + 1;
        if (!event.isTrusted) this.counts.untrusted! += 1;
        if (document.visibilityState !== 'visible') this.counts.hidden! += 1;
        if (this.firstInteraction === null) this.firstInteraction = t;
        this.fresh += 1;
        return t;
    }

    start(): void {
        const on = (type: string, handler: (e: any) => void) =>
            window.addEventListener(type, handler, { passive: true, capture: true });

        on('mousemove', (e: MouseEvent) => push(this.mouse, MAX_MOUSE, 3, this.seen(e), e.clientX | 0, e.clientY | 0));
        on('click', (e: MouseEvent) =>
            push(this.clicks, MAX_CLICKS, 4, this.seen(e), e.clientX | 0, e.clientY | 0, e.isTrusted ? 1 : 0));
        on('keydown', (e: KeyboardEvent) => {
            const t = this.seen(e);
            if (!e.repeat) this.down.set(e.code, t);
        });
        on('keyup', (e: KeyboardEvent) => {
            const t = this.seen(e);
            const pressed = this.down.get(e.code);
            if (pressed !== undefined) {
                this.down.delete(e.code);
                push(this.keys, MAX_KEYS, 2, pressed, t - pressed);
            }
        });
        on('wheel', (e: WheelEvent) => push(this.scroll, MAX_SCROLL, 2, this.seen(e), Math.round(e.deltaY)));
        const touch = (phase: number) => (e: TouchEvent) => {
            const t = this.seen(e);
            const point = e.changedTouches[0];
            if (point) push(this.touch, MAX_TOUCH, 4, t, point.clientX | 0, point.clientY | 0, phase);
        };
        on('touchstart', touch(0));
        on('touchmove', touch(1));
        on('touchend', touch(2));
    }

    /// Events recorded since the last flush.
    get pending(): number {
        return this.fresh;
    }

    /// Hands over the samples collected since the last call.
    flush(): Behaviour {
        const out: Behaviour = {
            t: this.now(),
            counts: { ...this.counts },
            firstInteraction: this.firstInteraction,
            mouse: this.mouse,
            clicks: this.clicks,
            keys: this.keys,
            scroll: this.scroll,
            touch: this.touch,
        };
        this.mouse = [];
        this.clicks = [];
        this.keys = [];
        this.scroll = [];
        this.touch = [];
        this.fresh = 0;
        return out;
    }
}
