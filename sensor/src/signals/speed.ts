// How fast is this machine, really? A browser that says it is a mid-range phone
// but computes like a server is not on a phone. Reported raw; the server compares
// it with the device the client claims to be.

const ROUNDS = 3;
const INTEGER_STEPS = 600_000;
const FLOAT_STEPS = 200_000;

function integerWork(): number {
    let x = 0x9e3779b9;
    for (let i = 0; i < INTEGER_STEPS; i++) {
        x ^= x << 13;
        x ^= x >>> 17;
        x ^= x << 5;
        x = Math.imul(x, 2654435761);
    }
    return x;
}

function floatWork(): number {
    let acc = 0;
    for (let i = 1; i <= FLOAT_STEPS; i++) acc += Math.sqrt(i) * Math.sin(i) / Math.log(i + 1);
    return acc;
}

/// Best of a few rounds: the fastest one is the least disturbed by other work.
function best(work: () => number): number {
    let fastest = Infinity;
    for (let i = 0; i < ROUNDS; i++) {
        const t0 = performance.now();
        work();
        fastest = Math.min(fastest, performance.now() - t0);
    }
    return Math.round(fastest * 1000) / 1000;
}

/// Smallest step the clock makes. Browsers coarsen it differently, and privacy
/// modes much more, which also says how far to trust the timings above.
function timerStep(): number {
    let smallest = Infinity;
    let last = performance.now();
    for (let i = 0; i < 2000 && smallest > 0.001; i++) {
        const now = performance.now();
        if (now > last) {
            smallest = Math.min(smallest, now - last);
            last = now;
        }
    }
    return smallest === Infinity ? -1 : Math.round(smallest * 1000) / 1000;
}

export function speed() {
    return {
        // milliseconds for a fixed amount of work; lower is faster
        integerMs: best(integerWork),
        floatMs: best(floatWork),
        timerStepMs: timerStep(),
    };
}
