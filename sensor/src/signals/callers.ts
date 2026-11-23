// Who is calling into the page? Automation frameworks run their own code here, and
// that code shows up in the call stack: Puppeteer and Playwright name their injected
// scripts, and anything sent over the DevTools protocol has no script URL at all.
//
// To see the callers, three document lookups are wrapped for the first few seconds
// of the page and the first calls only, then put back exactly as they were.

const WATCH_MS = 10_000;
const MAX_CALLS = 60;
const METHODS = ['querySelector', 'querySelectorAll', 'getElementById'] as const;

// Order is part of the wire format: append only.
// Written as strings, not regex literals: the build can hide a string, not a literal.
const PATTERNS: [string, RegExp][] = [
    ['puppeteer', new RegExp('pptr:|__puppeteer_evaluation_script__|puppeteer', 'i')],
    ['playwright', new RegExp('playwright|UtilityScript|__pw|injectedScript', 'i')],
    ['selenium', new RegExp('selenium|webdriver|\\$cdc_|callFunction@|executeScript', 'i')],
    ['phantom', new RegExp('phantomjs|nightmare|slimer', 'i')],
];

/// A frame like `at <anonymous>:1:23` with no file or URL: code that was typed into
/// the DevTools console or pushed in by a tool driving the browser.
const ANONYMOUS_FRAME = new RegExp('^\\s*at (?:[\\w.$<>]+ \\()?<anonymous>:\\d+:\\d+\\)?$', 'm');

export interface Callers {
    /// Calls inspected.
    calls: number;
    /// Calls that came from code with no script URL.
    anonymous: number;
    /// Names of the frameworks whose traces were seen.
    frameworks: string[];
    /// Still wrapping (the summary may grow in a later report).
    watching: boolean;
}

const state: Callers = { calls: 0, anonymous: 0, frameworks: [], watching: false };
let restore: (() => void) | null = null;

function inspect(): void {
    state.calls += 1;
    const stack = new Error().stack ?? '';
    // the first two frames are this function and the wrapper
    const callers = stack.split('\n').slice(3).join('\n');
    if (ANONYMOUS_FRAME.test(callers)) state.anonymous += 1;
    for (const [name, pattern] of PATTERNS) {
        if (pattern.test(callers) && !state.frameworks.includes(name)) state.frameworks.push(name);
    }
    if (state.calls >= MAX_CALLS) restore?.();
}

export function watchCallers(): void {
    if (restore || state.calls > 0) return;
    const doc = Document.prototype as any;
    const originals = METHODS.map(name => doc[name]);
    METHODS.forEach((name, i) => {
        const original = originals[i];
        doc[name] = function (this: Document, ...args: unknown[]) {
            try {
                inspect();
            } catch {
                // never let the watch break the page's own lookup
            }
            return original.apply(this, args);
        };
    });
    state.watching = true;
    restore = () => {
        METHODS.forEach((name, i) => {
            doc[name] = originals[i];
        });
        state.watching = false;
        restore = null;
    };
    setTimeout(() => restore?.(), WATCH_MS);
}

export function callers(): Callers {
    return { ...state, frameworks: [...state.frameworks] };
}
