import { solve } from './challenge';
import { FEATURE_TESTS } from './features';

// Follow-up questions on a challenge page. The server decides what to ask after
// seeing the first report, and asks something different every time. This only
// runs the probes and returns raw answers; the server knows what they should be.

/// What the server can ask for in one round.
export interface ProbeRequest {
    /// Indexes of feature tests to run.
    f?: number[];
    /// Check whether something is listening on the DevTools protocol.
    d?: number;
    /// Milliseconds to wait on a timer, measured with two clocks.
    t?: number;
    /// Draw the first picture again, and one from a fresh seed.
    c?: { text: string; seed: number; fresh: number };
}

/// A listener on the DevTools protocol, which is how automation tools drive a
/// browser, makes the browser prepare everything that is logged for sending. An
/// error's stack trace is otherwise only built when something reads it, and the
/// page never does. Two ways to notice: current Chrome calls the trace formatter,
/// older versions read the `stack` property.
function protocolListening(): boolean {
    let read = false;
    const errors = Error as any;
    const formatter = errors.prepareStackTrace;
    try {
        errors.prepareStackTrace = () => {
            read = true;
            return '';
        };
        console.debug(new Error());
        const bait = new Error();
        Object.defineProperty(bait, 'stack', {
            get() {
                read = true;
                return '';
            },
        });
        console.debug(bait);
    } catch {
        // a broken console says nothing either way
    } finally {
        errors.prepareStackTrace = formatter;
    }
    return read;
}

/// How long a timer really took, by the page clock and by the wall clock.
function clocks(wait: number): Promise<number[]> {
    const page = performance.now();
    const wall = Date.now();
    return new Promise(resolve => setTimeout(() => resolve([performance.now() - page, Date.now() - wall]), wait));
}

export async function runProbes(request: ProbeRequest): Promise<Record<string, unknown>> {
    const answers: Record<string, unknown> = {};
    if (request.f) {
        answers.f = request.f
            .map(index => {
                try {
                    return FEATURE_TESTS[index]!() ? '1' : '0';
                } catch {
                    return '0';
                }
            })
            .join('');
    }
    if (request.d) answers.d = protocolListening();
    if (request.c) {
        const draw = (seed: number) => {
            try {
                return solve({ text: request.c!.text, seed }).canvas;
            } catch {
                return 'ERROR';
            }
        };
        answers.c = [draw(request.c.seed), draw(request.c.fresh)];
    }
    if (request.t) answers.t = await clocks(request.t);
    return answers;
}
