// Proof of work: for each puzzle, find a counter whose SHA-256, taken together with
// the puzzle's number and the server's salt, starts with a given number of zero bits.
// Costs a browser a fraction of a second, and a flood of requests that much each.

import { search } from './kernel';

/// Hashes tried between two pauses; adjusted as the work goes.
let slice = 4096;

/// Lets the page breathe. Not a timer: those are slowed down in background tabs.
function pause(): Promise<void> {
    return new Promise(resolve => {
        const channel = new MessageChannel();
        channel.port1.onmessage = () => {
            channel.port1.close();
            resolve();
        };
        channel.port2.postMessage(0);
    });
}

/// The counters that solve `count` puzzles, in order.
export async function work(salt: Uint8Array, bits: number, count: number): Promise<number[]> {
    // counter | puzzle number | salt, then SHA-256 padding for a 24-byte message
    const block = new Int32Array(16);
    const view = new DataView(salt.buffer, salt.byteOffset, 16);
    for (let i = 0; i < 4; i++) block[2 + i] = view.getInt32(i * 4);
    block[6] = 0x80000000 | 0;
    block[15] = 192;

    const shift = 32 - bits;
    const found: number[] = [];
    for (let puzzle = 0; puzzle < count; puzzle++) {
        block[1] = puzzle;
        let from = 0;
        let answer = -1;
        while (answer < 0) {
            const started = performance.now();
            answer = search(block, shift, from, from + slice);
            from += slice;
            // aim for slices of about 20 ms, whatever the device
            const took = performance.now() - started;
            if (answer < 0 && took < 10) slice *= 2;
            else if (took > 40 && slice > 1024) slice /= 2;
            await pause();
        }
        found.push(answer);
    }
    return found;
}
