import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { work } from '../dist/test/pow.mjs';

/// The server's check, as in crates/security/src/challenge.rs.
function leadingZeroBits(salt, puzzle, counter) {
    const head = Buffer.alloc(8);
    head.writeUInt32BE(counter, 0);
    head.writeUInt32BE(puzzle, 4);
    const digest = createHash('sha256').update(head).update(salt).digest();
    return Math.clz32(digest.readUInt32BE(0));
}

test('solutions satisfy the server', async () => {
    const salt = new Uint8Array(16).map((_, i) => i * 17 + 3);
    const counters = await work(salt, 12, 8);
    assert.equal(counters.length, 8);
    counters.forEach((counter, puzzle) => {
        assert.ok(leadingZeroBits(salt, puzzle, counter) >= 12, `puzzle ${puzzle}`);
        // the first counter that works, so nothing was skipped
        for (let c = 0; c < counter; c++) assert.ok(leadingZeroBits(salt, puzzle, c) < 12);
    });
});

test('default difficulty is quick', async () => {
    const started = performance.now();
    await work(crypto.getRandomValues(new Uint8Array(16)), 19, 8);
    const took = performance.now() - started;
    console.log(`8 puzzles of 19 bits: ${took.toFixed(0)} ms`);
    assert.ok(took < 10_000);
});
