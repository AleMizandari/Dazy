import assert from 'node:assert/strict';
import { createDecipheriv, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { fromBase64Url, hash53, seal, toBase64Url } from '../dist/test/crypto.mjs';

const hex = s => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'));

/// What the server will do: open a sealed message with a standard implementation.
function open(key, sealed, aad) {
    const d = createDecipheriv('chacha20-poly1305', key, sealed.subarray(0, 12), { authTagLength: 16 });
    d.setAAD(aad);
    d.setAuthTag(sealed.subarray(sealed.length - 16));
    return Buffer.concat([d.update(sealed.subarray(12, sealed.length - 16)), d.final()]);
}

test('matches the RFC 8439 test vector', () => {
    const key = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const nonce = hex('070000004041424344454647');
    const aad = hex('50515253c0c1c2c3c4c5c6c7');
    const text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const sealed = seal(key, nonce, aad, new TextEncoder().encode(text));
    assert.equal(Buffer.from(sealed.subarray(12, 28)).toString('hex'), 'd31a8d34648e60db7b86afbc53ef7ec2');
    assert.equal(Buffer.from(sealed.subarray(sealed.length - 16)).toString('hex'), '1ae10b594f09e26a7e902ecbd0600691');
});

test('a standard implementation opens what the sensor seals', () => {
    // sizes around the 16-byte MAC and 64-byte cipher block boundaries
    for (const size of [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1000, 20_000]) {
        for (const aadSize of [0, 5, 16, 33]) {
            const key = randomBytes(32);
            const nonce = randomBytes(12);
            const aad = randomBytes(aadSize);
            const plain = randomBytes(size);
            const sealed = seal(key, nonce, aad, plain);
            assert.deepEqual(open(key, sealed, aad), plain, `size ${size}, aad ${aadSize}`);
        }
    }
});

test('tampering is rejected', () => {
    const key = randomBytes(32);
    const aad = Buffer.from('sid.1');
    const sealed = seal(key, randomBytes(12), aad, Buffer.from('{"kind":"init"}'));
    const flipped = Uint8Array.from(sealed);
    flipped[14] ^= 1;
    assert.throws(() => open(key, flipped, aad));
    assert.throws(() => open(key, sealed, Buffer.from('sid.2')));
    assert.throws(() => open(randomBytes(32), sealed, aad));
});

test('base64url round trip', () => {
    for (const size of [0, 1, 2, 3, 4, 100, 40_000]) {
        const bytes = randomBytes(size);
        const text = toBase64Url(bytes);
        assert.match(text, /^[A-Za-z0-9_-]*$/);
        assert.equal(text, bytes.toString('base64url'));
        assert.deepEqual(Buffer.from(fromBase64Url(text)), bytes);
    }
});

test('hash53 is stable and spreads', () => {
    assert.equal(hash53('hello'), hash53('hello'));
    assert.notEqual(hash53('hello'), hash53('hellp'));
    assert.notEqual(hash53('hello'), hash53('hello', 1));
    assert.match(hash53(''), /^[0-9a-f]{14}$/);
});
