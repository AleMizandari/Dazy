// Builds dist/sensor.js. With --test, also builds the pieces the Node tests import.
import { build } from 'esbuild';
import { readFileSync, mkdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const MARKER = '%%WAF_SENSOR_CONFIG%%';

mkdirSync('dist', { recursive: true });
await build({
    entryPoints: ['src/index.ts'],
    outfile: 'dist/sensor.js',
    bundle: true,
    format: 'iife',
    target: 'es2020',
    minify: true,
    legalComments: 'none',
});

const out = readFileSync('dist/sensor.js');
const markers = out.toString().split(MARKER).length - 1;
if (markers !== 1) {
    // the proxy replaces this marker to configure the script
    throw new Error(`expected the config marker exactly once in the bundle, found ${markers}`);
}
console.log(`dist/sensor.js  ${(out.length / 1024).toFixed(1)} kB, ${(gzipSync(out).length / 1024).toFixed(1)} kB gzipped`);

if (process.argv.includes('--test')) {
    await build({
        entryPoints: ['src/crypto.ts', 'src/challenge.ts'],
        outdir: 'dist/test',
        bundle: true,
        format: 'esm',
        platform: 'node',
        outExtension: { '.js': '.mjs' },
    });
}
