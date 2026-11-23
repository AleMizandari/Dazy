// Builds the sensor.
//
//   node scripts/build.mjs               obfuscated variants + manifest in dist/
//   node scripts/build.mjs --variants=16 how many (default 8)
//   node scripts/build.mjs --plain       one readable build, for debugging
//   node scripts/build.mjs --test        also the pieces the Node tests import
//
// Every variant is the same program made unrecognisable in a different way, with
// its own key baked in. The server hands out a random one per page load and only
// accepts a report sealed with that variant's key, so taking one apart gives an
// attacker nothing reusable: rebuild regularly and their work is void.
//
// dist/manifest.json lists the variants and their keys. It is a secret: it stays
// on the server and is never served.
import { build } from 'esbuild';
import { randomBytes } from 'node:crypto';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const MARKER = '%%WAF_SENSOR_CONFIG%%';
const args = process.argv.slice(2);
const plain = args.includes('--plain');
const count = plain ? 1 : Number(args.find(a => a.startsWith('--variants='))?.split('=')[1] ?? 8);

/// The proof-of-work loop, minified but not obfuscated: see src/kernel.ts.
async function kernel() {
    const result = await build({
        entryPoints: ['src/kernel.ts'],
        bundle: true,
        write: false,
        format: 'iife',
        globalName: '__WAF_K__',
        target: 'es2020',
        minify: true,
        legalComments: 'none',
    });
    return result.outputFiles[0].text.trim();
}

/// Points the main bundle at that separately built loop.
const useKernel = {
    name: 'kernel',
    setup(b) {
        b.onLoad({ filter: /src[\\/]kernel\.ts$/ }, () => ({ contents: 'export const search = __WAF_K__.search;', loader: 'js' }));
    },
};

async function bundle(variantKey) {
    const result = await build({
        plugins: [useKernel],
        entryPoints: ['src/index.ts'],
        bundle: true,
        write: false,
        format: 'iife',
        target: 'es2020',
        minify: true,
        legalComments: 'none',
        define: { __VARIANT_KEY__: JSON.stringify(variantKey) },
    });
    return result.outputFiles[0].text;
}

/// The obfuscator encodes strings, but leaves two things readable: the names of
/// properties in object literals, and template literals. This pass turns both into
/// plain strings first, so nothing is left for it to miss.
async function stringify(code) {
    const babel = await import('@babel/core');
    const keysToStrings = ({ types: t }) => ({
        visitor: {
            'ObjectProperty|ObjectMethod'(path) {
                const { node } = path;
                if (node.computed) return;
                const name = t.isIdentifier(node.key) ? node.key.name : t.isStringLiteral(node.key) ? node.key.value : null;
                if (name === null) return;
                if (node.shorthand) node.shorthand = false;
                node.key = t.stringLiteral(name);
                node.computed = true;
            },
        },
    });
    const out = await babel.transformAsync(code, {
        babelrc: false,
        configFile: false,
        compact: true,
        plugins: [keysToStrings, '@babel/plugin-transform-template-literals'],
    });
    return out.code;
}

async function obfuscate(code, seed) {
    const { default: Obfuscator } = await import('javascript-obfuscator');
    return Obfuscator.obfuscate(await stringify(code), {
        seed,
        target: 'browser',
        compact: true,
        simplify: true,
        // the config parameter of the wrapper below must keep its name
        reservedNames: ['^__WAF_C__$', '^__WAF_K__$'],
        identifierNamesGenerator: 'mangled-shuffled',
        // program logic turned into state machines, with decoys mixed in
        controlFlowFlattening: true,
        controlFlowFlatteningThreshold: 0.35,
        // Dead-code injection and string splitting are left off: together they
        // made the script ten times larger for little extra protection, and it
        // is downloaded on every page load.
        deadCodeInjection: false,
        // no readable string or property name anywhere in the output
        stringArray: true,
        stringArrayThreshold: 1,
        stringArrayEncoding: ['rc4'],
        stringArrayRotate: true,
        stringArrayShuffle: true,
        stringArrayIndexShift: true,
        stringArrayWrappersCount: 1,
        stringArrayWrappersType: 'variable',
        stringArrayCallsTransform: true,
        splitStrings: false,
        transformObjectKeys: true,
        numbersToExpressions: false,
        // Left off on purpose: these break or freeze the page for anyone who opens
        // developer tools, including the site's own developers.
        selfDefending: false,
        debugProtection: false,
        disableConsoleOutput: false,
    }).getObfuscatedCode();
}

rmSync('dist', { recursive: true, force: true });
mkdirSync('dist', { recursive: true });

const kernelCode = await kernel();
const variants = [];
for (let i = 0; i < count; i++) {
    const id = randomBytes(4).toString('hex');
    const key = randomBytes(32).toString('base64url');
    let code = await bundle(key);
    if (!plain) code = await obfuscate(code, randomBytes(4).readUInt32LE());
    // The proxy replaces the marker with the page's config.
    const wrapped = `(function(__WAF_C__){${kernelCode}${code}})("${MARKER}");`;
    if (wrapped.split(MARKER).length !== 2) throw new Error('build check failed: config marker must appear exactly once');
    if (!plain) {
        // Words that would tell a reader what the script looks for. If one survives,
        // some construct in the source is escaping the string encoding: fix it there.
        const telltale = /webdriver|selenium|playwright|puppeteer|behaviou?r|userAgent|fingerprint|canvas|timezone|challenge|native code/i;
        const leaked = wrapped.includes(key) ? 'the variant key' : wrapped.match(telltale)?.[0];
        if (leaked) throw new Error(`build check failed: "${leaked}" is readable in the obfuscated output`);
    }
    const file = `sensor-${id}.js`;
    writeFileSync(`dist/${file}`, wrapped);
    variants.push({ id, file, key });
    console.log(`dist/${file}  ${(wrapped.length / 1024).toFixed(1)} kB, ${(gzipSync(wrapped).length / 1024).toFixed(1)} kB gzipped`);
}
writeFileSync('dist/manifest.json', JSON.stringify({ version: 1, built: new Date().toISOString(), obfuscated: !plain, variants }, null, 1));
console.log(`dist/manifest.json  ${variants.length} variant(s)${plain ? ' (plain, not for production)' : ''}`);

if (args.includes('--test')) {
    await build({
        entryPoints: ['src/crypto.ts', 'src/challenge.ts', 'src/pow.ts'],
        outdir: 'dist/test',
        bundle: true,
        format: 'esm',
        platform: 'node',
        outExtension: { '.js': '.mjs' },
    });
}
