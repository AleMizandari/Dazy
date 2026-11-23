// Stands in for the proxy: serves a page with the sensor, hands out per-session keys,
// opens the reports and prints what arrived.
//
//   npm run demo   open http://localhost:8787 and watch the terminal
//   npm run e2e    drive headless Chrome through both delivery modes and check the reports
import { spawn } from 'node:child_process';
import { createDecipheriv, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const PORT = Number(process.env.PORT ?? 8787);
const E2E = process.argv.includes('--e2e');
const MARKER = '%%WAF_SENSOR_CONFIG%%';
const manifest = JSON.parse(readFileSync('dist/manifest.json', 'utf8'));
const variants = manifest.variants.map(v => ({ code: readFileSync(`dist/${v.file}`, 'utf8'), key: Buffer.from(v.key, 'base64url') }));

/// sid -> { key, nonce, lastSeq, reports }
const sessions = new Map();

function newSession() {
    const sid = randomBytes(12).toString('base64url');
    // a different build of the script for each page load
    const variant = variants[randomBytes(1)[0] % variants.length];
    const session = { key: randomBytes(32), nonce: randomBytes(8).toString('hex'), lastSeq: 0, reports: [], variant };
    sessions.set(sid, session);
    const config = {
        sid,
        key: session.key.toString('base64url'),
        nonce: session.nonce,
        interval: E2E ? 1500 : 10_000,
        challenge: { text: randomBytes(4).toString('hex'), seed: randomBytes(4).readUInt32LE() },
    };
    session.encoded = Buffer.from(JSON.stringify(config)).toString('base64url');
    return { sid, encoded: session.encoded };
}

function open(body) {
    const [version, sid, seqText, blob] = body.split('.');
    const session = sessions.get(sid);
    if (version !== '1' || !session) throw new Error('unknown session');
    const seq = Number(seqText);
    if (!(seq > session.lastSeq)) throw new Error('replayed or out-of-order report');
    const unseal = (key, sealed) => {
        const d = createDecipheriv('chacha20-poly1305', key, sealed.subarray(0, 12), { authTagLength: 16 });
        d.setAAD(Buffer.from(`${sid}.${seq}`));
        d.setAuthTag(sealed.subarray(sealed.length - 16));
        return Buffer.concat([d.update(sealed.subarray(12, sealed.length - 16)), d.final()]);
    };
    // outer layer: this session's key; inner layer: the key of the build that was served
    const report = JSON.parse(unseal(session.variant.key, unseal(session.key, Buffer.from(blob, 'base64url'))));
    if (report.seq !== seq || report.nonce !== session.nonce) throw new Error('report does not match its envelope');
    session.lastSeq = seq;
    session.reports.push(report);
    return { sid, session, report };
}

const page = (tag, synthetic) => `<!doctype html>
<html><head><meta charset="utf-8"><title>WAF sensor demo</title>${tag}</head>
<body style="font-family: sans-serif; max-width: 40em; margin: 3em auto">
<h1>WAF sensor demo</h1>
<p>Move the mouse, click, type and scroll. The terminal running the demo server shows each report after it is opened.</p>
<input placeholder="type here"> <button>click me</button>
<div style="height: 150vh"></div>
${synthetic ? `<script>
  // stand-in for a script driving the page: events that no input device produced
  setTimeout(() => {
    for (let i = 0; i < 20; i++) window.dispatchEvent(new MouseEvent('mousemove', { clientX: 10 * i, clientY: 5 * i }));
    document.querySelector('button').dispatchEvent(new MouseEvent('click', { bubbles: true, clientX: 50, clientY: 60 }));
    window.dispatchEvent(new KeyboardEvent('keydown', { code: 'KeyA' }));
    window.dispatchEvent(new KeyboardEvent('keyup', { code: 'KeyA' }));
    document.querySelector('input');
    // what a tool driving the browser does: run code that belongs to no script file
    (0, eval)("document.querySelectorAll('button')//# sourceURL=pptr:evaluate");
  }, 300);
  // later activity, to be carried by a heartbeat
  setTimeout(() => {
    for (let i = 0; i < 5; i++) window.dispatchEvent(new MouseEvent('mousemove', { clientX: 300 + i, clientY: 40 }));
  }, 2500);
</script>` : ''}
</body></html>`;

const server = createServer((req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const send = (status, type, body) => {
        res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
        res.end(body);
    };
    const synthetic = url.searchParams.has('synthetic');

    if (req.method === 'GET' && url.pathname === '/') {
        // cacheable script, config in the tag
        const config = newSession();
        return send(200, 'text/html', page(`<script src="/__waf/s.js?t=${config.sid}" data-config="${config.encoded}"></script>`, synthetic));
    }
    if (req.method === 'GET' && url.pathname === '/inline') {
        // config written into the script body
        const config = newSession();
        return send(200, 'text/html', page(`<script src="/__waf/s.js?t=${config.sid}&inline=1"></script>`, synthetic));
    }
    if (req.method === 'GET' && url.pathname === '/__waf/s.js') {
        // serve the build chosen for this session, with or without the config inside
        const session = sessions.get(url.searchParams.get('t'));
        if (!session) return send(404, 'text/plain', 'not found');
        const code = session.variant.code;
        return send(200, 'text/javascript', url.searchParams.has('inline') ? code.replace(MARKER, session.encoded) : code);
    }
    if (req.method === 'POST' && url.pathname === '/__waf/b') {
        let body = '';
        req.on('data', chunk => (body += chunk));
        req.on('end', () => {
            try {
                const { sid, session, report } = open(body);
                describe(sid, report, body.length);
                // rotate the key after every report: the next one must use the new key
                session.key = randomBytes(32);
                session.nonce = randomBytes(8).toString('hex');
                send(200, 'application/json', JSON.stringify({ key: session.key.toString('base64url'), nonce: session.nonce }));
            } catch (e) {
                console.log(`REJECTED: ${e.message}`);
                failures.push(e.message);
                send(400, 'text/plain', '');
            }
        });
        return;
    }
    send(404, 'text/plain', 'not found');
});

const failures = [];

function describe(sid, report, bytes) {
    const b = report.behaviour ?? {};
    const line = [
        `[${sid.slice(0, 6)}] #${report.seq} ${report.kind}`,
        `${bytes} bytes`,
        b.counts ? `events mouse=${b.counts.mousemove} click=${b.counts.click} key=${b.counts.keydown} wheel=${b.counts.wheel} untrusted=${b.counts.untrusted}` : '',
    ];
    console.log(line.filter(Boolean).join('  '));
    if (report.kind === 'init') {
        const s = report.signals;
        console.log(`    collected ${Object.keys(s).length} signals in ${report.collectMs} ms`);
        console.log(`    ua: ${s.userAgent}`);
        console.log(`    webdriver=${s.webdriver} platform=${s.platform} cpu=${s.cpuCount} memory=${s.memory} gpu=${s.webgl?.renderer}`);
        console.log(`    canvas=${s.canvas?.canvasFingerprint} audio=${s.audio} fonts=${s.fonts?.bitmask} tamper.native=${s.tamper?.native}`);
        console.log(`    challenge answers: ${JSON.stringify(report.challenge)}`);
        console.log(`    speed: ${JSON.stringify(s.speed)}  callers: ${JSON.stringify(s.callers)}`);
        console.log(`    served build: ${manifest.variants[variants.indexOf(sessions.get(sid).variant)].file}`);
        if (!E2E) console.log(JSON.stringify(s, null, 1).split('\n').map(l => '      ' + l).join('\n'));
    }
}

server.listen(PORT, '127.0.0.1', () => {
    console.log(`demo server on http://localhost:${PORT}  (also /inline, and ?synthetic for scripted events)`);
    if (E2E) e2e().then(code => process.exit(code));
});

function findChrome() {
    const candidates = [
        process.env.CHROME,
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/usr/bin/google-chrome',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser',
    ];
    return candidates.find(p => p && existsSync(p));
}

async function e2e() {
    const chrome = findChrome();
    if (!chrome) {
        console.log('SKIP: no Chrome found (set CHROME=/path/to/chrome)');
        return 0;
    }
    const profile = mkdtempSync(join(tmpdir(), 'waf-sensor-e2e-'));
    const pages = [`http://localhost:${PORT}/?synthetic`, `http://localhost:${PORT}/inline?synthetic`];
    const browsers = pages.map((url, i) =>
        spawn(chrome, ['--headless=new', '--no-first-run', `--user-data-dir=${profile}/${i}`, url], { stdio: 'ignore' }));

    // each page: an init report, then a heartbeat sealed with the rotated key
    const caughtUp = s => s.reports.some(r => r.kind === 'beat' && r.behaviour?.counts.mousemove === 25);
    const done = () => [...sessions.values()].filter(caughtUp).length === pages.length;
    for (let waited = 0; waited < 30_000 && !done(); waited += 250) await new Promise(r => setTimeout(r, 250));
    browsers.forEach(b => b.kill());
    // Chrome is still closing its profile files for a moment after the kill
    await new Promise(r => setTimeout(r, 500));
    try {
        rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    } catch {
        // a leftover temp folder is not a test failure
    }

    const problems = [...failures];
    if (!done()) problems.push('timed out waiting for reports');
    for (const session of sessions.values()) {
        const init = session.reports.find(r => r.kind === 'init');
        if (!init) {
            problems.push('no init report');
            continue;
        }
        const s = init.signals;
        const expect = (ok, what) => ok || problems.push(what);
        expect(Object.values(s).filter(v => v === 'ERROR' || v === 'TIMEOUT').length === 0,
            `signals failed: ${Object.keys(s).filter(k => s[k] === 'ERROR' || s[k] === 'TIMEOUT')}`);
        expect(typeof s.userAgent === 'string' && s.userAgent.includes('Chrome'), 'user agent');
        expect(/^[0-9a-f]{8}$/.test(s.canvas?.canvasFingerprint), 'canvas fingerprint');
        expect(Number(s.audio) > 0, 'audio fingerprint');
        expect(/^[01]{24}$/.test(s.fonts?.bitmask) && s.fonts.count > 0, 'fonts');
        expect(/^[01-]{20}$/.test(s.tamper?.native) && !s.tamper.native.includes('0'), `native functions: ${s.tamper?.native}`);
        expect(s.tamper?.pipeline === '111111', `report path: ${s.tamper?.pipeline}`);
        expect(s.worker?.userAgent === s.userAgent && s.iframe?.userAgent === s.userAgent, 'contexts agree on user agent');
        expect(/^[0-9a-f]{14}$/.test(init.challenge?.canvas) && /^[0-9a-f]{14}$/.test(init.challenge?.math), 'challenge answers');
        const all = session.reports.map(r => r.behaviour?.counts).filter(Boolean).at(-1);
        expect(all.mousemove === 25 && all.click === 1 && all.keydown === 1, `behaviour counts: ${JSON.stringify(all)}`);
        expect(all.untrusted === 28, `untrusted events: ${all.untrusted}`);
        const samples = session.reports.map(r => r.behaviour ?? {});
        expect(samples.reduce((n, b) => n + (b.mouse?.length ?? 0), 0) === 75, 'mouse samples');
        expect(samples.reduce((n, b) => n + (b.keys?.length ?? 0), 0) === 2, 'key timing samples');
        expect(JSON.stringify(session.reports).includes('KeyA') === false, 'key identity must not be reported');
        const seen = session.reports.map(r => r.callers ?? r.signals?.callers).filter(Boolean).at(-1);
        expect(seen.calls >= 3 && seen.frameworks.includes('puppeteer'), `callers: ${JSON.stringify(seen)}`);
        expect(s.speed.integerMs > 0 && s.speed.floatMs > 0 && s.speed.timerStepMs > 0, `speed: ${JSON.stringify(s.speed)}`);
    }
    // the two pages got different challenges, so their canvas answers must differ
    const answers = [...sessions.values()].map(s => s.reports.find(r => r.kind === 'init')?.challenge?.canvas);
    if (new Set(answers).size !== answers.length) problems.push('challenge answers did not change with the challenge');

    // DUMP=file keeps one real report, e.g. as a fixture for the server's tests
    if (process.env.DUMP) {
        const init = [...sessions.values()][0].reports.find(r => r.kind === 'init');
        writeFileSync(process.env.DUMP, JSON.stringify(init, null, 1));
    }
    console.log(problems.length ? `\nFAIL\n - ${problems.join('\n - ')}` : `\nPASS: ${sessions.size} pages, ${[...sessions.values()].reduce((n, s) => n + s.reports.length, 0)} reports opened`);
    return problems.length ? 1 : 0;
}
