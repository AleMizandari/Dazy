import { ERROR } from './signals/utils';
import { webdriver } from './signals/webdriver';
import { webdriverWritable } from './signals/webdriverWritable';
import { hasSeleniumProperties } from './signals/seleniumProperties';
import { playwright } from './signals/playwright';
import { navigatorPropertyDescriptors } from './signals/navigatorPropertyDescriptors';
import { tamper } from './signals/tamper';
import { userAgent } from './signals/userAgent';
import { platform } from './signals/platform';
import { cpuCount } from './signals/cpuCount';
import { memory } from './signals/memory';
import { screenResolution } from './signals/screenResolution';
import { multimediaDevices } from './signals/multimediaDevices';
import { mediaQueries } from './signals/mediaQueries';
import { navigatorExtras } from './signals/navigatorExtras';
import { browserFeatures } from './signals/browserFeatures';
import { plugins } from './signals/plugins';
import { browserExtensions } from './signals/browserExtensions';
import { highEntropyValues } from './signals/highEntropyValues';
import { etsl } from './signals/etsl';
import { maths } from './signals/maths';
import { toSourceError } from './signals/toSourceError';
import { webGL } from './signals/webGL';
import { webglParams } from './signals/webglParams';
import { webgpu } from './signals/webgpu';
import { canvas } from './signals/canvas';
import { audio } from './signals/audio';
import { fonts } from './signals/fonts';
import { mediaCodecs } from './signals/mediaCodecs';
import { internationalization } from './signals/internationalization';
import { languages } from './signals/languages';
import { iframe } from './signals/iframe';
import { worker } from './signals/worker';
import { callers } from './signals/callers';
import { speed } from './signals/speed';

/// A slow or hanging API must not hold the whole report back.
const SIGNAL_TIMEOUT_MS = 2500;

const SIGNALS: Record<string, () => unknown> = {
    // automation
    webdriver, webdriverWritable, selenium: hasSeleniumProperties, playwright,
    navigatorDescriptors: navigatorPropertyDescriptors, tamper, callers,
    // device
    userAgent, platform, cpuCount, memory, screen: screenResolution, mediaDevices: multimediaDevices,
    mediaQueries, navigator: navigatorExtras, speed,
    // browser
    features: browserFeatures, plugins, extensions: browserExtensions, clientHints: highEntropyValues,
    etsl, maths, toSourceError,
    // rendering and media
    webgl: webGL, webglParams, webgpu, canvas, audio, fonts, codecs: mediaCodecs,
    // locale
    intl: internationalization, languages,
    // the same questions asked from other JavaScript contexts; answers should agree
    iframe, worker,
};

async function run(signal: () => unknown): Promise<unknown> {
    let timer: number | undefined;
    try {
        const timeout = new Promise(resolve => {
            timer = window.setTimeout(() => resolve('TIMEOUT'), SIGNAL_TIMEOUT_MS);
        });
        return await Promise.race([Promise.resolve().then(signal), timeout]);
    } catch {
        return ERROR;
    } finally {
        clearTimeout(timer);
    }
}

/// Raw signals only. Nothing here decides whether the client is a bot.
export async function collect(): Promise<Record<string, unknown>> {
    const names = Object.keys(SIGNALS);
    const values = await Promise.all(names.map(name => run(SIGNALS[name]!)));
    return Object.fromEntries(names.map((name, i) => [name, values[i]]));
}
