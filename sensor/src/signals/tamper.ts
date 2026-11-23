import { ERROR, NA } from './utils';

// Evidence that browser APIs were replaced, which is how stealth tools hide automation.
// Reported raw: the server decides what it means.

const NATIVE = new RegExp('\\{\\s*\\[native code\\]\\s*\\}\\s*$');

function isNative(fn: unknown): boolean {
    try {
        return NATIVE.test(Function.prototype.toString.call(fn));
    } catch {
        return false;
    }
}

function getter(proto: object | undefined, prop: string): unknown {
    try {
        return proto ? Object.getOwnPropertyDescriptor(proto, prop)?.get : undefined;
    } catch {
        return undefined;
    }
}

function targets(): unknown[] {
    const w = window as any;
    const nav = w.Navigator?.prototype;
    // Order is part of the wire format: append only.
    return [
        Function.prototype.toString,
        getter(nav, 'userAgent'),
        getter(nav, 'webdriver'),
        getter(nav, 'hardwareConcurrency'),
        getter(nav, 'deviceMemory'),
        getter(nav, 'languages'),
        getter(nav, 'platform'),
        getter(nav, 'plugins'),
        w.HTMLCanvasElement?.prototype.toDataURL,
        w.HTMLCanvasElement?.prototype.getContext,
        w.CanvasRenderingContext2D?.prototype.getImageData,
        w.WebGLRenderingContext?.prototype.getParameter,
        w.Permissions?.prototype.query,
        Date.prototype.getTimezoneOffset,
        Intl.DateTimeFormat.prototype.resolvedOptions,
        w.fetch,
        console.debug,
        getter(w.Screen?.prototype, 'width'),
        w.Document?.prototype.hasFocus,
        w.Performance?.prototype.now,
    ];
}

/// The functions a report passes through on its way out. Replacing one is how a
/// report is read or rewritten before it is sealed.
function pipeline(): unknown[] {
    const w = window as any;
    // Order is part of the wire format: append only.
    return [
        JSON.stringify,
        w.TextEncoder?.prototype.encode,
        w.Crypto?.prototype.getRandomValues,
        w.btoa,
        String.fromCharCode,
        Uint8Array.prototype.set,
    ];
}

function nativeMask(fns: unknown[]): string {
    return fns.map(fn => (typeof fn !== 'function' ? '-' : isNative(fn) ? '1' : '0')).join('');
}

async function notificationPermission(): Promise<string> {
    const w = window as any;
    if (!w.Notification || !navigator.permissions?.query) return NA;
    try {
        const status = await navigator.permissions.query({ name: 'notifications' as PermissionName });
        // Old headless Chrome says "denied" in one place and "prompt" in the other
        return `${w.Notification.permission}/${status.state}`;
    } catch {
        return ERROR;
    }
}

export async function tamper() {
    const fns = targets();
    const w = window as any;
    return {
        // per target: 1 native, 0 replaced, - not present in this browser
        native: nativeMask(fns),
        pipeline: nativeMask(pipeline()),
        // a function carrying its own toString is hiding its source
        ownToString: fns
            .map(fn => (typeof fn === 'function' && Object.prototype.hasOwnProperty.call(fn, 'toString') ? '1' : '0'))
            .join(''),
        // a real navigator has no own properties; everything lives on the prototype
        navigatorOwnProps: Object.getOwnPropertyNames(navigator).length,
        webdriverOnPrototype: 'webdriver' in (w.Navigator?.prototype ?? {}),
        notificationPermission: await notificationPermission(),
        chromeKeys: w.chrome ? Object.keys(w.chrome).sort().join(',') : NA,
    };
}
