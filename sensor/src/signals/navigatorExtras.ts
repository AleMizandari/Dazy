import { NA } from './utils';

export function navigatorExtras() {
    const nav = navigator as any;
    const conn = nav.connection;
    return {
        vendor: nav.vendor ?? NA,
        productSub: nav.productSub ?? NA,
        maxTouchPoints: nav.maxTouchPoints ?? NA,
        pdfViewerEnabled: nav.pdfViewerEnabled ?? NA,
        cookieEnabled: nav.cookieEnabled ?? NA,
        doNotTrack: nav.doNotTrack ?? NA,
        devicePixelRatio: window.devicePixelRatio,
        // 0x0 in old headless Chrome
        outerWidth: window.outerWidth,
        outerHeight: window.outerHeight,
        timezoneOffset: new Date().getTimezoneOffset(),
        connection: conn
            ? { type: conn.effectiveType ?? NA, rtt: conn.rtt ?? NA, downlink: conn.downlink ?? NA, saveData: conn.saveData ?? NA }
            : NA,
        historyLength: history.length,
        hasFocus: document.hasFocus(),
        visibility: document.visibilityState,
        hasReferrer: document.referrer !== '',
    };
}
