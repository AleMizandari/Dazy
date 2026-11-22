//! What a User-Agent string claims: engine, operating system, form factor, version.
//! Claims only; the sensor analysis is what checks them.

use crate::bot::{claimed_engine, Engine};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Os {
    Windows,
    Mac,
    Linux,
    Android,
    Ios,
    ChromeOs,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UserAgent {
    pub engine: Option<Engine>,
    pub os: Os,
    pub mobile: bool,
    /// Major version of the browser, where the engine is recognised.
    pub major: Option<u32>,
}

fn version_after(ua: &str, marker: &str) -> Option<u32> {
    let rest = &ua[ua.find(marker)? + marker.len()..];
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

pub fn parse(ua: &str) -> UserAgent {
    let has = |s| ua.contains(s);
    let os = if has("iPhone") || has("iPad") || has("iPod") {
        Os::Ios
    } else if has("Android") {
        Os::Android
    } else if has("Windows") {
        Os::Windows
    } else if has("CrOS") {
        Os::ChromeOs
    } else if has("Macintosh") || has("Mac OS X") {
        Os::Mac
    } else if has("Linux") || has("X11") {
        Os::Linux
    } else {
        Os::Other
    };
    let engine = claimed_engine(ua);
    let major = match engine {
        Some(Engine::Chromium) => version_after(ua, "Chrome/").or_else(|| version_after(ua, "CriOS/")),
        Some(Engine::Gecko) => version_after(ua, "Firefox/"),
        // Chrome and Firefox on iOS are WebKit and carry no Version/ token
        Some(Engine::WebKit) => version_after(ua, "Version/"),
        None => None,
    };
    UserAgent {
        engine,
        os,
        mobile: has("Mobi") || has("iPhone") || has("iPod") || (os == Os::Android && !has("Tablet")),
        major,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_user_agents() {
        let chrome = parse("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
        assert_eq!((chrome.engine, chrome.os, chrome.mobile, chrome.major), (Some(Engine::Chromium), Os::Windows, false, Some(131)));

        let safari = parse("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15");
        assert_eq!((safari.engine, safari.os, safari.major), (Some(Engine::WebKit), Os::Mac, Some(17)));

        let firefox = parse("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0");
        assert_eq!((firefox.engine, firefox.os, firefox.major), (Some(Engine::Gecko), Os::Linux, Some(133)));

        let android = parse("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36");
        assert_eq!((android.os, android.mobile), (Os::Android, true));

        let ios_chrome = parse("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1");
        assert_eq!((ios_chrome.engine, ios_chrome.os, ios_chrome.mobile), (Some(Engine::WebKit), Os::Ios, true));

        let curl = parse("curl/8.7.1");
        assert_eq!((curl.engine, curl.os, curl.major), (None, Os::Other, None));
    }
}
