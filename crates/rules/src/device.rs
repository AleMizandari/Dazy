//! Coarse device facts read off the User-Agent. This is what the client claims,
//! not proof; pair it with `bot.score` in rules that matter.

pub fn form_factor(ua: &str) -> &'static str {
    let has = |s| ua.contains(s);
    if has("iPad") || has("Tablet") || (has("Android") && !has("Mobile")) {
        "tablet"
    } else if has("Mobi") || has("iPhone") || has("iPod") || has("Android") {
        "mobile"
    } else if has("Windows NT") || has("Macintosh") || has("X11") || has("CrOS") {
        "desktop"
    } else {
        "other"
    }
}

pub fn os(ua: &str) -> &'static str {
    let has = |s| ua.contains(s);
    if has("iPhone") || has("iPad") || has("iPod") {
        "ios"
    } else if has("Android") {
        "android"
    } else if has("Windows") {
        "windows"
    } else if has("CrOS") {
        "chromeos"
    } else if has("Macintosh") || has("Mac OS X") {
        "macos"
    } else if has("Linux") || has("X11") {
        "linux"
    } else {
        "other"
    }
}

pub fn browser(ua: &str) -> &'static str {
    let has = |s| ua.contains(s);
    // Order matters: Edge and Opera also say "Chrome", Chrome also says "Safari"
    if has("Edg/") || has("EdgA/") || has("EdgiOS/") {
        "edge"
    } else if has("OPR/") || has("Opera") {
        "opera"
    } else if has("Firefox/") || has("FxiOS/") {
        "firefox"
    } else if has("Chrome/") || has("CriOS/") || has("Chromium/") {
        "chrome"
    } else if has("Safari/") && has("Version/") {
        "safari"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_user_agents() {
        let cases = [
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "desktop", "windows", "chrome"),
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "desktop", "windows", "edge"),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15", "desktop", "macos", "safari"),
            ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "desktop", "linux", "firefox"),
            ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "mobile", "android", "chrome"),
            ("Mozilla/5.0 (Linux; Android 13; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "tablet", "android", "chrome"),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1", "mobile", "ios", "chrome"),
            ("Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1", "tablet", "ios", "safari"),
            ("curl/8.7.1", "other", "other", "other"),
            ("", "other", "other", "other"),
        ];
        for (ua, form, system, name) in cases {
            assert_eq!((form_factor(ua), os(ua), browser(ua)), (form, system, name), "{ua}");
        }
    }
}
