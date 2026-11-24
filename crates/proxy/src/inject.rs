//! Adds the sensor's script tag to HTML pages on their way to the browser.

use bytes::Bytes;

const NEEDLE: &[u8] = b"</head";

/// Path the script is served from, on every site behind the proxy.
pub const SCRIPT_PATH: &str = "/__waf/s.js";
/// Path the script reports to.
pub const REPORT_PATH: &str = "/__waf/b";
/// Path a challenge page loads its check's script from.
pub const CHECK_PATH: &str = "/__waf/c.js";

/// Whether a page's Content-Security-Policy lets our script run.
#[derive(Debug, PartialEq)]
pub enum Csp {
    Allowed,
    /// Allowed if the tag carries this nonce.
    Nonce(String),
    /// The page would refuse the script; injecting it would only look like a
    /// client that never reports.
    Blocked,
}

/// Reads one `Content-Security-Policy` header value.
pub fn csp(policy: &str) -> Csp {
    let directive = |name: &str| {
        policy.split(';').map(str::trim).find_map(|d| {
            let (key, sources) = d.split_once(char::is_whitespace).unwrap_or((d, ""));
            key.eq_ignore_ascii_case(name).then_some(sources)
        })
    };
    let Some(sources) = directive("script-src-elem").or(directive("script-src")).or(directive("default-src")) else {
        return Csp::Allowed;
    };
    let mut same_origin = false;
    for source in sources.split_whitespace() {
        let source = source.trim_matches('\'');
        if let Some(nonce) = source.strip_prefix("nonce-") {
            return Csp::Nonce(nonce.to_string());
        }
        same_origin |= matches!(source, "self" | "*" | "https:" | "http:");
    }
    if same_origin { Csp::Allowed } else { Csp::Blocked }
}

pub fn script_tag(nonce: Option<&str>) -> Bytes {
    // async: the page must never wait for us
    match nonce.filter(|n| n.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=-_".contains(&b))) {
        Some(nonce) => format!(r#"<script src="{SCRIPT_PATH}" nonce="{nonce}" async></script>"#).into(),
        None => format!(r#"<script src="{SCRIPT_PATH}" async></script>"#).into(),
    }
}

/// Streams a response body through, inserting the tag just before `</head>`.
pub struct Injector {
    tag: Bytes,
    /// The last few bytes seen, in case `</head>` straddles two chunks.
    held: Vec<u8>,
    done: bool,
    injected: bool,
}

impl Injector {
    pub fn new(tag: Bytes) -> Self {
        Self {
            tag,
            held: Vec::new(),
            done: false,
            injected: false,
        }
    }

    /// True once the tag is in the page.
    pub fn injected(&self) -> bool {
        self.injected
    }

    pub fn feed(&mut self, body: &mut Option<Bytes>, end_of_stream: bool) {
        if self.done {
            return;
        }
        let mut data = std::mem::take(&mut self.held);
        if let Some(chunk) = body.take() {
            data.extend_from_slice(&chunk);
        }
        let found = data.windows(NEEDLE.len()).position(|w| w.eq_ignore_ascii_case(NEEDLE));
        if let Some(at) = found {
            let tail = data.split_off(at);
            data.extend_from_slice(&self.tag);
            data.extend_from_slice(&tail);
            self.injected = true;
            self.done = true;
        } else if end_of_stream {
            // no <head> to speak of: leave the document alone
            self.done = true;
        } else {
            let keep = data.len().min(NEEDLE.len() - 1);
            self.held = data.split_off(data.len() - keep);
        }
        *body = Some(data.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(chunks: &[&str]) -> (String, bool) {
        let mut injector = Injector::new(Bytes::from_static(b"[TAG]"));
        let mut out = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let mut body = Some(Bytes::copy_from_slice(chunk.as_bytes()));
            injector.feed(&mut body, i == chunks.len() - 1);
            out.extend_from_slice(&body.unwrap());
        }
        (String::from_utf8(out).unwrap(), injector.injected())
    }

    #[test]
    fn inserts_before_head_close() {
        let page = "<html><head><title>x</title></head><body>hi</body></html>";
        let expected = "<html><head><title>x</title>[TAG]</head><body>hi</body></html>";
        assert_eq!(run(&[page]), (expected.to_string(), true));
        assert_eq!(run(&["<HTML><HEAD></HEAD><BODY>"]).0, "<HTML><HEAD>[TAG]</HEAD><BODY>");

        // however the page is cut into chunks, the result is the same
        for cut in 1..page.len() {
            let (a, b) = page.split_at(cut);
            assert_eq!(run(&[a, b]).0, expected, "cut at {cut}");
        }
        let bytes: Vec<&str> = page.split_inclusive(|_| true).collect();
        assert_eq!(run(&bytes).0, expected);
    }

    #[test]
    fn leaves_other_documents_untouched() {
        for doc in ["{\"not\":\"html\"}", "<p>fragment</p>", ""] {
            assert_eq!(run(&[doc]), (doc.to_string(), false));
            assert_eq!(run(&[doc, doc, doc]).0, doc.repeat(3));
        }
        // only the first </head> gets a tag
        assert_eq!(run(&["</head></head>"]).0, "[TAG]</head></head>");
    }

    #[test]
    fn end_of_stream_without_data_flushes_what_was_held() {
        let mut injector = Injector::new(Bytes::from_static(b"[TAG]"));
        let mut body = Some(Bytes::from_static(b"<html><he"));
        injector.feed(&mut body, false);
        let mut out = body.unwrap().to_vec();
        let mut last = None;
        injector.feed(&mut last, true);
        out.extend_from_slice(&last.unwrap());
        assert_eq!(out, b"<html><he");
    }

    #[test]
    fn content_security_policy() {
        assert_eq!(csp("img-src *"), Csp::Allowed);
        assert_eq!(csp("default-src 'self'"), Csp::Allowed);
        assert_eq!(csp("default-src 'none'; script-src 'self' https://cdn.example.com"), Csp::Allowed);
        assert_eq!(csp("script-src https://cdn.example.com"), Csp::Blocked);
        assert_eq!(csp("default-src 'none'"), Csp::Blocked);
        assert_eq!(csp("script-src 'nonce-abc123' 'strict-dynamic'"), Csp::Nonce("abc123".into()));
        // the more specific directive wins
        assert_eq!(csp("script-src 'self'; script-src-elem 'none'"), Csp::Blocked);

        assert_eq!(script_tag(None), r#"<script src="/__waf/s.js" async></script>"#);
        assert_eq!(script_tag(Some("abc+/=")), r#"<script src="/__waf/s.js" nonce="abc+/=" async></script>"#);
        // a nonce that could break out of the attribute is not echoed
        assert_eq!(script_tag(Some(r#""><x"#)), r#"<script src="/__waf/s.js" async></script>"#);
    }
}
