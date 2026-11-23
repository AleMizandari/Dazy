//! The names learning files things under. Port of
//! `IndicatorsFiltersManager::generateKey`, `extractUri` and
//! `getLocationFromKey` in open-appsec's `waap_clib/IndicatorsFiltersManager.cc`,
//! and of `normalize_param` and `normalize_uri` in `Waf2Util.cc`.
//!
//! A key is `<location>#<name>`. Numbers and hex identifiers in names are
//! replaced by `_num`, so that `/users/17/edit` and `/users/23/edit`, or
//! `item[3]` and `item[4]`, are learned as one thing.

/// Shortest run of hex digits that is taken for an identifier.
const MIN_HEX_LENGTH: usize = 6;

/// What a key depends on besides the location and the name of the value.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyContext<'a> {
    /// The request URI, with or without its query.
    pub uri: &'a str,
    /// The `Host` header, empty if absent.
    pub host: &'a str,
    /// The `Referer` header, empty if absent.
    pub referer: &'a str,
}

fn into_text(bytes: Vec<u8>) -> String {
    // Only whole pieces between ASCII bytes are dropped or copied, so the text stays valid
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// The path of `uri` with every all-digit segment replaced by `_num`.
pub fn normalize_uri(uri: &str) -> String {
    let path = uri.split('?').next().unwrap_or_default().as_bytes();
    let mut result = Vec::with_capacity(path.len());
    let mut segments = path.split(|byte| *byte == b'/').peekable();
    let mut first = true;
    while let Some(segment) = segments.next() {
        // The text before the first slash is kept as it is, digits or not
        let numeric = !first && segment.iter().all(u8::is_ascii_digit);
        if !segment.is_empty() {
            result.extend_from_slice(if numeric { b"_num" } else { segment });
        }
        if segments.peek().is_some() {
            result.push(b'/');
        }
        first = false;
    }
    into_text(result)
}

/// `param` with every run of letters and digits that is a number, or a hex
/// identifier of six digits or more, replaced by `_num`.
pub fn normalize_param(param: &str) -> String {
    let bytes = param.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let flush = |result: &mut Vec<u8>, run: &[u8]| {
        if run.is_empty() {
            return;
        }
        let numeric = run.iter().all(u8::is_ascii_digit);
        let hex = run.iter().all(u8::is_ascii_hexdigit);
        result.extend_from_slice(if numeric || (hex && run.len() >= MIN_HEX_LENGTH) { b"_num" } else { run });
    };
    let mut mark = 0;
    for (at, byte) in bytes.iter().enumerate() {
        if !byte.is_ascii_alphanumeric() {
            flush(&mut result, &bytes[mark..at]);
            result.push(*byte);
            mark = at + 1;
        }
    }
    flush(&mut result, &bytes[mark..]);
    into_text(result)
}

/// The part of a `Referer` that is comparable to a request URI: without the
/// scheme, and without the host if it is this site's.
fn extract_uri<'a>(referer: &'a str, host: &str) -> &'a str {
    let url = referer.find("://").map_or(referer, |at| &referer[at + 3..]);
    match url.find('/') {
        Some(at) if &url[..at] == host => &url[at..],
        _ => url,
    }
}

/// The key of the value `param` in the part `location` of a request.
pub fn generate_key(location: &str, param: &str, context: &KeyContext) -> String {
    let param = normalize_param(param);
    match location {
        "header" | "cookie" | "url_param" => format!("{location}#{param}"),
        // Parameters of the page the request came from are parameters of this site too
        "referer_param" => format!("url_param#{param}"),
        "body" if param.is_empty() => format!("body#{}", normalize_uri(context.uri)),
        "body" => format!("body#{param}"),
        "url" => format!("url#{}", normalize_uri(context.uri)),
        "referer" => format!("url#{}", normalize_uri(extract_uri(context.referer, context.host))),
        _ => format!("{}#{param}", normalize_uri(context.uri)),
    }
}

/// The location a key was made for, empty if it is none of the plain ones.
pub fn location_from_key(key: &str) -> &'static str {
    const KNOWN: [&str; 6] = ["header", "cookie", "url", "body", "referer", "url_param"];
    KNOWN.into_iter().find(|location| key.strip_prefix(location).is_some_and(|rest| rest.starts_with('#'))).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris() {
        for (uri, expected) in [
            ("/users/17/edit?id=5", "/users/_num/edit"),
            ("/users/17", "/users/_num"),
            ("/users/17/", "/users/_num/"),
            ("/a1/1a/11", "/a1/1a/_num"),
            ("//x//", "//x//"),
            ("/", "/"),
            ("", ""),
            ("123/456", "123/_num"),
            ("123", "123"),
            ("?q=1", ""),
            ("/caf\u{e9}/7", "/caf\u{e9}/_num"),
        ] {
            assert_eq!(normalize_uri(uri), expected, "{uri}");
            assert_eq!(normalize_uri(&normalize_uri(uri)), expected, "{uri} twice");
        }
    }

    #[test]
    fn params() {
        for (param, expected) in [
            ("item[3].name", "item[_num].name"),
            ("q", "q"),
            ("17", "_num"),
            ("", ""),
            ("user.deadbeef.x", "user._num.x"),
            ("user.beef.x", "user.beef.x"),
            ("abcdef", "_num"),
            ("abcdeg", "abcdeg"),
            ("a-1-2b-3", "a-_num-2b-_num"),
            ("..", ".."),
            ("id_55", "id__num"),
            ("caf\u{e9}.12", "caf\u{e9}._num"),
        ] {
            assert_eq!(normalize_param(param), expected, "{param}");
        }
    }

    #[test]
    fn keys() {
        let context = KeyContext { uri: "/shop/42/buy?x=1", host: "example.com", referer: "https://example.com/cart/7?y=2" };
        for (location, param, expected) in [
            ("header", "x-token", "header#x-token"),
            ("cookie", "sid", "cookie#sid"),
            ("url_param", "page.3", "url_param#page._num"),
            ("referer_param", "y", "url_param#y"),
            ("body", "comment", "body#comment"),
            ("body", "", "body#/shop/_num/buy"),
            ("url", "anything", "url#/shop/_num/buy"),
            ("referer", "", "url#/cart/_num"),
            ("graphql", "query", "/shop/_num/buy#query"),
        ] {
            assert_eq!(generate_key(location, param, &context), expected, "{location} {param}");
        }
        let foreign = KeyContext { referer: "https://other.example/cart/7", ..context };
        assert_eq!(generate_key("referer", "", &foreign), "url#other.example/cart/_num");
        let bare = KeyContext { referer: "example.com", ..context };
        assert_eq!(generate_key("referer", "", &bare), "url#example.com");
    }

    #[test]
    fn locations() {
        assert_eq!(location_from_key("url#/a"), "url");
        assert_eq!(location_from_key("url_param#a"), "url_param");
        assert_eq!(location_from_key("referer#a"), "referer");
        assert_eq!(location_from_key("body#a"), "body");
        assert_eq!(location_from_key("/a/b#q"), "");
        assert_eq!(location_from_key("html_input"), "");
    }
}
