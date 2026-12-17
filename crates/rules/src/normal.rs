//! The one way to write a path and a host.
//!
//! `//login`, `/./login`, `/%6cogin` and `/a/../login` all reach the page at
//! `/login` on most origins, and `SHOP.example.` is `shop.example`. A rule, an
//! API prefix or anything else that names a path must see them as the origin
//! will, or each is a way around it. Here they are brought to one form:
//!
//! - `%xx` is decoded where it stands for a printable ASCII character other
//!   than `/`, `%`, `?` and `#`, which keep a meaning of their own encoded;
//!   what stays encoded is written in upper case;
//! - `\` is a `/`, as browsers and several servers read it;
//! - repeated slashes are one;
//! - `;` and what follows it in a segment is dropped: Tomcat, Jetty and Spring
//!   read `/admin;jsessionid=1` as `/admin` and `/public/..;/admin` as `/admin`;
//! - `.` and `..` segments are resolved, never above the root.
//!
//! Letters keep their case: paths are case-sensitive on most origins, and a
//! rule can use `lower()`. The request itself is passed on as it came.

use std::borrow::Cow;

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// `path` in its normal form; borrowed when it already is.
pub fn path(path: &str) -> Cow<'_, str> {
    let bytes = path.as_bytes();
    let plain = bytes.first() == Some(&b'/')
        && !bytes.iter().any(|c| matches!(c, b'%' | b'\\' | b';'))
        && !bytes.windows(2).any(|w| w == b"//" || w == b"/.");
    if plain {
        return Cow::Borrowed(path);
    }
    // decode
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escape = (bytes[at] == b'%').then(|| Some(hex(*bytes.get(at + 1)?)? << 4 | hex(*bytes.get(at + 2)?)?)).flatten();
        match (bytes[at], escape) {
            (_, Some(c)) if (0x20..0x7f).contains(&c) && !matches!(c, b'/' | b'%' | b'?' | b'#') => {
                decoded.push(if c == b'\\' { b'/' } else { c });
                at += 3;
            }
            (_, Some(_)) => {
                decoded.push(b'%');
                decoded.extend(bytes[at + 1..at + 3].iter().map(u8::to_ascii_uppercase));
                at += 3;
            }
            (b'\\', None) => {
                decoded.push(b'/');
                at += 1;
            }
            (c, None) => {
                decoded.push(c);
                at += 1;
            }
        }
    }
    // segments
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut ends_in_folder = false;
    for segment in decoded.split(|c| *c == b'/') {
        let segment = segment.split(|c| *c == b';').next().unwrap_or_default();
        ends_in_folder = matches!(segment, b"" | b"." | b"..");
        match segment {
            b"" | b"." => {}
            b".." => {
                kept.pop();
            }
            name => kept.push(name),
        }
    }
    let mut out = Vec::with_capacity(decoded.len() + 1);
    for segment in &kept {
        out.push(b'/');
        out.extend_from_slice(segment);
    }
    if ends_in_folder || kept.is_empty() {
        out.push(b'/');
    }
    // decoding only ever produced ASCII, so what was UTF-8 still is
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// `host` in lower case, without the dot a fully qualified name may end in.
pub fn host(host: &str) -> Cow<'_, str> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.bytes().any(|c| c.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_that_reach_the_same_page_read_the_same() {
        for same in ["/login", "//login", "/./login", "/%6cogin", "/%6Cogin", "/a/../login", "/a/b/../../login", "\\login", "/%2e/login", "/x/%2E%2E/login", "/../login", "login", "/a/..%5clogin"] {
            assert_eq!(path(same), "/login", "{same}");
        }
        assert_eq!(path("/api/../login"), "/login");
        assert_eq!(path("/api//v1/./users/"), "/api/v1/users/");
        assert_eq!(path("/a/.."), "/");
        assert_eq!(path("/a/."), "/a/");
        assert_eq!(path(""), "/");
        assert_eq!(path("/.env"), "/.env");
        assert_eq!(path("/.well-known/security.txt"), "/.well-known/security.txt");
    }

    #[test]
    fn path_parameters_are_dropped_as_servlet_containers_drop_them() {
        for same in ["/admin;jsessionid=1", "/admin;", "/public/..;/admin", "/public/..;x=1/admin", "/a/b/..;/..;/admin", "/;x/admin", "/.;/admin", "/admin%3bx", "/ad;x/../admin"] {
            assert_eq!(path(same), "/admin", "{same}");
        }
        assert_eq!(path("/api;v=2/users;id=7/"), "/api/users/");
        assert_eq!(path("/admin/;x"), "/admin/");
        assert_eq!(path("/..;"), "/");
        assert_eq!(path(";x"), "/");
    }

    #[test]
    fn what_means_something_encoded_stays_encoded() {
        assert_eq!(path("/files/a%2fb"), "/files/a%2Fb");
        assert_eq!(path("/q%3fx%23y%25z"), "/q%3Fx%23y%25z");
        assert_eq!(path("/caf%c3%a9"), "/caf%C3%A9");
        assert_eq!(path("/a%00b"), "/a%00b");
        assert_eq!(path("/100%"), "/100%");
        assert_eq!(path("/a%zzb"), "/a%zzb");
        // decoded once: what a second decoding would give is the origin's doing
        assert_eq!(path("/%252e%252e/x"), "/%252e%252e/x");
    }

    #[test]
    fn a_plain_path_is_not_copied() {
        assert!(matches!(path("/products/shoes-42_b.html"), Cow::Borrowed(_)));
        assert!(matches!(host("shop.example"), Cow::Borrowed(_)));
    }

    #[test]
    fn hosts() {
        assert_eq!(host("SHOP.Example."), "shop.example");
        assert_eq!(host("shop.example."), "shop.example");
        assert_eq!(host(""), "");
    }
}
