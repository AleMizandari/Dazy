//! Small things from Waf2Util.h that several content parsers share.

/// A source whose content is known to be harmless and is skipped, not scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownSourceType {
    Unknown,
    SensorData,
}

/// Binary file formats that are recognised by their first bytes. The order is
/// the order in which the formats are tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BinaryFileType {
    None,
    Png,
    Jpeg,
    Pdf,
}

/// What C's `isspace` accepts in the default locale.
pub(crate) fn is_space(c: u8) -> bool {
    c == b' ' || (9..=13).contains(&c)
}

/// What C's `isprint` accepts in the default locale.
pub(crate) fn is_print(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

/// Position of the first occurrence of `needle` in `haystack`.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The depth the parsers under test are created with.
#[cfg(test)]
pub(crate) const TEST_DEPTH: usize = 3;

/// Feeds the chunks to the parser one by one, finishes it, and returns the
/// pairs it reported.
#[cfg(test)]
pub(crate) fn run(parser: &mut dyn crate::parser::Parser, chunks: &[&[u8]]) -> Vec<(String, String, u32, usize)> {
    let mut seen = crate::parser::Recorder::default();
    for chunk in chunks {
        parser.push(chunk, &mut seen);
    }
    parser.finish(&mut seen);
    seen.pairs
}

/// A pair that arrived in one piece from a parser created with `TEST_DEPTH`.
#[cfg(test)]
pub(crate) fn pair(key: &str, value: &str) -> (String, String, u32, usize) {
    (key.into(), value.into(), crate::parser::F_BOTH, TEST_DEPTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn character_classes() {
        assert!(b" \t\n\x0b\x0c\r".iter().all(|&c| is_space(c)));
        assert!(!is_space(0) && !is_space(0xa0) && !is_space(b'a'));
        assert!(is_print(b' ') && is_print(b'~'));
        assert!(!is_print(0x1f) && !is_print(0x7f) && !is_print(0x80));
    }

    #[test]
    fn finds_the_first_occurrence() {
        assert_eq!(find(b"abcabc", b"bc"), Some(1));
        assert_eq!(find(b"abc", b"abcd"), None);
        assert_eq!(find(b"", b"a"), None);
        assert_eq!(find(b"abc", b""), Some(0));
    }
}
