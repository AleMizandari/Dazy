//! A few facts about a value, gathered in one pass, that the deep parser uses
//! to decide what the value could be. Port of WaapValueStatsAnalyzer.cc.

use crate::parsers::util::is_space;
use crate::unescape::is_alpha_ascii_fast;
use crate::util::{is_gzipped, is_hex_digit};

/// Tells whether `buf` is URL-encoded text: at least one `%xx`, and nothing
/// that would have to be encoded.
pub fn check_url_encoded(buf: &[u8]) -> bool {
    let mut hex_to_follow = 0;
    let mut has_encoded_value = false;
    for &ch in buf {
        // a second '%' right after one is skipped, and the first stays open
        if ch == b'%' && hex_to_follow == 2 {
            continue;
        }
        if hex_to_follow > 0 {
            hex_to_follow -= 1;
            if is_hex_digit(ch) {
                continue;
            }
            return false;
        } else if ch == b'%' {
            has_encoded_value = true;
            hex_to_follow = 2;
            continue;
        }
        if is_alpha_ascii_fast(ch) || ch.is_ascii_digit() {
            continue;
        }
        if !b".-_~!*'();:@&=+$,/?#[]".contains(&ch) {
            return false;
        }
    }
    has_encoded_value
}

/// What was seen in a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueStats {
    pub has_char_slash: bool,
    pub has_char_colon: bool,
    pub has_char_ampersand: bool,
    pub has_char_equal: bool,
    pub has_two_chars_equal: bool,
    pub has_char_semicolon: bool,
    pub has_char_pipe: bool,
    /// Longest run of NUL bytes at even offsets and at odd offsets.
    pub longest_zeros_seq: [u32; 2],
    pub is_utf16: bool,
    /// The value is made only of what a `;`-separated list is made of.
    pub can_split_semicolon: bool,
    /// The value is made only of what a `|`-separated list is made of.
    pub can_split_pipe: bool,
    pub has_space: bool,
    pub is_url_encoded: bool,
    pub has_char_less: bool,
    pub has_double_quote: bool,
    pub has_percent: bool,
}

impl ValueStats {
    pub fn new(value: &[u8]) -> Self {
        let mut stats = Self {
            has_char_slash: false,
            has_char_colon: false,
            has_char_ampersand: false,
            has_char_equal: false,
            has_two_chars_equal: false,
            has_char_semicolon: false,
            has_char_pipe: false,
            longest_zeros_seq: [0, 0],
            is_utf16: false,
            can_split_semicolon: true,
            can_split_pipe: true,
            has_space: false,
            is_url_encoded: false,
            has_char_less: false,
            has_double_quote: false,
            has_percent: false,
        };
        let len = value.len();
        // nothing else is looked at in an empty or a compressed value
        if len == 0 || is_gzipped(value) {
            stats.can_split_semicolon = false;
            stats.can_split_pipe = false;
            return stats;
        }

        // UTF-16 is possible in an even number of bytes, more than two
        stats.is_utf16 = len > 2 && len.is_multiple_of(2);
        let mut zeros_seq = [0u32; 2];
        let mut last_nul = false;

        for (i, &ch) in value.iter().enumerate() {
            match ch {
                b'/' => stats.has_char_slash = true,
                b':' => stats.has_char_colon = true,
                b'&' => stats.has_char_ampersand = true,
                b'=' => {
                    if !stats.has_two_chars_equal {
                        if stats.has_char_equal {
                            stats.has_two_chars_equal = true;
                        }
                        stats.has_char_equal = true;
                    }
                }
                b';' => stats.has_char_semicolon = true,
                b'|' => stats.has_char_pipe = true,
                b'<' => stats.has_char_less = true,
                b'"' => stats.has_double_quote = true,
                b'%' => stats.has_percent = true,
                _ => {}
            }
            if is_space(ch) {
                stats.has_space = true;
            }

            let index = i % 2;
            if ch == 0 {
                if last_nul {
                    // two NULs in a row are not UTF-16, except as a terminator at the end
                    if stats.is_utf16 && index == 1 && i + 1 < len {
                        stats.is_utf16 = false;
                    }
                    zeros_seq = [0, 0];
                } else {
                    zeros_seq[index] += 1;
                    stats.longest_zeros_seq[index] = stats.longest_zeros_seq[index].max(zeros_seq[index]);
                }
                last_nul = true;
            } else {
                zeros_seq[index] = 0;
                last_nul = false;
            }

            let alnum = is_alpha_ascii_fast(ch) || ch.is_ascii_digit();
            if stats.can_split_semicolon && !alnum && !b".-_=,();".contains(&ch) {
                stats.can_split_semicolon = false;
            }
            if stats.can_split_pipe && !alnum && !b":?.-_=,[]/ \x0c\x0b\t\r\n()|+".contains(&ch) {
                stats.can_split_pipe = false;
            }
        }

        // text in UTF-16 has a NUL in every other byte, on one side or the other
        if stats.longest_zeros_seq[0] <= 2 && stats.longest_zeros_seq[1] <= 2 {
            stats.is_utf16 = false;
        }
        stats.is_url_encoded = check_url_encoded(value);
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_encoding() {
        assert!(check_url_encoded(b"a%20b"));
        assert!(check_url_encoded(b"a=%3Cb%3E&c=d"));
        // nothing encoded
        assert!(!check_url_encoded(b"a=b&c=d"));
        assert!(!check_url_encoded(b""));
        // a space would have been encoded
        assert!(!check_url_encoded(b"a%20b c"));
        assert!(!check_url_encoded(b"%zz"));
        // an unfinished escape at the end is accepted
        assert!(check_url_encoded(b"abc%2"));
        assert!(check_url_encoded(b"%%41"));
        assert!(!check_url_encoded(b"%4%41"));
    }

    #[test]
    fn characters_seen() {
        let stats = ValueStats::new(b"a=1&b=2");
        assert!(stats.has_char_ampersand && stats.has_char_equal && stats.has_two_chars_equal);
        assert!(!stats.has_space && !stats.has_char_slash && !stats.is_url_encoded && !stats.is_utf16);
        assert!(!stats.can_split_semicolon && !stats.can_split_pipe);

        let stats = ValueStats::new(b"a=1");
        assert!(stats.has_char_equal && !stats.has_two_chars_equal);

        let stats = ValueStats::new(b"<a href=\"http://x/%41\">");
        assert!(stats.has_char_less && stats.has_double_quote && stats.has_percent);
        assert!(stats.has_char_slash && stats.has_char_colon && stats.has_space);
    }

    #[test]
    fn lists() {
        let stats = ValueStats::new(b"a=b;c=d;e");
        assert!(stats.can_split_semicolon && stats.has_char_semicolon);
        assert!(!stats.can_split_pipe);

        let stats = ValueStats::new(b"one|two three|/four");
        assert!(stats.can_split_pipe && stats.has_char_pipe && stats.has_space);
        assert!(!stats.can_split_semicolon);

        let stats = ValueStats::new(b"");
        assert!(!stats.can_split_pipe && !stats.can_split_semicolon);
        let stats = ValueStats::new(b"\x1f\x8babc|def");
        assert!(!stats.can_split_pipe && !stats.has_char_pipe);
    }

    #[test]
    fn utf16() {
        let le: Vec<u8> = "<script>".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let stats = ValueStats::new(&le);
        assert!(stats.is_utf16);
        assert_eq!(stats.longest_zeros_seq, [0, 8]);

        let be: Vec<u8> = "<script>".encode_utf16().flat_map(u16::to_be_bytes).collect();
        let stats = ValueStats::new(&be);
        assert!(stats.is_utf16);
        assert_eq!(stats.longest_zeros_seq, [8, 0]);

        // too few NULs, or an odd length
        assert!(!ValueStats::new(b"a\0b\0").is_utf16);
        assert!(!ValueStats::new(&le[..le.len() - 1]).is_utf16);
        // a pair of NULs in the middle
        assert!(!ValueStats::new(b"a\0b\0c\0\0\0d\0e\0f\0").is_utf16);
    }
}
