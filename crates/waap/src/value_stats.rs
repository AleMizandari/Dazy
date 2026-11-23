//! A few facts about a value, gathered in one pass, that the deep parser uses
//! to decide what the value could be. Port of WaapValueStatsAnalyzer.cc.

use crate::util::{is_gzipped, is_hex_digit};

/// Tells whether `buf` is URL-encoded text: at least one `%xx`, and nothing
/// that would have to be encoded.
pub fn check_url_encoded(buf: &[u8]) -> bool {
    // without a single escape it cannot be
    if !buf.contains(&b'%') {
        return false;
    }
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
        if !URL_SAFE[ch as usize] {
            return false;
        }
    }
    has_encoded_value
}

/// Characters that may stand unencoded in URL-encoded text.
static URL_SAFE: [bool; 256] = {
    let mut table = [false; 256];
    let mut ch = 0;
    while ch < 256 {
        let c = ch as u8;
        table[ch] = c.is_ascii_alphanumeric()
            || matches!(c, b'.' | b'-' | b'_' | b'~' | b'!' | b'*' | b'\'' | b'(' | b')' | b';' | b':' | b'@' | b'&' | b'=' | b'+' | b'$' | b',' | b'/' | b'?' | b'#' | b'[' | b']');
        ch += 1;
    }
    table
};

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
        // The per-byte work is a table lookup: this runs over every value at every
        // level of nesting, and is the busiest code in the whole inspection.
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

        // What each byte value says, OR-ed together over the whole value; the
        // characters looked for are counted only where order matters.
        let mut seen = 0u16;
        let mut equals = 0u8;
        for &ch in value {
            seen |= CLASS[ch as usize];
            equals = equals.saturating_add(u8::from(ch == b'='));
        }
        // the runs of NULs that betray UTF-16 need a second look only if there are any
        let nuls = if seen & NUL != 0 { value } else { &[] };
        for (i, &ch) in nuls.iter().enumerate() {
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

        }
        let has = |flag: u16| seen & flag != 0;
        stats.has_char_slash = has(SLASH);
        stats.has_char_colon = has(COLON);
        stats.has_char_ampersand = has(AMPERSAND);
        stats.has_char_equal = equals >= 1;
        stats.has_two_chars_equal = equals >= 2;
        stats.has_char_semicolon = has(SEMICOLON);
        stats.has_char_pipe = has(PIPE);
        stats.has_char_less = has(LESS);
        stats.has_double_quote = has(QUOTE);
        stats.has_percent = has(PERCENT);
        stats.has_space = has(SPACE);
        // a single byte outside the allowed set rules a split out
        stats.can_split_semicolon = !has(NOT_SEMICOLON_ITEM);
        stats.can_split_pipe = !has(NOT_PIPE_ITEM);

        // text in UTF-16 has a NUL in every other byte, on one side or the other
        if stats.longest_zeros_seq[0] <= 2 && stats.longest_zeros_seq[1] <= 2 {
            stats.is_utf16 = false;
        }
        stats.is_url_encoded = stats.has_percent && check_url_encoded(value);
        stats
    }
}

const SLASH: u16 = 1;
const COLON: u16 = 1 << 1;
const AMPERSAND: u16 = 1 << 2;
const SEMICOLON: u16 = 1 << 3;
const PIPE: u16 = 1 << 4;
const LESS: u16 = 1 << 5;
const QUOTE: u16 = 1 << 6;
const PERCENT: u16 = 1 << 7;
const SPACE: u16 = 1 << 8;
/// Not a character a `;`-separated list item may hold.
const NOT_SEMICOLON_ITEM: u16 = 1 << 9;
/// Not a character a `|`-separated list item may hold.
const NOT_PIPE_ITEM: u16 = 1 << 10;
/// A zero byte: only then are the runs of zeros that betray UTF-16 counted.
const NUL: u16 = 1 << 11;

/// What each byte value is, as far as the statistics care.
static CLASS: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut ch = 0;
    while ch < 256 {
        let c = ch as u8;
        let mut class = match c {
            b'/' => SLASH,
            b':' => COLON,
            b'&' => AMPERSAND,
            b';' => SEMICOLON,
            b'|' => PIPE,
            b'<' => LESS,
            b'"' => QUOTE,
            b'%' => PERCENT,
            _ => 0,
        };
        if matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
            class |= SPACE;
        }
        if c == 0 {
            class |= NUL;
        }
        let alnum = c.is_ascii_alphanumeric();
        if !alnum && !matches!(c, b'.' | b'-' | b'_' | b'=' | b',' | b'(' | b')' | b';') {
            class |= NOT_SEMICOLON_ITEM;
        }
        if !alnum
            && !matches!(c, b':' | b'?' | b'.' | b'-' | b'_' | b'=' | b',' | b'[' | b']' | b'/' | b' ' | 0x0c | 0x0b | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'|' | b'+')
        {
            class |= NOT_PIPE_ITEM;
        }
        table[ch] = class;
        ch += 1;
    }
    table
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::is_space;
    use crate::unescape::is_alpha_ascii_fast;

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

    /// The flags as the original computes them, byte by byte.
    fn reference(value: &[u8]) -> [bool; 13] {
        let (mut f, mut equal, mut two) = ([false; 13], false, false);
        f[11] = true;
        f[12] = true;
        for &ch in value {
            match ch {
                b'/' => f[0] = true,
                b':' => f[1] = true,
                b'&' => f[2] = true,
                b'=' => {
                    if !two {
                        if equal {
                            two = true;
                        }
                        equal = true;
                    }
                }
                b';' => f[3] = true,
                b'|' => f[4] = true,
                b'<' => f[5] = true,
                b'"' => f[6] = true,
                b'%' => f[7] = true,
                _ => {}
            }
            f[8] |= is_space(ch);
            let alnum = is_alpha_ascii_fast(ch) || ch.is_ascii_digit();
            if f[11] && !alnum && !b".-_=,();".contains(&ch) {
                f[11] = false;
            }
            if f[12] && !alnum && !b":?.-_=,[]/ \x0c\x0b\t\r\n()|+".contains(&ch) {
                f[12] = false;
            }
        }
        (f[9], f[10]) = (equal, two);
        f
    }

    #[test]
    fn table_gives_what_byte_by_byte_gives() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..20_000 {
            let len = (next() % 40) as usize + 1;
            // mostly the interesting characters, some of everything
            let alphabet = b"a1/:&=;|<\"% \t.-_,()[]?+\x00\xff";
            let value: Vec<u8> = (0..len)
                .map(|_| if round % 3 == 0 { next() as u8 } else { alphabet[(next() % alphabet.len() as u64) as usize] })
                .collect();
            let s = ValueStats::new(&value);
            if is_gzipped(&value) {
                continue;
            }
            let got = [
                s.has_char_slash, s.has_char_colon, s.has_char_ampersand, s.has_char_semicolon, s.has_char_pipe, s.has_char_less,
                s.has_double_quote, s.has_percent, s.has_space, s.has_char_equal, s.has_two_chars_equal, s.can_split_semicolon,
                s.can_split_pipe,
            ];
            assert_eq!(got, reference(&value), "{value:?}");
        }
    }

    #[test]
    fn url_encoding_table_gives_what_the_list_gives() {
        let reference = |buf: &[u8]| {
            let (mut hex_to_follow, mut encoded) = (0, false);
            for &ch in buf {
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
                    encoded = true;
                    hex_to_follow = 2;
                    continue;
                }
                if is_alpha_ascii_fast(ch) || ch.is_ascii_digit() || b".-_~!*'();:@&=+$,/?#[]".contains(&ch) {
                    continue;
                }
                return false;
            }
            encoded
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let alphabet = b"%%%aZ09fF.-_~!*'();:@&=+$,/?#[] <>\"{}|\x00\xff";
        for round in 0..50_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let len = (seed >> 58) as usize + 1;
            let value: Vec<u8> = (0..len)
                .map(|i| {
                    let r = seed.rotate_left(i as u32 * 7) ^ round;
                    if round % 4 == 0 { r as u8 } else { alphabet[(r % alphabet.len() as u64) as usize] }
                })
                .collect();
            assert_eq!(check_url_encoded(&value), reference(&value), "{value:?}");
        }
    }
}

