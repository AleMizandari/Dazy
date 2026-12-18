//! Text normalisation before scanning: undoes the encodings attackers stack on
//! a payload (percent, HTML entities, backslash escapes, UTF-7, odd UTF-8) and
//! leaves lower-case ASCII for the signatures to match.
//!
//! Port of `Waap::Util::unescape` and its helpers from open-appsec's
//! WaapAssetState.cc, Waf2Util.h and Waf2Util.cc, plus `repr_uniq` from
//! Signatures.h. The decoders are deliberately sloppy in the same places as the
//! originals, because the model was trained on what they produce.

/// Normalises one request value the way the model expects to see it.
///
/// The order of the steps matters and some repeat on purpose: each decoder can
/// uncover input for another one.
pub fn unescape(input: &[u8]) -> Vec<u8> {
    let mut text = input.to_vec();

    fix_breaking_space(&mut text);
    filter_unicode(&mut text);
    text = filter_utf7(&text);
    unquote_plus(&mut text);
    fix_breaking_space(&mut text);
    filter_unicode(&mut text);
    escape_html(&mut text);
    escape_backslashes(&mut text);
    filter_unicode(&mut text);
    unquote_plus(&mut text);
    unescape_unicode(&mut text);
    filter_unicode(&mut text);
    replace_unicode_sequence(&mut text, b' ');
    trim_spaces(&mut text);
    text.make_ascii_lowercase();

    text
}

/// The distinct non-alphanumeric ASCII characters of `value`, in order of first
/// appearance, with control characters written as C escapes.
pub fn repr_uniq(value: &[u8]) -> String {
    let mut result = String::new();
    let mut seen = [false; 128];

    for &ch in value {
        if ch > 127 || ch.is_ascii_alphanumeric() || seen[ch as usize] {
            continue;
        }
        seen[ch as usize] = true;

        match ch {
            0x07 => result.push_str("\\a"),
            0x08 => result.push_str("\\b"),
            0x09 => result.push_str("\\t"),
            0x0A => result.push_str("\\n"),
            0x0B => result.push_str("\\v"),
            0x0C => result.push_str("\\f"),
            0x0D => result.push_str("\\r"),
            b'\\' => result.push_str("\\\\"),
            b'\'' => result.push_str("\\'"),
            b'"' => result.push_str("\\\""),
            b'?' => result.push_str("\\?"),
            32.. => result.push(ch as char),
            _ => {
                result.push_str("\\x");
                result.push(HEX_UPPER[(ch >> 4) as usize] as char);
                result.push(HEX_UPPER[(ch & 15) as usize] as char);
            }
        }
    }

    result
}

/// True when every byte is an ASCII letter or digit. Also true for empty input.
pub fn str_isalnum(value: &[u8]) -> bool {
    value.iter().all(u8::is_ascii_alphanumeric)
}

/// ASCII letters only, whatever the locale.
pub fn is_alpha_ascii_fast(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Writes at the output cursor of an in-place decoder. The cursor never passes
/// the read position, so the bounds check is only there to rule out a panic.
fn put(text: &mut [u8], dst: &mut usize, byte: u8) {
    if let Some(slot) = text.get_mut(*dst) {
        *slot = byte;
    }
    *dst += 1;
}

/// Gives back the raw bytes of an escape sequence that turned out to be invalid.
fn copy_back(text: &mut [u8], dst: &mut usize, mark: &mut usize, src: usize) {
    while *dst <= *mark && *mark < src {
        text[*dst] = text[*mark];
        *dst += 1;
        *mark += 1;
    }
}

/// Code points that are not ASCII but that a lenient backend may read as ASCII:
/// the fullwidth forms, line and paragraph separators, and slash look-alikes.
fn special_unicode(code: u32) -> Option<u8> {
    match code {
        0xFF01..=0xFF5E => Some((code - 0xFF01) as u8 + b'!'),
        0x2216 | 0xEFC8 | 0xF025 => Some(b'\\'),
        0x2215 => Some(b'/'),
        0x2028 | 0x2029 => Some(b'\n'),
        _ => None,
    }
}

fn is_hex_digit(ch: u8) -> bool {
    ch.is_ascii_hexdigit()
}

/// Value of a byte already known to be a hex digit.
fn hex_value(ch: u8) -> u8 {
    match ch {
        b'0'..=b'9' => ch - b'0',
        _ => ch.to_ascii_lowercase() - b'a' + 10,
    }
}

pub(crate) fn from_hex(ch: u8) -> Option<u8> {
    is_hex_digit(ch).then(|| hex_value(ch))
}

/// A bare 0xA0 is a Latin-1 non-breaking space. This also hits 0xA0 inside a
/// UTF-8 sequence, as the original does.
fn fix_breaking_space(text: &mut [u8]) {
    for c in text.iter_mut() {
        if *c == 0xA0 {
            *c = b' ';
        }
    }
}

/// Drops everything that is not ASCII, except that multi-byte sequences which
/// decode to ASCII (overlong forms) or to a look-alike are kept as that ASCII.
fn filter_unicode(text: &mut Vec<u8>) {
    collapse_utf8(text, None);
}

/// Like `filter_unicode`, but a decoded non-ASCII character leaves `repl` behind.
fn replace_unicode_sequence(text: &mut Vec<u8>, repl: u8) {
    collapse_utf8(text, Some(repl));
}

fn collapse_utf8(text: &mut Vec<u8>, repl: Option<u8>) {
    let mut out = 0;
    let mut acc: u32 = 0;
    let mut bytes_left = 0;

    for i in 0..text.len() {
        let ch = text[i];

        if ch <= 127 {
            // ASCII is copied and aborts any sequence in progress.
            put(text, &mut out, ch);
            bytes_left = 0;
        } else if bytes_left == 0 {
            match ch {
                0xC0..=0xDF => {
                    // 0xC0 and 0xC1 do not reset the accumulator, so they pick
                    // up whatever an aborted sequence left in it.
                    if ch & 0x1E != 0 {
                        acc = u32::from(ch & 31);
                    }
                    bytes_left = 1;
                }
                0xE0..=0xEF => {
                    acc = u32::from(ch & 15);
                    bytes_left = 2;
                }
                0xF0..=0xF7 => {
                    acc = u32::from(ch & 7);
                    bytes_left = 3;
                }
                0xF8..=0xFB => {
                    acc = u32::from(ch & 3);
                    bytes_left = 4;
                }
                0xFC..=0xFD => {
                    acc = u32::from(ch & 1);
                    bytes_left = 5;
                }
                // A stray continuation byte, 0xFE or 0xFF: dropped.
                _ => {}
            }
        } else {
            // Any high byte counts as a continuation; broken decoders on the
            // backend do not check for the 10xxxxxx pattern either.
            acc = (acc << 6) | u32::from(ch & 0x3F);
            bytes_left -= 1;

            if bytes_left == 0 {
                if acc <= 127 {
                    put(text, &mut out, acc as u8);
                } else if let Some(ascii) = special_unicode(acc).or(repl) {
                    put(text, &mut out, ascii);
                }
                acc = 0;
            }
        }
    }

    text.truncate(out);
}

/// Decodes `+...-` UTF-7 chunks that hold printable ASCII. `+-` is left as it
/// is: UTF-7 writes a plus so, but in a query or a form it is a space and a
/// minus, and dropping the minus would hide `nc -e` or a `--` comment.
fn filter_utf7(text: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(text.len());
    let mut i = 0;

    while i < text.len() {
        if text[i] != b'+' || i + 1 == text.len() {
            result.push(text[i]);
        } else if text[i + 1] == b'-' {
            result.push(b'+');
        } else {
            match decode_utf7_chunk(&text[i + 1..]) {
                Some((decoded, consumed)) => {
                    result.extend_from_slice(&decoded);
                    // Lands on the closing '-', which is not output.
                    i += 1 + consumed;
                }
                None => {
                    result.push(b'+');
                    result.push(text[i + 1]);
                    i += 1;
                }
            }
        }
        i += 1;
    }

    result
}

/// Decodes the modified base64 after a `+`. Returns the decoded bytes and the
/// offset of the closing `-`, or None when this is not a clean UTF-7 chunk.
fn decode_utf7_chunk(chunk: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut decoded = Vec::new();
    let mut acc: u32 = 0;
    let mut acc_bits = 0;

    for (pos, &c) in chunk.iter().enumerate() {
        let val = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'-' if !decoded.is_empty() => return Some((decoded, pos)),
            _ => return None,
        };

        acc = (acc << 6) | u32::from(val);
        acc_bits += 6;

        if acc_bits >= 16 {
            let mut code = (acc >> (acc_bits - 16)) & 0xFFFF;
            if let Some(ascii) = special_unicode(code) {
                code = u32::from(ascii);
            }

            // Real text encoded as UTF-7 would not be all printable ASCII, so
            // anything else means this was not an evasion attempt.
            if code != 0 && !(0x20..=0x7E).contains(&code) {
                return None;
            }

            decoded.push(code as u8);
            acc_bits -= 16;
            // Not a low-bits mask, although it was meant as one. Kept as is:
            // it decides which chunks decode.
            acc &= 1u32.wrapping_sub(1 << acc_bits);
        }
    }

    None
}

/// Decodes `%xx` and turns `+` into a space, in place. Invalid sequences are
/// left as they are.
pub(crate) fn unquote_plus(text: &mut Vec<u8>) {
    enum State {
        Copy,
        FirstDigit,
        SecondDigit,
    }

    let mut state = State::Copy;
    let mut out = 0;
    let mut acc = 0u8;
    let mut last_ch = 0u8;

    for i in 0..text.len() {
        let ch = text[i];

        match state {
            State::Copy => match ch {
                b'+' => put(text, &mut out, b' '),
                b'%' => state = State::FirstDigit,
                _ => put(text, &mut out, ch),
            },
            State::FirstDigit => {
                last_ch = ch;
                match from_hex(ch) {
                    Some(value) => {
                        acc = value;
                        state = State::SecondDigit;
                    }
                    None => {
                        put(text, &mut out, b'%');
                        // On "%%" the second percent may still start a valid
                        // sequence, so stay in this state for it.
                        if ch != b'%' {
                            put(text, &mut out, ch);
                            state = State::Copy;
                        }
                    }
                }
            }
            State::SecondDigit => match from_hex(ch) {
                Some(value) => {
                    put(text, &mut out, (acc << 4) | value);
                    state = State::Copy;
                }
                None => {
                    put(text, &mut out, b'%');
                    put(text, &mut out, last_ch);
                    if ch == b'%' {
                        state = State::FirstDigit;
                    } else {
                        put(text, &mut out, ch);
                        state = State::Copy;
                    }
                }
            },
        }
    }

    // Input ended inside a sequence: give back what was held.
    match state {
        State::Copy => {}
        State::FirstDigit => put(text, &mut out, b'%'),
        State::SecondDigit => {
            put(text, &mut out, b'%');
            put(text, &mut out, last_ch);
        }
    }

    text.truncate(out);
}

/// Resolves C-style backslash escapes in place: single letters, up to three
/// octal digits, and `\x` with exactly two hex digits.
fn escape_backslashes(text: &mut Vec<u8>) {
    #[derive(PartialEq)]
    enum State {
        Copy,
        Escape,
        Octal,
        Hex,
    }

    let last = text.len();
    let mut src = 0;
    let mut dst = 0;
    let mut mark = 0;
    let mut state = State::Copy;
    let mut acc = 0u8;
    let mut digits = 0;

    while src != last && dst < last {
        let ch = text[src];

        match state {
            State::Copy => {
                if ch == b'\\' {
                    mark = src;
                    state = State::Escape;
                } else {
                    put(text, &mut dst, ch);
                }
            }
            State::Escape => match ch {
                b'0'..=b'7' => {
                    acc = ch - b'0';
                    digits = 1;
                    state = State::Octal;
                }
                b'x' => {
                    acc = 0;
                    digits = 0;
                    state = State::Hex;
                }
                _ => {
                    let replacement = match ch {
                        b'a' => Some(7),
                        b'b' => Some(8),
                        b'e' => Some(27),
                        b't' => Some(9),
                        b'n' => Some(10),
                        b'v' => Some(11),
                        b'f' => Some(12),
                        b'r' => Some(13),
                        b'?' | b'\\' | b'"' | b'\'' => Some(ch),
                        _ => None,
                    };
                    match replacement {
                        Some(byte) => put(text, &mut dst, byte),
                        None => {
                            // Unknown escape: keep the backslash and the character.
                            copy_back(text, &mut dst, &mut mark, src);
                            put(text, &mut dst, ch);
                        }
                    }
                    state = State::Copy;
                }
            },
            State::Octal => {
                if (b'0'..=b'7').contains(&ch) {
                    // Three digits can exceed a byte; the top bit is lost.
                    acc = (acc << 3) | (ch - b'0');
                    digits += 1;
                    if digits == 3 {
                        put(text, &mut dst, acc);
                        digits = 0;
                        state = State::Copy;
                    }
                } else {
                    put(text, &mut dst, acc);
                    digits = 0;
                    if ch != b'\\' {
                        put(text, &mut dst, ch);
                        state = State::Copy;
                    } else {
                        mark = src;
                        state = State::Escape;
                    }
                }
            }
            State::Hex => {
                if !is_hex_digit(ch) {
                    // Fewer than two digits: the sequence stays as written.
                    copy_back(text, &mut dst, &mut mark, src);
                    if ch != b'\\' {
                        put(text, &mut dst, ch);
                        state = State::Copy;
                    } else {
                        mark = src;
                        state = State::Escape;
                    }
                } else {
                    acc = (acc << 4) + hex_value(ch);
                    digits += 1;
                    if digits == 2 {
                        put(text, &mut dst, acc);
                        digits = 0;
                        state = State::Copy;
                    }
                }
            }
        }

        src += 1;
    }

    if dst < last {
        match state {
            State::Copy => {}
            // A short octal escape at the very end still counts.
            State::Octal => put(text, &mut dst, acc),
            State::Escape | State::Hex => copy_back(text, &mut dst, &mut mark, src),
        }
    }

    text.truncate(dst);
}

/// UTF-8 encoding of a code point from the basic plane, as the entity decoder
/// emits it (surrogates included, unchecked).
fn put_utf8(text: &mut [u8], dst: &mut usize, value: u16) {
    if value < 0x80 {
        put(text, dst, value as u8);
    } else if value < 0x800 {
        put(text, dst, (value >> 6) as u8 | 0xC0);
        put(text, dst, (value & 0x3F) as u8 | 0x80);
    } else {
        put(text, dst, (value >> 12) as u8 | 0xE0);
        put(text, dst, ((value >> 6) & 0x3F) as u8 | 0x80);
        put(text, dst, (value & 0x3F) as u8 | 0x80);
    }
}

/// Decodes HTML character references in place: `&name;` from the table below,
/// `&#NNN;` and `&#xHHH;`. The result is UTF-8; numeric values wrap at 16 bits.
pub(crate) fn escape_html(text: &mut Vec<u8>) {
    // Without an ampersand every byte is copied as it is
    if !text.contains(&b'&') {
        return;
    }
    #[derive(PartialEq)]
    enum State {
        Copy,
        Escape,
        Named,
        NumericStart,
        Numeric,
        Hex,
    }

    let last = text.len();
    let mut src = 0;
    let mut dst = 0;
    let mut mark = 0;
    let mut state = State::Copy;
    let mut acc: u16 = 0;
    let mut digits_seen = false;
    // Entities that still agree with the name read so far.
    let mut candidates: Vec<usize> = Vec::new();
    let mut match_len = 0;
    let mut last_candidate = 0;

    while src != last && dst < last {
        let ch = text[src];

        match state {
            State::Copy => {
                if ch == b'&' {
                    mark = src;
                    state = State::Escape;
                } else {
                    // the plain run up to the next ampersand moves in one piece
                    let run = text[src..last].iter().position(|c| *c == b'&').unwrap_or(last - src).min(last - dst);
                    text.copy_within(src..src + run, dst);
                    dst += run;
                    src += run;
                    continue;
                }
            }
            State::Escape => {
                if ch.is_ascii_alphabetic() {
                    candidates.clear();
                    candidates.extend_from_slice(&ENTITIES_BY_FIRST_LETTER[ch as usize]);
                    if let Some(&last_one) = candidates.last() {
                        last_candidate = last_one;
                    }

                    if candidates.is_empty() {
                        put(text, &mut dst, b'&');
                        put(text, &mut dst, ch);
                        state = State::Copy;
                    } else {
                        match_len = 1;
                        state = State::Named;
                    }
                } else if ch == b'#' {
                    digits_seen = false;
                    acc = 0;
                    state = State::NumericStart;
                } else {
                    put(text, &mut dst, b'&');
                    put(text, &mut dst, ch);
                    state = State::Copy;
                }
            }
            State::Named => {
                let mut advanced = false;
                candidates.retain(|&index| {
                    last_candidate = index;
                    let keep = HTML_ENTITIES[index].0.as_bytes().get(match_len) == Some(&ch);
                    advanced |= keep;
                    keep
                });
                if advanced {
                    match_len += 1;
                }

                if candidates.is_empty() {
                    // Not an entity. Every candidate shared the prefix read so
                    // far, so the last one dropped can supply it.
                    put(text, &mut dst, b'&');
                    let name = HTML_ENTITIES[last_candidate].0.as_bytes();
                    for &b in &name[..match_len] {
                        put(text, &mut dst, b);
                    }
                    put(text, &mut dst, ch);
                    state = State::Copy;
                } else if ch == b';' {
                    put_utf8(text, &mut dst, HTML_ENTITIES[last_candidate].1);
                    state = State::Copy;
                }
            }
            State::NumericStart => {
                digits_seen = false;
                acc = 0;
                if ch == b'x' || ch == b'X' {
                    state = State::Hex;
                } else if ch.is_ascii_digit() {
                    digits_seen = true;
                    acc = u16::from(ch - b'0');
                    state = State::Numeric;
                } else {
                    copy_back(text, &mut dst, &mut mark, src);
                    if ch == b'&' {
                        mark = src;
                        state = State::Escape;
                    } else {
                        put(text, &mut dst, ch);
                        state = State::Copy;
                    }
                }
            }
            State::Numeric | State::Hex => {
                let is_digit = if state == State::Hex {
                    is_hex_digit(ch)
                } else {
                    ch.is_ascii_digit()
                };

                if is_digit {
                    digits_seen = true;
                    acc = if state == State::Hex {
                        (acc << 4).wrapping_add(u16::from(hex_value(ch)))
                    } else {
                        acc.wrapping_mul(10).wrapping_add(u16::from(ch - b'0'))
                    };
                } else {
                    if digits_seen {
                        put_utf8(text, &mut dst, acc);
                    } else {
                        copy_back(text, &mut dst, &mut mark, src);
                    }

                    if ch == b'&' {
                        // The terminator starts the next reference.
                        mark = src;
                        state = State::Escape;
                    } else {
                        // A ';' closing a real reference is consumed; any
                        // other terminator is ordinary text.
                        if !digits_seen || ch != b';' {
                            put(text, &mut dst, ch);
                        }
                        state = State::Copy;
                    }
                }
            }
        }

        src += 1;
    }

    // Input ended inside a reference.
    if state == State::Escape && dst < last {
        put(text, &mut dst, b'&');
    } else if state == State::Named && !candidates.is_empty() && dst < last {
        put(text, &mut dst, b'&');
        // The last candidate looked at may have been dropped a character ago,
        // so the name given back can differ from the input in its last letter
        // ("&lt" comes out as "&lo"). The original does the same.
        let name = HTML_ENTITIES[last_candidate].0.as_bytes();
        for &b in &name[..match_len] {
            if dst >= last {
                break;
            }
            put(text, &mut dst, b);
        }
    }

    if state == State::Hex && !digits_seen {
        copy_back(text, &mut dst, &mut mark, src);
    } else if matches!(state, State::Hex | State::Numeric | State::NumericStart) {
        if digits_seen && dst < last {
            // An unterminated reference still decodes, if the result fits.
            let room = last - dst;
            if acc < 0x80 || (acc < 0x800 && room >= 2) || room >= 3 {
                put_utf8(text, &mut dst, acc);
            }
        } else {
            copy_back(text, &mut dst, &mut mark, src);
        }
    }

    text.truncate(dst);
}

/// Decodes `\uXXXX`, `\UXXXXXXXX` and `\xHH...` in place. ASCII results and
/// look-alikes are kept, any other code point is dropped.
pub(crate) fn unescape_unicode(text: &mut Vec<u8>) {
    #[derive(PartialEq)]
    enum State {
        Copy,
        Flush,
        Escape,
        EscapeU,
        EscapeX,
    }

    let len = text.len();
    let mut out = 0;
    // Raw bytes of the sequence being parsed, to give back if it is invalid.
    // None when nothing is being held.
    let mut held = [0u8; 16];
    let mut held_len: Option<usize> = None;
    let mut digits_anticipated = 0;
    let mut code: u32 = 0;
    // Leading zeroes of a \x sequence do not count towards its two digits.
    let mut non_zero_hex = 0;
    let mut state = State::Copy;
    let mut i = 0;

    while i < len && out <= i {
        let ch = text[i];

        if state == State::Flush {
            if let Some(n) = held_len.take() {
                for &b in &held[..n] {
                    put(text, &mut out, b);
                }
            }
            state = State::Copy;
        }

        match state {
            State::Copy | State::Flush => {
                if ch == b'\\' {
                    held_len = Some(0);
                    state = State::Escape;
                }
            }
            State::Escape => match ch {
                b'u' | b'U' => {
                    digits_anticipated = if ch == b'u' { 4 } else { 8 };
                    code = 0;
                    state = State::EscapeU;
                }
                b'x' => {
                    digits_anticipated = 1;
                    code = 0;
                    non_zero_hex = 0;
                    state = State::EscapeX;
                }
                _ => state = State::Flush,
            },
            State::EscapeU => {
                if is_hex_digit(ch) {
                    code = (code << 4) + u32::from(hex_value(ch));
                    digits_anticipated -= 1;

                    if digits_anticipated == 0 {
                        if code <= 127 {
                            put(text, &mut out, code as u8);
                        } else if let Some(ascii) = special_unicode(code) {
                            put(text, &mut out, ascii);
                        }
                        held_len = None;
                        // Flush with nothing held: the last digit is not copied.
                        state = State::Flush;
                    }
                } else {
                    state = State::Flush;
                }
            }
            State::EscapeX => {
                if is_hex_digit(ch) {
                    if non_zero_hex > 1 {
                        // Two significant digits are in; this one is plain text.
                        put(text, &mut out, code as u8);
                        held_len = None;
                        state = State::Copy;
                    } else {
                        code = ((code << 4) + u32::from(hex_value(ch))) & 0xFF;
                        // One valid digit makes the sequence valid for good.
                        held_len = None;
                        if digits_anticipated > 0 {
                            digits_anticipated -= 1;
                        }
                        if code != 0 {
                            non_zero_hex += 1;
                        }
                    }
                } else if digits_anticipated > 0 {
                    // "\x" needs at least one hex digit after it.
                    state = State::Flush;
                } else {
                    put(text, &mut out, code as u8);
                    if ch == b'\\' {
                        held_len = Some(0);
                        state = State::Escape;
                    } else {
                        held_len = None;
                        state = State::Copy;
                    }
                }

                if digits_anticipated > 0 {
                    digits_anticipated -= 1;
                }
            }
        }

        if state == State::Copy {
            put(text, &mut out, ch);
        }

        if let Some(n) = held_len {
            if n < held.len() {
                held[n] = ch;
                held_len = Some(n + 1);
            }
        }

        i += 1;
    }

    // Input ended inside a sequence.
    if state == State::EscapeU && digits_anticipated == 0 && out < len {
        if code <= 127 {
            put(text, &mut out, code as u8);
        } else if let Some(ascii) = special_unicode(code) {
            put(text, &mut out, ascii);
        }
        held_len = None;
    } else if state == State::EscapeX {
        if let Some(ascii) = special_unicode(code) {
            put(text, &mut out, ascii);
        } else if digits_anticipated == 0 {
            put(text, &mut out, code as u8);
        }
    }

    if let Some(n) = held_len {
        for &b in &held[..n] {
            if out >= len {
                break;
            }
            put(text, &mut out, b);
        }
    }

    text.truncate(out);
}

/// Collapses runs of blanks to one and normalises around line breaks: a blank
/// before a break is replaced by it, blanks after one are dropped, and a run of
/// breaks keeps at most CR LF or LF CR.
fn trim_spaces(text: &mut Vec<u8>) {
    #[derive(Clone, Copy, PartialEq)]
    enum Stage {
        Space,
        Cr,
        Lf,
        CrLf,
        LfCr,
        NoSpaces,
    }

    let mut out = 0;
    let mut stage = Stage::NoSpaces;

    for i in 0..text.len() {
        let ch = text[i];

        match ch {
            b'\t' | b' ' | 0x0C | 0x0B => {
                if stage == Stage::NoSpaces {
                    stage = Stage::Space;
                    put(text, &mut out, ch);
                }
            }
            b'\r' | b'\n' => {
                let (first, other, pair) = if ch == b'\r' {
                    (Stage::Cr, Stage::Lf, Stage::LfCr)
                } else {
                    (Stage::Lf, Stage::Cr, Stage::CrLf)
                };

                if stage == Stage::Space {
                    text[out - 1] = ch;
                    stage = first;
                } else if stage == Stage::NoSpaces {
                    put(text, &mut out, ch);
                    stage = first;
                } else if stage == other {
                    put(text, &mut out, ch);
                    stage = pair;
                }
            }
            _ => {
                put(text, &mut out, ch);
                stage = Stage::NoSpaces;
            }
        }
    }

    text.truncate(out);
}

/// Named character references, from https://dev.w3.org/html5/html-author/charref.
/// Order matters: when names share a prefix the scan relies on it.
/// The entities starting with each letter, in table order.
static ENTITIES_BY_FIRST_LETTER: std::sync::LazyLock<Vec<Vec<usize>>> = std::sync::LazyLock::new(|| {
    let mut by_letter = vec![Vec::new(); 256];
    for (index, (name, _)) in HTML_ENTITIES.iter().enumerate() {
        by_letter[name.as_bytes()[0] as usize].push(index);
    }
    by_letter
});

const HTML_ENTITIES: &[(&str, u16)] = &[
    ("Tab;", 0x0009),
    ("NewLine;", 0x000A),
    ("nbsp;", 0x00A0),
    ("NonBreakingSpace;", 0x00A0),
    ("excl;", 0x0021),
    ("num;", 0x0023),
    ("dollar;", 0x0024),
    ("percnt;", 0x0025),
    ("lpar;", 0x0028),
    ("rpar;", 0x0029),
    ("ast;", 0x002A),
    ("midast;", 0x002A),
    ("plus;", 0x002B),
    ("comma;", 0x002C),
    ("period;", 0x002E),
    ("sol;", 0x002F),
    ("colon;", 0x003A),
    ("semi;", 0x003B),
    ("iexcl;", 0x00A1),
    ("cent;", 0x00A2),
    ("pound;", 0x00A3),
    ("curren;", 0x00A4),
    ("yen;", 0x00A5),
    ("brvbar;", 0x00A6),
    ("sect;", 0x00A7),
    ("uml;", 0x00A8),
    ("copy;", 0x00A9),
    ("ordf;", 0x00AA),
    ("laquo;", 0x00AB),
    ("not;", 0x00AC),
    ("shy;", 0x00AD),
    ("reg;", 0x00AE),
    ("macr;", 0x00AF),
    ("deg;", 0x00B0),
    ("plusmn;", 0x00B1),
    ("sup2;", 0x00B2),
    ("sup3;", 0x00B3),
    ("acute;", 0x00B4),
    ("micro;", 0x00B5),
    ("para;", 0x00B6),
    ("middot;", 0x00B7),
    ("cedil;", 0x00B8),
    ("sup1;", 0x00B9),
    ("ordm;", 0x00BA),
    ("raquo;", 0x00BB),
    ("frac14;", 0x00BC),
    ("frac12;", 0x00BD),
    ("frac34;", 0x00BE),
    ("iquest;", 0x00BF),
    ("Agrave;", 0x00C0),
    ("Aacute;", 0x00C1),
    ("Acirc;", 0x00C2),
    ("Atilde;", 0x00C3),
    ("Auml;", 0x00C4),
    ("Aring;", 0x00C5),
    ("AElig;", 0x00C6),
    ("Ccedil;", 0x00C7),
    ("Egrave;", 0x00C8),
    ("Eacute;", 0x00C9),
    ("Ecirc;", 0x00CA),
    ("Euml;", 0x00CB),
    ("Igrave;", 0x00CC),
    ("Iacute;", 0x00CD),
    ("Icirc;", 0x00CE),
    ("Iuml;", 0x00CF),
    ("ETH;", 0x00D0),
    ("Ntilde;", 0x00D1),
    ("Ograve;", 0x00D2),
    ("Oacute;", 0x00D3),
    ("Ocirc;", 0x00D4),
    ("Otilde;", 0x00D5),
    ("Ouml;", 0x00D6),
    ("times;", 0x00D7),
    ("Oslash;", 0x00D8),
    ("Ugrave;", 0x00D9),
    ("Uacute;", 0x00DA),
    ("Ucirc;", 0x00DB),
    ("Uuml;", 0x00DC),
    ("Yacute;", 0x00DD),
    ("THORN;", 0x00DE),
    ("szlig;", 0x00DF),
    ("agrave;", 0x00E0),
    ("aacute;", 0x00E1),
    ("acirc;", 0x00E2),
    ("atilde;", 0x00E3),
    ("auml;", 0x00E4),
    ("aring;", 0x00E5),
    ("aelig;", 0x00E6),
    ("ccedil;", 0x00E7),
    ("egrave;", 0x00E8),
    ("eacute;", 0x00E9),
    ("ecirc;", 0x00EA),
    ("euml;", 0x00EB),
    ("igrave;", 0x00EC),
    ("iacute;", 0x00ED),
    ("icirc;", 0x00EE),
    ("iuml;", 0x00EF),
    ("eth;", 0x00F0),
    ("ntilde;", 0x00F1),
    ("ograve;", 0x00F2),
    ("oacute;", 0x00F3),
    ("ocirc;", 0x00F4),
    ("otilde;", 0x00F5),
    ("ouml;", 0x00F6),
    ("divide;", 0x00F7),
    ("oslash;", 0x00F8),
    ("ugrave;", 0x00F9),
    ("uacute;", 0x00FA),
    ("ucirc;", 0x00FB),
    ("uuml;", 0x00FC),
    ("yacute;", 0x00FD),
    ("thorn;", 0x00FE),
    ("yuml;", 0x00FF),
    ("quot;", 0x0022),
    ("amp;", 0x0026),
    ("lt;", 0x003C),
    ("LT;", 0x003C),
    ("equals;", 0x003D),
    ("gt;", 0x003E),
    ("GT;", 0x003E),
    ("quest;", 0x003F),
    ("commat;", 0x0040),
    ("lsqb;", 0x005B),
    ("lback;", 0x005B),
    ("bsol;", 0x005C),
    ("rsqb;", 0x005D),
    ("rbrack;", 0x005D),
    ("Hat;", 0x005E),
    ("lowbar;", 0x005F),
    ("grave;", 0x0060),
    ("DiacriticalGrave;", 0x0060),
    ("lcub;", 0x007B),
    ("lbrace;", 0x007B),
    ("verbar;", 0x007C),
    ("vert;", 0x007C),
    ("VerticalLine;", 0x007C),
    ("rcub;", 0x007D),
    ("rbrace;", 0x007D),
    ("apos;", 0x0027),
    ("OElig;", 0x0152),
    ("oelig;", 0x0153),
    ("Scaron;", 0x0160),
    ("scaron;", 0x0161),
    ("Yuml;", 0x0178),
    ("circ;", 0x02C6),
    ("tilde;", 0x02DC),
    ("ensp;", 0x2002),
    ("emsp;", 0x2003),
    ("emsp13;", 0x2004),
    ("emsp14;", 0x2005),
    ("numsp;", 0x2007),
    ("puncsp;", 0x2008),
    ("thinsp;", 0x2009),
    ("ThinSpace;", 0x2009),
    ("hairsp;", 0x200A),
    ("VeryThinSpace;", 0x200A),
    ("ZeroWidthSpace;", 0x200B),
    ("NegativeVeryThinSpace;", 0x200B),
    ("NegativeThinSpace;", 0x200B),
    ("NegativeMediumSpace;", 0x200B),
    ("NegativeThickSpace;", 0x200B),
    ("zwnj;", 0x200C),
    ("zwj;", 0x200D),
    ("lrm;", 0x200E),
    ("rlm;", 0x200F),
    ("hyphen;", 0x2010),
    ("dash;", 0x2010),
    ("ndash;", 0x2013),
    ("mdash;", 0x2014),
    ("horbar;", 0x2015),
    ("Verbar;", 0x2016),
    ("Vert;", 0x2016),
    ("lsquo;", 0x2018),
    ("OpenCurlyQuote;", 0x2018),
    ("rsquo;", 0x2019),
    ("rsquor;", 0x2019),
    ("CloseCurlyQuote;", 0x2019),
    ("lsquor;", 0x201A),
    ("sbquo;", 0x201A),
    ("ldquo;", 0x201C),
    ("OpenCurlyDoubleQuote;", 0x201C),
    ("rdquo;", 0x201D),
    ("rdquor;", 0x201D),
    ("CloseCurlyDoubleQuote;", 0x201D),
    ("ldquor;", 0x201E),
    ("bdquo;", 0x201E),
    ("dagger;", 0x2020),
    ("Dagger;", 0x2021),
    ("permil;", 0x2030),
    ("lsaquo;", 0x2039),
    ("rsaquo;", 0x203A),
    ("euro;", 0x20AC),
    ("fnof;", 0x0192),
    ("Alpha;", 0x0391),
    ("Beta;", 0x0392),
    ("Gamma;", 0x0393),
    ("Delta;", 0x0394),
    ("Epsilon;", 0x0395),
    ("Zeta;", 0x0396),
    ("Eta;", 0x0397),
    ("Theta;", 0x0398),
    ("Iota;", 0x0399),
    ("Kappa;", 0x039A),
    ("Lambda;", 0x039B),
    ("Mu;", 0x039C),
    ("Nu;", 0x039D),
    ("Xi;", 0x039E),
    ("Omicron;", 0x039F),
    ("Pi;", 0x03A0),
    ("Rho;", 0x03A1),
    ("Sigma;", 0x03A3),
    ("Tau;", 0x03A4),
    ("Upsilon;", 0x03A5),
    ("Phi;", 0x03A6),
    ("Chi;", 0x03A7),
    ("Psi;", 0x03A8),
    ("Omega;", 0x03A9),
    ("alpha;", 0x03B1),
    ("beta;", 0x03B2),
    ("gamma;", 0x03B3),
    ("delta;", 0x03B4),
    ("epsilon;", 0x03B5),
    ("zeta;", 0x03B6),
    ("eta;", 0x03B7),
    ("theta;", 0x03B8),
    ("iota;", 0x03B9),
    ("kappa;", 0x03BA),
    ("lambda;", 0x03BB),
    ("mu;", 0x03BC),
    ("nu;", 0x03BD),
    ("xi;", 0x03BE),
    ("omicron;", 0x03BF),
    ("pi;", 0x03C0),
    ("rho;", 0x03C1),
    ("sigmaf;", 0x03C2),
    ("sigma;", 0x03C3),
    ("tau;", 0x03C4),
    ("upsilon;", 0x03C5),
    ("phi;", 0x03C6),
    ("chi;", 0x03C7),
    ("psi;", 0x03C8),
    ("omega;", 0x03C9),
    ("thetasym;", 0x03D1),
    ("upsih;", 0x03D2),
    ("piv;", 0x03D6),
    ("bull;", 0x2022),
    ("hellip;", 0x2026),
    ("prime;", 0x2032),
    ("Prime;", 0x2033),
    ("oline;", 0x203E),
    ("frasl;", 0x2044),
    ("MediumSpace;", 0x205F),
    ("NoBreak;", 0x2060),
    ("ApplyFunction;", 2061),
    ("af;", 2061),
    ("it;", 0x2062),
    ("InvisibleTimes;", 0x2062),
    ("ic;", 0x2063),
    ("InvisibleComma;", 0x2063),
    ("weierp;", 0x2118),
    ("image;", 0x2111),
    ("real;", 0x211C),
    ("trade;", 0x2122),
    ("alefsym;", 0x2135),
    ("larr;", 0x2190),
    ("uarr;", 0x2191),
    ("rarr;", 0x2192),
    ("darr;", 0x2193),
    ("harr;", 0x2194),
    ("crarr;", 0x21B5),
    ("lArr;", 0x21D0),
    ("uArr;", 0x21D1),
    ("rArr;", 0x21D2),
    ("dArr;", 0x21D3),
    ("hArr;", 0x21D4),
    ("forall;", 0x2200),
    ("part;", 0x2202),
    ("exist;", 0x2203),
    ("empty;", 0x2205),
    ("nabla;", 0x2207),
    ("isin;", 0x2208),
    ("notin;", 0x2209),
    ("ni;", 0x220B),
    ("prod;", 0x220F),
    ("sum;", 0x2211),
    ("minus;", 0x2212),
    ("lowast;", 0x2217),
    ("radic;", 0x221A),
    ("prop;", 0x221D),
    ("infin;", 0x221E),
    ("ang;", 0x2220),
    ("and;", 0x2227),
    ("or;", 0x2228),
    ("cap;", 0x2229),
    ("cup;", 0x222A),
    ("int;", 0x222B),
    ("there4;", 0x2234),
    ("sim;", 0x223C),
    ("cong;", 0x2245),
    ("asymp;", 0x2248),
    ("ne;", 0x2260),
    ("equiv;", 0x2261),
    ("le;", 0x2264),
    ("ge;", 0x2265),
    ("sub;", 0x2282),
    ("sup;", 0x2283),
    ("nsub;", 0x2284),
    ("sube;", 0x2286),
    ("supe;", 0x2287),
    ("oplus;", 0x2295),
    ("otimes;", 0x2297),
    ("perp;", 0x22A5),
    ("sdot;", 0x22C5),
    ("lceil;", 0x2308),
    ("rceil;", 0x2309),
    ("lfloor;", 0x230A),
    ("rfloor;", 0x230B),
    ("lang;", 0x2329),
    ("rang;", 0x232A),
    ("loz;", 0x25CA),
    ("spades;", 0x2660),
    ("clubs;", 0x2663),
    ("hearts;", 0x2665),
    ("diams;", 0x2666),
];

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values come from the original C++ compiled with signed char and
    // run on the same inputs.
    fn check(cases: &[(&[u8], &[u8])]) {
        for (input, expected) in cases {
            assert_eq!(
                unescape(input).escape_ascii().to_string(),
                expected.escape_ascii().to_string(),
                "input: {}",
                input.escape_ascii()
            );
        }
    }

    #[test]
    fn percent_decoding() {
        check(&[
            (b"%41%4a%7A", b"ajz"),
            (b"%253Cscript%253E", b"<script>"),
            // Only two rounds of percent-decoding are applied.
            (b"%25253C", b"%3c"),
            (b"%zz", b"%zz"),
            (b"%4", b"%4"),
            (b"%", b"%"),
            (b"100%", b"100%"),
            (b"%%41", b"%a"),
            (b"%4%41", b"j"),
        ]);
    }

    #[test]
    fn plus_is_a_space() {
        check(&[
            (b"a+b", b"a b"),
            (b"1+OR+1=1", b"1 or 1=1"),
            (b"a+", b"a "),
            // a space and a minus, as a query or a form has them
            (b"a+-b", b"a -b"),
            (b"nc+-e+/bin/sh", b"nc -e /bin/sh"),
            // An encoded plus is decoded by the first pass and hit by the second.
            (b"a%2Bb", b"a b"),
        ]);
    }

    #[test]
    fn percent_u_is_not_decoded() {
        check(&[
            (b"%u003cscript%u003e", b"%u003cscript%u003e"),
            (b"%uff1cscript%uff1ealert(1)", b"%uff1cscript%uff1ealert(1)"),
            (b"%u00e9", b"%u00e9"),
        ]);
    }

    #[test]
    fn html_entities() {
        check(&[
            (b"&lt;b&gt;", b"<b>"),
            (b"&LT;", b"<"),
            (b"&quot;x&apos;", b"\"x'"),
            (b"&amp;lt;", b"&lt;"),
            (b"&Tab;x", b"\tx"),
            (b"&bogus;", b"&bogus;"),
            (b"a & b", b"a & b"),
            (b"&", b"&"),
            (b"&lt", b"&lo"),
            // Decodes to U+00A0 as UTF-8, which is then dropped as non-ASCII.
            (b"&nbsp;", b""),
            (b"&#60;script&#62;", b"<script>"),
            (b"&#x3c;script&#x3E;", b"<script>"),
            (b"&#60", b"<"),
            (b"&#x3c", b"<"),
            (b"&#;", b"&#;"),
            (b"&#x;", b"&#x;"),
            (b"&#", b"&#"),
            (b"&#233;", b""),
            // 65596 wraps to 60 in 16 bits.
            (b"&#65596;", b"<"),
        ]);
    }

    #[test]
    fn backslash_escapes() {
        check(&[
            (b"\\x41\\x42c", b"abc"),
            (b"\\u0041", b"a"),
            (b"\\u003cscript\\u003e", b"<script>"),
            (b"\\uff1c", b"<"),
            (b"\\u00e9", b""),
            (b"\\U0000003c", b"<"),
            (b"\\101\\102", b"ab"),
            (b"\\0", b"\x00"),
            // Octal 777 truncates to 0xFF, which is dropped as non-ASCII.
            (b"\\777", b""),
            (b"a\\tb\\nc", b"a\tb\nc"),
            (b"\\\\", b"\\"),
            (b"\\\"\\'", b"\"'"),
            (b"\\q", b"\\q"),
            // One hex digit is not enough for the C-escape step, but the
            // later \x decoder accepts it.
            (b"\\x4", b"\x04"),
            (b"\\xzz", b"\\xzz"),
            (b"\\", b"\\"),
        ]);
    }

    #[test]
    fn utf7() {
        check(&[
            (b"+ADw-script+AD4-", b"<script>"),
            (b"+ADwAcwBjAHIAaQBwAHQAPg-", b"<script>"),
            // No closing '-': not UTF-7, so the plus is a space.
            (b"+ADw", b" adw"),
            // Decodes to a non-printable character: left alone.
            (b"+AOk-", b" aok-"),
        ]);
    }

    #[test]
    fn utf8_sequences_collapse() {
        check(&[
            (b"\xc0\xbc", b"<"),
            (b"\xc0\xaf", b"/"),
            (b"\xe0\x80\xaf", b"/"),
            (b"%c0%af", b"/"),
            (b"\xef\xbc\x9c", b"<"),
            (b"\xe2\x80\xa8", b"\n"),
            (b"\xe2\x88\x95", b"/"),
            (b"caf\xc3\xa9", b"caf"),
            (b"\xc3\xa9x", b"x"),
            (b"\xe6\x97\xa5\xe6\x9c\xac", b""),
            (b"%c3%a9", b""),
        ]);
    }

    #[test]
    fn high_bytes_are_dropped() {
        check(&[
            (b"a\x80b", b"ab"),
            (b"\xff\xfe", b""),
            (b"\xe9", b""),
            (b"a\xe9b\xe9c", b"abc"),
            (b"%e9", b""),
            (b"ABC\xc3\x89", b"abc"),
        ]);
    }

    #[test]
    fn non_breaking_space() {
        check(&[
            (b"a\xa0b", b"a b"),
            (b"a\xc2\xa0b", b"a b"),
            (b"a%a0b", b"a b"),
            (b"a%c2%a0b", b"a b"),
        ]);
    }

    #[test]
    fn whitespace_trimming() {
        check(&[
            (b"  a   b  ", b" a b "),
            (b"a \t\x0b\x0c b", b"a b"),
            (b"a \r\n b", b"a\r\nb"),
            (b"a\r\n\r\nb", b"a\r\nb"),
            (b"a\n\n\nb", b"a\nb"),
            (b"a\n\rb", b"a\n\rb"),
            (b"a \n", b"a\n"),
            (b"\r\r", b"\r"),
            (b" ", b" "),
        ]);
    }

    #[test]
    fn lowercasing_and_plain_input() {
        check(&[
            (b"SELECT * FROM Users", b"select * from users"),
            (b"", b""),
            (b"a\x00b", b"a\x00b"),
        ]);
    }

    #[test]
    fn attack_strings() {
        check(&[
            (
                b"%3Cscript%3Ealert(1)%3C/script%3E",
                b"<script>alert(1)</script>",
            ),
            (b"1%27%20OR%20%271%27=%271", b"1' or '1'='1"),
            (b"..%2f..%2fetc%2fpasswd", b"../../etc/passwd"),
            (b"..%252f..%252fetc%252fpasswd", b"../../etc/passwd"),
            (b"..%c0%af..%c0%afetc/passwd", b"../../etc/passwd"),
            (
                b"<img src=x onerror=&#97;lert(1)>",
                b"<img src=x onerror=alert(1)>",
            ),
            (b"1' UNION/**/SELECT+NULL--", b"1' union/**/select null--"),
            (
                b"\\u003cimg src=x onerror=alert(1)\\u003e",
                b"<img src=x onerror=alert(1)>",
            ),
            (b"%3Cscr%00ipt%3E", b"<scr\x00ipt>"),
            (b"<scr\\x69pt>", b"<script>"),
            (b"java&Tab;script:alert(1)", b"java\tscript:alert(1)"),
        ]);
    }

    #[test]
    fn in_place_helpers() {
        let mut text = b"a%3Cb+c%zz%4".to_vec();
        unquote_plus(&mut text);
        assert_eq!(text, b"a<b c%zz%4");

        let mut text = b"\\u003cb\\x3e \\uff0f \\u00e9 \\q".to_vec();
        unescape_unicode(&mut text);
        assert_eq!(text, b"<b> /  \\q");
    }

    #[test]
    fn repr_uniq_lists_each_symbol_once() {
        assert_eq!(
            repr_uniq(b"a<b>'\"?\\\x01\t <\x7f\xe9"),
            "<>\\'\\\"\\?\\\\\\x01\\t \x7f"
        );
        assert_eq!(repr_uniq(b"abc123"), "");
        assert_eq!(repr_uniq(b""), "");
    }

    #[test]
    fn alnum_helpers() {
        assert!(str_isalnum(b"abcXYZ019"));
        assert!(str_isalnum(b""));
        assert!(!str_isalnum(b"ab c"));
        assert!(!str_isalnum(b"caf\xc3\xa9"));

        assert!(is_alpha_ascii_fast(b'a') && is_alpha_ascii_fast(b'Z'));
        assert!(!is_alpha_ascii_fast(b'0') && !is_alpha_ascii_fast(b'@'));
        assert!(!is_alpha_ascii_fast(b'[') && !is_alpha_ascii_fast(0xE9));
    }
}
