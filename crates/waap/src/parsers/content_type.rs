//! The value of a Content-Type header: the media type, and the `boundary`
//! parameter that a multipart body is split by. Port of ContentTypeParser.cc.
//!
//! The header value is taken apart by the header value parser (ParserHdrValue.cc),
//! which reads `name=value` pairs separated by semicolons. That parser is being
//! ported to `hdr_value.rs` separately; the copy here is private to this module
//! and to the multipart parser, so that neither depends on the other port.

use crate::parser::{Buffered, Parser, Receiver};
use crate::unescape::from_hex;

/// Percent-decoded bytes are handed on once this many have collected.
const MAX_ESCAPED_SIZE: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum HdrState {
    Start,
    KeyStart,
    KeyRestart,
    Key,
    KeyEscaped1,
    KeyEscaped2,
    ValueStart,
    ValueRestart,
    Value,
    ValueEscaped1,
    ValueEscaped2,
    ValueFinishingAfterDblQuotes,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Reads `name=value; name="value"; name` out of a header value, percent-decoding
/// names and values. Port of ParserHdrValue.cc, as far as the Content-Type and
/// multipart parsers need it.
pub(super) struct HdrValue {
    receiver: Buffered,
    state: HdrState,
    /// The first byte of a name that is not a space was read.
    in_key: bool,
    in_dbl_quotes: bool,
    /// Decoded bytes that were not handed on yet.
    escaped: Vec<u8>,
    /// The first hex digit after a percent sign, kept in case the second is not one.
    escaped_candidate: u8,
    /// The high half of the byte that is being decoded.
    high: u8,
}

impl HdrValue {
    pub(super) fn new() -> Self {
        Self {
            receiver: Buffered::new(0),
            state: HdrState::Start,
            in_key: false,
            in_dbl_quotes: false,
            escaped: Vec::new(),
            escaped_candidate: 0,
            high: 0,
        }
    }

    /// The end of the value: what is left goes out, and the last pair is closed.
    pub(super) fn finish(&mut self, receiver: &mut dyn Receiver) {
        if !self.escaped.is_empty() {
            if self.state == HdrState::KeyRestart {
                if self.receiver.on_key(&self.escaped) != 0 {
                    return;
                }
            } else if self.state == HdrState::ValueRestart && self.receiver.on_value(&self.escaped, receiver) != 0 {
                return;
            }
            if self.receiver.on_kv_done(receiver) != 0 {
                return;
            }
            self.escaped.clear();
        }
        self.receiver.on_kv_done(receiver);
    }

    /// Feeds a piece of the value. Returns how much of it was read, which is
    /// less than all of it only when the receiver refused something.
    pub(super) fn push(&mut self, buf: &[u8], receiver: &mut dyn Receiver) -> usize {
        if buf.is_empty() {
            self.finish(receiver);
            return 0;
        }
        let len = buf.len();
        let mut mark = 0;
        let mut i = 0;
        while i < len {
            let c = buf[i];
            let is_last = i == len - 1;
            if matches!(self.state, HdrState::Start | HdrState::KeyStart) {
                self.in_key = false;
                self.state = HdrState::KeyRestart;
            }
            if self.state == HdrState::KeyRestart {
                mark = i;
                self.state = HdrState::Key;
            }
            if self.state == HdrState::ValueStart {
                self.in_dbl_quotes = false;
                if c == b'"' {
                    // the quote itself is not part of the value
                    self.in_dbl_quotes = true;
                    self.state = HdrState::ValueRestart;
                    i += 1;
                    continue;
                }
                self.state = HdrState::ValueRestart;
            }
            if self.state == HdrState::ValueRestart {
                mark = i;
                self.state = HdrState::Value;
            }
            match self.state {
                HdrState::Key => {
                    // spaces before the name are skipped
                    if is_space(c) && !self.in_key {
                        self.state = HdrState::KeyRestart;
                        i += 1;
                        continue;
                    }
                    self.in_key = true;
                    if c == b'%' {
                        if i > mark && self.receiver.on_key(&buf[mark..i]) != 0 {
                            return i;
                        }
                        self.state = HdrState::KeyEscaped1;
                        i += 1;
                        continue;
                    }
                    if !self.escaped.is_empty() {
                        if self.receiver.on_key(&self.escaped) != 0 {
                            return i;
                        }
                        self.escaped.clear();
                        mark = i;
                    }
                    if c == b';' {
                        // a name without a value
                        if self.receiver.on_key(&buf[mark..i]) != 0 || self.receiver.on_kv_done(receiver) != 0 {
                            return i;
                        }
                        self.state = HdrState::KeyStart;
                    } else if c == b'=' {
                        if self.receiver.on_key(&buf[mark..i]) != 0 {
                            return i;
                        }
                        self.state = HdrState::ValueStart;
                    } else if is_last && self.receiver.on_key(&buf[mark..=i]) != 0 {
                        return i;
                    }
                }
                HdrState::KeyEscaped1 => match from_hex(c) {
                    None => {
                        // not an escape after all: the percent sign is part of the name
                        if !self.escaped.is_empty() {
                            if self.receiver.on_key(&self.escaped) != 0 {
                                return i;
                            }
                            self.escaped.clear();
                        }
                        if self.receiver.on_key(b"%") != 0 {
                            return i;
                        }
                        // another percent sign may still start an escape
                        if c != b'%' {
                            if self.receiver.on_key(&[c]) != 0 {
                                return i;
                            }
                            self.state = HdrState::Key;
                        }
                    }
                    Some(value) => {
                        self.escaped_candidate = c;
                        self.high = value << 4;
                        self.state = HdrState::KeyEscaped2;
                    }
                },
                HdrState::KeyEscaped2 => match from_hex(c) {
                    None => {
                        if (!self.escaped.is_empty() && self.receiver.on_key(&self.escaped) != 0)
                            || self.receiver.on_key(b"%") != 0
                            || self.receiver.on_key(&[self.escaped_candidate]) != 0
                        {
                            return i;
                        }
                        self.escaped.clear();
                        self.state = HdrState::KeyRestart;
                        // this byte is read again, as part of the name
                        continue;
                    }
                    Some(value) => {
                        self.escaped_candidate = 0;
                        self.escaped.push(self.high | value);
                        if self.escaped.len() >= MAX_ESCAPED_SIZE {
                            if self.receiver.on_key(&self.escaped) != 0 {
                                return i;
                            }
                            self.escaped.clear();
                        }
                        self.state = HdrState::KeyRestart;
                    }
                },
                HdrState::Value => {
                    if c == b'%' {
                        if i > mark && self.receiver.on_value(&buf[mark..i], receiver) != 0 {
                            return i;
                        }
                        self.state = HdrState::ValueEscaped1;
                        i += 1;
                        continue;
                    }
                    if c == b'+' {
                        // a plus sign stands for a space
                        if i > mark && self.receiver.on_value(&buf[mark..i], receiver) != 0 {
                            return i;
                        }
                        self.escaped.push(b' ');
                        if self.escaped.len() >= MAX_ESCAPED_SIZE {
                            if self.receiver.on_value(&self.escaped, receiver) != 0 {
                                return i;
                            }
                            self.escaped.clear();
                        }
                        self.state = HdrState::ValueRestart;
                        i += 1;
                        continue;
                    }
                    if !self.escaped.is_empty() {
                        if self.receiver.on_value(&self.escaped, receiver) != 0 {
                            return i;
                        }
                        self.escaped.clear();
                        mark = i;
                    }
                    if c == b'"' && self.in_dbl_quotes {
                        if (i > mark && self.receiver.on_value(&buf[mark..i], receiver) != 0)
                            || self.receiver.on_kv_done(receiver) != 0
                        {
                            return i;
                        }
                        self.state = HdrState::ValueFinishingAfterDblQuotes;
                    } else if c == b';' {
                        if self.receiver.on_value(&buf[mark..i], receiver) != 0 || self.receiver.on_kv_done(receiver) != 0 {
                            return i;
                        }
                        self.state = HdrState::KeyStart;
                    } else if is_last && self.receiver.on_value(&buf[mark..=i], receiver) != 0 {
                        return i;
                    }
                }
                HdrState::ValueEscaped1 => match from_hex(c) {
                    None => {
                        if self.receiver.on_value(b"%", receiver) != 0 {
                            return i;
                        }
                        if c != b'%' {
                            if self.receiver.on_value(&[c], receiver) != 0 {
                                return i;
                            }
                            self.state = HdrState::ValueRestart;
                        }
                    }
                    Some(value) => {
                        self.escaped_candidate = c;
                        self.high = value << 4;
                        self.state = HdrState::ValueEscaped2;
                    }
                },
                HdrState::ValueEscaped2 => match from_hex(c) {
                    None => {
                        if (!self.escaped.is_empty() && self.receiver.on_value(&self.escaped, receiver) != 0)
                            || self.receiver.on_value(b"%", receiver) != 0
                            || self.receiver.on_value(&[self.escaped_candidate], receiver) != 0
                        {
                            return i;
                        }
                        self.escaped.clear();
                        self.state = HdrState::ValueRestart;
                        // this byte is read again, as part of the value
                        continue;
                    }
                    Some(value) => {
                        self.escaped_candidate = 0;
                        self.escaped.push(self.high | value);
                        if self.escaped.len() >= MAX_ESCAPED_SIZE {
                            if self.receiver.on_value(&self.escaped, receiver) != 0 {
                                return i;
                            }
                            self.escaped.clear();
                        }
                        self.state = HdrState::ValueRestart;
                    }
                },
                HdrState::ValueFinishingAfterDblQuotes => {
                    // whatever follows the closing quote is skipped up to the semicolon
                    if c == b';' {
                        self.state = HdrState::KeyStart;
                    }
                }
                HdrState::Start | HdrState::KeyStart | HdrState::KeyRestart | HdrState::ValueStart | HdrState::ValueRestart => {}
            }
            i += 1;
        }
        len
    }
}

/// Picks the media type and the boundary out of the pairs of the header value.
struct Analyzer<'a> {
    seen_content_type: &'a mut bool,
    content_type_detected: &'a mut Vec<u8>,
    boundary_found: &'a mut Vec<u8>,
    boundaries_differ: &'a mut bool,
}

impl Receiver for Analyzer<'_> {
    fn on_kv(&mut self, key: &[u8], value: &[u8], _flags: u32, _parser_depth: usize) -> i32 {
        if !*self.seen_content_type {
            // the media type comes first, where a name would be
            *self.content_type_detected = key.to_vec();
            *self.seen_content_type = true;
        } else if eq_ignore_case(key, b"boundary") {
            *self.boundaries_differ |= !self.boundary_found.is_empty() && self.boundary_found != value;
            *self.boundary_found = value.to_vec();
        }
        0
    }
}

/// `text`, lowercased, is exactly `lowercase`.
pub(super) fn eq_ignore_case(text: &[u8], lowercase: &[u8]) -> bool {
    text.len() == lowercase.len() && text.iter().zip(lowercase).all(|(a, b)| a.to_ascii_lowercase() == *b)
}

/// The Content-Type parser. It reports nothing to a receiver: the results are
/// read from its fields after `finish`.
pub struct ContentTypeParser {
    seen_content_type: bool,
    /// The media type, as written.
    pub content_type_detected: Vec<u8>,
    /// The value of the `boundary` parameter, if there is one.
    pub boundary_found: Vec<u8>,
    /// Two `boundary` parameters with different values: the origin may split
    /// the body at the other one.
    pub boundaries_differ: bool,
    hvp: HdrValue,
}

impl ContentTypeParser {
    pub fn new() -> Self {
        Self { seen_content_type: false, content_type_detected: Vec::new(), boundary_found: Vec::new(), boundaries_differ: false, hvp: HdrValue::new() }
    }

    fn analyzer(&mut self) -> (&mut HdrValue, Analyzer<'_>) {
        let analyzer = Analyzer {
            seen_content_type: &mut self.seen_content_type,
            content_type_detected: &mut self.content_type_detected,
            boundary_found: &mut self.boundary_found,
            boundaries_differ: &mut self.boundaries_differ,
        };
        (&mut self.hvp, analyzer)
    }
}

impl Default for ContentTypeParser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser for ContentTypeParser {
    /// Starts over with every call: the whole header value is expected in one
    /// piece. The receiver is not used.
    fn push(&mut self, data: &[u8], _receiver: &mut dyn Receiver) -> usize {
        self.seen_content_type = false;
        self.content_type_detected.clear();
        self.boundary_found.clear();
        let (hvp, mut analyzer) = self.analyzer();
        hvp.push(data, &mut analyzer)
    }

    fn finish(&mut self, _receiver: &mut dyn Receiver) {
        let (hvp, mut analyzer) = self.analyzer();
        hvp.finish(&mut analyzer);
    }

    fn name(&self) -> &'static str {
        "contentTypeParser"
    }

    fn error(&self) -> bool {
        false
    }

    fn depth(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{Recorder, F_BOTH};

    fn parse(pieces: &[&[u8]]) -> (String, String) {
        let (mut parser, mut unused) = (ContentTypeParser::new(), Recorder::default());
        for piece in pieces {
            assert_eq!(parser.push(piece, &mut unused), piece.len());
        }
        parser.finish(&mut unused);
        assert!(unused.pairs.is_empty());
        assert!(!parser.error());
        (
            String::from_utf8_lossy(&parser.content_type_detected).into_owned(),
            String::from_utf8_lossy(&parser.boundary_found).into_owned(),
        )
    }

    fn pairs(pieces: &[&[u8]]) -> Vec<(String, String)> {
        let (mut parser, mut seen) = (HdrValue::new(), Recorder::default());
        for piece in pieces {
            parser.push(piece, &mut seen);
        }
        parser.finish(&mut seen);
        assert!(seen.pairs.iter().all(|pair| pair.2 == F_BOTH && pair.3 == 0));
        seen.pairs.into_iter().map(|pair| (pair.0, pair.1)).collect()
    }

    fn strings(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn media_type_alone() {
        assert_eq!(parse(&[b"application/json"]), ("application/json".into(), String::new()));
    }

    #[test]
    fn media_type_and_boundary() {
        assert_eq!(
            parse(&[b"multipart/form-data; boundary=----WebKitFormBoundaryABC"]),
            ("multipart/form-data".into(), "----WebKitFormBoundaryABC".into())
        );
        assert_eq!(
            parse(&[b"multipart/form-data; charset=utf-8; BOUNDARY=\"a b\"; x=y"]),
            ("multipart/form-data".into(), "a b".into())
        );
    }

    #[test]
    fn the_media_type_keeps_its_case_and_loses_leading_spaces() {
        assert_eq!(parse(&[b"  Text/HTML;charset=UTF-8"]).0, "Text/HTML");
    }

    #[test]
    fn empty_value() {
        assert_eq!(parse(&[]), (String::new(), String::new()));
    }

    #[test]
    fn every_push_starts_over() {
        // the second piece is read as continuing the header value, but the
        // results of the first piece were thrown away before it
        assert_eq!(parse(&[b"text/plain; boundary=one;", b"boundary=two"]), ("boundary".into(), String::new()));
    }

    #[test]
    fn header_value_pairs() {
        assert_eq!(pairs(&[b"form-data; name=\"field\"; filename=\"a.txt\""]), strings(&[("form-data", ""), ("name", "field"), ("filename", "a.txt"), ("", "")]));
        assert_eq!(pairs(&[b"a=1;b=2"]), strings(&[("a", "1"), ("b", "2")]));
        // a name at the very end is closed by the end of the input
        assert_eq!(pairs(&[b"a=1; b"]), strings(&[("a", "1"), ("b", "")]));
    }

    #[test]
    fn header_value_percent_decoding() {
        assert_eq!(pairs(&[b"k%41=v%42+w"]), strings(&[("kA", "vB w")]));
        // a percent sign that starts no escape stays
        assert_eq!(pairs(&[b"a=100%"]), strings(&[("a", "100")]));
        assert_eq!(pairs(&[b"a=1%zz;b=%4z"]), strings(&[("a", "1%zz"), ("b", "%4z")]));
        // decoded bytes left over at the end are closed as a pair of their
        // own, and then the end closes one more
        assert_eq!(pairs(&[b"a=%%41"]), strings(&[("a", "%A"), ("", "")]));
    }

    #[test]
    fn header_value_split_across_pushes() {
        let whole = pairs(&[b"form-data; name=\"fi%41eld\"; x=y"]);
        assert_eq!(whole, strings(&[("form-data", ""), ("name", "fiAeld"), ("x", "y")]));
        let input: &[u8] = b"form-data; name=\"fi%41eld\"; x=y";
        for cut in 1..input.len() {
            assert_eq!(pairs(&[&input[..cut], &input[cut..]]), whole, "cut at {cut}");
        }
    }

    #[test]
    fn header_value_after_closing_quote_is_skipped() {
        assert_eq!(pairs(&[b"a=\"1\"junk; b=2"]), strings(&[("a", "1"), ("b", "2")]));
    }
}
