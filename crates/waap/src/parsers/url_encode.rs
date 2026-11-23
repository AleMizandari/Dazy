//! Reads `key=value` pairs joined by a separator, as in a query string or a
//! form body, decoding `%XX` and `+` on the way. Port of ParserUrlEncode.cc.
//!
//! Decoded bytes are collected in a small buffer and handed on in runs, so a
//! value arrives as a mix of raw input slices and decoded runs. A `%` that is
//! not followed by two hex digits is passed through as it is.

use crate::parser::{Buffered, Parser, Receiver};
use crate::unescape::from_hex;

/// Decoded bytes are handed on once this many have piled up.
const MAX_ESCAPED_SIZE: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    KeyStart,
    Key,
    KeyEscaped1,
    KeyEscaped2,
    ValueStart,
    Value,
    ValueEscaped1,
    ValueEscaped2,
    Error,
}

/// What to do after one byte was looked at.
enum Step {
    /// Go on with the next byte.
    Next,
    /// Look at the same byte again in the new state.
    Again,
    /// Stop and report this many bytes as consumed.
    Stop(usize),
}

/// Sets the error state and stops when the receiver refuses the data.
macro_rules! emit {
    ($self:ident, $at:expr, $call:expr) => {
        if $call != 0 {
            $self.state = State::Error;
            return Step::Stop($at);
        }
    };
}

pub struct ParserUrlEncode {
    out: Buffered,
    state: State,
    escaped: [u8; MAX_ESCAPED_SIZE],
    escaped_len: usize,
    separator_char: u8,
    /// The first hex digit after a `%`, kept in case the second is not one.
    escaped_char_candidate: u8,
    should_decode_percent: bool,
    should_decode_plus: bool,
}

impl ParserUrlEncode {
    /// The original defaults are `&` for the separator and `true` for both
    /// decoding switches.
    pub fn new(parser_depth: usize, separator_char: u8, should_decode_per: bool, should_decode_plus: bool) -> Self {
        Self {
            out: Buffered::new(parser_depth),
            state: State::Start,
            escaped: [0; MAX_ESCAPED_SIZE],
            escaped_len: 0,
            separator_char,
            escaped_char_candidate: 0,
            should_decode_percent: should_decode_per,
            should_decode_plus,
        }
    }

    fn end(&mut self, receiver: &mut dyn Receiver) -> usize {
        // decoded bytes are only kept if a key or a value was about to continue
        if self.escaped_len > 0 {
            let escaped = &self.escaped[..self.escaped_len];
            if self.state == State::KeyStart {
                if self.out.on_key(escaped) != 0 {
                    self.state = State::Error;
                    return 0;
                }
            } else if self.state == State::ValueStart && self.out.on_value(escaped, receiver) != 0 {
                self.state = State::Error;
                return 0;
            }
            self.escaped_len = 0;
        }
        if self.out.on_kv_done(receiver) != 0 {
            self.state = State::Error;
        }
        0
    }

    fn step(&mut self, buf: &[u8], i: usize, mark: &mut usize, receiver: &mut dyn Receiver) -> Step {
        let c = buf[i];
        let is_last = i == buf.len() - 1;

        if !(32..=126).contains(&c) {
            self.state = State::Error;
            return Step::Stop(i);
        }

        if matches!(self.state, State::Start | State::KeyStart) {
            if c == b' ' {
                return Step::Next;
            }
            *mark = i;
            self.state = State::Key;
        }
        if self.state == State::ValueStart {
            *mark = i;
            self.state = State::Value;
        }

        match self.state {
            State::Key => {
                if c == b'%' && self.should_decode_percent {
                    if i > *mark {
                        emit!(self, i, self.out.on_key(&buf[*mark..i]));
                    }
                    self.state = State::KeyEscaped1;
                    return Step::Next;
                } else if c == b'+' && self.should_decode_plus {
                    if i > *mark {
                        emit!(self, i, self.out.on_key(&buf[*mark..i]));
                        *mark = i;
                    }
                    self.escaped[self.escaped_len] = b' ';
                    self.escaped_len += 1;
                    if self.escaped_len >= MAX_ESCAPED_SIZE {
                        emit!(self, i, self.out.on_key(&self.escaped[..self.escaped_len]));
                        self.escaped_len = 0;
                    }
                    self.state = State::KeyStart;
                    return Step::Next;
                } else if self.escaped_len > 0 {
                    emit!(self, i, self.out.on_key(&self.escaped[..self.escaped_len]));
                    self.escaped_len = 0;
                    *mark = i;
                }
                if c == self.separator_char {
                    // a key without a value, as in `?p&a=b`
                    emit!(self, i, self.out.on_key(&buf[*mark..i]));
                    emit!(self, i, self.out.on_kv_done(receiver));
                    self.state = State::KeyStart;
                    return Step::Next;
                }
                if c == b'=' {
                    emit!(self, i, self.out.on_key(&buf[*mark..i]));
                    self.state = State::ValueStart;
                    return Step::Next;
                }
                if is_last {
                    emit!(self, i, self.out.on_key(&buf[*mark..=i]));
                }
                Step::Next
            }
            State::KeyEscaped1 => {
                let Some(v) = from_hex(c) else {
                    if self.escaped_len > 0 {
                        emit!(self, i, self.out.on_key(&self.escaped[..self.escaped_len]));
                    }
                    self.escaped_len = 0;
                    // the `%` was not an escape after all
                    if self.out.on_key(b"%") != 0 {
                        return Step::Stop(i);
                    }
                    // a second `%` may still start an escape, as in `%%41`
                    if c != b'%' {
                        if self.out.on_key(&[c]) != 0 {
                            return Step::Stop(i);
                        }
                        self.state = State::KeyStart;
                    }
                    return Step::Next;
                };
                self.escaped_char_candidate = c;
                self.escaped[self.escaped_len] = v << 4;
                self.state = State::KeyEscaped2;
                Step::Next
            }
            State::KeyEscaped2 => {
                let Some(v) = from_hex(c) else {
                    if self.escaped_len > 0 {
                        emit!(self, i, self.out.on_key(&self.escaped[..self.escaped_len]));
                    }
                    self.escaped_len = 0;
                    if self.out.on_key(b"%") != 0 {
                        return Step::Stop(i);
                    }
                    if self.out.on_key(&[self.escaped_char_candidate]) != 0 {
                        return Step::Stop(i);
                    }
                    self.state = State::KeyStart;
                    return Step::Again;
                };
                self.escaped_char_candidate = 0;
                self.escaped[self.escaped_len] |= v;
                self.escaped_len += 1;
                if self.escaped_len >= MAX_ESCAPED_SIZE {
                    emit!(self, i, self.out.on_key(&self.escaped[..self.escaped_len]));
                    self.escaped_len = 0;
                }
                self.state = State::KeyStart;
                Step::Next
            }
            State::Value => {
                if c == b'%' && self.should_decode_percent {
                    if i > *mark {
                        emit!(self, i, self.out.on_value(&buf[*mark..i], receiver));
                    }
                    self.state = State::ValueEscaped1;
                    return Step::Next;
                } else if c == b'+' && self.should_decode_plus {
                    if i > *mark {
                        emit!(self, i, self.out.on_value(&buf[*mark..i], receiver));
                    }
                    self.escaped[self.escaped_len] = b' ';
                    self.escaped_len += 1;
                    if self.escaped_len >= MAX_ESCAPED_SIZE {
                        emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                        self.escaped_len = 0;
                    }
                    self.state = State::ValueStart;
                    return Step::Next;
                } else if self.escaped_len > 0 {
                    emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    self.escaped_len = 0;
                    *mark = i;
                }
                if c == self.separator_char {
                    emit!(self, i, self.out.on_value(&buf[*mark..i], receiver));
                    emit!(self, i, self.out.on_kv_done(receiver));
                    self.state = State::KeyStart;
                    return Step::Next;
                }
                if is_last {
                    emit!(self, i, self.out.on_value(&buf[*mark..=i], receiver));
                }
                Step::Next
            }
            State::ValueEscaped1 => {
                let Some(v) = from_hex(c) else {
                    if self.escaped_len > 0 {
                        emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    }
                    self.escaped_len = 0;
                    if self.out.on_value(b"%", receiver) != 0 {
                        return Step::Stop(i);
                    }
                    if c != b'%' {
                        if self.out.on_value(&[c], receiver) != 0 {
                            return Step::Stop(i);
                        }
                        self.state = State::ValueStart;
                    }
                    return Step::Next;
                };
                self.escaped_char_candidate = c;
                self.escaped[self.escaped_len] = v << 4;
                self.state = State::ValueEscaped2;
                Step::Next
            }
            State::ValueEscaped2 => {
                let Some(v) = from_hex(c) else {
                    if self.escaped_len > 0 {
                        emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    }
                    self.escaped_len = 0;
                    if self.out.on_value(b"%", receiver) != 0 {
                        return Step::Stop(i);
                    }
                    if self.out.on_value(&[self.escaped_char_candidate], receiver) != 0 {
                        return Step::Stop(i);
                    }
                    self.state = State::ValueStart;
                    return Step::Again;
                };
                self.escaped_char_candidate = 0;
                self.escaped[self.escaped_len] |= v;
                self.escaped_len += 1;
                if self.escaped_len >= MAX_ESCAPED_SIZE {
                    emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    self.escaped_len = 0;
                }
                self.state = State::ValueStart;
                Step::Next
            }
            // Start, KeyStart and ValueStart were left above
            _ => Step::Stop(0),
        }
    }
}

impl Parser for ParserUrlEncode {
    /// An empty `data` means the end of the input, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            return self.end(receiver);
        }
        let (mut i, mut mark) = (0, 0);
        while i < data.len() {
            match self.step(data, i, &mut mark, receiver) {
                Step::Next => i += 1,
                Step::Again => {}
                Step::Stop(consumed) => return consumed,
            }
        }
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserUrlEncode"
    }

    fn error(&self) -> bool {
        self.state == State::Error
    }

    fn depth(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{F_FIRST, F_LAST};
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    fn parse(chunks: &[&[u8]]) -> Vec<(String, String, u32, usize)> {
        run(&mut ParserUrlEncode::new(TEST_DEPTH, b'&', true, true), chunks)
    }

    #[test]
    fn pairs_are_split_and_decoded() {
        let expected = [pair("a", "b"), pair("c", "dA e"), pair("f", ""), pair("", "g"), pair("JK", "h ")];
        assert_eq!(parse(&[b"a=b&c=d%41+e&f&=g&%4a%4B=h+"]), expected);
        // the same input cut inside an escape and right after a percent sign
        assert_eq!(parse(&[b"a=b&c=d%4", b"1+e&f&=g&%4a%", b"4B=h+"]), expected);
        let bytes: Vec<&[u8]> = b"a=b&c=d%41+e&f&=g&%4a%4B=h+".chunks(1).collect();
        assert_eq!(parse(&bytes), expected);
    }

    #[test]
    fn broken_escapes_are_passed_through() {
        assert_eq!(parse(&[b"a=1%zz%4z%%41x"]), [pair("a", "1%zz%4z%Ax")]);
        // An escape that is cut off by the end of the input is dropped, and
        // with it the decoded bytes that were waiting to be handed on.
        assert_eq!(parse(&[b"a=1%zz%4z%%41%"]), [pair("a", "1%zz%4z%")]);
        assert_eq!(parse(&[b"k=%4"]), [pair("k", "")]);
        assert_eq!(parse(&[b"k=100%"]), [pair("k", "100")]);
    }

    #[test]
    fn spaces_before_a_key_are_skipped() {
        assert_eq!(parse(&[b"  a b=c d&e"]), [pair("a b", "c d"), pair("e", "")]);
    }

    #[test]
    fn decoding_can_be_switched_off() {
        let mut plain = ParserUrlEncode::new(TEST_DEPTH, b'&', false, false);
        assert_eq!(run(&mut plain, &[b"a=%41+b&c"]), [pair("a", "%41+b"), pair("c", "")]);
    }

    #[test]
    fn other_separators() {
        let mut cookie = ParserUrlEncode::new(TEST_DEPTH, b';', false, false);
        assert_eq!(run(&mut cookie, &[b"sid=abc; lang=en"]), [pair("sid", "abc"), pair("lang", "en")]);
    }

    #[test]
    fn empty_input_is_one_empty_pair() {
        assert_eq!(parse(&[]), [pair("", "")]);
    }

    #[test]
    fn control_and_high_bytes_are_errors() {
        for input in [&b"a=b\x01c=d"[..], b"a=\xc3\xa9", b"a=b\x7f"] {
            let mut parser = ParserUrlEncode::new(TEST_DEPTH, b'&', true, true);
            let mut seen = crate::parser::Recorder::default();
            let consumed = parser.push(input, &mut seen);
            assert!(parser.error());
            assert!(consumed < input.len());
            // nothing more is read after the error
            assert_eq!(parser.push(b"x=y", &mut seen), 0);
            parser.finish(&mut seen);
            assert_eq!(seen.pairs, [pair("a", "")]);
        }
    }

    #[test]
    fn long_runs_of_escapes_come_out_in_order() {
        let input = format!("k={}x", "%41".repeat(18));
        assert_eq!(parse(&[input.as_bytes()]), [pair("k", &format!("{}x", "A".repeat(18)))]);
        let input = format!("{}=v", "+".repeat(40));
        assert_eq!(parse(&[input.as_bytes()]), [pair(&" ".repeat(40), "v")]);
    }

    #[test]
    fn long_values_arrive_in_pieces() {
        let input = format!("k={}&x=y", "a".repeat(40_000));
        let pairs = parse(&[input.as_bytes()]);
        let shape: Vec<(&str, usize, u32)> = pairs.iter().map(|p| (p.0.as_str(), p.1.len(), p.2)).collect();
        assert_eq!(shape, [("k", 40_000, F_FIRST), ("k", 0, F_LAST), ("x", 1, F_FIRST | F_LAST)]);
    }

    #[test]
    fn a_refusing_receiver_stops_the_parser() {
        struct Refuse(usize);
        impl Receiver for Refuse {
            fn on_kv(&mut self, _: &[u8], _: &[u8], _: u32, _: usize) -> i32 {
                self.0 += 1;
                1
            }
        }
        let mut parser = ParserUrlEncode::new(TEST_DEPTH, b'&', true, true);
        let mut refuse = Refuse(0);
        assert_eq!(parser.push(b"a=b&c=d", &mut refuse), 3);
        assert!(parser.error());
        assert_eq!(parser.push(b"e=f", &mut refuse), 0);
        assert_eq!(refuse.0, 1);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserUrlEncode::new(0, b'&', true, true);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserUrlEncode", 1, false));
    }
}
