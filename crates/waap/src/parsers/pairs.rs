//! Reads `key=value` pairs joined by a separator where a value may itself be
//! JSON: a separator inside brackets or braces belongs to the value. Port of
//! ParserPairs.cc.
//!
//! It is the URL-encoded parser with three differences: bytes above 0x7f and
//! whitespace control characters are allowed, whitespace is skipped anywhere
//! in a key, and brackets in a value are counted.

use crate::parser::{Buffered, Parser, Receiver};
use crate::parsers::util::is_space;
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

pub struct ParserPairs {
    out: Buffered,
    state: State,
    escaped: [u8; MAX_ESCAPED_SIZE],
    escaped_len: usize,
    separator_char: u8,
    /// The first hex digit after a `%`, kept in case the second is not one.
    escaped_char_candidate: u8,
    should_decode_percent: bool,
    should_decode_plus: bool,
    /// How many more brackets were opened than closed in the values so far.
    bracket_counter: i32,
}

impl ParserPairs {
    /// The original defaults are `&` for the separator and `false` for both
    /// decoding switches.
    pub fn new(parser_depth: usize, separator_char: u8, should_decode_per: bool, should_decode_plus_sign: bool) -> Self {
        Self {
            out: Buffered::new(parser_depth),
            state: State::Start,
            escaped: [0; MAX_ESCAPED_SIZE],
            escaped_len: 0,
            separator_char,
            escaped_char_candidate: 0,
            should_decode_percent: should_decode_per,
            should_decode_plus: should_decode_plus_sign,
            bracket_counter: 0,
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

        // control characters other than whitespace end the parsing
        if c < 32 && !is_space(c) {
            self.state = State::Error;
            return Step::Stop(i);
        }

        if matches!(self.state, State::Start | State::KeyStart) {
            *mark = i;
            self.state = State::Key;
        }
        if self.state == State::ValueStart {
            *mark = i;
            self.state = State::Value;
        }

        match self.state {
            State::Key => {
                if is_space(c) {
                    self.state = State::KeyStart;
                    return Step::Next;
                }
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
                } else {
                    if c == b'{' || c == b'[' {
                        self.bracket_counter = self.bracket_counter.wrapping_add(1);
                    }
                    if c == b'}' || c == b']' {
                        self.bracket_counter = self.bracket_counter.wrapping_sub(1);
                    }
                    if self.escaped_len > 0 {
                        emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                        self.escaped_len = 0;
                        *mark = i;
                    }
                }
                // inside brackets the separator is part of the value
                if c == self.separator_char && self.bracket_counter == 0 {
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

impl Parser for ParserPairs {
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
        "ParserPairs"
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
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    fn parse(chunks: &[&[u8]]) -> Vec<(String, String, u32, usize)> {
        run(&mut ParserPairs::new(TEST_DEPTH, b'&', false, false), chunks)
    }

    #[test]
    fn separators_inside_brackets_belong_to_the_value() {
        let expected = [pair("a", "{\"x\":1&y}"), pair("b", "[1&2]"), pair("c", "%41+d")];
        assert_eq!(parse(&[b"a={\"x\":1&y}&b=[1&2]&c=%41+d"]), expected);
        let bytes: Vec<&[u8]> = b"a={\"x\":1&y}&b=[1&2]&c=%41+d".chunks(1).collect();
        assert_eq!(parse(&bytes), expected);
        assert_eq!(parse(&[b"a=[1,2", b",3]&b", b"=4"]), [pair("a", "[1,2,3]"), pair("b", "4")]);
    }

    #[test]
    fn decoding_is_optional() {
        let mut decoding = ParserPairs::new(TEST_DEPTH, b'&', true, true);
        assert_eq!(run(&mut decoding, &[b"a=%4", b"1+d&%62=1"]), [pair("a", "A d"), pair("b", "1")]);
    }

    #[test]
    fn a_closing_bracket_too_many_swallows_the_rest() {
        assert_eq!(parse(&[b"a=}&b=1&c=2"]), [pair("a", "}&b=1&c=2")]);
    }

    #[test]
    fn whitespace_in_a_key_drops_what_came_before_it() {
        assert_eq!(parse(&[b"a b = c d&\te\n=f"]), [pair("", " c d"), pair("", "f")]);
    }

    #[test]
    fn high_bytes_pass_and_control_bytes_are_errors() {
        let mut parser = ParserPairs::new(TEST_DEPTH, b'&', false, false);
        let pairs = run(&mut parser, &[b"a=\xc3\xa9&b=\x01&c=d"]);
        assert!(parser.error());
        assert_eq!(pairs, [pair("a", "\u{e9}"), pair("b", "")]);
    }

    #[test]
    fn empty_input_is_one_empty_pair() {
        assert_eq!(parse(&[]), [pair("", "")]);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserPairs::new(0, b'&', false, false);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserPairs", 1, false));
    }
}
