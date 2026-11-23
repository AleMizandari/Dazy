//! Decodes `%XX` in a single value that has no name. Port of
//! ParserPercentEncode.cc.
//!
//! The whole input is one value. A `%` that is not followed by two hex digits
//! is passed through as it is; a control character or a byte above 0x7f is an
//! error.

use crate::parser::{Buffered, Parser, Receiver};
use crate::unescape::from_hex;

/// Decoded bytes are handed on once this many have piled up.
const MAX_PERCENT_ENCODED_SIZE: usize = 255;
/// Bytes below this are not allowed in the input.
const VALID_URL_CODE_START: u8 = 32;

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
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

pub struct ParserPercentEncode {
    out: Buffered,
    state: State,
    escaped: [u8; MAX_PERCENT_ENCODED_SIZE],
    escaped_len: usize,
    /// The first hex digit after a `%`, kept in case the second is not one.
    escaped_char_candidate: u8,
}

impl ParserPercentEncode {
    pub fn new(parser_depth: usize) -> Self {
        Self {
            out: Buffered::new(parser_depth),
            state: State::Start,
            escaped: [0; MAX_PERCENT_ENCODED_SIZE],
            escaped_len: 0,
            escaped_char_candidate: 0,
        }
    }

    fn end(&mut self, receiver: &mut dyn Receiver) -> usize {
        // decoded bytes are only kept if the value was about to continue
        if self.escaped_len > 0 {
            if self.state == State::ValueStart && self.out.on_value(&self.escaped[..self.escaped_len], receiver) != 0 {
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

        // the original compares a signed char, so bytes above 0x7f fail too
        if !(VALID_URL_CODE_START..=0x7f).contains(&c) {
            self.state = State::Error;
            return Step::Stop(i);
        }

        if matches!(self.state, State::Start | State::ValueStart) {
            *mark = i;
            self.state = State::Value;
        }

        match self.state {
            State::Value => {
                if c == b'%' {
                    if i > *mark {
                        emit!(self, i, self.out.on_value(&buf[*mark..i], receiver));
                    }
                    self.state = State::ValueEscaped1;
                    return Step::Next;
                } else if self.escaped_len > 0 {
                    emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    self.escaped_len = 0;
                    *mark = i;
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
                    // the `%` was not an escape after all
                    if self.out.on_value(b"%", receiver) != 0 {
                        return Step::Stop(i);
                    }
                    // a second `%` may still start an escape, as in `%%41`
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
                if self.escaped_len >= MAX_PERCENT_ENCODED_SIZE {
                    emit!(self, i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    self.escaped_len = 0;
                }
                self.state = State::ValueStart;
                Step::Next
            }
            // Start and ValueStart were left above
            _ => Step::Stop(0),
        }
    }
}

impl Parser for ParserPercentEncode {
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
        "ParserPercentEncode"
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
        run(&mut ParserPercentEncode::new(TEST_DEPTH), chunks)
    }

    #[test]
    fn escapes_are_decoded() {
        assert_eq!(parse(&[b"a%41b%4a+c"]), [pair("", "aAbJ+c")]);
        assert_eq!(parse(&[b"a%4", b"1b%", b"4a+c"]), [pair("", "aAbJ+c")]);
        let bytes: Vec<&[u8]> = b"a%41b%4a+c".chunks(1).collect();
        assert_eq!(parse(&bytes), [pair("", "aAbJ+c")]);
    }

    #[test]
    fn broken_escapes_are_passed_through() {
        assert_eq!(parse(&[b"a%4", b"1b%zz%%4", b"1"]), [pair("", "aAb%zz%A")]);
        // an escape that is cut off by the end of the input is dropped
        assert_eq!(parse(&[b"a%41b%4a%4"]), [pair("", "aAb")]);
        assert_eq!(parse(&[b"100%"]), [pair("", "100")]);
    }

    #[test]
    fn empty_input_is_one_empty_value() {
        assert_eq!(parse(&[]), [pair("", "")]);
    }

    #[test]
    fn control_and_high_bytes_are_errors() {
        for input in [&b"a\x1fb"[..], b"a\xc3b"] {
            let mut parser = ParserPercentEncode::new(TEST_DEPTH);
            let mut seen = crate::parser::Recorder::default();
            assert_eq!(parser.push(input, &mut seen), 1);
            assert!(parser.error());
            assert_eq!(parser.push(b"more", &mut seen), 0);
            parser.finish(&mut seen);
            assert_eq!(seen.pairs, [pair("", "")]);
        }
    }

    #[test]
    fn long_runs_of_escapes_come_out_in_order() {
        let input = format!("{}z", "%41%62".repeat(300));
        assert_eq!(parse(&[input.as_bytes()]), [pair("", &format!("{}z", "Ab".repeat(300)))]);
    }

    #[test]
    fn long_values_arrive_in_pieces() {
        let input = "a".repeat(40_000);
        let pairs = parse(&[input.as_bytes(), b"%41"]);
        let shape: Vec<(usize, u32)> = pairs.iter().map(|p| (p.1.len(), p.2)).collect();
        assert_eq!(shape, [(40_000, F_FIRST), (1, F_LAST)]);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserPercentEncode::new(0);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserPercentEncode", 1, false));
    }
}
