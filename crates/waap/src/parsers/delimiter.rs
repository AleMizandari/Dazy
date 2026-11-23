//! Splits a value at a delimiter character, as in `a|b|c`. Port of
//! ParserDelimiter.cc.
//!
//! Every piece is reported under the same key, the name given to the parser.
//! Input in which the delimiter never shows up is an error: it was not a list
//! after all.

use crate::parser::{Buffered, Parser, Receiver};

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    StartWithDelimiter,
    ValueStart,
    Delimiter,
    Value,
    Error,
}

pub struct ParserDelimiter {
    out: Buffered,
    state: State,
    delim: u8,
    delim_name: &'static str,
    found_delim: bool,
}

impl ParserDelimiter {
    /// `delim_name` is the key of every piece and also the name of the parser.
    pub fn new(parser_depth: usize, delim: u8, delim_name: &'static str) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, delim, delim_name, found_delim: false }
    }

    fn push_key(&mut self) {
        self.out.on_key(self.delim_name.as_bytes());
    }
}

impl Parser for ParserDelimiter {
    /// An empty `data` means the end of the input, as in the original. Always
    /// returns 0.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            if !self.found_delim {
                self.state = State::Error;
                return 0;
            }
            if self.out.on_kv_done(receiver) != 0 {
                self.state = State::Error;
            }
            return 0;
        }

        let (mut i, mut value_start) = (0, 0);
        while i < data.len() {
            let c = data[i];
            match self.state {
                // the first byte is only looked at here, and read again in the next state
                State::Start => {
                    self.found_delim = false;
                    self.push_key();
                    self.state = if c == self.delim { State::StartWithDelimiter } else { State::ValueStart };
                }
                State::StartWithDelimiter => {
                    self.found_delim = true;
                    self.state = State::ValueStart;
                    i += 1;
                }
                State::ValueStart | State::Value => {
                    if self.state == State::ValueStart {
                        value_start = i;
                        self.state = State::Value;
                    }
                    if c == self.delim {
                        self.out.on_value(&data[value_start..i], receiver);
                        self.state = State::Delimiter;
                    } else {
                        if i + 1 == data.len() {
                            self.out.on_value(&data[value_start..=i], receiver);
                        }
                        i += 1;
                    }
                }
                State::Delimiter => {
                    self.found_delim = true;
                    if self.out.on_kv_done(receiver) != 0 {
                        self.state = State::Error;
                    } else {
                        i += 1;
                        self.push_key();
                        self.state = State::ValueStart;
                    }
                }
                State::Error => {}
            }
            if self.state == State::Error {
                break;
            }
        }
        0
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        self.delim_name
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

    fn parse(chunks: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let mut parser = ParserDelimiter::new(TEST_DEPTH, b'|', "pipe");
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    #[test]
    fn every_piece_is_a_value() {
        let expected = [pair("pipe", "a"), pair("pipe", "b"), pair("pipe", ""), pair("pipe", "c")];
        assert_eq!(parse(&[b"a|b||c"]), (expected.to_vec(), false));
        let bytes: Vec<&[u8]> = b"a|b||c".chunks(1).collect();
        assert_eq!(parse(&bytes), (expected.to_vec(), false));
    }

    #[test]
    fn pieces_continue_across_buffers() {
        let expected = vec![pair("pipe", "a"), pair("pipe", "bc"), pair("pipe", "d"), pair("pipe", "")];
        assert_eq!(parse(&[b"a|", b"b", b"c|d|"]), (expected, false));
    }

    #[test]
    fn a_leading_delimiter_starts_no_piece() {
        assert_eq!(parse(&[b"|a|b"]), (vec![pair("pipe", "a"), pair("pipe", "b")], false));
        assert_eq!(parse(&[b"|"]), (vec![pair("pipe", "")], false));
    }

    #[test]
    fn input_without_the_delimiter_is_an_error() {
        assert_eq!(parse(&[b"abc"]), (vec![], true));
        assert_eq!(parse(&[]), (vec![], true));
    }

    #[test]
    fn push_always_returns_zero() {
        let mut parser = ParserDelimiter::new(TEST_DEPTH, b';', "sem");
        assert_eq!(parser.push(b"a;b", &mut crate::parser::Recorder::default()), 0);
    }

    #[test]
    fn the_name_is_the_one_given() {
        let parser = ParserDelimiter::new(0, b',', "comma");
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("comma", 1, false));
    }
}
