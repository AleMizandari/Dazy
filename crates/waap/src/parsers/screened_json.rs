//! A JSON string whose quotes are escaped with backslashes, as it looks when a
//! JSON document is carried inside another JSON string. Port of
//! ParserScreenedJson.cc.
//!
//! The escaping is taken off (`\"` becomes `"`, `\\` becomes `\`) and the result
//! is reported as one value under the key `json_unscreened`, for the next
//! parser to read as JSON.

use crate::parser::{Buffered, Parser, Receiver};

/// The unescaped text is handed on each time this much of it has collected.
const MAX_UNSCREENED_JSON_SIZE: usize = 4095;
const KEY: &[u8] = b"json_unscreened";

#[derive(PartialEq)]
enum State {
    Start,
    Value,
    Error,
}

/// The parser for backslash-escaped JSON.
pub struct ParserScreenedJson {
    receiver: Buffered,
    state: State,
    unscreened: Vec<u8>,
    /// A backslash was read and waits for the byte after it.
    leftover: bool,
}

impl ParserScreenedJson {
    pub fn new(parser_depth: usize) -> Self {
        Self { receiver: Buffered::new(parser_depth), state: State::Start, unscreened: Vec::new(), leftover: false }
    }
}

impl Parser for ParserScreenedJson {
    /// An empty `data` means the end of the input, as for `finish`.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            // the text has to end with its closing quote, not with a backslash
            if self.leftover {
                self.state = State::Error;
                return 0;
            }
            if self.receiver.on_key(KEY) != 0
                || self.receiver.on_value(&self.unscreened, receiver) != 0
                || self.receiver.on_kv_done(receiver) != 0
            {
                self.state = State::Error;
            }
            return 0;
        }
        for (i, &c) in data.iter().enumerate() {
            match self.state {
                // the first byte is the opening quote
                State::Start => self.state = State::Value,
                State::Value => {
                    match c {
                        b'\\' if self.leftover => {
                            self.unscreened.push(b'\\');
                            self.leftover = false;
                        }
                        b'\\' => self.leftover = true,
                        b'"' => {
                            // a quote that is not escaped is dropped
                            if self.leftover {
                                self.unscreened.push(b'"');
                                self.leftover = false;
                            }
                        }
                        _ => {
                            if self.leftover {
                                self.unscreened.push(b'\\');
                                self.leftover = false;
                            }
                            self.unscreened.push(c);
                        }
                    }
                    if self.unscreened.len() >= MAX_UNSCREENED_JSON_SIZE {
                        // the key is added again with every piece, so a long
                        // value ends up under the key repeated, as in the original
                        if self.receiver.on_key(KEY) != 0 || self.receiver.on_value(&self.unscreened, receiver) != 0 {
                            self.state = State::Error;
                            return i;
                        }
                        self.unscreened.clear();
                    }
                }
                State::Error => return 0,
            }
        }
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserScreenedJson"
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
    use crate::parser::{Recorder, F_BOTH, F_FIRST, F_LAST};

    fn run(pieces: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let (mut parser, mut seen) = (ParserScreenedJson::new(2), Recorder::default());
        for piece in pieces {
            parser.push(piece, &mut seen);
        }
        parser.finish(&mut seen);
        (seen.pairs, parser.error())
    }

    #[test]
    fn escaping_is_taken_off() {
        let (pairs, error) = run(&[br#""{\"a\":\"b\\\\c\",\"d\":[1,2]}""#]);
        assert_eq!(pairs, [("json_unscreened".into(), r#"{"a":"b\\c","d":[1,2]}"#.into(), F_BOTH, 2)]);
        assert!(!error);
    }

    #[test]
    fn a_backslash_before_anything_else_is_kept() {
        let (pairs, _) = run(&[br#""a\nb\tc""#]);
        assert_eq!(pairs[0].1, r"a\nb\tc");
    }

    #[test]
    fn pieces_may_end_after_a_backslash() {
        let input: &[u8] = br#""{\"k\":\"v\\\\\"}""#;
        let whole = run(&[input]);
        assert_eq!(whole.0[0].1, r#"{"k":"v\\"}"#);
        for cut in 1..input.len() {
            assert_eq!(run(&[&input[..cut], &input[cut..]]), whole, "cut at {cut}");
        }
    }

    #[test]
    fn empty_input_reports_an_empty_value() {
        let (pairs, error) = run(&[]);
        assert_eq!(pairs, [("json_unscreened".into(), String::new(), F_BOTH, 2)]);
        assert!(!error);
    }

    #[test]
    fn ending_on_a_backslash_is_an_error() {
        let (pairs, error) = run(&[br#""{\"a\":1}\"#]);
        assert!(pairs.is_empty());
        assert!(error);
    }

    #[test]
    fn nothing_is_read_after_an_error() {
        let (mut parser, mut seen) = (ParserScreenedJson::new(0), Recorder::default());
        parser.push(b"\"a\\", &mut seen);
        parser.finish(&mut seen);
        assert!(parser.error());
        assert_eq!(parser.push(b"more", &mut seen), 0);
        assert!(seen.pairs.is_empty());
    }

    #[test]
    fn long_values_arrive_in_pieces_under_a_repeated_key() {
        let mut input = vec![b'"'];
        input.extend(std::iter::repeat_n(b'a', 20_000));
        input.push(b'"');
        let (pairs, error) = run(&[&input]);
        assert!(!error);
        // the first four pieces of 4095 bytes stay below the 16K at which the
        // buffered receiver hands a value on; the rest takes it over, and by
        // then the key was added five times
        let shape: Vec<(usize, usize, u32)> = pairs.iter().map(|p| (p.0.len(), p.1.len(), p.2)).collect();
        assert_eq!(shape, [(15 * 5, 20_000, F_FIRST), (15 * 5, 0, F_LAST)]);
        assert_eq!(pairs[0].0, "json_unscreened".repeat(5));
    }
}
