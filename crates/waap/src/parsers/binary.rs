//! Picks the readable text out of binary data, like the `strings` tool. Port
//! of ParserBinary.cc.
//!
//! Runs of at least ten printable characters are joined into one value under
//! the key `text`; everything else is dropped.

use crate::parser::{Buffered, Parser, Receiver};
use crate::parsers::util::is_print;

/// Shorter runs of printable characters are taken for noise.
const MIN_TEXT_SIZE: usize = 10;

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Binary,
    Text,
}

pub struct ParserBinary {
    out: Buffered,
    state: State,
    /// The start of a run that reached the end of a buffer while still too
    /// short to tell whether it is text.
    text_from_last_buffer: Vec<u8>,
    text_char_count: usize,
}

impl ParserBinary {
    pub fn new(parser_depth: usize) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, text_from_last_buffer: Vec::new(), text_char_count: 0 }
    }

    fn flush(&mut self, receiver: &mut dyn Receiver) {
        if !self.text_from_last_buffer.is_empty() {
            self.out.on_value(&self.text_from_last_buffer, receiver);
            self.text_from_last_buffer.clear();
        }
    }
}

impl Parser for ParserBinary {
    /// An empty `data` means the end of the input, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            if self.state == State::Text && self.text_char_count >= MIN_TEXT_SIZE {
                self.flush(receiver);
            }
            self.out.on_kv_done(receiver);
            return 0;
        }

        let mut text_start = 0;
        for (i, &c) in data.iter().enumerate() {
            let is_last = i + 1 == data.len();

            if self.state == State::Start {
                self.out.on_key(b"text");
                self.state = State::Binary;
            }
            if self.state == State::Binary {
                if !is_print(c) {
                    continue;
                }
                text_start = i;
                self.text_char_count = 0;
                self.text_from_last_buffer.clear();
                self.state = State::Text;
            }

            if is_print(c) {
                self.text_char_count += 1;
            } else {
                // the run ended: keep it only if it was long enough
                if self.text_char_count >= MIN_TEXT_SIZE {
                    self.flush(receiver);
                    self.out.on_value(&data[text_start..i], receiver);
                }
                self.text_char_count = 0;
                self.state = State::Binary;
                continue;
            }

            // The buffer ends inside a run. A run that is already long enough
            // goes out now, a shorter one is kept for the next buffer.
            if is_last {
                if self.text_char_count >= MIN_TEXT_SIZE {
                    self.flush(receiver);
                    self.out.on_value(&data[text_start..=i], receiver);
                } else {
                    self.text_from_last_buffer.extend_from_slice(&data[text_start..=i]);
                }
            }
        }
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "binary"
    }

    /// The original has an error state that it never enters.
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
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    fn parse(chunks: &[&[u8]]) -> Vec<(String, String, u32, usize)> {
        run(&mut ParserBinary::new(TEST_DEPTH), chunks)
    }

    #[test]
    fn long_runs_of_text_are_kept() {
        let input = b"\x00\x01hello world!\x00short\x00\xffanother long text\x00";
        assert_eq!(parse(&[input]), [pair("text", "hello world!another long text")]);
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(parse(&bytes), [pair("text", "hello world!another long text")]);
    }

    #[test]
    fn a_run_may_span_buffers() {
        assert_eq!(parse(&[b"\x00hello", b"world!!", b"\x00abc"]), [pair("text", "helloworld!!")]);
        assert_eq!(parse(&[b"abcde", b"fghi", b"j\x00"]), [pair("text", "abcdefghij")]);
        // the pieces kept from earlier buffers are dropped with a run that stays short
        assert_eq!(parse(&[b"abcde", b"fghi", b"\x00klmnopqrstuvw"]), [pair("text", "klmnopqrstuvw")]);
    }

    #[test]
    fn ten_characters_are_the_minimum() {
        assert_eq!(parse(&[b"abcdefghi"]), [pair("text", "")]);
        assert_eq!(parse(&[b"abcdefghij"]), [pair("text", "abcdefghij")]);
    }

    #[test]
    fn empty_input_is_one_empty_pair() {
        assert_eq!(parse(&[]), [pair("", "")]);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserBinary::new(0);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("binary", 1, false));
    }
}
