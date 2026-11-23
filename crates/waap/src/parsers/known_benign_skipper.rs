//! Skips over content from a source that is known to be harmless. Port of
//! ParserKnownBenignSkipper.cc.
//!
//! The only such source is sensor data. Once a buffer ends with `"}` the
//! parser reports one empty value under the key `SENSOR_DATA`; input that
//! never gets there is an error.

use crate::parser::{Buffered, Parser, Receiver};
use crate::parsers::util::{KnownSourceType, find};

/// The end marker is searched in this many bytes at the end of a buffer.
const MAX_DATA_SENSOR_TAIL_LOOKUP: usize = 5;
const DATA_SENSOR_TAIL: &[u8] = b"\"}";
const KEY: &[u8] = b"SENSOR_DATA";

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Body,
    End,
    Error,
}

pub struct ParserKnownBenignSkipper {
    out: Buffered,
    state: State,
    source_type: KnownSourceType,
}

impl ParserKnownBenignSkipper {
    /// The original default for `source_type` is `Unknown`.
    pub fn new(parser_depth: usize, source_type: KnownSourceType) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, source_type }
    }
}

impl Parser for ParserKnownBenignSkipper {
    /// An empty `data` means the end of the input, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if self.state == State::Error {
            return 0;
        }
        if data.is_empty() {
            if self.state == State::End {
                self.out.on_kv_done(receiver);
            } else {
                self.state = State::Error;
            }
            return 0;
        }

        if self.state != State::End {
            self.state = State::Body;
            if self.source_type != KnownSourceType::SensorData {
                self.state = State::Error;
                return data.len();
            }
            // The original searches with strstr, which stops at a zero byte.
            let tail = &data[data.len().saturating_sub(MAX_DATA_SENSOR_TAIL_LOOKUP)..];
            let text = tail.split(|&c| c == 0).next().unwrap_or_default();
            if find(text, DATA_SENSOR_TAIL).is_none() {
                return data.len();
            }
            self.state = State::End;
        }

        // Every buffer that arrives from the end marker on adds the key once more.
        if self.out.on_key(KEY) != 0 || self.out.on_value(b"", receiver) != 0 {
            self.state = State::Error;
            return 0;
        }
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserKnownBenignSkipper"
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
        let mut parser = ParserKnownBenignSkipper::new(TEST_DEPTH, KnownSourceType::SensorData);
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    #[test]
    fn sensor_data_is_skipped() {
        assert_eq!(parse(&[b"{\"data\":\"abc\"}"]), (vec![pair("SENSOR_DATA", "")], false));
    }

    #[test]
    fn buffers_after_the_end_repeat_the_key() {
        assert_eq!(parse(&[b"{\"data\":\"a", b"bc\"}", b"xx"]), (vec![pair("SENSOR_DATASENSOR_DATA", "")], false));
    }

    #[test]
    fn the_end_marker_has_to_be_in_the_last_five_bytes() {
        assert_eq!(parse(&[b"{\"data\":\"abc\"}\n\n\n"]), (vec![pair("SENSOR_DATA", "")], false));
        assert_eq!(parse(&[b"{\"data\":\"abc\"}\n\n\n\n"]), (vec![], true));
    }

    #[test]
    fn a_zero_byte_hides_the_end_marker() {
        assert_eq!(parse(&[b"{\"data\":\"abc\x00\"}"]), (vec![], true));
    }

    #[test]
    fn input_that_does_not_end_is_an_error() {
        assert_eq!(parse(&[b"{\"data\":\"abc"]), (vec![], true));
        assert_eq!(parse(&[]), (vec![], true));
    }

    #[test]
    fn an_unknown_source_is_an_error() {
        let mut parser = ParserKnownBenignSkipper::new(TEST_DEPTH, KnownSourceType::Unknown);
        let mut seen = crate::parser::Recorder::default();
        assert_eq!(parser.push(b"{\"data\":\"abc\"}", &mut seen), 14);
        assert!(parser.error());
        assert_eq!(parser.push(b"x", &mut seen), 0);
        parser.finish(&mut seen);
        assert_eq!(seen.pairs, []);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserKnownBenignSkipper::new(0, KnownSourceType::SensorData);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserKnownBenignSkipper", 1, false));
    }
}
