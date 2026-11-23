//! Passes the input on unchanged as one value under a fixed key. Port of
//! ParserRaw.cc.

use crate::parser::{Buffered, Parser, Receiver};

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Forward,
    Error,
}

pub struct ParserRaw {
    out: Buffered,
    key: Vec<u8>,
    state: State,
}

impl ParserRaw {
    /// `key` is the name the value is reported under.
    pub fn new(parser_depth: usize, key: &[u8]) -> Self {
        Self { out: Buffered::new(parser_depth), key: key.to_vec(), state: State::Start }
    }
}

impl Parser for ParserRaw {
    /// An empty `data` means the end of the input, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            // nothing is reported when nothing was ever pushed
            if self.state != State::Start && self.out.on_kv_done(receiver) != 0 {
                self.state = State::Error;
            }
            return 0;
        }

        if self.state == State::Start {
            if self.out.on_key(&self.key) != 0 {
                self.state = State::Error;
                return 0;
            }
            self.state = State::Forward;
        }
        match self.state {
            State::Forward => {
                if self.out.on_value(data, receiver) != 0 {
                    self.state = State::Error;
                }
                data.len()
            }
            _ => 0,
        }
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserRaw"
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
    use crate::parser::{F_FIRST, F_LAST, Recorder};
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    #[test]
    fn the_input_is_one_value() {
        assert_eq!(run(&mut ParserRaw::new(TEST_DEPTH, b"key"), &[b"hello", b" world"]), [pair("key", "hello world")]);
        assert_eq!(run(&mut ParserRaw::new(TEST_DEPTH, b""), &[b"a=b&c"]), [pair("", "a=b&c")]);
    }

    #[test]
    fn nothing_pushed_nothing_reported() {
        assert_eq!(run(&mut ParserRaw::new(TEST_DEPTH, b"key"), &[]), []);
    }

    #[test]
    fn push_returns_what_it_took() {
        let (mut parser, mut seen) = (ParserRaw::new(TEST_DEPTH, b"key"), Recorder::default());
        assert_eq!(parser.push(b"hello", &mut seen), 5);
        assert_eq!(parser.push(b"", &mut seen), 0);
        // the empty push ended the value; more input goes on under an empty key
        assert_eq!(parser.push(b"x", &mut seen), 1);
        parser.finish(&mut seen);
        assert_eq!(seen.pairs, [pair("key", "hello"), pair("", "x")]);
    }

    #[test]
    fn long_values_arrive_in_pieces() {
        let pairs = run(&mut ParserRaw::new(TEST_DEPTH, b"k"), &[&[b'a'; 40_000], &[b'b'; 100]]);
        let shape: Vec<(usize, u32)> = pairs.iter().map(|p| (p.1.len(), p.2)).collect();
        assert_eq!(shape, [(40_000, F_FIRST), (100, F_LAST)]);
    }

    #[test]
    fn a_refusing_receiver_is_an_error() {
        struct Refuse;
        impl Receiver for Refuse {
            fn on_kv(&mut self, _: &[u8], _: &[u8], _: u32, _: usize) -> i32 {
                1
            }
        }
        let mut parser = ParserRaw::new(TEST_DEPTH, b"k");
        assert_eq!(parser.push(&vec![b'a'; 20_000], &mut Refuse), 20_000);
        assert!(parser.error());
        assert_eq!(parser.push(b"more", &mut Refuse), 0);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserRaw::new(0, b"k");
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserRaw", 1, false));
    }
}
