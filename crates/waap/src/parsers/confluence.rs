//! Reads a Confluence macro such as `{code:title=x|lang=java}`. Port of
//! ParserConfluence.cc.
//!
//! The macro name and each attribute name make up the key (`code.title`), the
//! attribute value is the value. The input has to be exactly one macro.

use crate::parser::{Buffered, Parser, Receiver};

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    StartName,
    Name,
    StartAttributes,
    AttributeName,
    AttributeValue,
    End,
    Error,
}

pub struct ParserConfluence {
    out: Buffered,
    state: State,
    /// The macro name followed by a dot: what every key starts with.
    name: Vec<u8>,
}

impl ParserConfluence {
    pub fn new(parser_depth: usize) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, name: Vec::new() }
    }
}

impl Parser for ParserConfluence {
    /// An empty `data` means the end of the input, as in the original. Returns
    /// 0, or where it stopped when the input is not a macro.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() && self.state != State::End {
            self.state = State::Error;
            return 0;
        }

        let (mut i, mut name_index, mut attribute_index) = (0, 0, 0);
        while i < data.len() {
            let c = data[i];
            let is_last = i + 1 == data.len();
            match self.state {
                State::Start => {
                    if c != b'{' {
                        self.state = State::Error;
                        continue;
                    }
                    i += 1;
                    self.state = State::StartName;
                }
                State::StartName => {
                    self.name.clear();
                    name_index = i;
                    self.state = State::Name;
                }
                State::Name => {
                    if c == b':' {
                        self.name.extend_from_slice(&data[name_index..i]);
                        self.name.push(b'.');
                        self.state = State::StartAttributes;
                    } else if c == b'"' {
                        self.state = State::Error;
                        continue;
                    } else if is_last {
                        self.name.extend_from_slice(&data[name_index..=i]);
                        name_index = 0;
                    }
                    i += 1;
                }
                State::StartAttributes => {
                    attribute_index = i;
                    self.out.on_key(&self.name);
                    self.state = State::AttributeName;
                }
                State::AttributeName => {
                    if c == b'=' {
                        if i > attribute_index {
                            self.out.on_key(&data[attribute_index..i]);
                        }
                        attribute_index = if is_last { 0 } else { i + 1 };
                        self.state = State::AttributeValue;
                    } else if c == b'|' || c == b'}' {
                        // an attribute without a value
                        if i > attribute_index {
                            self.out.on_key(&data[attribute_index..i]);
                        }
                        self.out.on_kv_done(receiver);
                        self.state = if c == b'|' { State::StartAttributes } else { State::End };
                    } else if is_last {
                        self.out.on_key(&data[attribute_index..=i]);
                        attribute_index = 0;
                    }
                    i += 1;
                }
                State::AttributeValue => {
                    if c == b'|' {
                        if i > attribute_index {
                            self.out.on_value(&data[attribute_index..i], receiver);
                        }
                        self.out.on_kv_done(receiver);
                        self.state = State::StartAttributes;
                    } else if c == b'}' {
                        if i > attribute_index {
                            self.out.on_value(&data[attribute_index..i], receiver);
                        }
                        self.out.on_kv_done(receiver);
                        // the brace is looked at again: nothing may follow it
                        self.state = State::End;
                        continue;
                    } else if is_last {
                        self.out.on_value(&data[attribute_index..=i], receiver);
                        attribute_index = 0;
                    }
                    i += 1;
                }
                State::End => {
                    if !is_last {
                        self.state = State::Error;
                    }
                    i += 1;
                }
                State::Error => return i,
            }
        }
        0
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "confluence"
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
        let mut parser = ParserConfluence::new(TEST_DEPTH);
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    #[test]
    fn attributes_are_reported_under_the_macro_name() {
        let expected = vec![pair("code.title", "x"), pair("code.lang", "java")];
        assert_eq!(parse(&[b"{code:title=x|lang=java}"]), (expected.clone(), false));
        assert_eq!(parse(&[b"{co", b"de:ti", b"tle=", b"x|lang=ja", b"va}"]), (expected.clone(), false));
        let bytes: Vec<&[u8]> = b"{code:title=x|lang=java}".chunks(1).collect();
        assert_eq!(parse(&bytes), (expected, false));
    }

    #[test]
    fn attributes_without_a_value() {
        let expected = vec![pair("code.title", ""), pair("code.lang", ""), pair("code.x", "1")];
        assert_eq!(parse(&[b"{code:title|lang=|x=1}"]), (expected, false));
    }

    #[test]
    fn anything_but_one_macro_is_an_error() {
        assert_eq!(parse(&[]), (vec![], true));
        assert_eq!(parse(&[b"{code}"]), (vec![], true));
        assert_eq!(parse(&[b"code:a=b}"]), (vec![], true));
        assert_eq!(parse(&[b"{co\"de:a=b}"]), (vec![], true));
        assert_eq!(parse(&[b"{a:b=c"]), (vec![], true));
        assert_eq!(parse(&[b"{code:a=b}x"]), (vec![pair("code.a", "b")], true));
    }

    #[test]
    fn one_byte_after_a_valueless_attribute_is_let_through() {
        assert_eq!(parse(&[b"{code:a}x"]), (vec![pair("code.a", "")], false));
    }

    #[test]
    fn push_returns_zero_or_where_it_stopped() {
        let mut seen = crate::parser::Recorder::default();
        assert_eq!(ParserConfluence::new(TEST_DEPTH).push(b"{code:a=b}", &mut seen), 0);
        assert_eq!(ParserConfluence::new(TEST_DEPTH).push(b"{co\"de", &mut seen), 3);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserConfluence::new(0);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("confluence", 1, false));
    }
}
