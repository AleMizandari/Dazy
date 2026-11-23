//! Reads the parameters of a header value such as
//! `form-data; name="field"; filename="a.txt"`, decoding `%XX` in keys and
//! values and `+` in values. Port of ParserHdrValue.cc.
//!
//! Parameters are separated by `;`. A value may be in double quotes, and
//! whatever follows the closing quote is ignored up to the next `;`. The
//! parser never reports an error.

use crate::parser::{Buffered, Parser, Receiver};
use crate::parsers::util::is_space;
use crate::unescape::from_hex;

/// Decoded bytes are handed on once this many have piled up.
const MAX_ESCAPED_SIZE: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum State {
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
    ValueFinishingAfterDblquotes,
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

/// Stops when the receiver refuses the data.
macro_rules! emit {
    ($at:expr, $call:expr) => {
        if $call != 0 {
            return Step::Stop($at);
        }
    };
}

pub struct ParserHdrValue {
    out: Buffered,
    state: State,
    /// The first character of the key that is not a space was seen.
    in_key: bool,
    /// The value started with a double quote.
    in_dbl_quotes: bool,
    escaped: [u8; MAX_ESCAPED_SIZE],
    escaped_len: usize,
    /// The first hex digit after a `%`, kept in case the second is not one.
    escaped_char_candidate: u8,
}

impl Default for ParserHdrValue {
    fn default() -> Self {
        Self::new()
    }
}

impl ParserHdrValue {
    /// The original is only given a receiver, which reports depth 0.
    pub fn new() -> Self {
        Self {
            out: Buffered::new(0),
            state: State::Start,
            in_key: false,
            in_dbl_quotes: false,
            escaped: [0; MAX_ESCAPED_SIZE],
            escaped_len: 0,
            escaped_char_candidate: 0,
        }
    }

    /// Hands on the decoded bytes when their buffer is full. The buffer is
    /// emptied even when the receiver refuses them: the original leaves it
    /// full and then writes past its end.
    fn flush_full_key(&mut self) -> i32 {
        let len = std::mem::take(&mut self.escaped_len);
        self.out.on_key(&self.escaped[..len])
    }

    fn flush_full_value(&mut self, receiver: &mut dyn Receiver) -> i32 {
        let len = std::mem::take(&mut self.escaped_len);
        self.out.on_value(&self.escaped[..len], receiver)
    }

    fn end(&mut self, receiver: &mut dyn Receiver) -> usize {
        if self.escaped_len > 0 {
            let escaped = &self.escaped[..self.escaped_len];
            if self.state == State::KeyRestart {
                if self.out.on_key(escaped) != 0 {
                    return 0;
                }
            } else if self.state == State::ValueRestart && self.out.on_value(escaped, receiver) != 0 {
                return 0;
            }
            // the original ends the pair here and once more below
            if self.out.on_kv_done(receiver) != 0 {
                return 0;
            }
            self.escaped_len = 0;
        }
        self.out.on_kv_done(receiver);
        0
    }

    fn step(&mut self, buf: &[u8], i: usize, mark: &mut usize, receiver: &mut dyn Receiver) -> Step {
        let c = buf[i];
        let is_last = i == buf.len() - 1;

        if matches!(self.state, State::Start | State::KeyStart) {
            self.in_key = false;
            self.state = State::KeyRestart;
        }
        if self.state == State::KeyRestart {
            *mark = i;
            self.state = State::Key;
        }
        if self.state == State::ValueStart {
            *mark = i;
            self.state = State::Value;
            self.in_dbl_quotes = false;
            if c == b'"' {
                // the opening quote is not part of the value
                self.in_dbl_quotes = true;
                self.state = State::ValueRestart;
                return Step::Next;
            }
        } else if self.state == State::ValueRestart {
            *mark = i;
            self.state = State::Value;
        }

        match self.state {
            State::Key => {
                if is_space(c) && !self.in_key {
                    self.state = State::KeyRestart;
                    return Step::Next;
                }
                self.in_key = true;

                if c == b'%' {
                    if i > *mark {
                        emit!(i, self.out.on_key(&buf[*mark..i]));
                    }
                    self.state = State::KeyEscaped1;
                    return Step::Next;
                } else if self.escaped_len > 0 {
                    emit!(i, self.out.on_key(&self.escaped[..self.escaped_len]));
                    self.escaped_len = 0;
                    *mark = i;
                }

                if c == b';' {
                    // a name without a value
                    emit!(i, self.out.on_key(&buf[*mark..i]));
                    emit!(i, self.out.on_kv_done(receiver));
                    self.state = State::KeyStart;
                    return Step::Next;
                } else if c == b'=' {
                    emit!(i, self.out.on_key(&buf[*mark..i]));
                    self.state = State::ValueStart;
                    return Step::Next;
                }
                if is_last {
                    emit!(i, self.out.on_key(&buf[*mark..=i]));
                }
                Step::Next
            }
            State::KeyEscaped1 => {
                let Some(v) = from_hex(c) else {
                    if self.escaped_len > 0 {
                        emit!(i, self.out.on_key(&self.escaped[..self.escaped_len]));
                        self.escaped_len = 0;
                    }
                    // the `%` was not an escape after all
                    emit!(i, self.out.on_key(b"%"));
                    // a second `%` may still start an escape, as in `%%41`
                    if c != b'%' {
                        emit!(i, self.out.on_key(&[c]));
                        // The key goes on from where it was, without a new
                        // start: what was already handed on is handed on again.
                        self.state = State::Key;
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
                        emit!(i, self.out.on_key(&self.escaped[..self.escaped_len]));
                    }
                    emit!(i, self.out.on_key(b"%"));
                    emit!(i, self.out.on_key(&[self.escaped_char_candidate]));
                    self.escaped_len = 0;
                    self.state = State::KeyRestart;
                    return Step::Again;
                };
                self.escaped_char_candidate = 0;
                self.escaped[self.escaped_len] |= v;
                self.escaped_len += 1;
                if self.escaped_len >= MAX_ESCAPED_SIZE {
                    emit!(i, self.flush_full_key());
                }
                self.state = State::KeyRestart;
                Step::Next
            }
            State::Value => {
                if c == b'%' {
                    if i > *mark {
                        emit!(i, self.out.on_value(&buf[*mark..i], receiver));
                    }
                    self.state = State::ValueEscaped1;
                    return Step::Next;
                } else if c == b'+' {
                    if i > *mark {
                        emit!(i, self.out.on_value(&buf[*mark..i], receiver));
                    }
                    self.escaped[self.escaped_len] = b' ';
                    self.escaped_len += 1;
                    if self.escaped_len >= MAX_ESCAPED_SIZE {
                        emit!(i, self.flush_full_value(receiver));
                    }
                    self.state = State::ValueRestart;
                    return Step::Next;
                } else if self.escaped_len > 0 {
                    emit!(i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    self.escaped_len = 0;
                    *mark = i;
                }

                if c == b'"' && self.in_dbl_quotes {
                    if i > *mark {
                        emit!(i, self.out.on_value(&buf[*mark..i], receiver));
                    }
                    emit!(i, self.out.on_kv_done(receiver));
                    self.state = State::ValueFinishingAfterDblquotes;
                    return Step::Next;
                }
                if c == b';' {
                    emit!(i, self.out.on_value(&buf[*mark..i], receiver));
                    emit!(i, self.out.on_kv_done(receiver));
                    self.state = State::KeyStart;
                    return Step::Next;
                }
                if is_last {
                    emit!(i, self.out.on_value(&buf[*mark..=i], receiver));
                }
                Step::Next
            }
            State::ValueEscaped1 => {
                let Some(v) = from_hex(c) else {
                    // unlike in a key, decoded bytes waiting in the buffer stay there
                    emit!(i, self.out.on_value(b"%", receiver));
                    if c != b'%' {
                        emit!(i, self.out.on_value(&[c], receiver));
                        self.state = State::ValueRestart;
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
                        emit!(i, self.out.on_value(&self.escaped[..self.escaped_len], receiver));
                    }
                    emit!(i, self.out.on_value(b"%", receiver));
                    emit!(i, self.out.on_value(&[self.escaped_char_candidate], receiver));
                    self.escaped_len = 0;
                    self.state = State::ValueRestart;
                    return Step::Again;
                };
                self.escaped_char_candidate = 0;
                self.escaped[self.escaped_len] |= v;
                self.escaped_len += 1;
                if self.escaped_len >= MAX_ESCAPED_SIZE {
                    emit!(i, self.flush_full_value(receiver));
                }
                self.state = State::ValueRestart;
                Step::Next
            }
            State::ValueFinishingAfterDblquotes => {
                if c == b';' {
                    self.state = State::KeyStart;
                }
                Step::Next
            }
            // the start states were left above
            _ => Step::Stop(0),
        }
    }
}

impl Parser for ParserHdrValue {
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
        "hdrValue"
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
    use crate::parser::F_BOTH;
    use crate::parsers::util::run;

    fn pair(key: &str, value: &str) -> (String, String, u32, usize) {
        (key.into(), value.into(), F_BOTH, 0)
    }

    fn parse(chunks: &[&[u8]]) -> Vec<(String, String, u32, usize)> {
        run(&mut ParserHdrValue::new(), chunks)
    }

    #[test]
    fn parameters_are_split_and_unquoted() {
        // after a quoted value the end of the input adds an empty pair
        let expected = [pair("form-data", ""), pair("name", "field"), pair("filename", "a b.txt"), pair("", "")];
        let input = b"form-data; name=\"field\"; filename=\"a b.txt\"";
        assert_eq!(parse(&[input]), expected);
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(parse(&bytes), expected);
    }

    #[test]
    fn escapes_are_decoded_across_buffers() {
        // the escape cut off by the end is dropped; the bytes decoded before
        // it end the pair, and the end of the input adds an empty one
        let expected = [pair("form-data", ""), pair("name", "field"), pair("filename", "a b"), pair("", "")];
        assert_eq!(parse(&[b"form-data; na", b"me=\"fi", b"eld\"; filename=a+b%41%4"]), expected);
        assert_eq!(parse(&[b"k=%41"]), [pair("k", "A"), pair("", "")]);
        assert_eq!(parse(&[b"%41"]), [pair("A", ""), pair("", "")]);
    }

    #[test]
    fn only_leading_spaces_of_a_key_are_skipped() {
        assert_eq!(parse(&[b" a = b ; c%41=%zz%4z;d"]), [pair("a ", " b "), pair("cA", "%zz%4z"), pair("d", "")]);
    }

    #[test]
    fn a_broken_escape_in_a_key_repeats_its_start() {
        assert_eq!(parse(&[b"a%zb=1;k=\"v\"junk;x=y"]), [pair("a%za%zb", "1"), pair("k", "v"), pair("x", "y")]);
    }

    #[test]
    fn a_quoted_value_ends_at_the_first_quote() {
        assert_eq!(parse(&[b"a=\"b;c\";d=e\"f"]), [pair("a", "b"), pair("c\"", ""), pair("d", "e\"f")]);
    }

    #[test]
    fn empty_input_is_one_empty_pair() {
        assert_eq!(parse(&[]), [pair("", "")]);
    }

    #[test]
    fn a_refusing_receiver_does_not_overflow_the_escape_buffer() {
        struct Refuse;
        impl Receiver for Refuse {
            fn on_kv(&mut self, _: &[u8], _: &[u8], _: u32, _: usize) -> i32 {
                1
            }
        }
        let mut parser = ParserHdrValue::new();
        let input = format!("k={}", "+".repeat(40_000));
        for chunk in input.as_bytes().chunks(7) {
            parser.push(chunk, &mut Refuse);
        }
        parser.finish(&mut Refuse);
        assert!(!parser.error());
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserHdrValue::new();
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("hdrValue", 1, false));
    }
}
