//! Reads the output of PHP's `serialize()`, such as
//! `a:1:{s:4:"name";s:5:"value";}`. Port of PHPSerializedDataParser.cc.
//!
//! Members of arrays and objects are reported as pairs. A scalar on its own is
//! reported under the name of its type (`String`, `Integer`, ...). An object
//! is announced by a pair with its class name as the key and no value. Keys of
//! nested members are prefixed with the containers they are in, except the
//! outermost one.

use crate::parser::{Buffered, Parser, Receiver};

/// What the original returns from `push` where it means -1.
const FAILED: usize = usize::MAX;

/// A class may carry serialized data of its own, which is read by a parser
/// inside the parser. The original has no limit on that and would run out of
/// stack; here anything nested deeper is treated as plain text.
const MAX_CLASS_NESTING: usize = 64;

#[derive(Clone, Copy, PartialEq)]
enum TypeState {
    StartClass,
    ClassOnValue,
    ObjectStringCalc,
    StartObject,
    StartArray,
    Null,
    StartString,
    StringCalc,
    StringOnValue,
    StringEscape,
    StringEscapeX1,
    StringEscapeX2,
    IntegerOnValue,
    BooleanOnValue,
    RefOnValue,
}

#[derive(Clone, Copy, PartialEq)]
enum PhaseState {
    Start,
    DataEnd,
    ClassDataEnd,
    Colon,
    Length,
    Value,
    PrimColon,
}

#[derive(Clone, Copy, PartialEq)]
enum KvState {
    Clear,
    OnKey,
    OnValue,
}

#[derive(Clone, Copy)]
struct State {
    phase_state: PhaseState,
    type_state: TypeState,
    kv_state: KvState,
    /// For a container: how many members it says it has. For a string: its length.
    length: usize,
    current_length: usize,
    is_object: bool,
    is_class: bool,
}

impl State {
    fn new() -> Self {
        Self {
            phase_state: PhaseState::Start,
            type_state: TypeState::StartClass,
            kv_state: KvState::Clear,
            length: 0,
            current_length: 0,
            is_object: false,
            is_class: false,
        }
    }
}

/// C's `strtoll` in base 10: the value, and how many bytes of `text` it read.
fn strtoll(text: &[u8]) -> (i64, usize) {
    let mut pos = text.iter().take_while(|&&c| c == b' ' || (9..=13).contains(&c)).count();
    let negative = text.get(pos) == Some(&b'-');
    if matches!(text.get(pos), Some(b'-' | b'+')) {
        pos += 1;
    }
    let digits = text[pos..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return (0, 0);
    }
    // out of range values are clamped, as strtoll does
    let mut value: i64 = 0;
    for &c in &text[pos..pos + digits] {
        let digit = i64::from(c - b'0');
        value = if negative {
            value.checked_mul(10).and_then(|v| v.checked_sub(digit)).unwrap_or(i64::MIN)
        } else {
            value.checked_mul(10).and_then(|v| v.checked_add(digit)).unwrap_or(i64::MAX)
        };
    }
    (value, pos + digits)
}

/// The state machine. It writes to a `Buffered` it does not own, because the
/// parser for the data inside a class writes to the same one as its parent.
struct Machine {
    error: bool,
    state: State,
    value: Vec<u8>,
    key: Vec<u8>,
    length: Vec<u8>,
    /// The containers being read, outermost first.
    key_stack: Vec<&'static str>,
    stack: Vec<State>,
    /// How many class parsers this one is inside of.
    nesting: usize,
}

impl Machine {
    fn new(nesting: usize) -> Self {
        Self {
            error: false,
            state: State::new(),
            value: Vec::new(),
            key: Vec::new(),
            length: Vec::new(),
            key_stack: Vec::new(),
            stack: Vec::new(),
            nesting,
        }
    }

    fn fail(&mut self) -> bool {
        self.error = true;
        false
    }

    /// The containers the current member is in, without the outermost one.
    fn key_prefix(&self) -> Vec<u8> {
        self.key_stack.iter().skip(1).copied().collect::<Vec<_>>().join(".").into_bytes()
    }

    fn push(&mut self, buf: &[u8], out: &mut Buffered, receiver: &mut dyn Receiver) -> usize {
        if buf.is_empty() {
            if self.state.phase_state != PhaseState::Start {
                self.error = true;
                return FAILED;
            }
            match self.state.kv_state {
                KvState::OnKey => {
                    out.on_key(&self.value);
                }
                KvState::OnValue => {
                    out.on_value(&self.value, receiver);
                    out.on_kv_done(receiver);
                }
                KvState::Clear => {}
            }
            return 1;
        }

        for &c in buf {
            let ok = match self.state.phase_state {
                PhaseState::DataEnd => self.on_data_end(c, true),
                PhaseState::ClassDataEnd => self.on_data_end(c, false),
                PhaseState::Value => self.handle_value(c, out, receiver),
                // the length of an array, a string, an object or a class
                PhaseState::Length => {
                    if c == b':' {
                        let (length, read) = strtoll(&self.length);
                        if read != self.length.len() {
                            self.fail()
                        } else {
                            // a negative length becomes a huge one, as in the original
                            self.state.length = length as usize;
                            self.state.phase_state = PhaseState::Value;
                            self.length.clear();
                            true
                        }
                    } else {
                        self.length.push(c);
                        true
                    }
                }
                // the colon of the types that have no length
                PhaseState::PrimColon => {
                    if c == b':' {
                        self.state.phase_state = PhaseState::Value;
                        true
                    } else {
                        self.fail()
                    }
                }
                PhaseState::Colon => {
                    if c == b':' {
                        self.state.phase_state = PhaseState::Length;
                        true
                    } else {
                        self.fail()
                    }
                }
                PhaseState::Start => self.start_type(c, out, receiver),
            };
            if !ok {
                return FAILED;
            }
        }
        0
    }

    /// The letter that says what comes next.
    fn start_type(&mut self, c: u8, out: &mut Buffered, receiver: &mut dyn Receiver) -> bool {
        let (type_state, phase_state) = match c.to_ascii_lowercase() {
            b'n' => (TypeState::Null, PhaseState::Value),
            b's' => (TypeState::StartString, PhaseState::Colon),
            b'i' | b'd' => (TypeState::IntegerOnValue, PhaseState::PrimColon),
            b'r' => (TypeState::RefOnValue, PhaseState::PrimColon),
            b'b' => {
                if self.state.kv_state == KvState::OnKey {
                    return self.fail();
                }
                (TypeState::BooleanOnValue, PhaseState::PrimColon)
            }
            b'a' | b'o' | b'c' => {
                // a container cannot be a key
                if self.state.kv_state == KvState::OnKey {
                    return self.fail();
                }
                // As a member, the container itself has an empty value; its
                // own members follow as further pairs.
                if !self.stack.is_empty() {
                    self.value.clear();
                    self.on_state_value(out, receiver);
                    self.state.kv_state = KvState::Clear;
                }
                match c.to_ascii_lowercase() {
                    b'a' => (TypeState::StartArray, PhaseState::Colon),
                    b'o' => {
                        self.state.is_object = true;
                        (TypeState::StartString, PhaseState::Colon)
                    }
                    _ => {
                        self.state.is_class = true;
                        (TypeState::StartString, PhaseState::Colon)
                    }
                }
            }
            b'}' => return self.on_data_end(c, false),
            _ => return self.fail(),
        };
        self.state.type_state = type_state;
        self.state.phase_state = phase_state;
        true
    }

    fn handle_value(&mut self, c: u8, out: &mut Buffered, receiver: &mut dyn Receiver) -> bool {
        match self.state.type_state {
            TypeState::StartClass => {
                if c != b'{' {
                    return self.fail();
                }
                self.key_stack.push("Class");
                self.key = self.value.clone();
                out.on_key(&self.value);
                out.on_value(b"", receiver);
                out.on_kv_done(receiver);
                self.value.clear();
                self.state.is_class = false;
                // for a class the length counts the bytes of its data
                self.state.current_length = self.state.length;
                self.state.kv_state = KvState::OnKey;
                self.state.type_state = TypeState::ClassOnValue;
                self.stack.push(self.state);
            }
            TypeState::ClassOnValue => {
                if self.state.current_length != 0 {
                    self.state.current_length -= 1;
                    self.value.push(c);
                    return true;
                }
                // The data of a class is either more serialized data or plain
                // text. Try the former; if that fails, report it as text.
                let failed = if self.nesting < MAX_CLASS_NESTING {
                    let mut inner = Machine::new(self.nesting + 1);
                    inner.push(&self.value, out, receiver);
                    inner.error
                } else {
                    true
                };
                if failed {
                    out.on_key(&self.key);
                    out.on_value(&self.value, receiver);
                    out.on_kv_done(receiver);
                    self.value.clear();
                    self.key.clear();
                }
                self.state.phase_state = PhaseState::ClassDataEnd;
            }
            TypeState::StartObject => {
                if c != b'{' {
                    return self.fail();
                }
                self.key_stack.push("Object");
                out.on_key(&self.value);
                out.on_value(b"", receiver);
                out.on_kv_done(receiver);
                self.value.clear();
                self.state.is_object = false;
                self.state.kv_state = KvState::OnKey;
                self.state.phase_state = PhaseState::Start;
                self.stack.push(self.state);
            }
            TypeState::StartArray => {
                if c != b'{' {
                    return self.fail();
                }
                self.key_stack.push("array");
                self.state.kv_state = KvState::OnKey;
                self.state.phase_state = PhaseState::Start;
                self.stack.push(self.state);
            }
            TypeState::StartString => {
                if c != b'"' {
                    return self.fail();
                }
                self.state.current_length = 0;
                self.state.type_state = TypeState::StringOnValue;
            }
            TypeState::StringOnValue => {
                if c == b'"' {
                    let named = self.state.is_object || self.state.is_class;
                    self.state.type_state = if named { TypeState::ObjectStringCalc } else { TypeState::StringCalc };
                } else if c == b'\\' {
                    self.state.current_length = self.state.current_length.wrapping_add(1);
                    self.state.type_state = TypeState::StringEscape;
                } else {
                    self.value.push(c);
                    self.state.current_length = self.state.current_length.wrapping_add(1);
                }
            }
            // `\0` and `\x00` stand for a zero byte, which is reported as `@`
            TypeState::StringEscape => {
                if c == b'x' {
                    self.state.type_state = TypeState::StringEscapeX1;
                } else if c == b'0' {
                    self.value.push(b'@');
                    self.state.type_state = TypeState::StringOnValue;
                } else {
                    self.value.extend_from_slice(&[b'\\', c]);
                    self.state.current_length = self.state.current_length.wrapping_add(1);
                    self.state.type_state = TypeState::StringOnValue;
                }
            }
            TypeState::StringEscapeX1 => {
                if c == b'0' {
                    self.state.type_state = TypeState::StringEscapeX2;
                } else {
                    self.value.extend_from_slice(&[b'\\', b'x', c]);
                    self.state.current_length = self.state.current_length.wrapping_add(2);
                    self.state.type_state = TypeState::StringOnValue;
                }
            }
            TypeState::StringEscapeX2 => {
                if c == b'0' {
                    self.value.push(b'@');
                } else {
                    self.value.extend_from_slice(&[b'\\', b'x', b'0', c]);
                    self.state.current_length = self.state.current_length.wrapping_add(3);
                }
                self.state.type_state = TypeState::StringOnValue;
            }
            // the name of an object or a class was read: its size comes next
            TypeState::ObjectStringCalc => {
                if c != b':' || self.state.current_length != self.state.length {
                    return self.fail();
                }
                self.state.current_length = 0;
                self.state.phase_state = PhaseState::Length;
                self.state.type_state = if self.state.is_object { TypeState::StartObject } else { TypeState::StartClass };
            }
            TypeState::StringCalc => {
                if c != b';' || self.state.current_length != self.state.length {
                    return self.fail();
                }
                if !self.handle_state_after_finish("String", out, receiver) {
                    self.state.current_length = 0;
                    self.value.clear();
                    self.state.phase_state = PhaseState::Start;
                }
            }
            TypeState::IntegerOnValue | TypeState::RefOnValue => {
                if c != b';' {
                    self.value.push(c);
                    return true;
                }
                let type_name = if self.state.type_state == TypeState::IntegerOnValue { "Integer" } else { "Reference" };
                if !self.handle_state_after_finish(type_name, out, receiver) {
                    self.value.clear();
                    self.state.phase_state = PhaseState::Start;
                }
            }
            TypeState::BooleanOnValue => {
                if self.value.len() > 1 {
                    return self.fail();
                }
                if c != b';' {
                    self.value.push(c);
                    return true;
                }
                if self.value != b"1" && self.value != b"0" {
                    return self.fail();
                }
                if !self.handle_state_after_finish("Boolean", out, receiver) {
                    self.value.clear();
                    self.state.phase_state = PhaseState::Start;
                }
            }
            TypeState::Null => {
                if c != b';' {
                    return self.fail();
                }
                if !self.handle_state_after_finish("Null", out, receiver) {
                    self.value.clear();
                    self.state.phase_state = PhaseState::Start;
                }
            }
        }
        true
    }

    /// A container ends: it must have had as many members as it said.
    /// `check_end_block` also requires the closing brace.
    fn on_data_end(&mut self, term_char: u8, check_end_block: bool) -> bool {
        if self.state.current_length != self.state.length {
            return self.fail();
        }
        if term_char != b'}' && check_end_block {
            return self.fail();
        }
        let Some(outer) = self.stack.pop() else {
            return true;
        };
        self.key_stack.pop();
        self.state = outer;
        self.state.phase_state = PhaseState::Start;
        true
    }

    /// A scalar that is not inside any container.
    fn on_empty_stack(&mut self, type_name: &str, out: &mut Buffered, receiver: &mut dyn Receiver) {
        out.on_key(type_name.as_bytes());
        out.on_value(&self.value, receiver);
        out.on_kv_done(receiver);
        self.value.clear();
        self.state.current_length = 0;
        self.state.phase_state = PhaseState::Start;
    }

    fn on_state_key(&mut self, out: &mut Buffered) {
        let prefix = self.key_prefix();
        if !prefix.is_empty() {
            self.value = [&prefix[..], b".", &self.value[..]].concat();
        }
        out.on_key(&self.value);
        self.state.current_length = 0;
        self.value.clear();
        self.state.kv_state = KvState::OnValue;
        self.state.phase_state = PhaseState::Start;
    }

    /// Only called inside a container: counts one more member of it.
    fn on_state_value(&mut self, out: &mut Buffered, receiver: &mut dyn Receiver) {
        self.state.kv_state = KvState::OnKey;
        if let Some(container) = self.stack.last_mut() {
            container.current_length = container.current_length.wrapping_add(1);
        }
        out.on_value(&self.value, receiver);
        out.on_kv_done(receiver);
    }

    /// When the container has all its members, goes on to wait for its end.
    fn on_check_length(&mut self) -> bool {
        match self.stack.last() {
            Some(container) if container.current_length == container.length => {
                self.value.clear();
                self.state = *container;
                self.state.phase_state = PhaseState::DataEnd;
                self.state.kv_state = KvState::Clear;
                true
            }
            _ => false,
        }
    }

    /// A scalar was read. Returns whether the next state is already set.
    fn handle_state_after_finish(&mut self, type_name: &str, out: &mut Buffered, receiver: &mut dyn Receiver) -> bool {
        if self.stack.is_empty() {
            self.on_empty_stack(type_name, out, receiver);
            return true;
        }
        if self.state.kv_state == KvState::OnKey {
            self.on_state_key(out);
            return true;
        }
        self.on_state_value(out, receiver);
        self.on_check_length()
    }
}

pub struct ParserPhpSerialized {
    out: Buffered,
    machine: Machine,
}

impl ParserPhpSerialized {
    pub fn new(parser_depth: usize) -> Self {
        Self { out: Buffered::new(parser_depth), machine: Machine::new(0) }
    }
}

impl Parser for ParserPhpSerialized {
    /// An empty `data` means the end of the input, as in the original. Returns
    /// 0 for input it read, 1 at a good end and `usize::MAX` on an error.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        self.machine.push(data, &mut self.out, receiver)
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "PHPSerializedDataParser"
    }

    fn error(&self) -> bool {
        self.machine.error
    }

    /// How many containers deep the parser currently is.
    fn depth(&self) -> usize {
        self.machine.key_stack.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Recorder;
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    fn parse(chunks: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let mut parser = ParserPhpSerialized::new(TEST_DEPTH);
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    #[test]
    fn array_members_are_pairs() {
        let expected = vec![pair("name", "value")];
        assert_eq!(parse(&[b"a:1:{s:4:\"name\";s:5:\"value\";}"]), (expected.clone(), false));
        assert_eq!(parse(&[b"a:1:{s:4:\"na", b"me\";s:5:\"va", b"lue\";}"]), (expected.clone(), false));
        let bytes: Vec<&[u8]> = b"a:1:{s:4:\"name\";s:5:\"value\";}".chunks(1).collect();
        assert_eq!(parse(&bytes), (expected, false));
    }

    #[test]
    fn nested_keys_carry_their_containers() {
        let expected = vec![pair("0", "x"), pair("k", ""), pair("array.5", "1")];
        assert_eq!(parse(&[b"a:2:{i:0;s:1:\"x\";s:1:\"k\";a:1:{i:5;b:1;}}"]), (expected, false));
        let expected = vec![pair("k", ""), pair("array.j", ""), pair("array.array.1", "2")];
        assert_eq!(parse(&[b"a:1:{s:1:\"k\";a:1:{s:1:\"j\";a:1:{i:1;i:2;}}}"]), (expected, false));
    }

    #[test]
    fn scalars_are_named_after_their_type() {
        assert_eq!(parse(&[b"s:5:\"hello\";"]), (vec![pair("String", "hello")], false));
        assert_eq!(parse(&[b"i:42;"]), (vec![pair("Integer", "42")], false));
        assert_eq!(parse(&[b"d:1.5;"]), (vec![pair("Integer", "1.5")], false));
        assert_eq!(parse(&[b"b:1;"]), (vec![pair("Boolean", "1")], false));
        assert_eq!(parse(&[b"N;"]), (vec![pair("Null", "")], false));
        assert_eq!(parse(&[b"r:1;"]), (vec![pair("Reference", "1")], false));
        // the type letter may be upper case, and values may follow each other
        assert_eq!(parse(&[b"S:5:\"hello\";I:1;"]), (vec![pair("String", "hello"), pair("Integer", "1")], false));
    }

    #[test]
    fn objects_are_announced_by_their_class() {
        let expected = vec![pair("Foo", ""), pair("bar", "7")];
        assert_eq!(parse(&[b"O:3:\"Foo\":1:{s:3:\"bar\";i:7;}"]), (expected, false));
        let expected = vec![pair("0", ""), pair("Foo", ""), pair("Object.bar", "7")];
        assert_eq!(parse(&[b"a:1:{i:0;O:3:\"Foo\":1:{s:3:\"bar\";i:7;}}"]), (expected, false));
        let expected = vec![pair("Foo", ""), pair("a", ""), pair("Baz", ""), pair("Object.b", ""), pair("Object.array.0", "9")];
        assert_eq!(parse(&[b"O:3:\"Foo\":1:{s:1:\"a\";O:3:\"Baz\":1:{s:1:\"b\";a:1:{i:0;i:9;}}}"]), (expected, false));
    }

    #[test]
    fn string_escapes() {
        // an escaped zero byte becomes `@` and counts as one character
        assert_eq!(parse(&[b"s:3:\"a\\0b\";"]), (vec![pair("String", "a@b")], false));
        assert_eq!(parse(&[b"s:3:\"a\\x00b\";"]), (vec![pair("String", "a@b")], false));
        // other escapes stay as they are
        assert_eq!(parse(&[b"s:5:\"a\\x41\";"]), (vec![pair("String", "a\\x41")], false));
        assert_eq!(parse(&[b"s:6:\"a\\x0zb\";"]), (vec![pair("String", "a\\x0zb")], false));
        assert_eq!(parse(&[b"s:4:\"a\\nb\";"]), (vec![pair("String", "a\\nb")], false));
    }

    #[test]
    fn lengths_are_checked() {
        assert_eq!(parse(&[b"s:4:\"abc\";"]), (vec![], true));
        assert_eq!(parse(&[b"a:2:{i:0;i:1;}"]), (vec![pair("0", "1")], true));
        assert_eq!(parse(&[b"s:-1:\"\";"]), (vec![], true));
        assert_eq!(parse(&[b"s:5x:\"hello\";"]), (vec![], true));
        // the length is read the way strtoll reads it
        assert_eq!(parse(&[b"s: 5:\"hello\";"]), (vec![pair("String", "hello")], false));
        assert_eq!(parse(&[b"s:+5:\"hello\";"]), (vec![pair("String", "hello")], false));
    }

    #[test]
    fn malformed_input_is_an_error() {
        assert_eq!(parse(&[b"x:1;"]), (vec![], true));
        assert_eq!(parse(&[b"b:2;"]), (vec![], true));
        // an array cannot be a key
        assert_eq!(parse(&[b"a:1:{a:0:{}i:1;}"]), (vec![], true));
        // input that ends inside a container
        assert_eq!(parse(&[b"a:1:{i:0;i:1;"]), (vec![pair("0", "1")], true));
    }

    #[test]
    fn empty_input_and_empty_arrays_report_nothing() {
        assert_eq!(parse(&[]), (vec![], false));
        assert_eq!(parse(&[b"a:0:{}"]), (vec![], false));
    }

    #[test]
    fn class_data_is_parsed_or_reported_as_text() {
        assert_eq!(parse(&[b"C:3:\"Bar\":0:{}}"]), (vec![pair("Bar", "")], false));
        // A class with data always ends in an error, because its length is
        // compared with a count that has run down to zero by then.
        assert_eq!(parse(&[b"C:3:\"Bar\":5:{hello}}"]), (vec![pair("Bar", ""), pair("Bar", "hello")], true));
        assert_eq!(parse(&[b"C:3:\"Bar\":4:{i:1;}}"]), (vec![pair("Bar", ""), pair("Integer", "1")], true));
    }

    #[test]
    fn deeply_nested_class_data_does_not_exhaust_the_stack() {
        let mut input = b"i:1;".to_vec();
        for _ in 0..2000 {
            input = [format!("C:1:\"a\":{}:{{", input.len()).as_bytes(), &input[..], b"}}"].concat();
        }
        let (pairs, error) = parse(&[&input]);
        assert!(error);
        // every parser down to the limit announced its class, the rest is text
        let announced = pairs.iter().filter(|p| **p == pair("a", "")).count();
        assert_eq!(announced, MAX_CLASS_NESTING + 1);
    }

    #[test]
    fn push_reports_the_outcome() {
        let (mut parser, mut seen) = (ParserPhpSerialized::new(TEST_DEPTH), Recorder::default());
        assert_eq!(parser.push(b"a:1:{i:0;", &mut seen), 0);
        assert_eq!(parser.depth(), 1);
        assert_eq!(parser.push(b"i:1;}", &mut seen), 0);
        assert_eq!(parser.depth(), 0);
        assert_eq!(parser.push(b"", &mut seen), 1);
        assert_eq!(parser.push(b"?", &mut seen), usize::MAX);
        assert!(parser.error());
    }

    #[test]
    fn strtoll_reads_like_c() {
        assert_eq!(strtoll(b"12"), (12, 2));
        assert_eq!(strtoll(b" \t-7x"), (-7, 4));
        assert_eq!(strtoll(b""), (0, 0));
        assert_eq!(strtoll(b"-"), (0, 0));
        assert_eq!(strtoll(b"99999999999999999999"), (i64::MAX, 20));
        assert_eq!(strtoll(b"-99999999999999999999"), (i64::MIN, 21));
    }

    #[test]
    fn name() {
        assert_eq!(ParserPhpSerialized::new(0).name(), "PHPSerializedDataParser");
    }
}
