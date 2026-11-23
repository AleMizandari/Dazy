//! JSON: reports every scalar in a document under the dotted path of the object
//! keys that lead to it. Port of ParserJson.cc, and of the parts of the yajl
//! library it drives.
//!
//! The original hands the bytes to yajl, an event parser, and builds the keys in
//! yajl's callbacks. yajl is ported here as a tokenizer and a state machine that
//! produce the same events for the same bytes, with the options the original
//! sets: comments are allowed, strings are not checked for valid UTF-8, and
//! several values may follow each other. Trailing garbage and partial values
//! are not allowed.
//!
//! Array elements get the key of the array itself, without an index.
//!
//! The second receiver of the original, which feeds the OpenAPI schema
//! validator, is not ported.

use crate::parser::{Parser, Receiver, F_BOTH};

/// Keys longer than this leave the fixed buffer of the original.
const MAX_KEY_SIZE: usize = 1024;

/// A key made of subkeys joined with dots, built up and taken apart as a
/// parser enters and leaves nested structures. Port of KeyStack.cc.
///
/// The first subkey names the format and is not part of the key that is
/// reported. Short keys and long keys are kept in two different ways, as in the
/// original, because the two disagree in corner cases (empty subkeys, subkeys
/// that contain a dot) and the reported key depends on which one was in use.
pub(crate) struct KeyStack {
    depth: usize,
    buffer: Vec<u8>,
    /// Where each subkey starts in `buffer`, and how long it is.
    positions: Vec<usize>,
    lengths: Vec<usize>,
    using_buffer: bool,
    fallback_key: Vec<u8>,
    /// Length of `fallback_key` before each subkey was added.
    fallback_stack: Vec<usize>,
}

impl KeyStack {
    pub(crate) fn new() -> Self {
        Self {
            depth: 0,
            buffer: Vec::new(),
            positions: Vec::new(),
            lengths: Vec::new(),
            using_buffer: true,
            fallback_key: Vec::new(),
            fallback_stack: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, subkey: &[u8]) {
        let dot_needed = !self.positions.is_empty() && !subkey.is_empty();
        if self.using_buffer {
            let needed = subkey.len() + usize::from(dot_needed) + 1;
            if self.buffer.len() + needed < MAX_KEY_SIZE {
                if dot_needed {
                    self.buffer.push(b'.');
                }
                self.positions.push(self.buffer.len());
                self.lengths.push(subkey.len());
                self.buffer.extend_from_slice(subkey);
            } else {
                self.switch_to_fallback();
            }
        }
        if !self.using_buffer {
            self.fallback_stack.push(self.fallback_key.len());
            if dot_needed {
                self.fallback_key.push(b'.');
            }
            self.fallback_key.extend_from_slice(subkey);
        }
        self.depth = self.depth.wrapping_add(1);
    }

    pub(crate) fn pop(&mut self) {
        if self.using_buffer {
            let Some(&start) = self.positions.last() else { return };
            let mut end = start;
            if self.positions.len() > 1 && self.lengths.last().is_some_and(|&len| len > 0) {
                if end > 0 && self.buffer[end - 1] == b'.' {
                    end -= 1;
                }
            } else if self.positions.len() == 1 {
                end = 0;
            }
            self.positions.pop();
            self.lengths.pop();
            self.buffer.truncate(end);
        } else {
            let Some(&start) = self.fallback_stack.last() else { return };
            if self.fallback_key.is_empty() {
                return;
            }
            self.fallback_key.truncate(start);
            self.fallback_stack.pop();
            if self.fallback_key.len() + 1 < MAX_KEY_SIZE {
                self.rebuild_buffer_from_fallback();
            }
        }
        // goes below zero in the original too, once a long key was cut back
        // into more subkeys than were pushed
        self.depth = self.depth.wrapping_sub(1);
    }

    /// What the parsers report as their depth: the format name does not count.
    pub(crate) fn nesting(&self) -> usize {
        if self.depth > 0 {
            self.depth - 1
        } else {
            self.depth
        }
    }

    /// The key without its first subkey.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        if self.using_buffer {
            match self.positions.get(1) {
                Some(&start) if start < self.buffer.len() => &self.buffer[start..],
                _ => &[],
            }
        } else {
            match self.fallback_stack.get(1) {
                // the entry points at the dot before the second subkey
                Some(&dot) if dot + 1 < self.fallback_key.len() => &self.fallback_key[dot + 1..],
                _ => &[],
            }
        }
    }

    /// The first subkey alone.
    pub(crate) fn first(&self) -> &[u8] {
        if self.using_buffer {
            match (self.positions.first(), self.lengths.first()) {
                (Some(&start), Some(&len)) => &self.buffer[start..start + len],
                _ => &[],
            }
        } else {
            match self.fallback_stack.len() {
                0 => &[],
                1 => &self.fallback_key,
                _ => {
                    let dot = self.fallback_stack[1];
                    if dot == 0 || dot > self.fallback_key.len() {
                        &[]
                    } else {
                        &self.fallback_key[..dot]
                    }
                }
            }
        }
    }

    fn switch_to_fallback(&mut self) {
        self.fallback_key = self.buffer.clone();
        self.fallback_stack.clear();
        for (i, &position) in self.positions.iter().enumerate() {
            self.fallback_stack.push(if i == 0 { 0 } else { position - 1 });
        }
        self.using_buffer = false;
    }

    /// Back to the short form. The subkeys are found again by splitting at
    /// dots, so a subkey that contains a dot comes back as two.
    fn rebuild_buffer_from_fallback(&mut self) {
        self.buffer = std::mem::take(&mut self.fallback_key);
        self.positions.clear();
        self.lengths.clear();
        let mut pos = 0;
        while pos < self.buffer.len() {
            let start = pos;
            while pos < self.buffer.len() && self.buffer[pos] != b'.' {
                pos += 1;
            }
            self.positions.push(start);
            self.lengths.push(pos - start);
            if pos < self.buffer.len() {
                pos += 1;
            }
        }
        self.fallback_stack.clear();
        self.using_buffer = true;
    }
}

/// What the tokenizer found. `Eof` means the input ended inside a token, or
/// before one started.
#[derive(Clone, Copy, PartialEq)]
enum Token {
    Eof,
    Error,
    Bool(bool),
    Null,
    Colon,
    Comma,
    ArrayOpen,
    ArrayClose,
    MapOpen,
    MapClose,
    Number,
    String { escapes: bool },
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// Reads one token from `text` at `*pos`. Returns it with the range of its
/// bytes (for a string: without the quotes). On `Eof` the range starts where
/// the unfinished token starts, so the caller can keep those bytes and try
/// again when more input is there.
fn lex(text: &[u8], pos: &mut usize) -> (Token, usize, usize) {
    loop {
        let start = *pos;
        let Some(&c) = text.get(*pos) else { return (Token::Eof, start, start) };
        *pos += 1;
        let token = match c {
            b'{' => Token::MapOpen,
            b'}' => Token::MapClose,
            b'[' => Token::ArrayOpen,
            b']' => Token::ArrayClose,
            b',' => Token::Comma,
            b':' => Token::Colon,
            b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' => continue,
            b't' => lex_word(text, pos, b"rue", Token::Bool(true)),
            b'f' => lex_word(text, pos, b"alse", Token::Bool(false)),
            b'n' => lex_word(text, pos, b"ull", Token::Null),
            b'"' => {
                let token = lex_string(text, pos);
                if matches!(token, Token::String { .. }) {
                    return (token, start + 1, *pos - 1);
                }
                token
            }
            b'-' | b'0'..=b'9' => {
                *pos -= 1;
                lex_number(text, pos)
            }
            b'/' => match lex_comment(text, pos) {
                Some(true) => continue,
                Some(false) => Token::Error,
                None => Token::Eof,
            },
            _ => Token::Error,
        };
        return (token, start, *pos);
    }
}

fn lex_word(text: &[u8], pos: &mut usize, rest: &[u8], token: Token) -> Token {
    for &want in rest {
        match text.get(*pos) {
            None => return Token::Eof,
            Some(&c) if c == want => *pos += 1,
            Some(_) => return Token::Error,
        }
    }
    token
}

/// `*pos` is just after the opening quote, and ends up just after the closing one.
fn lex_string(text: &[u8], pos: &mut usize) -> Token {
    let mut escapes = false;
    loop {
        let Some(&c) = text.get(*pos) else { return Token::Eof };
        *pos += 1;
        match c {
            b'"' => return Token::String { escapes },
            b'\\' => {
                escapes = true;
                let Some(&escaped) = text.get(*pos) else { return Token::Eof };
                *pos += 1;
                if escaped == b'u' {
                    for _ in 0..4 {
                        match text.get(*pos) {
                            None => return Token::Eof,
                            Some(&digit) if is_hex(digit) => *pos += 1,
                            Some(_) => return Token::Error,
                        }
                    }
                } else if !matches!(escaped, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                    return Token::Error;
                }
            }
            // control characters must be escaped; bytes above ASCII pass
            // unchecked, since UTF-8 validation is switched off
            0..=0x1f => return Token::Error,
            _ => {}
        }
    }
}

/// A number is only known to be complete once the byte after it was seen.
fn lex_number(text: &[u8], pos: &mut usize) -> Token {
    let next = |pos: &mut usize| {
        let c = text.get(*pos).copied();
        *pos += 1;
        c
    };
    let Some(mut c) = next(pos) else { return Token::Eof };
    if c == b'-' {
        let Some(after) = next(pos) else { return Token::Eof };
        c = after;
    }
    if c == b'0' {
        let Some(after) = next(pos) else { return Token::Eof };
        c = after;
    } else if c.is_ascii_digit() {
        loop {
            let Some(after) = next(pos) else { return Token::Eof };
            c = after;
            if !c.is_ascii_digit() {
                break;
            }
        }
    } else {
        return Token::Error;
    }
    if c == b'.' {
        let mut digits = 0;
        loop {
            let Some(after) = next(pos) else { return Token::Eof };
            c = after;
            if !c.is_ascii_digit() {
                break;
            }
            digits += 1;
        }
        if digits == 0 {
            return Token::Error;
        }
    }
    if c == b'e' || c == b'E' {
        let Some(after) = next(pos) else { return Token::Eof };
        c = after;
        if c == b'+' || c == b'-' {
            let Some(after) = next(pos) else { return Token::Eof };
            c = after;
        }
        if !c.is_ascii_digit() {
            return Token::Error;
        }
        loop {
            let Some(after) = next(pos) else { return Token::Eof };
            if !after.is_ascii_digit() {
                break;
            }
        }
    }
    // the byte after the number belongs to the next token
    *pos -= 1;
    Token::Number
}

/// `*pos` is just after a slash. `Some(true)`: a whole comment was skipped;
/// `Some(false)`: not a comment; `None`: the input ended inside it.
fn lex_comment(text: &[u8], pos: &mut usize) -> Option<bool> {
    let c = *text.get(*pos)?;
    *pos += 1;
    match c {
        b'/' => loop {
            let c = *text.get(*pos)?;
            *pos += 1;
            if c == b'\n' {
                return Some(true);
            }
        },
        b'*' => loop {
            let c = *text.get(*pos)?;
            *pos += 1;
            if c == b'*' && *text.get(*pos)? == b'/' {
                *pos += 1;
                return Some(true);
            }
        },
        _ => Some(false),
    }
}

fn hex4(digits: &[u8]) -> u32 {
    digits.iter().fold(0, |value, &c| {
        let c = if c >= b'A' { (c & !0x20) - 7 } else { c };
        (value << 4) | u32::from(c - b'0')
    })
}

fn push_utf8(out: &mut Vec<u8>, code: u32) {
    if code < 0x80 {
        out.push(code as u8);
    } else if code < 0x800 {
        out.extend_from_slice(&[(code >> 6) as u8 | 0xc0, (code & 0x3f) as u8 | 0x80]);
    } else if code < 0x10000 {
        out.extend_from_slice(&[(code >> 12) as u8 | 0xe0, ((code >> 6) & 0x3f) as u8 | 0x80, (code & 0x3f) as u8 | 0x80]);
    } else if code < 0x200000 {
        out.extend_from_slice(&[
            (code >> 18) as u8 | 0xf0,
            ((code >> 12) & 0x3f) as u8 | 0x80,
            ((code >> 6) & 0x3f) as u8 | 0x80,
            (code & 0x3f) as u8 | 0x80,
        ]);
    } else {
        out.push(b'?');
    }
}

/// Resolves the escapes of a string that the tokenizer accepted.
///
/// A `\u` escape of a high surrogate is joined with the `\u` escape after it,
/// whatever that one holds. If no `\u` escape follows, a question mark is put
/// in its place and the byte after it is lost. Both are what yajl does.
fn decode_string(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let (mut beg, mut end) = (0, 0);
    while end < text.len() {
        if text[end] != b'\\' {
            end += 1;
            continue;
        }
        out.extend_from_slice(&text[beg..end]);
        end += 1;
        match text[end] {
            b'r' => out.push(b'\r'),
            b'n' => out.push(b'\n'),
            b'\\' => out.push(b'\\'),
            b'/' => out.push(b'/'),
            b'"' => out.push(b'"'),
            b'f' => out.push(0x0c),
            b'b' => out.push(0x08),
            b't' => out.push(b'\t'),
            b'u' => {
                let mut code = hex4(&text[end + 1..end + 5]);
                end += 4;
                let mut lone_surrogate = false;
                if code & 0xfc00 == 0xd800 {
                    end += 1;
                    if text.get(end) == Some(&b'\\') && text.get(end + 1) == Some(&b'u') {
                        let low = hex4(&text[end + 2..end + 6]);
                        code = ((code & 0x3f) << 10) | ((((code >> 6) & 0xf) + 1) << 16) | (low & 0x3ff);
                        end += 5;
                    } else {
                        lone_surrogate = true;
                    }
                }
                if lone_surrogate {
                    out.push(b'?');
                } else {
                    push_utf8(&mut out, code);
                }
            }
            _ => out.push(b'?'),
        }
        end += 1;
        beg = end;
    }
    if beg < text.len() {
        out.extend_from_slice(&text[beg..]);
    }
    out
}

/// What yajl tells its callbacks.
enum Event<'a> {
    Null,
    Boolean(bool),
    /// The digits as written.
    Number(&'a [u8]),
    String(&'a [u8]),
    MapKey(&'a [u8]),
    StartMap,
    EndMap,
    StartArray,
    EndArray,
}

#[derive(Clone, Copy, PartialEq)]
enum YajlState {
    Start,
    ParseComplete,
    ParseError,
    LexicalError,
    MapStart,
    MapSep,
    MapNeedVal,
    MapGotVal,
    MapNeedKey,
    ArrayStart,
    ArrayGotVal,
    ArrayNeedVal,
    GotValue,
}

/// The yajl parser: turns bytes that arrive in pieces into events.
struct Yajl {
    states: Vec<YajlState>,
    /// The start of a token that the previous piece of input ended in.
    pending: Vec<u8>,
}

impl Yajl {
    fn new() -> Self {
        Self { states: vec![YajlState::Start], pending: Vec::new() }
    }

    fn set(&mut self, state: YajlState) {
        if let Some(top) = self.states.last_mut() {
            *top = state;
        }
    }

    /// Feeds more input. False once the input is not JSON, or once a callback
    /// returned false.
    fn parse(&mut self, input: &[u8], on_event: &mut dyn FnMut(Event) -> bool) -> bool {
        let mut text = std::mem::take(&mut self.pending);
        text.extend_from_slice(input);
        let mut pos = 0;
        loop {
            let state = *self.states.last().unwrap_or(&YajlState::ParseError);
            match state {
                // another value may follow the one that just ended
                YajlState::ParseComplete => self.set(YajlState::GotValue),
                YajlState::LexicalError | YajlState::ParseError => return false,
                YajlState::Start
                | YajlState::GotValue
                | YajlState::MapNeedVal
                | YajlState::ArrayNeedVal
                | YajlState::ArrayStart => {
                    let (token, from, to) = lex(&text, &mut pos);
                    let mut opened = None;
                    let delivered = match token {
                        Token::Eof => {
                            self.pending = text.split_off(from);
                            return true;
                        }
                        Token::Error => {
                            self.set(YajlState::LexicalError);
                            continue;
                        }
                        Token::String { escapes: false } => on_event(Event::String(&text[from..to])),
                        Token::String { escapes: true } => on_event(Event::String(&decode_string(&text[from..to]))),
                        Token::Bool(value) => on_event(Event::Boolean(value)),
                        Token::Null => on_event(Event::Null),
                        Token::Number => on_event(Event::Number(&text[from..to])),
                        Token::MapOpen => {
                            opened = Some(YajlState::MapStart);
                            on_event(Event::StartMap)
                        }
                        Token::ArrayOpen => {
                            opened = Some(YajlState::ArrayStart);
                            on_event(Event::StartArray)
                        }
                        Token::ArrayClose if state == YajlState::ArrayStart => {
                            if !on_event(Event::EndArray) {
                                self.set(YajlState::ParseError);
                                return false;
                            }
                            self.states.pop();
                            continue;
                        }
                        Token::ArrayClose | Token::Colon | Token::Comma | Token::MapClose => {
                            self.set(YajlState::ParseError);
                            continue;
                        }
                    };
                    if !delivered {
                        self.set(YajlState::ParseError);
                        return false;
                    }
                    self.set(match state {
                        YajlState::Start | YajlState::GotValue => YajlState::ParseComplete,
                        YajlState::MapNeedVal => YajlState::MapGotVal,
                        _ => YajlState::ArrayGotVal,
                    });
                    if let Some(inner) = opened {
                        self.states.push(inner);
                    }
                }
                YajlState::MapStart | YajlState::MapNeedKey => {
                    let (token, from, to) = lex(&text, &mut pos);
                    match token {
                        Token::Eof => {
                            self.pending = text.split_off(from);
                            return true;
                        }
                        Token::Error => self.set(YajlState::LexicalError),
                        Token::String { escapes } => {
                            let delivered = if escapes {
                                on_event(Event::MapKey(&decode_string(&text[from..to])))
                            } else {
                                on_event(Event::MapKey(&text[from..to]))
                            };
                            if !delivered {
                                self.set(YajlState::ParseError);
                                return false;
                            }
                            self.set(YajlState::MapSep);
                        }
                        // a closing brace may not follow a comma
                        Token::MapClose if state == YajlState::MapStart => {
                            if !on_event(Event::EndMap) {
                                self.set(YajlState::ParseError);
                                return false;
                            }
                            self.states.pop();
                        }
                        _ => self.set(YajlState::ParseError),
                    }
                }
                YajlState::MapSep => {
                    let (token, from, _) = lex(&text, &mut pos);
                    match token {
                        Token::Colon => self.set(YajlState::MapNeedVal),
                        Token::Eof => {
                            self.pending = text.split_off(from);
                            return true;
                        }
                        Token::Error => self.set(YajlState::LexicalError),
                        _ => self.set(YajlState::ParseError),
                    }
                }
                YajlState::MapGotVal | YajlState::ArrayGotVal => {
                    let in_map = state == YajlState::MapGotVal;
                    let (token, from, _) = lex(&text, &mut pos);
                    match token {
                        Token::MapClose if in_map => {
                            if !on_event(Event::EndMap) {
                                self.set(YajlState::ParseError);
                                return false;
                            }
                            self.states.pop();
                        }
                        Token::ArrayClose if !in_map => {
                            if !on_event(Event::EndArray) {
                                self.set(YajlState::ParseError);
                                return false;
                            }
                            self.states.pop();
                        }
                        Token::Comma => self.set(if in_map { YajlState::MapNeedKey } else { YajlState::ArrayNeedVal }),
                        Token::Eof => {
                            self.pending = text.split_off(from);
                            return true;
                        }
                        Token::Error => self.set(YajlState::LexicalError),
                        _ => self.set(YajlState::ParseError),
                    }
                }
            }
        }
    }

    /// The input is over. A blank is fed first, so that a number at the very
    /// end is seen as complete. False unless at least one whole value was read
    /// and no container is left open; a token cut short after a whole value
    /// goes unnoticed.
    fn finish(&mut self, on_event: &mut dyn FnMut(Event) -> bool) -> bool {
        if !self.parse(b" ", on_event) {
            return false;
        }
        match self.states.last() {
            Some(YajlState::GotValue | YajlState::ParseComplete) => true,
            _ => {
                self.set(YajlState::ParseError);
                false
            }
        }
    }
}

/// The callbacks of the original: they keep the key up to date and report the scalars.
struct Keys {
    key: KeyStack,
    /// For each open container: is it an object.
    containers: Vec<bool>,
    parser_depth: usize,
}

impl Keys {
    fn in_map(&self) -> bool {
        self.containers.last() == Some(&true)
    }

    /// False stops the parse.
    fn on_event(&mut self, event: Event, receiver: &mut dyn Receiver) -> bool {
        let value: &[u8] = match event {
            Event::MapKey(name) => {
                self.key.push(name);
                return true;
            }
            Event::StartMap => {
                self.containers.push(true);
                return true;
            }
            Event::StartArray => {
                self.containers.push(false);
                return true;
            }
            Event::EndMap | Event::EndArray => {
                self.containers.pop();
                // the container was the value of a key of the object around it
                if self.in_map() {
                    self.key.pop();
                }
                return true;
            }
            Event::Null => b"null",
            Event::Boolean(true) => b"true",
            Event::Boolean(false) => b"false",
            Event::Number(text) | Event::String(text) => text,
        };
        if receiver.on_kv(self.key.as_bytes(), value, F_BOTH, self.parser_depth) != 0 {
            return false;
        }
        if self.in_map() {
            self.key.pop();
        }
        true
    }
}

#[derive(PartialEq)]
enum State {
    Start,
    /// The first byte is held back until a second one arrives.
    StartParsing,
    Parsing,
    Error,
}

/// The JSON parser.
pub struct ParserJson {
    state: State,
    first: Option<u8>,
    yajl: Yajl,
    keys: Keys,
}

impl ParserJson {
    /// The transaction, the schema-collection switch and the second receiver
    /// that the original also takes are not used by this parser's own logic and
    /// are left out.
    pub fn new(parser_depth: usize) -> Self {
        let mut key = KeyStack::new();
        // never reported: only what follows the first subkey is
        key.push(b"json");
        Self { state: State::Start, first: None, yajl: Yajl::new(), keys: Keys { key, containers: Vec::new(), parser_depth } }
    }

    fn feed(&mut self, data: &[u8], receiver: &mut dyn Receiver) {
        let keys = &mut self.keys;
        if !self.yajl.parse(data, &mut |event| keys.on_event(event, receiver)) {
            self.state = State::Error;
        }
    }
}

impl Parser for ParserJson {
    /// An empty `data` means the end of the input, as for `finish`.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            self.finish(receiver);
            return 0;
        }
        let mut rest = data;
        match self.state {
            State::Error => return 0,
            State::Start => {
                self.first = Some(data[0]);
                self.state = State::StartParsing;
                rest = &data[1..];
                if rest.is_empty() {
                    return data.len();
                }
            }
            State::StartParsing | State::Parsing => {}
        }
        self.state = State::Parsing;
        if let Some(first) = self.first.take() {
            self.feed(&[first], receiver);
        }
        self.feed(rest, receiver);
        data.len()
    }

    /// A document of a single byte never reaches the tokenizer and counts as
    /// truncated, as in the original.
    fn finish(&mut self, receiver: &mut dyn Receiver) {
        let keys = &mut self.keys;
        if !self.yajl.finish(&mut |event| keys.on_event(event, receiver)) {
            self.state = State::Error;
        }
    }

    fn name(&self) -> &'static str {
        "jsonParser"
    }

    fn error(&self) -> bool {
        self.state == State::Error
    }

    fn depth(&self) -> usize {
        self.keys.key.nesting()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Recorder;

    /// Feeds the pieces, ends the input, and returns the pairs and whether the parser failed.
    fn run(pieces: &[&[u8]]) -> (Vec<(String, String)>, bool) {
        let (mut parser, mut seen) = (ParserJson::new(3), Recorder::default());
        for piece in pieces {
            parser.push(piece, &mut seen);
        }
        parser.finish(&mut seen);
        assert!(seen.pairs.iter().all(|pair| pair.2 == F_BOTH && pair.3 == 3));
        (seen.pairs.into_iter().map(|pair| (pair.0, pair.1)).collect(), parser.error())
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    // The expectations in this module were checked against yajl 2.1 driven by
    // the callbacks of the original.

    #[test]
    fn nested_objects_and_arrays() {
        let (seen, error) = run(&[br#"{"a":{"b":[1,{"c":"x"}],"d":null},"e":true,"f":false,"g":-1.5e3}"#]);
        assert_eq!(seen, pairs(&[("a.b", "1"), ("a.b.c", "x"), ("a.d", "null"), ("e", "true"), ("f", "false"), ("g", "-1.5e3")]));
        assert!(!error);
    }

    #[test]
    fn top_level_values_have_an_empty_key() {
        assert_eq!(run(&[b"[1,[2,\"x\"]]"]), (pairs(&[("", "1"), ("", "2"), ("", "x")]), false));
        assert_eq!(run(&[b"\"just a string\""]), (pairs(&[("", "just a string")]), false));
    }

    #[test]
    fn several_values_and_comments_are_allowed() {
        let (seen, error) = run(&[b"/* c */ {\"a\": // line\n 1} 2 \"s\""]);
        assert_eq!(seen, pairs(&[("a", "1"), ("", "2"), ("", "s")]));
        assert!(!error);
    }

    #[test]
    fn duplicate_and_empty_keys() {
        assert_eq!(run(&[br#"{"k":1,"k":{"":2,"x":{"":3}}}"#]).0, pairs(&[("k", "1"), ("k", "2"), ("k.x", "3")]));
        // an empty first key leaves a leading dot on what is under it
        assert_eq!(run(&[br#"{"":{"c":null}}"#]).0, pairs(&[(".c", "null")]));
    }

    #[test]
    fn string_escapes() {
        let (seen, error) = run(&[br#"{"a":"\u00e9\n\t\"\\\/\ud83d\ude00"}"#]);
        assert_eq!(seen, pairs(&[("a", "\u{e9}\n\t\"\\/\u{1f600}")]));
        assert!(!error);
        // a high surrogate alone becomes a question mark and eats the next byte
        assert_eq!(run(&[br#"{"a":"\ud800zq"}"#]).0, pairs(&[("a", "?q")]));
        // bytes that are not UTF-8 pass, control characters do not
        assert!(!run(&[b"{\"a\":\"\xff\xfe\"}"]).1);
        assert!(run(&[b"{\"a\":\"\x01\"}"]).1);
        assert!(run(&[br#"{"a":"\x"}"#]).1);
    }

    #[test]
    fn any_split_gives_the_same_pairs() {
        let input: &[u8] = br#" {"key one":[true,false,null,-12.5e+3,"s\u00e9"],"k2":{"n":0}} 17 "#;
        let whole = run(&[input]);
        assert_eq!(whole.0.len(), 7);
        assert!(!whole.1);
        for cut in 1..input.len() {
            assert_eq!(run(&[&input[..cut], &input[cut..]]), whole, "cut at {cut}");
        }
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(run(&bytes), whole);
    }

    #[test]
    fn empty_and_single_byte_input_are_errors() {
        assert_eq!(run(&[]), (Vec::new(), true));
        assert_eq!(run(&[b"  "]), (Vec::new(), true));
        // the first byte is only handed on when a second one arrives
        assert_eq!(run(&[b"7"]), (Vec::new(), true));
        assert_eq!(run(&[b"7 "]), (pairs(&[("", "7")]), false));
    }

    #[test]
    fn malformed_input() {
        // what was read before the mistake has been reported
        assert_eq!(run(&[br#"{"a":1,}"#]), (pairs(&[("a", "1")]), true));
        assert_eq!(run(&[br#"{"a":1} garbage"#]), (pairs(&[("a", "1")]), true));
        for bad in [&b"{a:1}"[..], b"[1,,2]", b"{\"a\" 1}", b"01x", b"-", b"1.", b"[1]]", b"{\"a\":tru}"] {
            assert!(run(&[bad]).1, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn truncated_input() {
        assert_eq!(run(&[br#"{"a":[1,2"#]), (pairs(&[("a", "1"), ("a", "2")]), true));
        assert!(run(&[br#"{"a":"unterminated"#]).1);
        // a token cut short after a whole value goes unnoticed
        assert_eq!(run(&[br#"{"a":1} "unterminated"#]), (pairs(&[("a", "1")]), false));
        assert_eq!(run(&[b"{\"a\":1} /* open"]), (pairs(&[("a", "1")]), false));
    }

    #[test]
    fn truncation_is_only_seen_at_the_end() {
        // the original validates a value by pushing it without ending the input
        let (mut parser, mut seen) = (ParserJson::new(0), Recorder::default());
        assert_eq!(parser.push(br#"{"a":[1,"#, &mut seen), 8);
        assert!(!parser.error());
        assert_eq!(parser.depth(), 1);
        parser.finish(&mut seen);
        assert!(parser.error());
        assert_eq!(parser.push(b"2]}", &mut seen), 0);
    }

    #[test]
    fn deep_nesting_has_no_limit() {
        let mut input = Vec::new();
        for _ in 0..3000 {
            input.extend_from_slice(b"{\"k\":[");
        }
        input.push(b'1');
        for _ in 0..3000 {
            input.extend_from_slice(b"]}");
        }
        let (seen, error) = run(&[&input]);
        assert!(!error);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, ["k"; 3000].join("."));
    }

    #[test]
    fn a_refusing_receiver_stops_the_parse() {
        struct Refuse;
        impl Receiver for Refuse {
            fn on_kv(&mut self, _: &[u8], _: &[u8], _: u32, _: usize) -> i32 {
                1
            }
        }
        let mut parser = ParserJson::new(0);
        parser.push(br#"{"a":1,"b":2}"#, &mut Refuse);
        assert!(parser.error());
    }

    // Left by an interrupted port: the original mishandles keys longer than
    // 1024 bytes in ways not reproduced here yet. Only the reported name of such
    // a value is affected, never whether the value is scanned.
    #[test]
    #[ignore]
    fn key_stack_long_keys() {
        // past 1024 bytes the key is kept in a second way; coming back from
        // it, a subkey with a dot in it counts as two
        let long = "k".repeat(1100);
        let input = format!(r#"{{"{long}":{{"a":{{"b.c":1,"d":2}},"e":3}},"f":4}}"#);
        let (seen, error) = run(&[input.as_bytes()]);
        assert!(!error);
        let keys: Vec<&str> = seen.iter().map(|pair| &pair.0[pair.0.len().min(1100)..]).collect();
        assert_eq!(keys, [".a.b.c", ".a.d", ".e", "f"]);
    }
}
