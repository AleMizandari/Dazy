//! A GraphQL query: reports the values written in it, each under the name that
//! precedes it. Port of ParserGql.cc, and of the parts of libgraphqlparser it
//! drives.
//!
//! The original collects the whole text, lets libgraphqlparser build a syntax
//! tree and walks it. Two kinds of nodes matter to it: names (of operations,
//! fields, aliases, arguments, variables, types, directives, fragments, object
//! fields) and scalar values. A value is reported under the last name seen
//! before it; a name that got no value before the next name is reported with an
//! empty value. The walk visits names and values in the order they are written,
//! so this port reads the text once, checks it against the same grammar, and
//! notes names and values as it goes.
//!
//! The tokenizer and the grammar are those of libgraphqlparser's lexer.lpp and
//! parser.ypp, with schema support off as the original has it: a type system
//! definition makes the text invalid. Values are reported as written, which is
//! why this does not go through a GraphQL crate that would turn numbers into
//! floats and sort the fields of input objects.

use crate::parser::{Parser, Receiver, F_BOTH};

/// How deep selection sets, list and object values, and list types may nest.
/// The original has no such limit; this one keeps the recursion here bounded.
const MAX_NESTING: usize = 256;

/// The reserved words. All of them may also be used as names.
#[derive(Clone, Copy, PartialEq)]
enum Word {
    Directive,
    Enum,
    Extend,
    False,
    Fragment,
    Identifier,
    Implements,
    Input,
    Interface,
    Mutation,
    Null,
    On,
    Query,
    Scalar,
    Schema,
    Subscription,
    True,
    Type,
    Union,
}

#[derive(Clone, PartialEq)]
enum Token {
    Eof,
    Name(Word, Vec<u8>),
    Integer(Vec<u8>),
    Float(Vec<u8>),
    String(Vec<u8>),
    Variable(Vec<u8>),
    Bang,
    LParen,
    RParen,
    Ellipsis,
    Colon,
    Equal,
    At,
    LBracket,
    RBracket,
    LBrace,
    Pipe,
    RBrace,
}

/// The text is not a GraphQL query.
struct Invalid;

fn is_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn word(text: &[u8]) -> Word {
    match text {
        b"directive" => Word::Directive,
        b"enum" => Word::Enum,
        b"extend" => Word::Extend,
        b"false" => Word::False,
        b"fragment" => Word::Fragment,
        b"implements" => Word::Implements,
        b"input" => Word::Input,
        b"interface" => Word::Interface,
        b"mutation" => Word::Mutation,
        b"null" => Word::Null,
        b"on" => Word::On,
        b"query" => Word::Query,
        b"scalar" => Word::Scalar,
        b"schema" => Word::Schema,
        b"subscription" => Word::Subscription,
        b"true" => Word::True,
        b"type" => Word::Type,
        b"union" => Word::Union,
        _ => Word::Identifier,
    }
}

struct Lexer<'a> {
    text: &'a [u8],
    pos: usize,
}

impl Lexer<'_> {
    fn peek(&self, ahead: usize) -> Option<u8> {
        self.text.get(self.pos + ahead).copied()
    }

    fn digits(&self, mut at: usize) -> usize {
        while self.text.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        at
    }

    fn next(&mut self) -> Result<Token, Invalid> {
        loop {
            let Some(c) = self.peek(0) else { return Ok(Token::Eof) };
            let start = self.pos;
            self.pos += 1;
            let token = match c {
                // commas are blanks
                b' ' | b'\t' | b',' | b'\n' | b'\r' => continue,
                0xef if self.text[self.pos..].starts_with(&[0xbb, 0xbf]) => {
                    // a byte order mark, wherever it stands
                    self.pos += 2;
                    continue;
                }
                b'#' => {
                    while self.peek(0).is_some_and(|c| c != b'\n' && c != b'\r') {
                        self.pos += 1;
                    }
                    continue;
                }
                b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                    while self.peek(0).is_some_and(is_name_char) {
                        self.pos += 1;
                    }
                    let text = &self.text[start..self.pos];
                    Token::Name(word(text), text.to_vec())
                }
                b'-' | b'0'..=b'9' => return self.number(start),
                b'$' => {
                    while self.peek(0).is_some_and(is_name_char) {
                        self.pos += 1;
                    }
                    if self.pos == start + 1 {
                        return Err(Invalid);
                    }
                    Token::Variable(self.text[start + 1..self.pos].to_vec())
                }
                b'!' => Token::Bang,
                b'(' => Token::LParen,
                b')' => Token::RParen,
                b'.' if self.text[self.pos..].starts_with(b"..") => {
                    self.pos += 2;
                    Token::Ellipsis
                }
                b':' => Token::Colon,
                b'=' => Token::Equal,
                b'@' => Token::At,
                b'[' => Token::LBracket,
                b']' => Token::RBracket,
                b'{' => Token::LBrace,
                b'|' => Token::Pipe,
                b'}' => Token::RBrace,
                b'"' if self.text[self.pos..].starts_with(b"\"\"") => {
                    self.pos += 2;
                    return self.block_string();
                }
                b'"' => return self.string(),
                _ => return Err(Invalid),
            };
            return Ok(token);
        }
    }

    /// The longest number at `start`. No check is made of what follows it, so
    /// `01` is two numbers and `1e` is a number and a name.
    fn number(&mut self, start: usize) -> Result<Token, Invalid> {
        let mut at = start;
        if self.text[at] == b'-' {
            at += 1;
        }
        match self.text.get(at) {
            Some(b'0') => at += 1,
            Some(b'1'..=b'9') => at = self.digits(at),
            _ => return Err(Invalid),
        }
        let mut float = false;
        if self.text.get(at) == Some(&b'.') {
            let end = self.digits(at + 1);
            if end > at + 1 {
                at = end;
                float = true;
            }
        }
        if matches!(self.text.get(at), Some(b'e' | b'E')) {
            let mut exponent = at + 1;
            if matches!(self.text.get(exponent), Some(b'+' | b'-')) {
                exponent += 1;
            }
            let end = self.digits(exponent);
            if end > exponent {
                at = end;
                float = true;
            }
        }
        self.pos = at;
        let text = self.text[start..at].to_vec();
        Ok(if float { Token::Float(text) } else { Token::Integer(text) })
    }

    /// `pos` is after the opening quote.
    fn string(&mut self) -> Result<Token, Invalid> {
        let mut value = Vec::new();
        loop {
            let c = self.peek(0).ok_or(Invalid)?;
            self.pos += 1;
            match c {
                b'"' => return Ok(Token::String(value)),
                b'\\' => {
                    let escaped = self.peek(0).ok_or(Invalid)?;
                    self.pos += 1;
                    value.push(match escaped {
                        b'"' | b'\\' | b'/' => escaped,
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'u' => {
                            let digits = self.text.get(self.pos..self.pos + 4).ok_or(Invalid)?;
                            if !digits.iter().all(u8::is_ascii_hexdigit) {
                                return Err(Invalid);
                            }
                            self.pos += 4;
                            // the code point is cut down to one byte, as in the original
                            let low = &digits[2..];
                            crate::unescape::from_hex(low[0]).unwrap_or(0) << 4 | crate::unescape::from_hex(low[1]).unwrap_or(0)
                        }
                        _ => return Err(Invalid),
                    });
                }
                // control characters, line ends among them, are not allowed in a string
                0..=0x1f => return Err(Invalid),
                _ => value.push(c),
            }
        }
    }

    /// `pos` is after the three opening quotes.
    fn block_string(&mut self) -> Result<Token, Invalid> {
        let mut value = Vec::new();
        loop {
            let rest = &self.text[self.pos..];
            if rest.starts_with(b"\\\"\"\"") {
                value.extend_from_slice(b"\"\"\"");
                self.pos += 4;
            } else if rest.starts_with(b"\"\"\"") {
                self.pos += 3;
                return Ok(Token::String(clean_up_block_string(&value)));
            } else {
                match rest.first() {
                    None | Some(0..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f) => return Err(Invalid),
                    Some(&c) => value.push(c),
                }
                self.pos += 1;
            }
        }
    }
}

fn split_lines(text: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let end = text[at..].iter().position(|&c| c == b'\r' || c == b'\n').map_or(text.len(), |offset| at + offset);
        lines.push(text[at..end].to_vec());
        at = end;
        if at < text.len() {
            // a line end is one byte, or CR LF
            at += if text[at] == b'\r' && text.get(at + 1) == Some(&b'\n') { 2 } else { 1 };
        }
    }
    lines
}

fn leading_whitespace(line: &[u8]) -> usize {
    line.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(line.len())
}

/// Takes the common indentation and the blank first and last lines off a block string.
fn clean_up_block_string(text: &[u8]) -> Vec<u8> {
    let mut lines = split_lines(text);
    // the first line does not count: it follows the opening quotes
    let common_indent = lines.iter().skip(1).map(|line| (leading_whitespace(line), line.len())).filter(|(indent, len)| indent < len).map(|(indent, _)| indent).min();
    if let Some(indent) = common_indent {
        for line in lines.iter_mut().skip(1) {
            line.drain(..indent.min(line.len()));
        }
    }
    let is_blank = |line: &Vec<u8>| leading_whitespace(line) == line.len();
    let first = lines.iter().position(|line| !is_blank(line)).unwrap_or(lines.len());
    lines.drain(..first);
    let last = lines.iter().rposition(|line| !is_blank(line)).map_or(0, |index| index + 1);
    lines.truncate(last);
    lines.join(&b'\n')
}

/// What the walk over the syntax tree comes across, in order.
enum Visit {
    Name(Vec<u8>),
    Value(Vec<u8>),
}

struct Grammar<'a> {
    lexer: Lexer<'a>,
    /// The token that is looked at.
    token: Token,
    visits: Vec<Visit>,
    nesting: usize,
}

impl<'a> Grammar<'a> {
    fn new(text: &'a [u8]) -> Result<Self, Invalid> {
        let mut lexer = Lexer { text, pos: 0 };
        let token = lexer.next()?;
        Ok(Self { lexer, token, visits: Vec::new(), nesting: 0 })
    }

    fn advance(&mut self) -> Result<Token, Invalid> {
        let next = self.lexer.next()?;
        Ok(std::mem::replace(&mut self.token, next))
    }

    fn expect(&mut self, token: Token) -> Result<(), Invalid> {
        if self.token != token {
            return Err(Invalid);
        }
        self.advance().map(drop)
    }

    fn accept(&mut self, token: Token) -> Result<bool, Invalid> {
        if self.token != token {
            return Ok(false);
        }
        self.advance().map(|_| true)
    }

    fn enter(&mut self) -> Result<(), Invalid> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            return Err(Invalid);
        }
        Ok(())
    }

    /// Any word, reserved or not.
    fn name(&mut self) -> Result<(), Invalid> {
        match self.advance()? {
            Token::Name(_, text) => {
                self.visits.push(Visit::Name(text));
                Ok(())
            }
            _ => Err(Invalid),
        }
    }

    fn document(&mut self) -> Result<(), Invalid> {
        // at least one definition
        loop {
            self.definition()?;
            if self.token == Token::Eof {
                return Ok(());
            }
        }
    }

    fn definition(&mut self) -> Result<(), Invalid> {
        match self.token {
            Token::LBrace => self.selection_set(),
            Token::Name(Word::Query | Word::Mutation | Word::Subscription, _) => {
                // the kind of operation is not a name
                self.advance()?;
                if matches!(self.token, Token::Name(..)) {
                    self.name()?;
                }
                if self.accept(Token::LParen)? {
                    loop {
                        self.variable_definition()?;
                        if self.accept(Token::RParen)? {
                            break;
                        }
                    }
                }
                self.directives()?;
                self.selection_set()
            }
            Token::Name(Word::Fragment, _) => {
                self.advance()?;
                self.fragment_name()?;
                if !matches!(self.token, Token::Name(Word::On, _)) {
                    return Err(Invalid);
                }
                self.advance()?;
                self.name()?;
                self.directives()?;
                self.selection_set()
            }
            // type system definitions among them: schema support is off
            _ => Err(Invalid),
        }
    }

    /// Any word but `on`.
    fn fragment_name(&mut self) -> Result<(), Invalid> {
        if matches!(self.token, Token::Name(Word::On, _)) {
            return Err(Invalid);
        }
        self.name()
    }

    fn variable_definition(&mut self) -> Result<(), Invalid> {
        match self.advance()? {
            Token::Variable(text) => self.visits.push(Visit::Name(text)),
            _ => return Err(Invalid),
        }
        self.expect(Token::Colon)?;
        self.type_reference()?;
        if self.accept(Token::Equal)? {
            self.value(true)?;
        }
        Ok(())
    }

    fn type_reference(&mut self) -> Result<(), Invalid> {
        if self.accept(Token::LBracket)? {
            self.enter()?;
            self.type_reference()?;
            self.nesting -= 1;
            self.expect(Token::RBracket)?;
        } else {
            self.name()?;
        }
        self.accept(Token::Bang).map(drop)
    }

    fn selection_set(&mut self) -> Result<(), Invalid> {
        self.expect(Token::LBrace)?;
        self.enter()?;
        // at least one selection
        loop {
            self.selection()?;
            if self.accept(Token::RBrace)? {
                break;
            }
        }
        self.nesting -= 1;
        Ok(())
    }

    fn selection(&mut self) -> Result<(), Invalid> {
        if self.accept(Token::Ellipsis)? {
            return match self.token {
                Token::Name(Word::On, _) => {
                    self.advance()?;
                    self.name()?;
                    self.directives()?;
                    self.selection_set()
                }
                Token::At | Token::LBrace => {
                    self.directives()?;
                    self.selection_set()
                }
                _ => {
                    self.fragment_name()?;
                    self.directives()
                }
            };
        }
        // a field: an alias or the name, then the name if that was an alias
        self.name()?;
        if self.accept(Token::Colon)? {
            self.name()?;
        }
        self.arguments()?;
        self.directives()?;
        if self.token == Token::LBrace {
            self.selection_set()?;
        }
        Ok(())
    }

    fn arguments(&mut self) -> Result<(), Invalid> {
        if !self.accept(Token::LParen)? {
            return Ok(());
        }
        // at least one argument
        loop {
            self.name()?;
            self.expect(Token::Colon)?;
            self.value(false)?;
            if self.accept(Token::RParen)? {
                return Ok(());
            }
        }
    }

    fn directives(&mut self) -> Result<(), Invalid> {
        while self.accept(Token::At)? {
            self.name()?;
            self.arguments()?;
        }
        Ok(())
    }

    /// A constant value may not hold variables.
    fn value(&mut self, constant: bool) -> Result<(), Invalid> {
        match self.advance()? {
            Token::Variable(text) if !constant => self.visits.push(Visit::Name(text)),
            Token::Integer(text) | Token::Float(text) => self.visits.push(Visit::Value(text)),
            Token::String(mut text) => {
                // the original keeps strings as C strings
                if let Some(end) = text.iter().position(|&c| c == 0) {
                    text.truncate(end);
                }
                self.visits.push(Visit::Value(text));
            }
            // booleans, null and enum values
            Token::Name(_, text) => self.visits.push(Visit::Value(text)),
            Token::LBracket => {
                self.enter()?;
                while !self.accept(Token::RBracket)? {
                    self.value(constant)?;
                }
                self.nesting -= 1;
            }
            Token::LBrace => {
                self.enter()?;
                while !self.accept(Token::RBrace)? {
                    self.name()?;
                    self.expect(Token::Colon)?;
                    self.value(constant)?;
                }
                self.nesting -= 1;
            }
            _ => return Err(Invalid),
        }
        Ok(())
    }
}

/// The names and values of a query in the order they are written, or nothing
/// if the text is not a query.
fn visits(text: &[u8]) -> Result<Vec<Visit>, Invalid> {
    let mut grammar = Grammar::new(text)?;
    grammar.document()?;
    Ok(grammar.visits)
}

/// The GraphQL parser.
pub struct ParserGql {
    error: bool,
    buffer: Vec<u8>,
    cur_node_name: Vec<u8>,
    /// How many values were reported under the current name.
    cur_name_values: usize,
    parser_depth: usize,
}

impl ParserGql {
    /// The transaction that the original also takes is not used by it and is left out.
    pub fn new(parser_depth: usize) -> Self {
        Self { error: false, buffer: Vec::new(), cur_node_name: Vec::new(), cur_name_values: 0, parser_depth }
    }

    fn name_without_value(&self) -> bool {
        self.cur_name_values == 0 && !self.cur_node_name.is_empty()
    }
}

impl Parser for ParserGql {
    /// Only collects the text; an empty `data` means the end of the input, as
    /// for `finish`.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            self.finish(receiver);
            return 0;
        }
        self.buffer.extend_from_slice(data);
        data.len()
    }

    /// Reads the collected text and reports what is in it. What the receiver
    /// returns is ignored, except for the last name.
    fn finish(&mut self, receiver: &mut dyn Receiver) {
        // the original reads the text as a C string
        let end = self.buffer.iter().position(|&c| c == 0).unwrap_or(self.buffer.len());
        let Ok(visits) = visits(&self.buffer[..end]) else {
            self.error = true;
            return;
        };
        for visit in visits {
            match visit {
                Visit::Name(name) => {
                    if self.name_without_value() {
                        receiver.on_kv(&self.cur_node_name, b"", F_BOTH, self.parser_depth);
                    }
                    self.cur_node_name = name;
                    self.cur_name_values = 0;
                }
                Visit::Value(value) => {
                    self.cur_name_values += 1;
                    receiver.on_kv(&self.cur_node_name, &value, F_BOTH, self.parser_depth);
                }
            }
        }
        if self.name_without_value() && receiver.on_kv(&self.cur_node_name, b"", F_BOTH, self.parser_depth) != 0 {
            self.error = true;
        }
    }

    fn name(&self) -> &'static str {
        "gqlParser"
    }

    fn error(&self) -> bool {
        self.error
    }

    fn depth(&self) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Recorder;

    fn run(pieces: &[&[u8]]) -> (Vec<(String, String)>, bool) {
        let (mut parser, mut seen) = (ParserGql::new(2), Recorder::default());
        for piece in pieces {
            assert_eq!(parser.push(piece, &mut seen), piece.len());
            // nothing is reported before the end
            assert!(seen.pairs.is_empty());
        }
        parser.finish(&mut seen);
        assert!(seen.pairs.iter().all(|pair| pair.2 == F_BOTH && pair.3 == 2));
        (seen.pairs.into_iter().map(|pair| (pair.0, pair.1)).collect(), parser.error())
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    // These expectations follow from the grammar and the visitor of the
    // original; libgraphqlparser itself was not run against them.

    #[test]
    fn names_without_values_and_values_under_names() {
        let (seen, error) = run(&[b"{ user(id: 4, name: \"bob\") { email friends(first: 10) { id } } }"]);
        assert_eq!(
            seen,
            pairs(&[("user", ""), ("id", "4"), ("name", "bob"), ("email", ""), ("friends", ""), ("first", "10"), ("id", "")])
        );
        assert!(!error);
    }

    #[test]
    fn operations_variables_and_types() {
        let (seen, error) = run(&[b"query Q($id: ID! = 7, $tags: [String!]) @live { node(id: $id, tags: $tags) { ...F } }"]);
        assert_eq!(
            seen,
            pairs(&[
                ("Q", ""),
                ("id", ""),
                ("ID", "7"),
                ("tags", ""),
                ("String", ""),
                ("live", ""),
                ("node", ""),
                ("id", ""),
                ("id", ""),
                ("tags", ""),
                ("tags", ""),
                ("F", ""),
            ])
        );
        assert!(!error);
    }

    #[test]
    fn all_kinds_of_values() {
        let (seen, error) = run(&[b"mutation { m(a: -1.50e3, b: true, c: null, d: RED, e: [1, [2]], f: {x: \"y\", z: {w: false}}, g: \"q\\\"\\n\\u0041\") }"]);
        assert_eq!(
            seen,
            pairs(&[
                ("m", ""),
                ("a", "-1.50e3"),
                ("b", "true"),
                ("c", "null"),
                ("d", "RED"),
                ("e", "1"),
                ("e", "2"),
                ("f", ""),
                ("x", "y"),
                ("z", ""),
                ("w", "false"),
                ("g", "q\"\nA"),
            ])
        );
        assert!(!error);
    }

    #[test]
    fn fragments_aliases_and_directives() {
        let (seen, error) = run(&[b"fragment F on User @a(b: 1) { small: pic(size: 64) ... on Admin { level } ... @skip(if: $x) { y } }"]);
        assert_eq!(
            seen,
            pairs(&[
                ("F", ""),
                ("User", ""),
                ("a", ""),
                ("b", "1"),
                ("small", ""),
                ("pic", ""),
                ("size", "64"),
                ("Admin", ""),
                ("level", ""),
                ("skip", ""),
                ("if", ""),
                ("x", ""),
                ("y", ""),
            ])
        );
        assert!(!error);
    }

    #[test]
    fn reserved_words_are_names_and_values() {
        let (seen, error) = run(&[b"query query { type(on: on, input: fragment) { null true } }"]);
        assert_eq!(seen, pairs(&[("query", ""), ("type", ""), ("on", "on"), ("input", "fragment"), ("null", ""), ("true", "")]));
        assert!(!error);
    }

    #[test]
    fn block_strings_comments_and_commas() {
        let (seen, error) = run(&[b"# lead\n{ f(s: \"\"\"\n    one\n      two \\\"\"\" x\n    \"\"\",,, t: \"\"\"a\"\"\") # tail"]);
        assert!(error);
        assert!(seen.is_empty());
        let (seen, error) = run(&[b"# lead\n{ f(s: \"\"\"\n    one\n      two \\\"\"\" x\n    \"\"\",,, t: \"\"\"a\"\"\") } # tail"]);
        assert_eq!(seen, pairs(&[("f", ""), ("s", "one\n  two \"\"\" x"), ("t", "a")]));
        assert!(!error);
    }

    #[test]
    fn strings_end_at_a_zero_byte() {
        // an escape is cut down to its low byte, and the string to a C string
        assert_eq!(run(&[b"{ f(a: \"x\\u0100y\", b: \"\\u00e9\") }"]).0[1], ("a".to_string(), "x".to_string()));
        let (mut parser, mut seen) = (ParserGql::new(0), Recorder::default());
        parser.push(b"{ f(b: \"\\u00e9\") }", &mut seen);
        parser.finish(&mut seen);
        assert_eq!(seen.pairs.len(), 2);
        // the text itself is read up to its first zero byte
        assert_eq!(run(&[b"{ a }\0 garbage ("]), (pairs(&[("a", "")]), false));
    }

    #[test]
    fn the_text_may_arrive_in_any_pieces() {
        let input: &[u8] = b"query Q($v: Int = 3) { a(b: \"c d\", e: [1.5, X]) { f } }";
        let whole = run(&[input]);
        assert!(!whole.1 && whole.0.iter().any(|pair| pair.1 == "c d"));
        for cut in 1..input.len() {
            assert_eq!(run(&[&input[..cut], &input[cut..]]), whole, "cut at {cut}");
        }
    }

    #[test]
    fn numbers_are_cut_where_they_end() {
        // no check of what follows a number: these are two values each
        assert_eq!(run(&[b"{ f(a: [01, 1e]) }"]).0, pairs(&[("f", ""), ("a", "0"), ("a", "1"), ("a", "1"), ("a", "e")]));
    }

    #[test]
    fn invalid_queries() {
        let bad: [&[u8]; 16] = [
            b"",
            b"   ",
            b"{",
            b"{ }",
            b"{ a",
            b"{ a( ) }",
            b"{ a(b: ) }",
            b"{ a(b: $) }",
            b"query ($v: Int = $w) { a }",
            b"{ a(b: \"unterminated) }",
            b"{ a(b: \"tab\there\") }",
            b"{ a(b: 1.) }",
            b"{ a } %",
            b"type T { a: Int }",
            b"fragment on on T { a }",
            b"{ a(b: \"\\x\") }",
        ];
        for text in bad {
            assert_eq!(run(&[text]), (Vec::new(), true), "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn nesting_is_limited() {
        let nested = |depth: usize| format!("{{ a(b: {}1{}) }}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(run(&[nested(MAX_NESTING - 1).as_bytes()]), (pairs(&[("a", ""), ("b", "1")]), false));
        assert!(run(&[nested(MAX_NESTING).as_bytes()]).1);
        assert!(run(&[nested(100_000).as_bytes()]).1);
    }
}
