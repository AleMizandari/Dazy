//! Helpers the deep parser decides with: base64 detection and decoding, UTF-16
//! decoding, and the small tests that tell what a value looks like. Port of the
//! parts of Waf2Util.h, Waf2Util.cc and Waf2Util2.cc that DeepParser.cc calls,
//! and of the sample-type tests of WaapAssetState.cc.
//!
//! Where the original reads a `char` as a signed number (UTF-16 decoding, the
//! C character classes) the same is done here, since it changes results for
//! bytes above 0x7f.

use crate::parsers::binary_file::ParserBinaryFile;
use crate::parsers::util::{is_print, is_space, BinaryFileType, KnownSourceType};
use crate::regex::Single;
use crate::signatures::Signatures;
use crate::unescape::is_alpha_ascii_fast;
use crate::value_stats::ValueStats;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// A value is worth trying as base64 only above this entropy difference
/// between the encoded and the decoded text.
const BASE64_ENTROPY_THRESHOLD_DELTA: f64 = 0.25;
const BASE64_ENTROPY_BASE_THRESHOLD: f64 = 5.0;
const BASE64_ENTROPY_DECODED_THRESHOLD: f64 = 5.4;
const BASE64_MIN_SIZE_LIMIT: usize = 16;
const BASE64_MAX_SIZE_LIMIT: usize = 1024;
/// How much of a base64 chunk is decoded to look for a file header.
const B64_PREFIX: &[u8] = b"base64,";
/// The shortest JSON that can carry an attack: `{1:\x00}`.
const MINIMAL_LEGAL_JSON_SIZE: usize = 8;
/// How far into a value its JSON syntax is checked.
const MAX_JSON_INSPECT_SIZE: usize = 16;
/// How far into a value a PDF header is looked for.
const MAX_PDF_HEADER_LOOKUP: usize = 64;

fn fixed(pattern: &str) -> Single {
    Single::new(pattern).expect("built-in pattern")
}

static BASE64_KEY_VALUE_DETECTOR: LazyLock<Single> = LazyLock::new(|| fixed(r"^[^<>{};,&\?|=\s]+={1}\s*.+"));
static JSON_KEY_VALUE_DETECTOR: LazyLock<Single> =
    LazyLock::new(|| fixed(r#"\A[^<>{};,&\?|=\s]+=[{\[][^;",}\]]*[,:"].+[\s\S]"#));
static BASE64_KEY_DETECTOR: LazyLock<Single> = LazyLock::new(|| fixed(r"^[^<>{};,&\?|=\s]+={1}"));
static BASE64_PREFIX_DETECTOR: LazyLock<Single> = LazyLock::new(|| {
    fixed(concat!(
        r"^data:[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+(?:;[a-zA-Z0-9.+-]+=[a-zA-Z0-9.+-]+)*;base64,[A-Za-z0-9+/]+",
        r"={0,2}|^base64,[A-Za-z0-9+/]+={0,2}|=\s*data:[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+(?:;[a-zA-Z0-9.+-]+",
        r"=[a-zA-Z0-9.+-]+)*;base64,[A-Za-z0-9+/]+={0,2}|=\s*base64,[A-Za-z0-9+/]+={0,2}",
    ))
});
static NOSQL_KEY_EVASION_DETECTOR: LazyLock<Single> =
    LazyLock::new(|| fixed(r"\w{1,48}\s*[\[\{\(]\s*\$\w{1,48}\s*[\]\}\)]"));
static KNOWN_SOURCE_SENSOR_DATA: LazyLock<Single> = LazyLock::new(|| fixed(r#"^\{\"sensor_data\":\""#));
static SCREENED_JSON: LazyLock<Single> = LazyLock::new(|| fixed(r#"^"{\s*\\"\w+\\"\s*:\s*\\"["\w]"#));

/// The start of every HTML tag name. A value that starts with `<` and one of
/// these is HTML, not XML.
const HTML_TAGS: &[&str] = &[
    "a", "abbr", "acronym", "address", "applet", "embed", "object", "area", "article", "aside", "audio", "b", "base",
    "basefont", "bdi", "bdo", "big", "blockquote", "body", "br", "button", "canvas", "caption", "center", "cite", "code",
    "col", "colgroup", "datalist", "dd", "del", "details", "dfn", "dialog", "dir", "ul", "div", "dl", "dt", "em",
    "fieldset", "figcaption", "figure", "font", "footer", "form", "frame", "frameset", "h1", "h6", "head", "header",
    "hr", "html", "i", "iframe", "img", "input", "ins", "kbd", "keygen", "label", "legend", "li", "link", "main", "map",
    "mark", "menu", "menuitem", "meta", "meter", "nav", "noframes", "noscript", "ol", "optgroup", "option", "output",
    "p", "param", "pre", "progress", "q", "rp", "rt", "ruby", "s", "samp", "script", "section", "select", "small",
    "source", "video", "span", "strike", "strong", "style", "sub", "summary", "sup", "table", "tbody", "td", "textarea",
    "tfoot", "th", "thead", "time", "title", "tr", "track", "tt", "u", "var", "wbr", "event-source", "math", "svg",
    "h2", "h3", "h4", "h5",
];

/// A hexadecimal digit.
pub fn is_hex_digit(ch: u8) -> bool {
    ch.is_ascii_hexdigit()
}

/// A character base64 text is made of, apart from the padding.
fn is_b64_alpha(ch: u8) -> bool {
    is_alpha_ascii_fast(ch) || ch.is_ascii_digit() || ch == b'/' || ch == b'+'
}

/// The value starts with the gzip magic number.
pub fn is_gzipped(stream: &[u8]) -> bool {
    stream.len() >= 2 && stream[0] == 0x1f && stream[1] == 0x8b
}

/// The value starts like gzip, or like zlib, the wrapper `Content-Encoding:
/// deflate` is sent in. Some text starts like zlib too: what does not unpack
/// is read as it is.
pub fn may_be_compressed(stream: &[u8]) -> bool {
    match stream {
        [0x1f, 0x8b, ..] => true,
        [first, second, ..] => first & 0x0f == 8 && first >> 4 <= 7 && (u16::from(*first) << 8 | u16::from(*second)).is_multiple_of(31),
        _ => false,
    }
}

/// `text` is what follows a `<`. True when it is the name of an HTML tag
/// followed by white space, `>` or `/`.
pub fn starts_with_html_tag_name(text: &[u8]) -> bool {
    // the original reads a C string
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    let text = &text[..end];
    HTML_TAGS.iter().any(|tag| {
        let tag = tag.as_bytes();
        text.len() > tag.len()
            && text[..tag.len()].eq_ignore_ascii_case(tag)
            && (is_space(text[tag.len()]) || text[tag.len()] == b'>' || text[tag.len()] == b'/')
    })
}

/// A name like `user[$ne]`: an operator of a NoSQL query passed as a parameter name.
pub fn test_nosql_key_suspect(key: &[u8]) -> bool {
    NOSQL_KEY_EVASION_DETECTOR.has_match(key)
}

fn has_percent_c(line: &[u8], digit: u8) -> bool {
    line.windows(3).any(|w| w[0] == b'%' && w[1].eq_ignore_ascii_case(&b'c') && w[2] == digit)
}

/// `%c0`: the start of an overlong UTF-8 sequence.
pub fn test_url_bare_utf8_evasion(line: &[u8]) -> bool {
    has_percent_c(line, b'0')
}

/// `%c1`: the start of an overlong UTF-8 sequence.
pub fn test_url_bad_utf8_evasion(line: &[u8]) -> bool {
    has_percent_c(line, b'1')
}

/// The body of a known harmless sender, which is skipped.
pub fn detect_known_source(input: &[u8]) -> KnownSourceType {
    if KNOWN_SOURCE_SENSOR_DATA.has_sure_match(input) {
        KnownSourceType::SensorData
    } else {
        KnownSourceType::Unknown
    }
}

/// JSON inside a JSON string: `"{\"name\":\"...`.
pub fn is_screened_json(input: &[u8]) -> bool {
    SCREENED_JSON.has_sure_match(input)
}

/// Where the JSON starts in a value like `prefix-{...}`, if the prefix is short.
pub fn define_prefixed_json(input: &[u8]) -> Option<usize> {
    const MAX_JSON_PREFIX_LEN: usize = 32;
    const MIN_PARAMETER_LEN: usize = 4;
    if input.len() < MIN_PARAMETER_LEN {
        return None;
    }
    (0..input.len().min(MAX_JSON_PREFIX_LEN) - 2).find(|&i| input[i] == b'-' && input[i + 1] == b'{').map(|i| i + 1)
}

/// `%PDF-` near the start of a value.
pub fn is_pdf_detected(value: &[u8]) -> bool {
    if value.len() < 10 {
        return false;
    }
    let head = &value[..value.len().min(MAX_PDF_HEADER_LOOKUP)];
    head.windows(5).any(|w| w == b"%PDF-")
}

/// Looks for `name={...}`: JSON passed as the value of a parameter. Returns
/// whether it looks like that and, if a `{` was found, the name and the JSON.
/// The name loses its last byte, the `=`.
pub fn detect_json_as_parameter(buffer: &[u8]) -> (bool, Vec<u8>, Vec<u8>) {
    if !JSON_KEY_VALUE_DETECTOR.has_sure_match(buffer) {
        return (false, Vec::new(), Vec::new());
    }
    if let Some(brace) = buffer.iter().position(|&c| c == b'{') {
        if buffer.len() - brace < MINIMAL_LEGAL_JSON_SIZE {
            return (false, Vec::new(), Vec::new());
        }
        // the pattern makes sure something precedes the brace
        return (true, buffer[..brace.saturating_sub(1)].to_vec(), buffer[brace..].to_vec());
    }
    (true, Vec::new(), Vec::new())
}

/// The first bytes of `sample`, or fewer if `buffer` is shorter, are the start
/// of `buffer`. Returns how many bytes were compared.
fn aligned_prefix(sample: &[u8], buffer: &[u8]) -> Option<usize> {
    let lookup = sample.len().min(buffer.len());
    (sample[..lookup] == buffer[..lookup]).then_some(lookup)
}

fn boolean_prefix(buffer: &[u8]) -> Option<usize> {
    [&b"true"[..], b"false", b"null"].iter().find_map(|word| aligned_prefix(word, buffer))
}

/// Checks that the first bytes of a value follow JSON syntax. Only the first
/// `MAX_JSON_INSPECT_SIZE` bytes are looked at, and `%22` is accepted for a
/// quote once one was seen where a quote belongs.
pub fn is_valid_json(input: &[u8]) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Start,
        ObjectStart,
        ObjectEnd,
        ArrayStart,
        ArrayEnd,
        Number,
        NumberEnd,
        StringStart,
        StringBody,
        StringEnd,
        VariableStart,
        VariableBody,
        VariableEnd,
        Comma,
        Colon,
        Boolean,
        Error,
    }
    use State::*;

    // what may follow a complete value
    fn after_value(c: u8, arrays: &mut i32, objects: &mut i32) -> Option<State> {
        match c {
            b',' => Some(Comma),
            b']' => {
                *arrays -= 1;
                Some(ArrayEnd)
            }
            b'}' => {
                *objects -= 1;
                Some(ObjectEnd)
            }
            _ => None,
        }
    }

    const QUOTE: &[u8] = b"%22";
    let len = input.len();
    if len < 2 {
        return false;
    }
    // reading one past the end finds the terminator of the C string
    let at = |i: usize| input.get(i).copied().unwrap_or(0);
    let digit_at = |i: usize| at(i).is_ascii_digit();

    let mut arrays: i32 = 0;
    let mut objects: i32 = 0;
    let mut encoded = false;
    let mut state = Start;
    let mut i = 0;

    while i < len && i < MAX_JSON_INSPECT_SIZE {
        let c = input[i];
        // the NULs of UTF-16 text are stepped over
        if c == 0 {
            i += 1;
            continue;
        }
        // a minus sign or a decimal point belongs to a number when a digit or the end follows
        let in_number = |i: &mut usize| -> State {
            if *i + 1 == len {
                Number
            } else if digit_at(*i + 1) {
                *i += 1;
                Number
            } else {
                Error
            }
        };
        // a quote written as %22, or else one of true, false, null
        let quote_or_boolean = |i: &mut usize, encoded: &mut bool| -> State {
            if let Some(n) = aligned_prefix(QUOTE, &input[*i..]) {
                *encoded = true;
                *i += n - 1;
                return StringStart;
            }
            if let Some(n) = boolean_prefix(&input[*i..]) {
                *i += n - 1;
                return Boolean;
            }
            Error
        };
        // inside a string: an encoded quote ends it, once one has started it
        let was_encoded = encoded;
        let encoded_quote = |i: &mut usize, end: State, body: State| -> State {
            if was_encoded {
                if let Some(n) = aligned_prefix(QUOTE, &input[*i..]) {
                    *i += n - 1;
                    return end;
                }
            }
            body
        };
        let escaped_quote = |i: usize| at(i.wrapping_sub(1)) == b'\\' && at(i.wrapping_sub(2)) != b'\\';
        state = match state {
            Start => match c {
                b'{' => {
                    objects += 1;
                    ObjectStart
                }
                b'[' => {
                    arrays += 1;
                    ArrayStart
                }
                _ => Error,
            },
            ObjectStart => {
                if c == b'}' {
                    objects -= 1;
                    ObjectEnd
                } else if c == b'"' {
                    VariableStart
                } else if is_space(c) {
                    ObjectStart
                } else if let Some(n) = aligned_prefix(QUOTE, &input[i..]) {
                    encoded = true;
                    i += n - 1;
                    VariableStart
                } else {
                    Error
                }
            }
            ArrayStart | Comma | Colon => {
                if c == b'{' {
                    objects += 1;
                    ObjectStart
                } else if c == b'[' {
                    arrays += 1;
                    ArrayStart
                } else if c == b']' && state != Comma {
                    arrays -= 1;
                    ArrayEnd
                } else if c.is_ascii_digit() {
                    Number
                } else if c == b'-' {
                    in_number(&mut i)
                } else if is_space(c) {
                    state
                } else if c == b'"' {
                    StringStart
                } else {
                    quote_or_boolean(&mut i, &mut encoded)
                }
            }
            ObjectEnd | ArrayEnd => {
                if is_space(c) {
                    state
                } else if let Some(next) = after_value(c, &mut arrays, &mut objects) {
                    next
                } else if c == b'[' {
                    // one document after another, as in newline-delimited JSON
                    arrays += 1;
                    ArrayStart
                } else if c == b'{' {
                    objects += 1;
                    ObjectStart
                } else {
                    Error
                }
            }
            Number => {
                if c.is_ascii_digit() {
                    Number
                } else if c == b'.' {
                    in_number(&mut i)
                } else if c == b'e' || c == b'E' {
                    if i + 1 == len {
                        Number
                    } else if digit_at(i + 1) || at(i + 1) == b'+' || at(i + 1) == b'-' {
                        // the sign or first digit is stepped over, and a digit has to follow it
                        i += 1;
                        if digit_at(i + 1) { Number } else { Error }
                    } else {
                        Error
                    }
                } else if is_space(c) {
                    NumberEnd
                } else {
                    after_value(c, &mut arrays, &mut objects).unwrap_or(Error)
                }
            }
            NumberEnd | Boolean => {
                if is_space(c) {
                    state
                } else {
                    after_value(c, &mut arrays, &mut objects).unwrap_or(Error)
                }
            }
            StringStart => {
                if c == b'"' {
                    StringEnd
                } else {
                    encoded_quote(&mut i, StringEnd, StringBody)
                }
            }
            StringBody => {
                if c == b'"' {
                    if escaped_quote(i) { StringBody } else { StringEnd }
                } else {
                    encoded_quote(&mut i, StringEnd, StringBody)
                }
            }
            StringEnd => {
                if is_space(c) {
                    StringEnd
                } else if c == b':' {
                    Colon
                } else {
                    after_value(c, &mut arrays, &mut objects).unwrap_or(Error)
                }
            }
            VariableStart => {
                if c == b'"' {
                    VariableEnd
                } else {
                    encoded_quote(&mut i, VariableEnd, VariableBody)
                }
            }
            VariableBody => {
                if c == b'"' {
                    if escaped_quote(i) { VariableBody } else { VariableEnd }
                } else {
                    encoded_quote(&mut i, VariableEnd, VariableBody)
                }
            }
            VariableEnd => {
                if is_space(c) {
                    VariableEnd
                } else if c == b':' {
                    Colon
                } else {
                    Error
                }
            }
            Error => Error,
        };
        if state == Error {
            return false;
        }
        i += 1;
    }
    arrays >= 0 && objects >= 0
}

/// What became of an attempt to decode base64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum B64DecodeStatus {
    /// Not base64.
    Invalid,
    Ok,
    /// Base64 of binary content, which is not worth scanning.
    Incomplete,
    /// Could be base64, could be a word: both readings are scanned.
    Suspected,
}

/// What the deep parser is to do with a value that was tested for base64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base64Variant {
    /// The whole value is base64: go on with the decoded text.
    SingleB64ChunkConvert,
    /// `key=base64`: go on with the pair.
    KeyValueB64Pair,
    /// Not base64.
    ContinueAsIs,
    /// Maybe base64: scan the decoded text too.
    ContinueDualScan,
}

/// Result of `b64_test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct B64Test {
    pub variant: Base64Variant,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    /// Set when the decoded text starts like a known binary file.
    pub file_type: BinaryFileType,
}

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn entropy(counts: &[u32; 256], total: f64) -> f64 {
    counts.iter().filter(|&&n| n > 0).fold(0.0, |sum, &n| {
        let p = f64::from(n) / total;
        sum - p * p.log2()
    })
}

/// Decides what a decoded chunk is, from how random the text was before and
/// after decoding and how much of the result is not printable.
#[allow(clippy::too_many_arguments)]
fn decide_status_base64_decoded(
    decoded: &mut Vec<u8>,
    entropy: f64,
    decoded_entropy: f64,
    spacer_count: usize,
    mut non_printable: usize,
    clear_on_error: bool,
    terminators: f64,
    called_with_prefix: bool,
) -> B64DecodeStatus {
    use B64DecodeStatus::*;
    // encoded text is more random than what it encodes; if not, this may be a word
    let suspected = entropy - decoded_entropy + terminators < BASE64_ENTROPY_THRESHOLD_DELTA;
    let empiric = |decoded: &Vec<u8>| {
        entropy < decoded_entropy
            && entropy > BASE64_ENTROPY_BASE_THRESHOLD
            && decoded_entropy > BASE64_ENTROPY_DECODED_THRESHOLD
            && !called_with_prefix
            && decoded.len() > BASE64_MIN_SIZE_LIMIT
            && decoded.len() < BASE64_MAX_SIZE_LIMIT
    };

    if decoded.len() < 5 {
        decoded.clear();
        return Invalid;
    }
    // line ends count once
    if spacer_count > 1 {
        non_printable = non_printable - spacer_count + 1;
    }
    let mut suspected_still = suspected;
    if non_printable * 10 >= decoded.len() {
        if suspected {
            if decoded.len() < 16 && non_printable * 4 > decoded.len() {
                decoded.clear();
                return Invalid;
            }
            let passed = empiric(decoded);
            if clear_on_error {
                decoded.clear();
            }
            if !passed {
                return Suspected;
            }
            suspected_still = false;
        } else {
            if decoded.len() < 16 && non_printable * 2 > decoded.len() && terminators == 0.0 {
                decoded.clear();
                return Invalid;
            }
            if clear_on_error {
                decoded.clear();
            }
            return Incomplete;
        }
    }
    if !suspected_still {
        return Ok;
    }
    if empiric(decoded) && non_printable != 0 {
        decoded.clear();
        return Invalid;
    }
    Suspected
}

/// Decodes `chunk` as base64 and judges the result. The decoded text is
/// returned with the status; it can be partial when the status is `Invalid`.
pub fn decode_base64_chunk(chunk: &[u8], clear_on_error: bool, called_with_prefix: bool) -> (B64DecodeStatus, Vec<u8>) {
    let mut decoded = Vec::new();
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    let mut terminators: u32 = 0;
    let mut non_printable: usize = 0;
    let mut spacer_count: usize = 0;

    if chunk.len() % 4 == 1 {
        return (B64DecodeStatus::Invalid, decoded);
    }
    let mut original_counts = [0u32; 256];
    let mut decoded_counts = [0u32; 256];

    for &c in chunk {
        if terminators > 0 {
            // only padding may follow padding, and two at most
            if c != b'=' {
                return (B64DecodeStatus::Invalid, decoded);
            }
            terminators += 1;
            if terminators > 2 {
                return (B64DecodeStatus::Invalid, decoded);
            }
            original_counts[usize::from(c)] += 1;
            continue;
        }
        if c == b'=' {
            terminators += 1;
            original_counts[usize::from(c)] += 1;
            continue;
        }
        let Some(value) = b64_value(c) else {
            return (B64DecodeStatus::Invalid, decoded);
        };
        acc = (acc << 6) | value;
        acc_bits += 6;
        if acc_bits >= 8 {
            let code = ((acc >> (acc_bits - 8)) & 0xff) as u8;
            acc &= !(1u32 << (acc_bits - 8));
            acc_bits -= 8;
            if !is_print(code) && code != b'\n' && code != b'\t' {
                non_printable += 1;
            }
            if code == b'\r' {
                spacer_count += 1;
            }
            decoded.push(code);
            decoded_counts[usize::from(code)] += 1;
        }
        original_counts[usize::from(c)] += 1;
    }

    let entropy_before = entropy(&original_counts, chunk.len() as f64);
    let entropy_after = entropy(&decoded_counts, decoded.len() as f64);
    let status = decide_status_base64_decoded(
        &mut decoded,
        entropy_before,
        entropy_after,
        spacer_count,
        non_printable,
        clear_on_error,
        f64::from(terminators),
        called_with_prefix,
    );
    (status, decoded)
}

/// Handles `data:...;base64,...` and `base64,...`: decodes what follows the
/// prefix. Returns whether that worked, the decoded text, and the kind of file
/// the text starts like.
fn base64_prefix_processing(s: &[u8]) -> (bool, Vec<u8>, BinaryFileType) {
    if !BASE64_PREFIX_DETECTOR.has_sure_match(s) {
        return (false, Vec::new(), BinaryFileType::None);
    }
    // the last seven bytes are not looked at; the pattern made sure the prefix is before them
    let last = s.len().saturating_sub(B64_PREFIX.len());
    let start = (0..last).find(|&i| s[i..].starts_with(B64_PREFIX)).map_or(last, |i| i + B64_PREFIX.len());
    if !s.get(start).is_some_and(|&c| is_b64_alpha(c)) {
        return (false, Vec::new(), BinaryFileType::None);
    }
    let (status, mut value) = decode_base64_chunk(&s[start..], false, true);
    let mut file_type = BinaryFileType::None;
    if status != B64DecodeStatus::Invalid && !value.is_empty() {
        file_type = ParserBinaryFile::detect_binary_file_header(&value);
        if status == B64DecodeStatus::Incomplete {
            value.clear();
        }
    }
    (status != B64DecodeStatus::Invalid, value, file_type)
}

/// Tests whether `s`, from `offset` on, is base64, alone or as the value of a
/// `key=value` pair, and decodes it.
pub fn b64_test(s: &[u8], offset: usize) -> B64Test {
    use Base64Variant::*;
    let mut key = Vec::new();
    let as_is = |key: Vec<u8>, value: Vec<u8>| B64Test { variant: ContinueAsIs, key, value, file_type: BinaryFileType::None };
    if s.len() < 8 + offset {
        return as_is(key, Vec::new());
    }

    let begin = offset;
    let mut it = begin;
    if BASE64_KEY_VALUE_DETECTOR.has_sure_match(s) {
        #[derive(PartialEq)]
        enum Stage {
            BeforeEqual,
            Equal,
            Done,
            Misdetect,
        }
        let mut stage = Stage::BeforeEqual;
        while it != s.len() && stage != Stage::Done && stage != Stage::Misdetect {
            match stage {
                Stage::BeforeEqual => {
                    key.push(s[it]);
                    if s[it] == b'=' {
                        stage = Stage::Equal;
                    }
                }
                Stage::Equal => {
                    if s[it] == b'=' {
                        // "==" is not a key and a value
                        it = begin;
                        stage = Stage::Misdetect;
                    } else if s[it] != b' ' {
                        stage = Stage::Done;
                    }
                }
                Stage::Done | Stage::Misdetect => {}
            }
            it += 1;
        }
        if it == s.len() || stage == Stage::Misdetect {
            if !key.is_empty() {
                it = begin;
                key.clear();
            }
        } else {
            // back to the first byte of the value
            it -= 1;
        }
    }

    let (found, prefix_decoded, file_type) = base64_prefix_processing(s);
    if found {
        let variant = if key.is_empty() {
            SingleB64ChunkConvert
        } else {
            key.pop();
            KeyValueB64Pair
        };
        return B64Test { variant, key, value: prefix_decoded, file_type };
    }

    if !s.get(it).is_some_and(|&c| is_b64_alpha(c)) {
        return B64Test { variant: ContinueAsIs, key, value: Vec::new(), file_type };
    }
    if !key.is_empty() {
        if !BASE64_KEY_DETECTOR.has_sure_match(&key) {
            return B64Test { variant: ContinueAsIs, key, value: Vec::new(), file_type };
        }
        // the '=' at its end
        key.pop();
    }
    let (status, mut value) = decode_base64_chunk(&s[it..], true, false);
    let variant = match status {
        B64DecodeStatus::Invalid => return B64Test { variant: ContinueAsIs, key: Vec::new(), value: Vec::new(), file_type },
        B64DecodeStatus::Suspected => ContinueDualScan,
        B64DecodeStatus::Incomplete => {
            value.clear();
            if key.is_empty() { SingleB64ChunkConvert } else { KeyValueB64Pair }
        }
        B64DecodeStatus::Ok => {
            if key.is_empty() { SingleB64ChunkConvert } else { KeyValueB64Pair }
        }
    };
    B64Test { variant, key, value, file_type }
}

/// Turns UTF-16 into UTF-8 in place, if the statistics say the value is
/// UTF-16. The byte order is taken from a byte order mark, or else from where
/// the NUL bytes are.
pub fn decode_utf16_value(stats: &ValueStats, value: &mut Vec<u8>) {
    if !stats.is_utf16 {
        return;
    }
    let at = |i: usize| value.get(i).copied().unwrap_or(0);
    let mut pos = 0;
    let big_endian = if at(0) == 0xfe && at(1) == 0xff {
        pos = 1;
        true
    } else if at(0) == 0xff && at(1) == 0xfe {
        pos = 1;
        false
    } else {
        stats.longest_zeros_seq[0] > stats.longest_zeros_seq[1]
    };

    let mut out = Vec::with_capacity(value.len() / 2);
    while pos < value.len() / 2 {
        // each byte is a signed char in the original, so a byte above 0x7f
        // sets all the high bits of the code
        let signed = |i: usize| i32::from(value[i] as i8);
        let (high, low) = if big_endian { (signed(pos * 2), signed(pos * 2 + 1)) } else { (signed(pos * 2 + 1), signed(pos * 2)) };
        let code = (high << 8).wrapping_add(low) as u32;
        if code < 0x80 {
            out.push(code as u8);
        } else if code < 0x800 {
            out.push(((code >> 6) | 0xc0) as u8);
            out.push(((code & 0x3f) | 0x80) as u8);
        } else {
            out.push(((code >> 12) | 0xe0) as u8);
            out.push((((code >> 6) & 0x3f) | 0x80) as u8);
            out.push(((code & 0x3f) | 0x80) as u8);
        }
        pos += 1;
    }
    *value = out;
}

/// Binary content: two NUL bytes, or the first bytes of a known binary format.
pub fn is_binary_sample_type(signatures: &Signatures, sample: &[u8]) -> bool {
    sample.iter().filter(|&&c| c == 0).nth(1).is_some() || signatures.format_magic_binary.has_sure_match(sample)
}

fn wbxml_uint8(sample: &[u8], offset: &mut usize) -> Option<u8> {
    let byte = *sample.get(*offset)?;
    *offset += 1;
    Some(byte)
}

fn wbxml_mb_uint32(sample: &[u8], offset: &mut usize) -> Option<u32> {
    let mut value: u32 = 0;
    for _ in 0..5 {
        let byte = wbxml_uint8(sample, offset)?;
        value = (value << 7) | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The header of WAP binary XML, versions 1 to 3.
pub fn is_wbxml_sample_type(sample: &[u8]) -> bool {
    const ALLOWED_CHARSETS: [u32; 16] = [0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 17, 106, 1000, 1015, 2026];
    let mut offset = 0;
    let header = (|| {
        let version = wbxml_uint8(sample, &mut offset)?;
        if version == 0 || version > 3 {
            return None;
        }
        let _public_id = wbxml_mb_uint32(sample, &mut offset)?;
        let charset = wbxml_mb_uint32(sample, &mut offset)?;
        if !ALLOWED_CHARSETS.contains(&charset) {
            return None;
        }
        wbxml_mb_uint32(sample, &mut offset)
    })();
    header.is_some_and(|table_len| table_len as usize <= sample.len() - offset)
}

/// The kinds of content `sample` could be, by the patterns of the model:
/// `html_input`, `pipes`, `binary_input`, ... or `unknown` alone.
pub fn get_sample_type(signatures: &Signatures, sample: &[u8]) -> BTreeSet<String> {
    let mut types: BTreeSet<String> =
        signatures.params_type.iter().filter(|(_, re)| re.has_sure_match(sample)).map(|(name, _)| name.clone()).collect();
    if is_binary_sample_type(signatures, sample) {
        types.insert("binary_input".into());
    }
    if types.is_empty() {
        types.insert("unknown".into());
    }
    types
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_tests() {
        assert!(is_gzipped(b"\x1f\x8b\x08"));
        assert!(!is_gzipped(b"\x1f"));
        assert!(starts_with_html_tag_name(b"div class=x>"));
        assert!(starts_with_html_tag_name(b"BR/>"));
        assert!(starts_with_html_tag_name(b"p>"));
        assert!(!starts_with_html_tag_name(b"person>"));
        assert!(!starts_with_html_tag_name(b"div"));
        assert!(test_nosql_key_suspect(b"user[$ne]"));
        assert!(!test_nosql_key_suspect(b"user[0]"));
        assert!(test_url_bare_utf8_evasion(b"a%C0%afb"));
        assert!(!test_url_bare_utf8_evasion(b"a%c1"));
        assert!(test_url_bad_utf8_evasion(b"%c1%9c"));
        assert_eq!(detect_known_source(b"{\"sensor_data\":\"1;2\"}"), KnownSourceType::SensorData);
        assert_eq!(detect_known_source(b"{\"a\":1}"), KnownSourceType::Unknown);
        assert!(is_screened_json(br#""{\"a\":\"b\"}""#));
        assert!(!is_screened_json(br#"{"a":"b"}"#));
        assert_eq!(define_prefixed_json(b"abc-{\"a\":1}"), Some(4));
        assert_eq!(define_prefixed_json(b"abc"), None);
        assert_eq!(define_prefixed_json(b"{\"a\":1}"), None);
        assert!(is_pdf_detected(b"%PDF-1.4 abc"));
        assert!(!is_pdf_detected(b"%PDF-1.4"));
    }

    #[test]
    fn json_as_parameter() {
        let (found, key, value) = detect_json_as_parameter(br#"data={"a":"b","c":1}"#);
        assert!(found);
        assert_eq!((key.as_slice(), value.as_slice()), (&b"data"[..], &br#"{"a":"b","c":1}"#[..]));
        assert!(!detect_json_as_parameter(b"data=abc").0);
        // too short to be an attack
        assert!(!detect_json_as_parameter(br#"d={"a":1"#).0);
        // an array: detected, but nothing to hand on
        let (found, key, value) = detect_json_as_parameter(br#"d=["a","b","c"]"#);
        assert!(found && key.is_empty() && value.is_empty());
    }

    #[test]
    fn json_syntax() {
        for valid in [&br#"{"a":1}"#[..], b"[1,2]", b"[]", b"{}", br#"{"a":[true,null]}"#, b"{%22a%22:1}", b"[-1, 2.5e+3]", br#"{"a":"b"}{"c":1}"#] {
            assert!(is_valid_json(valid), "{}", String::from_utf8_lossy(valid));
        }
        for invalid in [&b"{a:1}"[..], b"[a]", b"x", b"{", br#"{"a"1}"#, b"[1 2]", b"abc"] {
            assert!(!is_valid_json(invalid), "{}", String::from_utf8_lossy(invalid));
        }
        // only the start is checked
        assert!(is_valid_json(br#"{"a":"0123456789"this is not json"#));
        // more closed than opened
        assert!(!is_valid_json(b"[]]"));
    }

    #[test]
    fn base64_decoding() {
        // "<script>alert(1)</script>"
        let (status, decoded) = decode_base64_chunk(b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", true, false);
        assert_eq!((status, decoded.as_slice()), (B64DecodeStatus::Ok, &b"<script>alert(1)</script>"[..]));
        assert_eq!(decode_base64_chunk(b"abc*", true, false).0, B64DecodeStatus::Invalid);
        assert_eq!(decode_base64_chunk(b"abcde", true, false).0, B64DecodeStatus::Invalid);
        assert_eq!(decode_base64_chunk(b"ab=c", true, false).0, B64DecodeStatus::Invalid);
        // decodes to fewer than five bytes
        assert_eq!(decode_base64_chunk(b"YWJj", true, false).0, B64DecodeStatus::Invalid);
    }

    #[test]
    fn base64_test() {
        let result = b64_test(b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", 0);
        assert_eq!(result.variant, Base64Variant::SingleB64ChunkConvert);
        assert_eq!(result.value, b"<script>alert(1)</script>");
        assert!(result.key.is_empty());

        let result = b64_test(b"q=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", 0);
        assert_eq!(result.variant, Base64Variant::KeyValueB64Pair);
        assert_eq!((result.key.as_slice(), result.value.as_slice()), (&b"q"[..], &b"<script>alert(1)</script>"[..]));

        let result = b64_test(b"/PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", 1);
        assert_eq!(result.variant, Base64Variant::SingleB64ChunkConvert);
        assert_eq!(result.value, b"<script>alert(1)</script>");

        let result = b64_test(b"base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", 0);
        assert_eq!(result.variant, Base64Variant::SingleB64ChunkConvert);
        assert_eq!(result.value, b"<script>alert(1)</script>");

        assert_eq!(b64_test(b"short", 0).variant, Base64Variant::ContinueAsIs);
        assert_eq!(b64_test(b"hello world, this is text", 0).variant, Base64Variant::ContinueAsIs);
        assert_eq!(b64_test(b"<script>alert(1)</script>", 0).variant, Base64Variant::ContinueAsIs);
    }

    #[test]
    fn utf16_decoding() {
        let le: Vec<u8> = "<script>".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut value = le.clone();
        decode_utf16_value(&ValueStats::new(&le), &mut value);
        assert_eq!(value, b"<script>");

        let be: Vec<u8> = "<script>".encode_utf16().flat_map(u16::to_be_bytes).collect();
        let mut value = be.clone();
        decode_utf16_value(&ValueStats::new(&be), &mut value);
        assert_eq!(value, b"<script>");

        let mut bom = vec![0xff, 0xfe];
        bom.extend_from_slice(&le);
        let mut value = bom.clone();
        decode_utf16_value(&ValueStats::new(&bom), &mut value);
        assert_eq!(value, b"<script>");

        // not UTF-16: untouched
        let mut value = b"plain".to_vec();
        decode_utf16_value(&ValueStats::new(b"plain"), &mut value);
        assert_eq!(value, b"plain");
    }

    #[test]
    fn wbxml() {
        // version 1.3, public id 1, charset UTF-8 (106), empty string table
        assert!(is_wbxml_sample_type(&[0x03, 0x01, 0x6a, 0x00, 0x45]));
        assert!(!is_wbxml_sample_type(&[0x04, 0x01, 0x6a, 0x00]));
        assert!(!is_wbxml_sample_type(&[0x03, 0x01, 0x02, 0x00]));
        // the string table would be longer than what is left
        assert!(!is_wbxml_sample_type(&[0x03, 0x01, 0x6a, 0x05, 0x45]));
        assert!(!is_wbxml_sample_type(b"<a>"));
    }
}
