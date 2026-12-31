//! Takes a value apart until only plain text is left. Port of DeepParser.cc.
//!
//! The deep parser is given key/value pairs. It looks at each value and
//! decides whether it is something encoded: URL-encoded pairs, JSON, XML,
//! base64, gzip, a PHP-serialised value, a delimited list, a binary file. If
//! so it creates the matching content parser and pushes the value through it;
//! the content parser reports the pairs it finds back to the deep parser, which
//! looks at them in the same way. What cannot be taken apart further is handed
//! to a `ValueReceiver`, together with the name the value has by then: the keys
//! of all levels, joined with dots.
//!
//! How the pieces are connected here, where the original keeps references:
//!
//! * The receiver of the leaf values is passed into every call instead of
//!   being held, as `out`. A content parser knows nothing about it: the parser
//!   is given a `Feed`, which is the deep parser and `out` borrowed together
//!   for the length of one call, and which is a `Receiver`. The parsers the
//!   engine itself starts with (the raw body, the pairs of a query string, ...)
//!   are given a `Feed` made with `DeepParser::receiver`.
//! * The deep parser owns its content parsers. While one is being pushed into
//!   it is taken out of its slot, so that the deep parser can be borrowed by
//!   the `Feed`; its name and the fact that it is busy stay in the slot.
//! * What the original asks the transaction and the per-asset state for is
//!   passed in: the content type of the request in `RequestInfo`, the learned
//!   parameter types as an optional `LearnedTypes`.
//!
//! The original leaves the key stack and the recursion depth unbalanced on a
//! few of its early returns (the recursion limit, the object depth limit,
//! `name={json}` found in a value that no parser took). That is kept, since
//! what later values are called depends on it.

use crate::key_stack::KeyStack;
use crate::parser::{Parser, Receiver, F_BOTH, F_FIRST, F_LAST, F_MIDDLE, F_UNNAMED};
use crate::parsers::binary::ParserBinary;
use crate::parsers::binary_file::ParserBinaryFile;
use crate::parsers::confluence::ParserConfluence;
use crate::parsers::delimiter::ParserDelimiter;
use crate::parsers::gql::ParserGql;
use crate::parsers::gzip::ParserGzip;
use crate::parsers::html::ParserHtml;
use crate::parsers::json::ParserJson;
use crate::parsers::known_benign_skipper::ParserKnownBenignSkipper;
use crate::parsers::multipart_form::ParserMultipartForm;
use crate::parsers::protobuf::ParserProtobuf;
use crate::parsers::pairs::ParserPairs;
use crate::parsers::pdf::ParserPdf;
use crate::parsers::percent_encode::ParserPercentEncode;
use crate::parsers::php_serialized::ParserPhpSerialized;
use crate::parsers::screened_json::ParserScreenedJson;
use crate::parsers::url_encode::ParserUrlEncode;
use crate::parsers::util::{BinaryFileType, KnownSourceType};
use crate::parsers::xml::ParserXml;
use crate::regex::Single;
use crate::signatures::Signatures;
use crate::unescape::{escape_html, unquote_plus};
use crate::util::{
    b64_test, decode_utf16_value, define_prefixed_json, detect_json_as_parameter, detect_known_source, get_sample_type,
    is_binary_sample_type, is_pdf_detected, is_screened_json, is_valid_json, is_wbxml_sample_type, may_be_compressed,
    starts_with_html_tag_name, test_nosql_key_suspect, test_url_bad_utf8_evasion, test_url_bare_utf8_evasion, Base64Variant,
};
use crate::value_stats::ValueStats;
use std::collections::BTreeSet;
use std::sync::LazyLock;

const DONE_PARSING: i32 = 0;
const CONTINUE_PARSING: i32 = 1;
/// How deep a value inside a value inside a value may go. Deeper ones are
/// handed on as they are.
const MAX_DEPTH: usize = 7;
/// Items a `;` or `|` list is taken apart into, at most; a longer one is scanned whole.
const MAX_SPLIT_ITEMS: usize = 100;

const JSON_PARSER_NAME: &str = "jsonParser";
const XML_PARSER_NAME: &str = "ParserXML";

static TEMPERATURE_VALUE: LazyLock<Single> =
    LazyLock::new(|| Single::new(r"^\s*([0-9](?:\.\d+)?)\s*$").expect("built-in pattern"));

/// The content type of a request, as far as the engine tells them apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContentType {
    #[default]
    Unknown,
    Xml,
    Json,
    Gql,
    Html,
    MultipartForm,
    UrlEncoded,
    Wbxml,
}

/// What the deep parser has to know about the request the values come from.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestInfo {
    /// Decides where GraphQL is looked for.
    pub content_type: ContentType,
}

/// What was learned about the parameters of the protected site. Without it
/// every parameter is of unknown type.
pub trait LearnedTypes {
    /// The kinds of content (`html_input`, `pipes`, `binary_input`, ...) seen
    /// so far in the parameter `key` of the part `location` of the request.
    fn parameter_types(&self, location: &[u8], key: &[u8]) -> BTreeSet<String>;

    /// A value that could be a list (it holds only characters a list item may
    /// hold) was seen in that parameter: an observation for learning what kind
    /// of content it holds.
    fn push_sample(&self, _location: &[u8], _key: &[u8], _sample: &[u8]) {}
}

/// What is known about a leaf value at the moment it is handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueContext<'c> {
    /// The part of the request the value is in: the first subkey.
    pub location: &'c [u8],
    /// The full name of the value, without the location.
    pub param_name: &'c [u8],
    /// How many counted subkeys the name has, the location included.
    pub key_depth: usize,
    /// How many levels of values the deep parser is inside of; 0 for a value
    /// that was not taken out of another one.
    pub depth: usize,
    /// The value is, or is inside, binary content.
    pub is_binary_data: bool,
    /// Set for the items of a split list, except the first: `"sem"` or `"pipe"`.
    pub split_type: Option<&'static str>,
    /// The body was recognised as WAP binary XML.
    pub is_wbxml_data: bool,
    /// Name of the outermost content parser at work, or empty.
    pub actual_parser: &'static str,
}

/// Takes the values that cannot be taken apart further.
pub trait ValueReceiver {
    /// `key` is the name the value was last reported under: the full dotted
    /// name when it comes out of a content parser, the plain key otherwise. A
    /// non-zero return is passed back to whoever gave the value.
    fn on_value(&mut self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize, context: &ValueContext) -> i32;

    /// A value about to be read as XML, as it is before the XML parser takes
    /// it apart: what the document declares, and markup the parse splits up,
    /// show only here. Not in the original.
    fn on_markup(&mut self, _markup: &[u8], _context: &ValueContext) {}

    /// A value just cut into the items of a list, as it was before: what is
    /// written across the items, `x | whoami`, shows only here. Not in the
    /// original.
    fn on_list(&mut self, _list: &[u8], _context: &ValueContext) {}
}

/// One entry of the report of what a request is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeywordInfo {
    /// The part of the request.
    pub kind: Vec<u8>,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

struct Slot {
    /// Empty while the parser is being pushed into.
    parser: Option<Box<dyn Parser + Send>>,
    name: &'static str,
    /// The parser is being pushed into; nothing else may be pushed into it.
    recursion: bool,
    id: u64,
    /// Nesting of the parser, as far as its last key tells, for when it is busy.
    reported_depth: usize,
}

impl Slot {
    fn depth(&self) -> usize {
        self.parser.as_ref().map_or(self.reported_depth, |parser| parser.depth())
    }
}

/// Where a value is: the first subkey of its name.
#[derive(Clone, Copy)]
struct Location {
    url_param: bool,
    referer_param: bool,
    referer: bool,
    url: bool,
    header: bool,
    cookie: bool,
    body: bool,
}

/// The deep parser and the receiver of its leaf values, borrowed together.
/// This is what content parsers report to.
pub struct Feed<'s, 'a> {
    deep_parser: &'s mut DeepParser<'a>,
    out: &'s mut dyn ValueReceiver,
}

impl Receiver for Feed<'_, '_> {
    fn on_kv(&mut self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize) -> i32 {
        self.deep_parser.note_parser_key(key, parser_depth);
        self.deep_parser.on_kv(key, value, flags, parser_depth, self.out)
    }
}

/// Accepts whatever it is given. For checking that a value parses.
struct Ignore;

impl Receiver for Ignore {
    fn on_kv(&mut self, _: &[u8], _: &[u8], _: u32, _: usize) -> i32 {
        0
    }
}

fn validate_json(value: &[u8]) -> bool {
    let mut parser = ParserJson::new(0);
    parser.push(value, &mut Ignore);
    !parser.error()
}

/// A value like `a=1&b=2`, with `delim` between the pairs: every item has a `=`.
pub fn check_if_delimitered_pattern(pattern: &[u8], delim: u8) -> bool {
    let mut is_empty = true;
    let mut has_eq_sign = false;
    for &ch in pattern {
        if ch == b'=' {
            has_eq_sign = true;
        }
        is_empty = false;
        if ch == delim {
            if !has_eq_sign {
                return false;
            }
            is_empty = true;
            has_eq_sign = false;
        }
    }
    has_eq_sign || is_empty
}

/// Finds where the query starts in a value that looks like a URL or a path
/// with a query: the offset after the `?`.
pub fn get_shift_in_url_encoded_buffer(stats: &ValueStats, value: &[u8]) -> Option<usize> {
    // the original reads a C string: past the end there is a NUL
    let at = |i: usize| value.get(i).copied().unwrap_or(0);
    let len = value.len();
    let name_char = |c: u8| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_';
    let mut is_url = false;
    let mut p = 0;

    if stats.has_char_slash && stats.has_char_equal && len > 1 && value[0] == b'/' {
        p = 1;
        is_url = true;
        // the first element of the path
        while p < len && name_char(value[p]) {
            p += 1;
        }
    }

    if stats.has_char_colon && stats.has_char_slash && len > 7 {
        // every comparison steps on, whether it holds or not
        let mut expect = |text: &[u8]| {
            text.iter().all(|&c| {
                p += 1;
                at(p - 1) == c
            })
        };
        if expect(b"http") {
            if at(p) == b's' {
                p += 1;
            }
            let mut expect = |text: &[u8]| {
                text.iter().all(|&c| {
                    p += 1;
                    at(p - 1) == c
                })
            };
            if expect(b"://") {
                // user, host and port
                while p < len && (name_char(value[p]) || value[p] == b':' || value[p] == b'@') {
                    p += 1;
                }
                if at(p) != b'/' {
                    return None;
                }
                is_url = true;
            }
        }
    }

    if !is_url || p > len {
        return None;
    }
    // the search for the '?' ends at a NUL
    let text_end = value[p..].iter().position(|&c| c == 0).map_or(len, |nul| p + nul);
    value[p..text_end].iter().position(|&c| c == b'?').map(|question| p + question + 1)
}

/// The recursive parser of values. One per request.
pub struct DeepParser<'a> {
    signatures: &'a Signatures,
    request: RequestInfo,
    learned: Option<&'a (dyn LearnedTypes + Sync)>,
    /// The name of the value that is being looked at. The engine pushes the
    /// part of the request (`url_param`, `header`, `cookie`, ...) before it
    /// feeds values from it, and pops it afterwards.
    pub key: KeyStack,
    /// The pairs seen at the first level, outside URL, referer, headers and
    /// cookies, before any decoding.
    pub kv_pairs: Vec<(Vec<u8>, Vec<u8>)>,
    /// Every named value of the request outside URL, referer, headers and cookies.
    pub keyword_info: Vec<KeywordInfo>,
    depth: usize,
    /// Above zero while the items of a split list are looked at; those are not
    /// added to `keyword_info`.
    split_refs: usize,
    /// A content parser is being pushed into: leaf values are reported under
    /// their full name.
    deep_parser_flag: bool,
    /// Depth, item number and kind of the lists that are being split.
    split_types: Vec<(usize, usize, &'static str)>,
    slots: Vec<Slot>,
    next_slot_id: u64,
    multipart_boundary: Vec<u8>,
    global_max_object_depth: usize,
    local_max_object_depth: usize,
    global_max_object_depth_reached: bool,
    is_wbxml: bool,
    temperature_detected: bool,
}

impl<'a> DeepParser<'a> {
    pub fn new(signatures: &'a Signatures, request: RequestInfo) -> Self {
        Self {
            signatures,
            request,
            learned: None,
            key: KeyStack::new(),
            kv_pairs: Vec::new(),
            keyword_info: Vec::new(),
            depth: 0,
            split_refs: 0,
            deep_parser_flag: false,
            split_types: Vec::new(),
            slots: Vec::new(),
            next_slot_id: 0,
            multipart_boundary: Vec::new(),
            global_max_object_depth: usize::MAX,
            local_max_object_depth: 0,
            global_max_object_depth_reached: false,
            is_wbxml: false,
            temperature_detected: false,
        }
    }

    /// The receiver to give to a content parser that feeds this deep parser,
    /// with `out` taking the leaf values.
    pub fn receiver<'s>(&'s mut self, out: &'s mut dyn ValueReceiver) -> Feed<'s, 'a> {
        Feed { deep_parser: self, out }
    }

    /// The content type is known once the headers were read.
    pub fn set_content_type(&mut self, content_type: ContentType) {
        self.request.content_type = content_type;
    }

    /// What was learned about the parameters of the site. Not set: every
    /// parameter is of unknown type.
    pub fn set_learned_types(&mut self, learned: Option<&'a (dyn LearnedTypes + Sync)>) {
        self.learned = learned;
    }

    /// Forgets the names and the reports of a request. The content parsers
    /// that are at work and the depth limits are kept, as in the original.
    pub fn clear(&mut self) {
        self.depth = 0;
        self.split_refs = 0;
        self.kv_pairs.clear();
        self.key.clear();
        self.keyword_info.clear();
        self.multipart_boundary.clear();
    }

    /// How many levels of values the deep parser is inside of.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// The deepest nesting of JSON and XML that is accepted. Deeper values
    /// are dropped.
    pub fn set_global_max_object_depth(&mut self, depth: usize) {
        self.global_max_object_depth = depth;
    }

    pub fn global_max_object_depth(&self) -> usize {
        self.global_max_object_depth
    }

    pub fn is_global_max_object_depth_reached(&self) -> bool {
        self.global_max_object_depth_reached
    }

    /// The deepest nesting of JSON and XML seen so far.
    pub fn local_max_object_depth(&self) -> usize {
        self.local_max_object_depth
    }

    /// The boundary of a multipart body, from the Content-Type header.
    pub fn set_multipart_boundary(&mut self, boundary: &[u8]) {
        self.multipart_boundary = boundary.to_vec();
    }

    pub fn multipart_boundary(&self) -> &[u8] {
        &self.multipart_boundary
    }

    /// A parser of unrecognised binary content is at work.
    pub fn is_binary_data(&self) -> bool {
        self.slots.iter().any(|slot| slot.name == "binary")
    }

    /// Name of the content parser at `parser_depth`, or empty if there is none.
    pub fn actual_parser(&self, parser_depth: usize) -> &'static str {
        self.slots.get(parser_depth).map_or("", |slot| slot.name)
    }

    pub fn is_wbxml_data(&self) -> bool {
        self.is_wbxml
    }

    /// A body parameter named `temperature` with a one-digit number was seen.
    pub fn temperature_detected(&self) -> bool {
        self.temperature_detected
    }

    /// The kind of list the current value is an item of. Only for the value
    /// itself, not for what is inside it, and not for the first item.
    pub fn split_type(&self) -> Option<&'static str> {
        match self.split_types.last() {
            Some(&(depth, index, kind)) if depth == self.depth && index != 0 => Some(kind),
            _ => None,
        }
    }

    /// Adds the current name and `value` to the report of the request.
    pub fn api_process_key(&mut self, value: &[u8]) {
        if value.is_empty() && self.key.str().is_empty() {
            return;
        }
        self.keyword_info.push(KeywordInfo { kind: self.key.first().to_vec(), name: self.key.str().to_vec(), value: value.to_vec() });
    }

    /// A busy parser cannot be asked how deeply nested it is. The key it
    /// reports is its own key stack, so the nesting is read from that.
    fn note_parser_key(&mut self, key: &[u8], parser_depth: usize) {
        let Some(slot) = parser_depth.checked_sub(1).and_then(|index| self.slots.get_mut(index)) else {
            return;
        };
        if slot.parser.is_none() {
            slot.reported_depth = if key.is_empty() { 0 } else { 1 + key.iter().filter(|&&c| c == b'.').count() };
        }
    }

    fn location(&self) -> Location {
        let first = self.key.first();
        Location {
            url_param: first == b"url_param",
            referer_param: first == b"referer_param",
            referer: first == b"referer",
            url: first == b"url",
            header: first == b"header",
            cookie: first == b"cookie",
            body: first == b"body",
        }
    }

    /// Hands a value to the receiver of leaf values.
    fn emit(&self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize, out: &mut dyn ValueReceiver) -> i32 {
        out.on_value(key, value, flags, parser_depth, &self.context())
    }

    /// Shows the receiver a value the XML parser was just put on the stack for.
    fn show_markup(&self, value: &[u8], flags: u32, out: &mut dyn ValueReceiver) {
        if flags & F_FIRST != 0 && self.slots.last().is_some_and(|slot| slot.name == XML_PARSER_NAME) {
            out.on_markup(value, &self.context());
        }
    }

    fn context(&self) -> ValueContext<'_> {
        ValueContext {
            location: self.key.first(),
            param_name: self.key.str(),
            key_depth: self.key.depth(),
            depth: self.depth,
            is_binary_data: self.is_binary_data(),
            split_type: self.split_type(),
            is_wbxml_data: self.is_wbxml,
            actual_parser: self.actual_parser(0),
        }
    }

    /// Hands a value on under its full name, read as a C string.
    fn emit_full_key(&self, value: &[u8], flags: u32, parser_depth: usize, out: &mut dyn ValueReceiver) -> i32 {
        self.emit(self.key.c_str(), value, flags, parser_depth, out)
    }

    /// Takes one key/value pair, or one piece of a long value, and looks into
    /// the value. `flags` say which piece it is; `parser_depth` is the number
    /// of content parsers the pair came through.
    pub fn on_kv(&mut self, k: &[u8], v: &[u8], mut flags: u32, parser_depth: usize, out: &mut dyn ValueReceiver) -> i32 {
        let mut rc = 0;
        self.depth += 1;

        // an unnamed value adds nothing to the name, and what is inside it is named again
        let should_update_key_stack = flags & F_UNNAMED == 0;
        flags &= !F_UNNAMED;

        if self.depth > MAX_DEPTH {
            if should_update_key_stack {
                self.key.push(k, true);
            }
            rc = self.emit_full_key(v, flags, parser_depth, out);
            self.depth -= 1;
            return rc;
        }

        let mut curr_depth = 0;
        if !self.global_max_object_depth_reached {
            curr_depth = self
                .slots
                .iter()
                .filter(|slot| slot.name == JSON_PARSER_NAME || slot.name == XML_PARSER_NAME)
                .map(Slot::depth)
                .sum();
        }
        if curr_depth > self.local_max_object_depth {
            self.local_max_object_depth = curr_depth;
        }
        if curr_depth > self.global_max_object_depth {
            self.global_max_object_depth_reached = true;
            return DONE_PARSING;
        }

        if k.is_empty() && v.is_empty() {
            self.depth -= 1;
            return DONE_PARSING;
        }
        if should_update_key_stack {
            self.key.push(k, true);
        }
        let at = self.location();

        // a PHP object is taken apart into its fields below, as an array is
        if crate::extra::php_object(v) {
            self.emit_full_key(crate::extra::SERIALIZED_OBJECT_MARKER, flags, parser_depth, out);
        }

        if at.body && v.len() < 32 && k.eq_ignore_ascii_case(b"temperature") && TEMPERATURE_VALUE.has_sure_match(v) {
            self.temperature_detected = true;
        }

        // the engine's own tokens go straight to the receiver, which collects them
        let own_cookie = self.depth == 1 && at.cookie && (self.key.str() == b"x-chkp-csrf-token" || self.key.str() == b"__fn1522082288");
        let own_header = self.depth == 1 && at.header && self.key.str() == b"x-chkp-csrf-token";
        let own_field = at.body && self.key.str() == b"x-chkp-csrf-token";
        if own_cookie || own_header || own_field {
            rc = self.emit_full_key(v, flags, parser_depth, out);
            if should_update_key_stack {
                self.key.pop(true);
            }
            self.depth -= 1;
            return rc;
        }

        if self.depth == 1 && !at.header && !at.url && !at.referer && !at.referer_param && !at.cookie {
            self.kv_pairs.push((k.to_vec(), v.to_vec()));
        }

        let mut cur_val = v.to_vec();

        let mut base64_param_found = false;
        let mut base64_file_type = BinaryFileType::None;
        // a later piece of a value is not tested for base64 on its own
        let later_piece = self.depth == 1 && flags == F_MIDDLE && self.key.depth() == 1 && self.key.first() != b"#base64";
        if !later_piece {
            let mut base64_offset = 0;
            if at.url && self.depth == 1 && cur_val.first() == Some(&b'/') {
                base64_offset = 1;
            }
            if self.depth == 1 && (at.url_param || at.referer_param) && !k.is_empty() && (v.is_empty() || v == b"=") {
                // a parameter without a value: the name is what there is to look at
                cur_val = k.to_vec();
            }
            let tested = b64_test(&cur_val, base64_offset);
            base64_file_type = tested.file_type;
            let with_slash = |text: Vec<u8>| {
                if base64_offset == 0 {
                    text
                } else {
                    let mut prefixed = b"/".to_vec();
                    prefixed.extend_from_slice(&text);
                    prefixed
                }
            };
            match tested.variant {
                Base64Variant::SingleB64ChunkConvert => {
                    cur_val = with_slash(tested.value);
                    base64_param_found = true;
                }
                Base64Variant::ContinueDualScan => {
                    if !tested.value.is_empty() {
                        // the decoded text is scanned as well, and then the value as it is
                        let decoded = with_slash(tested.value);
                        rc = self.on_kv(b"#base64", &decoded, flags, parser_depth, out);
                    }
                }
                Base64Variant::KeyValueB64Pair => {
                    if !tested.value.is_empty() {
                        let decoded_key = with_slash(tested.key);
                        cur_val = tested.value;
                        base64_param_found = true;
                        rc = self.on_kv(&decoded_key, &cur_val, flags, parser_depth, out);
                        if rc != CONTINUE_PARSING {
                            if should_update_key_stack {
                                self.key.pop(true);
                            }
                            self.depth -= 1;
                            return rc;
                        }
                    }
                }
                Base64Variant::ContinueAsIs => {}
            }
            if base64_param_found {
                self.key.push(b"#base64", false);
            }
        }

        // parsers are chosen by the value as it is; `cur_val` goes on to be decoded
        let mut orig_val = cur_val.clone();
        let mut cur_val_html_escaped = orig_val.clone();
        escape_html(&mut cur_val_html_escaped);
        let mut value_stats = ValueStats::new(&cur_val_html_escaped);

        if value_stats.can_split_pipe || value_stats.can_split_semicolon {
            if let Some(learned) = self.learned {
                learned.push_sample(self.key.first(), self.key.str(), &cur_val);
            }
        }

        decode_utf16_value(&value_stats, &mut cur_val);

        let mut offset = if flags & F_FIRST != 0 {
            self.create_internal_parser(k, &orig_val, &value_stats, at, flags, parser_depth, base64_file_type)
        } else {
            Some(0)
        };

        if flags & F_FIRST != 0 && offset.is_none() && value_stats.has_percent && at.cookie {
            // cookies are often percent-encoded as a whole: try again decoded
            unquote_plus(&mut orig_val);
            cur_val_html_escaped = orig_val.clone();
            escape_html(&mut cur_val_html_escaped);
            offset = self.create_internal_parser(k, &orig_val, &value_stats, at, flags, parser_depth, base64_file_type);
            if offset.is_some() {
                let value_stats_updated = ValueStats::new(&cur_val_html_escaped);
                unquote_plus(&mut cur_val);
                decode_utf16_value(&value_stats_updated, &mut cur_val);
            }
        }

        // `user[$ne]=x`: the name is part of the attack, so it is scanned with the value
        if flags == F_BOTH && test_nosql_key_suspect(k) {
            let mut with_key = k.to_vec();
            with_key.push(b'=');
            with_key.extend_from_slice(&cur_val);
            cur_val = with_key;
        }

        if offset.is_some() {
            self.show_markup(&orig_val, flags, out);
        }
        if let Some(offset) = offset {
            if self.slots.get(parser_depth).is_some_and(|slot| !slot.recursion) {
                rc = self.push_value_to_top_parser(&cur_val, flags, base64_param_found, offset, parser_depth, out);
                if rc != CONTINUE_PARSING {
                    if should_update_key_stack {
                        self.key.pop(true);
                    }
                    self.depth -= 1;
                    return rc;
                }
            }
        }

        if rc == CONTINUE_PARSING
            && self.depth == 1
            && at.body
            && !self.multipart_boundary.is_empty()
            && !test_url_bare_utf8_evasion(&cur_val)
            && !value_stats.has_space
            && value_stats.has_char_ampersand
            && value_stats.has_two_chars_equal
            && !self.is_binary_data()
        {
            // not multipart after all, although the header said so: look again without the boundary
            self.multipart_boundary.clear();
            rc = self.parse_after_misleading_multipart_boundary_cleaned(
                k,
                &orig_val,
                &value_stats,
                at,
                flags,
                parser_depth,
                base64_param_found,
                base64_file_type,
                out,
            );
            if rc != CONTINUE_PARSING {
                return rc;
            }
        }

        if self.split_refs == 0 && !at.header && !at.referer && !at.referer_param && !at.url && !at.cookie {
            // the report has the name without the base64 mark
            if base64_param_found {
                self.key.pop(false);
            }
            self.api_process_key(v);
            if base64_param_found {
                self.key.push(b"#base64", false);
            }
        }

        if at.url {
            value_stats.can_split_pipe = false;
            value_stats.can_split_semicolon = false;
        }
        rc = self.parse_buffer(&value_stats, &orig_val, base64_param_found, should_update_key_stack, parser_depth, out);
        if rc != CONTINUE_PARSING {
            return rc;
        }

        let (json_found, json_key, json_value) = detect_json_as_parameter(&cur_val);
        if json_found {
            rc = self.on_kv(&json_key, &json_value, flags, parser_depth, out);
            if rc != CONTINUE_PARSING {
                return rc;
            }
        }

        self.depth -= 1;

        if self.key.size() > 0 || !cur_val.is_empty() {
            rc = if self.deep_parser_flag {
                self.emit_full_key(&cur_val, flags, parser_depth, out)
            } else {
                self.emit(k, &cur_val, flags, parser_depth, out)
            };
        }

        if base64_param_found {
            self.key.pop(false);
        }
        if should_update_key_stack {
            self.key.pop(true);
        }
        rc
    }

    /// Splits lists like `a=b;c=d;e` and `one|two|three` and looks at every
    /// item. Returns `DONE_PARSING` when the value was split: the list itself is
    /// then not handed on.
    fn parse_buffer(
        &mut self,
        value_stats: &ValueStats,
        cur_val: &[u8],
        base64_param_found: bool,
        should_update_key_stack: bool,
        parser_depth: usize,
        out: &mut dyn ValueReceiver,
    ) -> i32 {
        let signatures = self.signatures;
        let split = (value_stats.can_split_semicolon
            && value_stats.has_char_semicolon
            && !cur_val.is_empty()
            && self.split_by_regex(cur_val, &signatures.semicolon_split, "sem", parser_depth, out))
            || (value_stats.can_split_pipe
                && value_stats.has_char_pipe
                && !cur_val.is_empty()
                && self.split_by_regex(cur_val, &signatures.pipe_split, "pipe", parser_depth, out));
        if !split {
            return CONTINUE_PARSING;
        }
        out.on_list(cur_val, &self.context());
        if base64_param_found {
            self.key.pop(false);
        }
        if should_update_key_stack {
            self.key.pop(true);
        }
        self.depth -= 1;
        DONE_PARSING
    }

    /// Pushes a value, from `offset` on, into the content parser at
    /// `parser_depth`, which reports what it finds back to `on_kv`. Returns
    /// `DONE_PARSING` when the parser took the value.
    fn push_value_to_top_parser(
        &mut self,
        cur_val: &[u8],
        flags: u32,
        base64_param_found: bool,
        offset: usize,
        parser_depth: usize,
        out: &mut dyn ValueReceiver,
    ) -> i32 {
        let slot = &mut self.slots[parser_depth];
        let id = slot.id;
        let Some(mut parser) = slot.parser.take() else {
            return CONTINUE_PARSING;
        };

        if !parser.error() {
            self.deep_parser_flag = true;
            self.slots[parser_depth].recursion = true;

            let data = cur_val.get(offset..).unwrap_or(b"");
            let mut feed = Feed { deep_parser: self, out };
            parser.push(data, &mut feed);
            if flags & F_LAST != 0 {
                parser.finish(&mut feed);
            }

            // whatever is in this place now is free again, as in the original
            if let Some(slot) = self.slots.get_mut(parser_depth) {
                slot.recursion = false;
            }
            self.deep_parser_flag = false;
        }
        let error = parser.error();
        // back to its place, unless what it was fed made the place go away
        if let Some(slot) = self.slots.get_mut(parser_depth) {
            if slot.id == id {
                slot.parser = Some(parser);
            }
        }

        // the value is complete: the parser that was created for it goes
        if flags & F_LAST != 0 {
            self.slots.pop();
        }

        if base64_param_found {
            self.key.pop(false);
        }

        if error {
            // not what the parser reads: the value is looked at as it is
            CONTINUE_PARSING
        } else {
            DONE_PARSING
        }
    }

    /// Second attempt at a body that came with a multipart boundary and is not
    /// multipart.
    #[allow(clippy::too_many_arguments)]
    fn parse_after_misleading_multipart_boundary_cleaned(
        &mut self,
        k: &[u8],
        cur_val: &[u8],
        value_stats: &ValueStats,
        at: Location,
        flags: u32,
        parser_depth: usize,
        base64_param_found: bool,
        b64_file_type: BinaryFileType,
        out: &mut dyn ValueReceiver,
    ) -> i32 {
        let mut rc = 0;
        let offset = if flags & F_FIRST != 0 {
            self.create_internal_parser(k, cur_val, value_stats, at, flags, parser_depth, b64_file_type)
        } else {
            Some(0)
        };
        if offset.is_some() {
            self.show_markup(cur_val, flags, out);
        }
        if let Some(offset) = offset {
            if self.slots.get(parser_depth).is_some_and(|slot| !slot.recursion) {
                rc = self.push_value_to_top_parser(cur_val, flags, base64_param_found, offset, parser_depth, out);
                if rc != CONTINUE_PARSING {
                    // the flag for unnamed values is gone by now, so the key is always popped
                    self.key.pop(true);
                    self.depth -= 1;
                    return rc;
                }
            }
        }
        rc
    }

    fn add_parser(&mut self, parser: Box<dyn Parser + Send>) {
        let name = parser.name();
        self.next_slot_id += 1;
        self.slots.push(Slot { parser: Some(parser), name, recursion: false, id: self.next_slot_id, reported_depth: 0 });
    }

    /// Last attempt: `name={json}` with something after it is read as pairs.
    fn create_url_parser_for_json(&mut self, cur_val: &[u8], parser_depth: usize) -> Option<usize> {
        if detect_json_as_parameter(cur_val).0 {
            self.add_parser(Box::new(ParserPairs::new(parser_depth + 1, b'&', false, false)));
            return Some(0);
        }
        None
    }

    /// Decides what a value is and puts the parser for it on the stack; at
    /// most one. Returns where in the value the parser is to start, or nothing
    /// when no parser fits.
    #[allow(clippy::too_many_arguments)]
    fn create_internal_parser(
        &mut self,
        k: &[u8],
        cur_val: &[u8],
        value_stats: &ValueStats,
        at: Location,
        flags: u32,
        parser_depth: usize,
        b64_file_type: BinaryFileType,
    ) -> Option<usize> {
        let signatures = self.signatures;
        let child = parser_depth + 1;
        let mut is_pipes_type = false;
        let mut is_semicolon_type = false;
        let mut is_asterisk_type = false;
        let mut is_comma_type = false;
        let mut is_amper_type = false;
        let mut is_key_val_delimited = false;
        let mut is_html_type = false;
        let mut is_binary_type = false;

        // what was learned about this parameter counts only if the value agrees
        let param_types = self.learned.map(|learned| learned.parameter_types(self.key.first(), self.key.str())).unwrap_or_default();
        if !param_types.is_empty() {
            let sample_type = get_sample_type(signatures, cur_val);
            let delimiters: [(&str, u8, &mut bool); 5] = [
                ("ampersand_delimiter", b'&', &mut is_amper_type),
                ("pipes", b'|', &mut is_pipes_type),
                ("semicolon_delimiter", b';', &mut is_semicolon_type),
                ("asterisk_delimiter", b'*', &mut is_asterisk_type),
                ("comma_delimiter", b',', &mut is_comma_type),
            ];
            for (name, delim, is_type) in delimiters {
                if param_types.contains(name) {
                    is_key_val_delimited = check_if_delimitered_pattern(cur_val, delim);
                    *is_type = sample_type.contains(name);
                    break;
                }
            }
            is_html_type = param_types.contains("html_input") && sample_type.contains("html_input");
            is_binary_type = param_types.contains("binary_input") && sample_type.contains("binary_input");
        }

        if is_screened_json(cur_val) {
            self.add_parser(Box::new(ParserScreenedJson::new(child)));
            return Some(0);
        }

        // a body that is known to be harmless and looks like an attack
        if self.depth == 1 && at.body && detect_known_source(cur_val) == KnownSourceType::SensorData && sensor_data_alone(cur_val) {
            self.add_parser(Box::new(ParserKnownBenignSkipper::new(child, KnownSourceType::SensorData)));
            return Some(0);
        }

        // cookies like `name=prefix-{json}`
        if self.depth == 2 && at.cookie {
            if let Some(offset) = define_prefixed_json(cur_val) {
                self.add_parser(Box::new(ParserJson::new(child)));
                return Some(offset);
            }
        }

        if self.depth == 1 && at.body && !value_stats.is_utf16 && is_wbxml_sample_type(cur_val) {
            self.is_wbxml = true;
        }

        // at the top, or one level inside a multipart body
        let is_top_data =
            self.depth == 1 || (self.depth == 2 && self.slots.first().is_some_and(|slot| slot.name == "ParserMultipartForm"));

        // GraphQL: a URL parameter named "query", a body of that content type,
        // or "query" at the top of a JSON body. Only when the value came whole.
        let mut is_potential_gql_query = false;
        if flags == F_BOTH {
            let is_param_query = k == b"query";
            let content_type = self.request.content_type;
            is_potential_gql_query |= is_param_query && self.depth == 1 && (at.url_param || at.referer_param);
            is_potential_gql_query |= self.depth == 1 && at.body && content_type == ContentType::Gql;
            is_potential_gql_query |= is_param_query && self.depth == 2 && at.body && content_type == ContentType::Json;
        }

        let mut offset: Option<usize> = None;

        if is_html_type && !at.referer && !at.url {
            self.add_parser(Box::new(ParserHtml::new(child)));
            offset = Some(0);
        } else if at.body && may_be_compressed(cur_val) {
            self.add_parser(Box::new(ParserGzip::new(child)));
            offset = Some(0);
        } else if !cur_val.is_empty() && signatures.php_serialize_identifier.has_sure_match(cur_val) {
            self.add_parser(Box::new(ParserPhpSerialized::new(child)));
            offset = Some(0);
        } else if is_potential_gql_query && !cur_val.is_empty() && !validate_json(cur_val) {
            self.add_parser(Box::new(ParserGql::new(child)));
            offset = Some(0);
        } else if cur_val.first().is_some_and(|&c| c == b'[' || c == b'{') {
            if signatures.confluence_macro.has_sure_match(cur_val) {
                self.add_parser(Box::new(ParserConfluence::new(child)));
                offset = Some(0);
            } else if is_valid_json(cur_val) {
                let percent_encoded_quote = cur_val.windows(3).any(|w| w == b"%22");
                if percent_encoded_quote && !value_stats.has_double_quote {
                    // JSON that is percent-encoded as a whole is decoded first
                    self.add_parser(Box::new(ParserPercentEncode::new(child)));
                } else {
                    self.add_parser(Box::new(ParserJson::new(child)));
                }
                offset = Some(0);
            }
        }

        if offset.is_none() {
            if cur_val.len() > 4
                && cur_val[0] == b'<'
                && !at.referer
                && !at.referer_param
                && !at.url
                && !at.url_param
                && !starts_with_html_tag_name(&cur_val[1..])
            {
                // HTML tags are left to the scanner, and nothing in a URL is XML
                self.add_parser(Box::new(ParserXml::new(child)));
                offset = Some(0);
            } else if self.depth == 1 && at.body && !self.multipart_boundary.is_empty() {
                self.add_parser(Box::new(ParserMultipartForm::new(child, &self.multipart_boundary)));
                offset = Some(0);
            } else if is_top_data && (is_binary_type || is_binary_sample_type(signatures, cur_val)) {
                if ParserProtobuf::plausible(cur_val) && !is_pdf_detected(cur_val) {
                    self.add_parser(Box::new(ParserProtobuf::new(child)));
                } else if is_pdf_detected(cur_val) {
                    self.add_parser(Box::new(ParserPdf::new(child)));
                } else {
                    match ParserBinaryFile::detect_binary_file_header(cur_val) {
                        BinaryFileType::None => self.add_parser(Box::new(ParserBinary::new(child))),
                        file_type => self.add_parser(Box::new(ParserBinaryFile::new(child, false, file_type))),
                    }
                }
                offset = Some(0);
            } else if b64_file_type != BinaryFileType::None {
                self.add_parser(Box::new(ParserBinaryFile::new(child, false, b64_file_type)));
                offset = Some(0);
            }
        }

        let is_cookie_parameter = self.key.depth() == 2 && at.cookie;
        // `a=1&b=2`: spaces are allowed only in the value of a cookie
        // Not in the original: a body sent as a form and too long to arrive as
        // one piece is decided on its first piece alone, which a long field
        // (padding) can fill without a single `&`. Its content type says what
        // it is.
        let long_form = self.depth == 1
            && at.body
            && self.request.content_type == ContentType::UrlEncoded
            && flags & F_LAST == 0
            && value_stats.has_char_equal;
        let pairs_detected = |deep_parser: &Self| {
            long_form
                || (!value_stats.has_space || is_cookie_parameter)
                    && value_stats.has_char_ampersand
                    && value_stats.has_two_chars_equal
                    && !deep_parser.is_binary_data()
        };

        if offset.is_none() {
            let learned_list = [
                (is_pipes_type, b'|', "pipe"),
                (is_semicolon_type, b';', "sem"),
                (is_asterisk_type, b'*', "asterisk"),
                (is_comma_type, b',', "comma"),
                (is_amper_type, b'&', "amp"),
            ];
            if let Some(&(_, delim, name)) = learned_list.iter().find(|(is_type, _, _)| *is_type) {
                // a list of pairs, or else a list of positional items
                if is_key_val_delimited {
                    self.add_parser(Box::new(ParserUrlEncode::new(child, delim, true, true)));
                } else {
                    self.add_parser(Box::new(ParserDelimiter::new(child, delim, name)));
                }
                offset = Some(0);
            } else if value_stats.has_char_slash
                && (value_stats.has_char_colon || value_stats.has_char_equal)
                && !value_stats.has_char_less
            {
                // a URL or a path with a query: the query is read as pairs
                offset = get_shift_in_url_encoded_buffer(value_stats, cur_val);
                if offset.is_some() {
                    let decode = value_stats.is_url_encoded && !test_url_bad_utf8_evasion(cur_val);
                    self.add_parser(Box::new(ParserUrlEncode::new(child, b'&', decode, true)));
                } else if !test_url_bare_utf8_evasion(cur_val) {
                    if pairs_detected(self) {
                        let decode = value_stats.is_url_encoded && !test_url_bad_utf8_evasion(cur_val);
                        self.add_parser(Box::new(ParserUrlEncode::new(child, b'&', decode, true)));
                        return Some(0);
                    } else if value_stats.is_url_encoded && !test_url_bad_utf8_evasion(cur_val) {
                        self.add_parser(Box::new(ParserPercentEncode::new(child)));
                        return Some(0);
                    }
                }
            } else if !test_url_bare_utf8_evasion(cur_val) {
                if pairs_detected(self) {
                    self.add_parser(Box::new(ParserUrlEncode::new(child, b'&', value_stats.is_url_encoded, true)));
                    return Some(0);
                } else if value_stats.is_url_encoded && !test_url_bad_utf8_evasion(cur_val) {
                    self.add_parser(Box::new(ParserPercentEncode::new(child)));
                    return Some(0);
                }
            }
        }

        if offset.is_none() {
            offset = self.create_url_parser_for_json(cur_val, parser_depth);
        }
        offset
    }

    /// Cuts `val` into the items `re` finds and looks at each one under the
    /// name `key_prefix`. Returns whether there was anything to cut.
    fn split_by_regex(&mut self, val: &[u8], re: &Single, key_prefix: &'static str, parser_depth: usize, out: &mut dyn ValueReceiver) -> bool {
        let mut matches = Vec::new();
        // A list longer than any a client sends is scanned whole: piece by
        // piece, a value of `a;a;a;...` would cost one scan per byte pair.
        if !re.find_all(val, &mut matches, MAX_SPLIT_ITEMS + 1).is_ok_and(|count| count <= MAX_SPLIT_ITEMS) {
            return false;
        }

        let mut split_done = false;
        let mut split_index = 0;
        for found in &matches {
            for group in &found.groups {
                self.split_refs += 1;
                self.split_types.push((self.depth, split_index, key_prefix));
                split_index += 1;
                if !group.value.is_empty() {
                    self.on_kv(key_prefix.as_bytes(), &group.value, F_BOTH, parser_depth, out);
                }
                self.split_types.pop();
                self.split_refs -= 1;
                split_done = true;
            }
        }
        split_done
    }
}

/// Whether a body that begins as sensor data is nothing else: one string, and
/// the object ends with it. A second key would be let through unread.
fn sensor_data_alone(body: &[u8]) -> bool {
    const PREFIX: usize = br#"{"sensor_data":""#.len();
    let Some(text) = body.get(PREFIX..) else {
        return false;
    };
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            b'\\' => at += 2,
            b'"' => return text[at + 1..].trim_ascii() == b"}",
            _ => at += 1,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_model;
    use crate::parsers::raw::ParserRaw;
    use crate::value_stats::check_url_encoded;

    /// One leaf value as the receiver saw it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Seen {
        location: String,
        param: String,
        key: String,
        value: String,
        depth: usize,
        split: Option<&'static str>,
        binary: bool,
        parser: &'static str,
    }

    #[derive(Default)]
    struct Recorder {
        seen: Vec<Seen>,
    }

    impl ValueReceiver for Recorder {
        fn on_value(&mut self, key: &[u8], value: &[u8], _flags: u32, _parser_depth: usize, context: &ValueContext) -> i32 {
            self.seen.push(Seen {
                location: String::from_utf8_lossy(context.location).into_owned(),
                param: String::from_utf8_lossy(context.param_name).into_owned(),
                key: String::from_utf8_lossy(key).into_owned(),
                value: String::from_utf8_lossy(value).into_owned(),
                depth: context.depth,
                split: context.split_type,
                binary: context.is_binary_data,
                parser: context.actual_parser,
            });
            0
        }
    }

    fn signatures() -> Option<Signatures> {
        Some(Signatures::new(&test_model()?["waap_signatures"]).expect("model loads"))
    }

    /// Feeds a query string the way the engine does.
    fn url_params(deep_parser: &mut DeepParser, out: &mut Recorder, query: &[u8]) {
        deep_parser.key.push(b"url_param", true);
        let decode = check_url_encoded(query) && !test_url_bad_utf8_evasion(query);
        let mut parser = ParserUrlEncode::new(0, b'&', decode, false);
        let mut feed = deep_parser.receiver(out);
        parser.push(query, &mut feed);
        parser.finish(&mut feed);
        deep_parser.key.pop(true);
    }

    /// Feeds a request body the way the engine does.
    fn body(deep_parser: &mut DeepParser, out: &mut Recorder, chunks: &[&[u8]]) {
        let mut parser = ParserRaw::new(0, b"body");
        let mut feed = deep_parser.receiver(out);
        for chunk in chunks {
            parser.push(chunk, &mut feed);
        }
        parser.finish(&mut feed);
    }

    fn cookies(deep_parser: &mut DeepParser, out: &mut Recorder, header: &[u8]) {
        deep_parser.key.push(b"cookie", true);
        let mut parser = ParserUrlEncode::new(0, b';', false, false);
        let mut feed = deep_parser.receiver(out);
        parser.push(header, &mut feed);
        parser.finish(&mut feed);
        deep_parser.key.pop(true);
    }

    fn header(deep_parser: &mut DeepParser, out: &mut Recorder, name: &[u8], value: &[u8]) {
        deep_parser.key.push(b"header", true);
        let mut parser = ParserRaw::new(0, name);
        let mut feed = deep_parser.receiver(out);
        parser.push(value, &mut feed);
        parser.finish(&mut feed);
        deep_parser.key.pop(true);
    }

    fn new_parser(signatures: &Signatures, content_type: ContentType) -> DeepParser<'_> {
        DeepParser::new(signatures, RequestInfo { content_type })
    }

    /// A leaf value outside any list and any binary content.
    fn leaf(location: &str, param: &str, key: &str, value: &str, depth: usize, parser: &'static str) -> Seen {
        Seen { location: location.into(), param: param.into(), key: key.into(), value: value.into(), depth, split: None, binary: false, parser }
    }

    /// What a query string comes out as.
    fn query(signatures: &Signatures, text: &[u8]) -> Vec<Seen> {
        let mut deep_parser = new_parser(signatures, ContentType::Unknown);
        let mut out = Recorder::default();
        url_params(&mut deep_parser, &mut out, text);
        assert!(deep_parser.key.empty());
        assert_eq!((deep_parser.depth(), deep_parser.slots.len()), (0, 0));
        out.seen
    }

    /// What a body comes out as.
    fn body_of(signatures: &Signatures, content_type: ContentType, text: &[u8]) -> Vec<Seen> {
        let mut deep_parser = new_parser(signatures, content_type);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[text]);
        assert!(deep_parser.key.empty());
        assert_eq!((deep_parser.depth(), deep_parser.slots.len()), (0, 0));
        out.seen
    }

    #[test]
    fn a_long_form_is_read_as_a_form() {
        let Some(signatures) = signatures() else { return };
        // however long the first field, the fields after it are read
        for n in [60_000usize, 70_000, 1 << 20] {
            let body = [b"pad=".to_vec(), vec![b'a'; n], b"&q=1+union+select".to_vec()].concat();
            let seen = body_of(&signatures, ContentType::UrlEncoded, &body);
            assert!(seen.iter().any(|s| s.param == "q" && s.value == "1 union select"), "{n}");
        }
        // a body that is not sent as a form is decided as before
        let body = [b"pad=".to_vec(), vec![b'a'; 70_000], b"&q=x".to_vec()].concat();
        assert!(!body_of(&signatures, ContentType::Unknown, &body).iter().any(|s| s.param == "q"));
    }

    #[test]
    fn plain_values() {
        let Some(signatures) = signatures() else { return };
        let mut deep_parser = new_parser(&signatures, ContentType::Unknown);
        let mut out = Recorder::default();
        url_params(&mut deep_parser, &mut out, b"a=hello&b=world");
        // a top-level value is handed on after the deep parser has left it: depth 0
        assert_eq!(out.seen, [leaf("url_param", "a", "a", "hello", 0, ""), leaf("url_param", "b", "b", "world", 0, "")]);
        // URL parameters are part of the reports of the request
        assert_eq!(deep_parser.kv_pairs, [(b"a".to_vec(), b"hello".to_vec()), (b"b".to_vec(), b"world".to_vec())]);
        assert_eq!(deep_parser.keyword_info.len(), 2);
        assert_eq!(deep_parser.keyword_info[1], KeywordInfo { kind: b"url_param".to_vec(), name: b"b".to_vec(), value: b"world".to_vec() });

        // a parameter without a value is scanned by its name
        assert_eq!(query(&signatures, b"flag&x="), [leaf("url_param", "flag", "flag", "flag", 0, ""), leaf("url_param", "x", "x", "x", 0, "")]);
        // an operator in the name is scanned together with the value
        assert_eq!(query(&signatures, b"user[$ne]=1"), [leaf("url_param", "user[$ne]", "user[$ne]", "user[$ne]=1", 0, "")]);
        // markup in a URL parameter is not parsed as XML
        assert_eq!(query(&signatures, b"q=<a><b>x</b></a>"), [leaf("url_param", "q", "q", "<a><b>x</b></a>", 0, "")]);
    }

    #[test]
    fn url_encoded_inside_a_value() {
        let Some(signatures) = signatures() else { return };
        assert_eq!(
            query(&signatures, b"a=x%3D1%26y%3D2"),
            [leaf("url_param", "a.x", "a.x", "1", 1, "ParserUrlEncode"), leaf("url_param", "a.y", "a.y", "2", 1, "ParserUrlEncode")]
        );
        // encoded twice: the second layer is decoded by a parser that adds no name
        assert_eq!(query(&signatures, b"q=%253Cscript%253E"), [leaf("url_param", "q", "q", "<script>", 1, "ParserPercentEncode")]);
        // the query of a URL passed as a value
        assert_eq!(
            query(&signatures, b"next=http://example.com/a?b=1%26c=2"),
            [leaf("url_param", "next.b", "next.b", "1", 1, "ParserUrlEncode"), leaf("url_param", "next.c", "next.c", "2", 1, "ParserUrlEncode")]
        );
    }

    #[test]
    fn json() {
        let Some(signatures) = signatures() else { return };
        let mut deep_parser = new_parser(&signatures, ContentType::Json);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[br#"{"a":"x","b":{"c":[1,"#, br#""two"],"d":null},"e":true}"#]);
        assert_eq!(
            out.seen,
            [
                leaf("body", "a", "a", "x", 1, "jsonParser"),
                leaf("body", "b.c", "b.c", "1", 1, "jsonParser"),
                leaf("body", "b.c", "b.c", "two", 1, "jsonParser"),
                leaf("body", "b.d", "b.d", "null", 1, "jsonParser"),
                leaf("body", "e", "e", "true", 1, "jsonParser"),
            ]
        );
        assert!(deep_parser.key.empty());
        assert_eq!(deep_parser.local_max_object_depth(), 2);
        // the body as it came, and every value in it by name
        assert_eq!(deep_parser.kv_pairs.len(), 1);
        assert_eq!(deep_parser.kv_pairs[0].0, b"body");
        let report: Vec<(&[u8], &[u8], &[u8])> =
            deep_parser.keyword_info.iter().map(|info| (info.kind.as_slice(), info.name.as_slice(), info.value.as_slice())).collect();
        assert_eq!(report[0], (&b"body"[..], &b"a"[..], &b"x"[..]));
        assert_eq!(report.len(), 5);

        assert_eq!(
            query(&signatures, b"data=%7B%22a%22%3A%22b%22%2C%22c%22%3A%5B1%2C2%5D%7D"),
            [
                leaf("url_param", "data.a", "data.a", "b", 1, "jsonParser"),
                leaf("url_param", "data.c", "data.c", "1", 1, "jsonParser"),
                leaf("url_param", "data.c", "data.c", "2", 1, "jsonParser"),
            ]
        );
        // name={json} in a body of no declared type: read as pairs, then as JSON
        assert_eq!(
            body_of(&signatures, ContentType::Unknown, br#"data={"a":"b","c":"d"}"#),
            [leaf("body", "data.a", "data.a", "b", 2, "ParserPairs"), leaf("body", "data.c", "data.c", "d", 2, "ParserPairs")]
        );
        // JSON in a string of JSON, three deep
        assert_eq!(
            body_of(&signatures, ContentType::Json, br#"{"k":"{\"k\":\"{\\\"k\\\":\\\"v\\\"}\"}"}"#),
            [leaf("body", "k.k.k", "k.k.k", "v", 3, "jsonParser")]
        );
    }

    #[test]
    fn base64() {
        let Some(signatures) = signatures() else { return };
        // {"a":"<script>","b":1}
        assert_eq!(
            query(&signatures, b"data=eyJhIjoiPHNjcmlwdD4iLCJiIjoxfQ=="),
            [
                leaf("url_param", "data.#base64.a", "data.#base64.a", "<script>", 1, "jsonParser"),
                leaf("url_param", "data.#base64.b", "data.#base64.b", "1", 1, "jsonParser"),
            ]
        );
        // the decoded text replaces the value; the name says where it came from
        assert_eq!(
            query(&signatures, b"q=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="),
            [leaf("url_param", "q.#base64", "q", "<script>alert(1)</script>", 0, "")]
        );
        // could be base64, could be a word: both are handed on
        assert_eq!(
            query(&signatures, b"q=Z2RoYmRhYWZjZWk"),
            [leaf("url_param", "q.#base64", "#base64", "gdhbdaafcei", 1, ""), leaf("url_param", "q", "q", "Z2RoYmRhYWZjZWk", 0, "")]
        );
        // a word that only looks a little like base64
        assert_eq!(query(&signatures, b"q=administrator"), [leaf("url_param", "q", "q", "administrator", 0, "")]);

        // the report of the request has the value as it was sent
        let mut deep_parser = new_parser(&signatures, ContentType::Unknown);
        let mut out = Recorder::default();
        deep_parser.key.push(b"body", true);
        deep_parser.on_kv(b"q", b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", F_BOTH, 0, &mut out);
        deep_parser.key.pop(true);
        assert_eq!(out.seen, [leaf("body", "q.#base64", "q", "<script>alert(1)</script>", 0, "")]);
        assert_eq!(
            deep_parser.keyword_info,
            [KeywordInfo { kind: b"body".to_vec(), name: b"q".to_vec(), value: b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==".to_vec() }]
        );
    }

    #[test]
    fn xml_body() {
        let Some(signatures) = signatures() else { return };
        let mut deep_parser = new_parser(&signatures, ContentType::Xml);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[b"<?xml version=\"1.0\"?><root id=\"7\"><item>one</item><item>two</item></root>"]);
        assert_eq!(
            out.seen,
            [
                leaf("body", "root.id", "root.id", "7", 1, "ParserXML"),
                leaf("body", "root.item", "root.item", "one", 1, "ParserXML"),
                leaf("body", "root.item", "root.item", "two", 1, "ParserXML"),
            ]
        );
        assert_eq!(deep_parser.local_max_object_depth(), 2);

        // UTF-16 is decoded for the scanner; the XML parser refuses a script tag
        assert_eq!(
            body_of(&signatures, ContentType::Unknown, b"<\0s\0c\0r\0i\0p\0t\0>\0"),
            [leaf("body", "", "body", "<script>", 0, "")]
        );
    }

    #[test]
    fn multipart_body() {
        let Some(signatures) = signatures() else { return };
        let text = b"--XX\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{\"a\":\"b\"}\r\n\
            --XX\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nplain\r\n--XX--\r\n";
        let mut deep_parser = new_parser(&signatures, ContentType::MultipartForm);
        deep_parser.set_multipart_boundary(b"XX");
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[text]);
        assert_eq!(
            out.seen,
            [leaf("body", "f.a", "f.a", "b", 2, "ParserMultipartForm"), leaf("body", "g", "g", "plain", 1, "ParserMultipartForm")]
        );
        assert!(deep_parser.key.empty());

        // the header promised multipart and the body is a form: the boundary is dropped
        let mut deep_parser = new_parser(&signatures, ContentType::MultipartForm);
        deep_parser.set_multipart_boundary(b"XX");
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[b"a=1&b=2"]);
        assert_eq!(out.seen, [leaf("body", "a", "a", "1", 1, "ParserUrlEncode"), leaf("body", "b", "b", "2", 1, "ParserUrlEncode")]);
        assert!(deep_parser.multipart_boundary().is_empty());
        assert!(deep_parser.key.empty());
        assert_eq!(deep_parser.depth(), 0);
    }

    #[test]
    fn recursion_limit() {
        let Some(signatures) = signatures() else { return };
        // percent-encoded nine times over
        let mut nested = b"<script>".to_vec();
        for _ in 0..9 {
            let inner = String::from_utf8_lossy(&nested).replace('%', "%25").replace('=', "%3D").replace('<', "%3C").replace('>', "%3E");
            nested = format!("a={inner}").into_bytes();
        }
        let mut deep_parser = new_parser(&signatures, ContentType::UrlEncoded);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[&nested]);
        // seven layers are decoded, the eighth level is handed on as it is
        assert_eq!(out.seen, [leaf("body", "", "", "a=a=a=a=a=a=a=a=a%3D%253Cscript%253E", 8, "ParserPercentEncode")]);
        assert_eq!(deep_parser.depth(), 0);
        // the subkey pushed at the limit is never popped, as in the original: the
        // engine's pop after the body takes "body" off
        assert_eq!((deep_parser.key.first(), deep_parser.key.str(), deep_parser.key.depth()), (&b"body"[..], &b""[..], 1));
        deep_parser.key.pop(true);
        assert!(deep_parser.key.empty());
    }

    #[test]
    fn object_depth_limit() {
        let Some(signatures) = signatures() else { return };
        let mut deep_parser = new_parser(&signatures, ContentType::Json);
        assert_eq!(deep_parser.global_max_object_depth(), usize::MAX);
        deep_parser.set_global_max_object_depth(2);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[br#"{"a":{"b":{"c":{"d":"deep"}}},"z":"after"}"#]);
        assert!(deep_parser.is_global_max_object_depth_reached());
        assert_eq!(deep_parser.local_max_object_depth(), 4);
        // the value that is too deep is dropped, and its level is never left;
        // the engine stops feeding the body when it sees the limit was reached
        assert_eq!(out.seen, [leaf("body", "z", "z", "after", 2, "jsonParser")]);
        assert_eq!(deep_parser.depth(), 1);

        let mut deep_parser = new_parser(&signatures, ContentType::Json);
        deep_parser.set_global_max_object_depth(4);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[br#"{"a":{"b":{"c":{"d":"deep"}}},"z":"after"}"#]);
        assert!(!deep_parser.is_global_max_object_depth_reached());
        assert_eq!(out.seen, [leaf("body", "a.b.c.d", "a.b.c.d", "deep", 1, "jsonParser"), leaf("body", "z", "z", "after", 1, "jsonParser")]);
    }

    #[test]
    fn gzip_body() {
        let Some(signatures) = signatures() else { return };
        let mut compressed = Vec::new();
        {
            use std::io::Write;
            let mut encoder = flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::default());
            encoder.write_all(b"a=1&b=<script>").unwrap();
            encoder.finish().unwrap();
        }
        assert_eq!(
            body_of(&signatures, ContentType::Unknown, &compressed),
            [leaf("body", "gzip.a", "gzip.a", "1", 2, "ParserGzip"), leaf("body", "gzip.b", "gzip.b", "<script>", 2, "ParserGzip")]
        );
        // only a body is unpacked
        let mut as_param = b"z=".to_vec();
        as_param.extend_from_slice(&compressed);
        assert!(query(&signatures, &as_param).iter().all(|seen| seen.parser != "ParserGzip"));
    }

    #[test]
    fn php_serialized() {
        let Some(signatures) = signatures() else { return };
        assert_eq!(
            query(&signatures, b"p=a:1:{s:3:\"key\";s:5:\"value\";}"),
            [leaf("url_param", "p.key", "p.key", "value", 1, "PHPSerializedDataParser")]
        );
    }

    #[test]
    fn split_lists() {
        let Some(signatures) = signatures() else { return };
        let item = |name: &str, value: &str, split: Option<&'static str>| Seen { split, ..leaf("url_param", &format!("q.{name}"), name, value, 1, "") };
        assert_eq!(
            query(&signatures, b"q=one|two|three"),
            [item("pipe", "one", None), item("pipe", "two", Some("pipe")), item("pipe", "three", Some("pipe"))]
        );
        assert_eq!(
            query(&signatures, b"q=a%3Db%3Bc%3Dd%3Be"),
            [item("sem", "a=b", None), item("sem", "c=d", Some("sem")), item("sem", "e", Some("sem"))]
        );
        // an empty item counts: what follows it is not the first
        assert_eq!(query(&signatures, b"q=|ls"), [item("pipe", "ls", Some("pipe"))]);
        // a list longer than any client sends is one value, scanned whole
        let long = format!("q={}", "a|".repeat(MAX_SPLIT_ITEMS + 1));
        let seen = query(&signatures, long.as_bytes());
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].value, "a|".repeat(MAX_SPLIT_ITEMS + 1));

        // the items of a list are not in the report of the request, the list is
        let mut deep_parser = new_parser(&signatures, ContentType::Unknown);
        let mut out = Recorder::default();
        deep_parser.key.push(b"header", true);
        deep_parser.on_kv(b"x-custom", b"a|b", F_BOTH, 0, &mut out);
        deep_parser.key.pop(true);
        deep_parser.key.push(b"body", true);
        deep_parser.on_kv(b"f", b"a|b", F_BOTH, 0, &mut out);
        deep_parser.key.pop(true);
        assert_eq!(out.seen.len(), 4);
        assert_eq!(out.seen[1], Seen { split: Some("pipe"), ..leaf("header", "x-custom.pipe", "pipe", "b", 1, "") });
        assert_eq!(deep_parser.keyword_info, [KeywordInfo { kind: b"body".to_vec(), name: b"f".to_vec(), value: b"a|b".to_vec() }]);
        assert_eq!(deep_parser.split_type(), None);
    }

    #[test]
    fn binary_body() {
        let Some(signatures) = signatures() else { return };
        // two NUL bytes: the content is skipped, and the scanner is told so
        assert_eq!(
            body_of(&signatures, ContentType::Unknown, b"\x00\x01\x02\x00\x03abc\xff\xfe"),
            [Seen { binary: true, ..leaf("body", "text", "text", "", 1, "binary") }]
        );
        // WAP binary XML is noted
        let mut deep_parser = new_parser(&signatures, ContentType::Wbxml);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[&[0x03, 0x01, 0x6a, 0x00, 0x45, 0x03, b'a', b'b', b'c', 0x00, 0x01]]);
        assert!(deep_parser.is_wbxml_data());
        assert!(!new_parser(&signatures, ContentType::Unknown).is_wbxml_data());
    }

    #[test]
    fn cookies_and_headers() {
        let Some(signatures) = signatures() else { return };
        let mut deep_parser = new_parser(&signatures, ContentType::Unknown);
        let mut out = Recorder::default();
        cookies(&mut deep_parser, &mut out, b"sid=abc123; prefs=a%3D1%26b%3D2; x-chkp-csrf-token=tok");
        assert_eq!(
            out.seen,
            [
                leaf("cookie", "sid", "sid", "abc123", 0, ""),
                leaf("cookie", "prefs.a", "prefs.a", "1", 2, "ParserPercentEncode"),
                leaf("cookie", "prefs.b", "prefs.b", "2", 2, "ParserPercentEncode"),
                // the engine's own token is passed through from inside its level
                leaf("cookie", "x-chkp-csrf-token", "x-chkp-csrf-token", "tok", 1, ""),
            ]
        );
        let mut out = Recorder::default();
        header(&mut deep_parser, &mut out, b"user-agent", b"Mozilla/5.0 (X11; Linux)");
        assert_eq!(out.seen, [leaf("header", "user-agent", "user-agent", "Mozilla/5.0 (X11; Linux)", 0, "")]);
        assert!(deep_parser.key.empty() && deep_parser.kv_pairs.is_empty() && deep_parser.keyword_info.is_empty());
    }

    #[test]
    fn long_values_arrive_in_pieces() {
        let Some(signatures) = signatures() else { return };
        let mut text = b"a=1&b=".to_vec();
        text.extend(std::iter::repeat_n(b'x', 40_000));
        let seen = body_of(&signatures, ContentType::UrlEncoded, &text);
        assert_eq!(seen[0], leaf("body", "a", "a", "1", 1, "ParserUrlEncode"));
        assert!(seen[1..].iter().all(|piece| piece.param == "b" && piece.parser == "ParserUrlEncode"));
        assert_eq!(seen[1..].iter().map(|piece| piece.value.len()).sum::<usize>(), 40_000);
        assert!(seen.len() > 2);
    }

    #[test]
    fn body_details() {
        let Some(signatures) = signatures() else { return };
        let mut deep_parser = new_parser(&signatures, ContentType::Json);
        let mut out = Recorder::default();
        body(&mut deep_parser, &mut out, &[br#"{"temperature":"0.7","x-chkp-csrf-token":"t"}"#]);
        assert!(deep_parser.temperature_detected());
        assert_eq!(
            out.seen,
            [leaf("body", "temperature", "temperature", "0.7", 1, "jsonParser"), leaf("body", "x-chkp-csrf-token", "x-chkp-csrf-token", "t", 2, "jsonParser")]
        );

        // GraphQL where the content type says so
        assert_eq!(
            body_of(&signatures, ContentType::Gql, b"{ user(id: 4) { name } }"),
            [leaf("body", "user", "user", "", 1, "gqlParser"), leaf("body", "id", "id", "4", 1, "gqlParser"), leaf("body", "name", "name", "", 1, "gqlParser")]
        );
        // a body known to be harmless is not looked into
        assert_eq!(
            body_of(&signatures, ContentType::Json, br#"{"sensor_data":"1;2;<script>"}"#),
            [leaf("body", "SENSOR_DATA", "SENSOR_DATA", "", 1, "ParserKnownBenignSkipper")]
        );
        // but only when it is all there is in it
        assert!(sensor_data_alone(br#"{"sensor_data":"1;2;\"<script>"} "#));
        assert!(!sensor_data_alone(br#"{"sensor_data":"1","q":"<script>"}"#));
        assert!(!sensor_data_alone(br#"{"sensor_data":"1"#));

        let mut deep_parser = new_parser(&signatures, ContentType::Json);
        deep_parser.set_multipart_boundary(b"XX");
        deep_parser.key.push(b"body", true);
        deep_parser.clear();
        assert!(deep_parser.key.empty() && deep_parser.multipart_boundary().is_empty());
    }

    struct Learned(&'static str);

    impl LearnedTypes for Learned {
        fn parameter_types(&self, _location: &[u8], key: &[u8]) -> BTreeSet<String> {
            if key == b"list" { BTreeSet::from([self.0.to_string()]) } else { BTreeSet::new() }
        }
    }

    #[test]
    fn learned_types_choose_the_parser() {
        let Some(signatures) = signatures() else { return };
        if !signatures.params_type.get("comma_delimiter").is_some_and(|re| re.has_sure_match(b"1,2,3")) {
            return;
        }
        let learned = Learned("comma_delimiter");
        let mut deep_parser = new_parser(&signatures, ContentType::Unknown);
        deep_parser.set_learned_types(Some(&learned));
        let mut out = Recorder::default();
        url_params(&mut deep_parser, &mut out, b"list=1,2,3&other=1,2,3");
        let (list, other): (Vec<&Seen>, Vec<&Seen>) = out.seen.iter().partition(|seen| seen.param.starts_with("list"));
        assert_eq!(list.iter().map(|seen| seen.value.as_str()).collect::<Vec<_>>(), ["1", "2", "3"]);
        assert!(list.iter().all(|seen| seen.parser == "comma"));
        assert_eq!(other.iter().map(|seen| seen.value.as_str()).collect::<Vec<_>>(), ["1,2,3"]);
    }

    #[test]
    fn list_like_values_are_shown_to_learning() {
        struct Samples(std::sync::Mutex<Vec<(String, String)>>);
        impl LearnedTypes for Samples {
            fn parameter_types(&self, _: &[u8], _: &[u8]) -> BTreeSet<String> {
                BTreeSet::new()
            }
            fn push_sample(&self, location: &[u8], key: &[u8], _sample: &[u8]) {
                let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                self.0.lock().unwrap().push((text(location), text(key)));
            }
        }
        let Some(signatures) = signatures() else { return };
        let samples = Samples(Default::default());
        let mut deep_parser = new_parser(&signatures, ContentType::Unknown);
        deep_parser.set_learned_types(Some(&samples));
        // As in the original, "can be split" means "holds only characters a list
        // item may hold", which most plain values do; markup does not.
        url_params(&mut deep_parser, &mut Recorder::default(), b"tags=a|b|c&plain=hello&markup=%3Cb%3Ex%3C/b%3E");
        let seen = samples.0.into_inner().unwrap();
        let keys: Vec<&str> = seen.iter().map(|(_, key)| key.as_str()).collect();
        assert_eq!(keys, ["tags", "tags.pipe", "tags.pipe", "tags.pipe", "plain"]);
        assert!(seen.iter().all(|(location, _)| location == "url_param"));
    }

    #[test]
    fn helpers() {
        assert!(check_if_delimitered_pattern(b"a=1&b=2", b'&'));
        assert!(check_if_delimitered_pattern(b"a=1&", b'&'));
        assert!(check_if_delimitered_pattern(b"", b'&'));
        assert!(!check_if_delimitered_pattern(b"a&b=2", b'&'));
        assert!(!check_if_delimitered_pattern(b"a=1&b", b'&'));

        let shift = |value: &[u8]| get_shift_in_url_encoded_buffer(&ValueStats::new(value), value);
        assert_eq!(shift(b"http://example.com/a?b=1"), Some(21));
        assert_eq!(shift(b"https://user@example.com:8080/a/b?c=1"), Some(34));
        assert_eq!(shift(b"/path?a=1"), Some(6));
        assert_eq!(shift(b"http://example.com/a"), None);
        assert_eq!(shift(b"http://exa mple.com/a?b=1"), None);
        assert_eq!(shift(b"plain=text"), None);
    }
}
