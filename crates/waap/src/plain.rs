//! What is harmless by its form, taken out of a value before the signatures
//! see it.
//!
//! The signatures find keywords wherever they stand: the `<`, `=` and `>` of
//! `<p class="note">` count like those of an attack. That refuses rich text,
//! addresses with unfilled placeholders and the element paths that analytics
//! scripts report. Here such things are recognised by parsing them, strictly:
//! whatever does not parse as one of them stays as it is, and so does
//! everything around them. An attack written next to a harmless tag is still
//! scanned whole.

/// Elements that only lay out or mark text.
const TAGS: [&str; 62] = [
    "a", "abbr", "article", "aside", "b", "blockquote", "br", "caption", "center", "cite", "code", "col", "colgroup", "dd", "del", "div", "dl",
    "dt", "em", "figcaption", "figure", "font", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "i", "img", "ins", "kbd", "label",
    "li", "main", "mark", "nav", "ol", "p", "picture", "pre", "q", "s", "section", "small", "span", "strong", "sub", "sup", "table", "tbody", "td",
    "tfoot", "th", "thead", "time", "tr", "u", "ul",
];

/// The other elements a page has, besides [`TAGS`].
const ELEMENTS: [&str; 64] = [
    "address", "area", "audio", "base", "bdi", "bdo", "body", "button", "canvas", "circle", "data", "datalist", "defs", "details", "dfn",
    "dialog", "ellipse", "embed", "fieldset", "form", "g", "head", "hgroup", "html", "iframe", "image", "input", "legend", "line", "link",
    "map", "menu", "meter", "noscript", "object", "optgroup", "option", "output", "path", "polygon", "polyline", "progress", "rect", "rp",
    "rt", "ruby", "samp", "script", "search", "select", "slot", "source", "style", "summary", "svg", "symbol", "template", "text", "textarea",
    "title", "track", "use", "var", "video",
];

/// Attributes that cannot run or load anything but an address.
const ATTRIBUTES: [&str; 34] = [
    "align", "alt", "bgcolor", "border", "cellpadding", "cellspacing", "cite", "class", "color", "colspan", "datetime", "decoding", "dir", "face",
    "height", "hidden", "href", "id", "lang", "loading", "rel", "role", "rowspan", "scope", "size", "sizes", "span", "src", "style", "tabindex",
    "target", "title", "valign", "width",
];

const ADDRESSES: [&str; 3] = ["href", "src", "cite"];

/// Longer than any tag written by hand or by an editor.
const MAX_TAG: usize = 2048;

fn listed(list: &[&str], name: &[u8]) -> bool {
    list.iter().any(|item| name.eq_ignore_ascii_case(item.as_bytes()))
}

fn contains_ignoring_case(text: &[u8], word: &str) -> bool {
    text.windows(word.len()).any(|w| w.eq_ignore_ascii_case(word.as_bytes()))
}

/// An address that leads somewhere and runs nothing: relative, or one of the
/// schemes a link is written with.
fn plain_address(value: &[u8]) -> bool {
    if value.iter().any(|c| c.is_ascii_control() || matches!(c, b'\\' | b'<' | b'>' | b'`')) || contains_ignoring_case(value, "&#") {
        return false;
    }
    let value = value.trim_ascii();
    match value.iter().position(|c| matches!(c, b':' | b'/' | b'?' | b'#')) {
        Some(at) if value[at] == b':' => ["http", "https", "mailto", "tel"].iter().any(|scheme| value[..at].eq_ignore_ascii_case(scheme.as_bytes())),
        _ => true,
    }
}

/// A style that sets properties and loads or computes nothing.
fn plain_style(value: &[u8]) -> bool {
    !value.iter().any(|c| c.is_ascii_control() && !c.is_ascii_whitespace() || matches!(c, b'\\' | b'<' | b'>' | b'`' | b'@'))
        && !["expression", "url", "javascript", "behavior", "binding", "&#", "/*"].iter().any(|word| contains_ignoring_case(value, word))
}

/// The length of the harmless tag `text` begins with, if it does, and what is
/// left of it for the signatures: the values of its attributes. The markup
/// runs nothing, but a value is text like any other, and whatever the
/// application does with the field it does with them too.
fn tag(text: &[u8]) -> Option<(usize, Vec<u8>)> {
    let text = &text[..text.len().min(MAX_TAG)];
    let mut at = 1;
    let closing = text.get(at) == Some(&b'/');
    at += usize::from(closing);
    let name = at;
    while text.get(at).is_some_and(u8::is_ascii_alphanumeric) {
        at += 1;
    }
    if !listed(&TAGS, &text[name..at]) {
        return None;
    }
    let mut left = vec![b' '];
    loop {
        let space = at;
        while text.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        match *text.get(at)? {
            b'>' => return Some((at + 1, left)),
            b'/' if !closing && text.get(at + 1) == Some(&b'>') => return Some((at + 2, left)),
            _ if closing || at == space => return None,
            _ => {}
        }
        // an attribute: a listed name, alone or with a value
        let name = at;
        while text.get(at).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'-') {
            at += 1;
        }
        let name = &text[name..at];
        let data = name.len() > 5 && (name[..5].eq_ignore_ascii_case(b"data-") || name[..5].eq_ignore_ascii_case(b"aria-"));
        if !data && !listed(&ATTRIBUTES, name) {
            return None;
        }
        if text.get(at) != Some(&b'=') {
            continue;
        }
        at += 1;
        let value = match *text.get(at)? {
            quote @ (b'"' | b'\'') => {
                let end = at + 1 + text[at + 1..].iter().position(|c| *c == quote)?;
                let value = &text[at + 1..end];
                at = end + 1;
                value
            }
            _ => {
                let start = at;
                while text.get(at).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b'"' | b'\'' | b'=' | b'<' | b'>' | b'`')) {
                    at += 1;
                }
                &text[start..at]
            }
        };
        let fine = if listed(&ADDRESSES, name) {
            plain_address(value)
        } else if name.eq_ignore_ascii_case(b"style") {
            plain_style(value)
        } else {
            !value.iter().any(|c| matches!(c, b'<' | b'>' | b'`'))
        };
        if !fine {
            return None;
        }
        left.extend_from_slice(value);
        left.push(b' ');
    }
}

/// The length of the placeholder `text` begins with, if it does: `${user_id}`
/// or `{{.name}}`, as advertising and consent systems leave them in addresses
/// when nothing filled them in. A name is all there is in one: an expression
/// to be evaluated has operators, calls or a path.
fn placeholder(text: &[u8]) -> Option<usize> {
    let word = |from: usize| from + text[from..].iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_').unwrap_or(text.len() - from);
    if text.starts_with(b"${") {
        let end = word(2);
        // one word says too little: `${env}` asks for something
        let name = &text[2..end];
        (text.get(end) == Some(&b'}') && name.len() >= 5 && name.contains(&b'_')).then_some(end + 1)
    } else if text.starts_with(b"{{.") {
        let end = word(3);
        let name = &text[3..end];
        (text[end..].starts_with(b"}}") && name.len() >= 2 && name.iter().all(|c| c.is_ascii_lowercase() || *c == b'_')).then_some(end + 2)
    } else {
        None
    }
}

/// Whether `text` is an address of a script with a place in it, as a stack
/// trace gives them: `https://cdn.example/app.js?v=3:31:5478`. Nothing that
/// could end a string, begin markup or step out of a folder is in one.
fn script_place(text: &[u8]) -> bool {
    if text.eq_ignore_ascii_case(b"<anonymous>") || text.eq_ignore_ascii_case(b"[native code]") {
        return true;
    }
    const SCHEMES: [&[u8]; 5] = [b"https://", b"http://", b"webpack://", b"chrome-extension://", b"moz-extension://"];
    let Some(rest) = SCHEMES.iter().find_map(|scheme| text.strip_prefix(*scheme)) else {
        return false;
    };
    let fine = rest.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'/' | b'-' | b':' | b'%' | b'?' | b'=' | b'&' | b'+' | b',' | b'@'));
    // ends in :line or :line:column
    let mut parts = rest.rsplit(|c| *c == b':');
    let number = |part: Option<&[u8]>| part.is_some_and(|p| !p.is_empty() && p.len() <= 7 && p.iter().all(u8::is_ascii_digit));
    fine && !rest.windows(2).any(|w| w == b"..") && number(parts.next()) && parts.next().is_some()
}

/// A function's name as a stack trace writes it.
fn frame_name(text: &[u8]) -> bool {
    let mut text = text.to_vec();
    for known in ["<anonymous>", "<computed>", "<generated>", "{anonymous}", "()"] {
        while let Some(at) = text.windows(known.len()).position(|w| w.eq_ignore_ascii_case(known.as_bytes())) {
            text.drain(at..at + known.len());
        }
    }
    text.len() <= 120 && text.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b' ' | b'[' | b']' | b'/' | b'*'))
}

/// Whether a line is one frame of a JavaScript stack trace: `at name (place)`
/// or `at place` as Chrome writes it, `name@place` as Firefox and Safari do.
fn stack_frame(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    if let Some(rest) = line.strip_prefix(b"at ") {
        return match rest.iter().position(|c| *c == b'(') {
            Some(open) => rest.ends_with(b")") && frame_name(&rest[..open]) && script_place(&rest[open + 1..rest.len() - 1]),
            None => script_place(rest),
        };
    }
    match line.iter().position(|c| *c == b'@') {
        Some(at) => frame_name(&line[..at]) && script_place(&line[at + 1..]),
        None => false,
    }
}

/// `value` without the frames of a stack trace, when it has at least two:
/// error reports quote them, and they are addresses full of punctuation. The
/// message they follow stays.
fn without_frames(value: &[u8]) -> Option<Vec<u8>> {
    if !value.contains(&b'\n') || value.split(|c| *c == b'\n').filter(|line| stack_frame(line)).count() < 2 {
        return None;
    }
    let kept: Vec<&[u8]> = value.split(|c| *c == b'\n').filter(|line| !stack_frame(line)).collect();
    Some(kept.join(&b'\n'))
}

/// Whether a body is a beacon of Dynatrace's browser agent, by its beginning:
/// a named field (`$a=1|1|_load_|...`), or without the name its actions
/// (`1|1|_load_|...`) or resource timings (`1-1728111980044;https://...`). The agent sends them url-encoded.
pub fn dynatrace_beacon(body: &[u8]) -> bool {
    let digits = |text: &[u8]| text.iter().take_while(|c| c.is_ascii_digit()).count();
    // the beginning as it reads decoded: `%7C` is the bar, `%3B` the semicolon
    let mut begin = Vec::with_capacity(64);
    let mut rest = &body[..body.len().min(64)];
    while let Some((first, after)) = rest.split_first() {
        let encoded = [(&b"%7C"[..], b'|'), (b"%7c", b'|'), (b"%3B", b';'), (b"%3b", b';')].into_iter().find(|(code, _)| rest.starts_with(code));
        match encoded {
            Some((code, plain)) => {
                begin.push(plain);
                rest = &rest[code.len()..];
            }
            None => {
                begin.push(*first);
                rest = after;
            }
        }
    }
    // a field of the agent's is named `$a`, `$tvn`, `$rt`: nothing else begins so
    let name = begin.strip_prefix(b"$").map(|rest| rest.iter().take_while(|c| c.is_ascii_lowercase()).count());
    if let Some(len @ 1..=5) = name {
        if begin.get(1 + len) == Some(&b'=') {
            return true;
        }
    }
    let body = &begin[..];
    let first = digits(body);
    if first == 0 || first > 6 {
        return false;
    }
    match body.get(first) {
        Some(b'|') => {
            let second = digits(&body[first + 1..]);
            second > 0 && body.get(first + 1 + second) == Some(&b'|')
        }
        Some(b'-') => digits(&body[first + 1..]) == 13 && body.get(first + 14) == Some(&b';'),
        _ => false,
    }
}

/// `value` with each harmless tag replaced by the values of its attributes,
/// each placeholder by a word and the frames of a stack trace taken out, or
/// `None` when it has none of them.
pub fn reduce(value: &[u8]) -> Option<Vec<u8>> {
    match without_frames(value) {
        Some(shorter) => Some(reduce_inline(&shorter).unwrap_or(shorter)),
        None => reduce_inline(value),
    }
}

fn reduce_inline(value: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut copied = 0;
    let mut at = 0;
    while at < value.len() {
        let found = match value[at] {
            b'<' => tag(&value[at..]),
            b'$' | b'{' => placeholder(&value[at..]).map(|len| (len, b"x".to_vec())),
            _ => None,
        };
        match found {
            Some((len, instead)) => {
                let out = out.get_or_insert_with(|| Vec::with_capacity(value.len()));
                out.extend_from_slice(&value[copied..at]);
                out.extend_from_slice(&instead);
                at += len;
                copied = at;
            }
            None => at += 1,
        }
    }
    out.map(|mut out| {
        out.extend_from_slice(&value[copied..]);
        out
    })
}

/// One step of an element path: `div`, `#id`, `.class`, `[name="value"]`,
/// `:first-child`, in any number. Returns its length, 0 for none.
fn selector_step(text: &[u8]) -> usize {
    let word = |from: usize| from + text[from..].iter().position(|c| !c.is_ascii_alphanumeric() && !matches!(c, b'_' | b'-')).unwrap_or(text.len() - from);
    let mut at = if text.first() == Some(&b'*') { 1 } else { word(0) };
    loop {
        match text.get(at) {
            Some(b'#' | b'.') if word(at + 1) > at + 1 => at = word(at + 1),
            Some(b':') => {
                let colons = 1 + usize::from(text.get(at + 1) == Some(&b':'));
                let mut end = word(at + colons);
                if end == at + colons {
                    return at;
                }
                // :nth-child(2n+1)
                if text.get(end) == Some(&b'(') {
                    let inner = text[end + 1..].iter().position(|c| !c.is_ascii_alphanumeric() && !matches!(c, b'+' | b'-' | b' '));
                    match inner {
                        Some(len) if text[end + 1 + len] == b')' => end += len + 2,
                        _ => return at,
                    }
                }
                at = end;
            }
            Some(b'[') => {
                let name = word(at + 1);
                if name == at + 1 {
                    return at;
                }
                let mut end = name;
                if matches!(text.get(end), Some(b'~' | b'|' | b'^' | b'$' | b'*')) {
                    end += 1;
                }
                if text.get(end) == Some(&b'=') {
                    end += 1;
                    let quote = text.get(end).copied().filter(|c| matches!(c, b'"' | b'\''));
                    end += usize::from(quote.is_some());
                    while text.get(end).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':' | b'/') || (*c == b' ' && quote.is_some())) {
                        end += 1;
                    }
                    if let Some(quote) = quote {
                        if text.get(end) != Some(&quote) {
                            return at;
                        }
                        end += 1;
                    }
                } else if end != name {
                    return at;
                }
                if text.get(end) != Some(&b']') {
                    return at;
                }
                at = end + 1;
            }
            _ => return at,
        }
    }
}

/// Whether the whole value is a path to an element of a page, as scripts that
/// record clicks report it: a CSS selector with at least two steps
/// (`[id="app"] > div.menu > a`), or the same as an XPath
/// (`//*[@id='top']/div[2]/button`). Neither grammar has room for anything else.
pub fn element_path(value: &[u8]) -> bool {
    let value = value.trim_ascii();
    if value.len() > 2048 {
        return false;
    }
    css_path(value) || xpath(value)
}

fn css_path(value: &[u8]) -> bool {
    let mut at = 0;
    let mut steps = 0;
    let mut marked = false;
    loop {
        let len = selector_step(&value[at..]);
        if len == 0 {
            return false;
        }
        let step = &value[at..at + len];
        let step_marked = step.iter().any(|c| matches!(c, b'[' | b'#' | b'.'));
        // a bare word is an element: `1`, `union` and `from` are not
        if !step_marked && !element(step) {
            return false;
        }
        marked |= step_marked;
        at += len;
        steps += 1;
        if at == value.len() {
            // words with spaces between them are a sentence, not a path
            return steps >= 2 && marked;
        }
        let from = at;
        while value.get(at) == Some(&b' ') {
            at += 1;
        }
        if matches!(value.get(at), Some(b'>' | b'+' | b'~')) {
            at += 1;
            while value.get(at) == Some(&b' ') {
                at += 1;
            }
        } else if at == from {
            return false;
        }
    }
}

fn element(step: &[u8]) -> bool {
    let name = step.split(|c| *c == b':').next().unwrap_or(step).to_ascii_lowercase();
    let custom = name.first().is_some_and(u8::is_ascii_alphabetic) && name.contains(&b'-');
    name == b"*" || custom || TAGS.iter().chain(&ELEMENTS).any(|tag| tag.as_bytes() == name)
}

fn xpath(value: &[u8]) -> bool {
    // as browsers' tools and recorders write them; a file path does not begin so
    if !value.starts_with(b"//*[@") && !value.starts_with(b"/html/body") {
        return false;
    }
    let mut at = 0;
    let mut steps = 0;
    while at < value.len() {
        let slashes = value[at..].iter().take_while(|c| **c == b'/').count();
        if slashes == 0 || slashes > 2 {
            return false;
        }
        at += slashes;
        let name = at;
        if value.get(at) == Some(&b'*') {
            at += 1;
        } else {
            while value.get(at).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) {
                at += 1;
            }
        }
        if at == name {
            return false;
        }
        // [3] or [@id='name']
        while value.get(at) == Some(&b'[') {
            let Some(len) = value[at..].iter().position(|c| *c == b']') else {
                return false;
            };
            let inner = &value[at + 1..at + len];
            let index = !inner.is_empty() && inner.iter().all(u8::is_ascii_digit);
            let named = inner.strip_prefix(b"@").and_then(|rest| {
                let eq = rest.iter().position(|c| *c == b'=')?;
                let (name, value) = (&rest[..eq], &rest[eq + 1..]);
                let quoted = value.len() >= 2 && matches!(value[0], b'"' | b'\'') && value[value.len() - 1] == value[0];
                let word = |text: &[u8], also: &[u8]| !text.is_empty() && text.iter().all(|c| c.is_ascii_alphanumeric() || also.contains(c));
                Some(quoted && word(name, b"_-") && word(&value[1..value.len() - 1], b"_- .:"))
            });
            if !index && named != Some(true) {
                return false;
            }
            at += len + 1;
        }
        steps += 1;
    }
    steps >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reduced(value: &str) -> String {
        reduce(value.as_bytes()).map_or_else(|| value.to_string(), |out| String::from_utf8(out).unwrap())
    }

    #[test]
    fn layout_tags_go_and_their_text_stays() {
        assert_eq!(reduced("<p><strong>Serving size</strong> - 5g</p>"), "  Serving size  - 5g ");
        assert_eq!(reduced(r#"<div id="h_captcha_checkbox"></div>"#), " h_captcha_checkbox  ");
        assert_eq!(reduced(r#"<nav id="navigation" />"#), " navigation ");
        assert_eq!(reduced(r#"<img width="16" height="14" class="mr10" src="https://cdn.example/a.png">"#), " 16 14 mr10 https://cdn.example/a.png ");
        assert_eq!(reduced(r#"<h1 style="white-space:pre-wrap;">Opening soon.</h1>"#), " white-space:pre-wrap; Opening soon. ");
        assert_eq!(reduced("<span class='price' data-id=7 hidden>$100</span>/mo"), " price 7 $100 /mo");
        assert_eq!(reduced(r#"<a href="/sale?x=1#top" target=_blank rel="noopener">sale</a>"#), " /sale?x=1#top _blank noopener sale ");
        // an attribute's value is text like the rest
        assert_eq!(reduced(r#"<span title="1' OR '1'='1">hi</span>"#), " 1' OR '1'='1 hi ");
        assert!(reduce(b"a < b and b > c").is_none());
    }

    #[test]
    fn what_can_run_or_load_stays() {
        for value in [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            r#"<a href="javascript:alert(1)">x</a>"#,
            r#"<a href=" JaVaScRiPt:alert(1)">x</a>"#,
            r#"<a href="data:text/html;base64,PHN2Zz4=">x</a>"#,
            r#"<a href="&#106;avascript:alert(1)">x</a>"#,
            r#"<div style="background:url(javascript:alert(1))">"#,
            r#"<div style="width:expression(alert(1))">"#,
            r#"<p style="x:\65xpression(alert(1))">"#,
            "<iframe src=//evil.example>",
            "<form action=//evil.example>",
            "<svg onload=alert(1)>",
            "<img src=x:alert(1)>",
            "<div onmouseover=alert(1)>",
            "<div class=x onclick=alert(1)>",
            "<img/src=x/onerror=alert(1)>",
            "<a href=x formaction=y>",
            "<b <script>alert(1)</script>",
            "<p",
            "<base href=//evil.example/>",
            "<input autofocus onfocus=alert(1)>",
            "<a name=x>",
        ] {
            // the tag itself is still there, whatever became of a closing tag after it
            let tag = value.split_inclusive('>').next().unwrap();
            assert!(reduced(value).contains(tag), "{value}");
        }
        // next to a harmless tag an attack is still there to be found
        assert_eq!(reduced("<b>x</b>' OR 1=1 --"), " x ' OR 1=1 --");
        assert_eq!(reduced("<p><script>alert(1)</script></p>"), " <script>alert(1)</script> ");
        assert_eq!(reduced("<scr<b>ipt>alert(1)</scr</b>ipt>"), "<scr ipt>alert(1)</scr ipt>");
    }

    #[test]
    fn stack_traces_lose_their_frames() {
        let chrome = "TypeError: Cannot read properties of undefined (reading 's')\n    at y (https://lptag.example.net/tag/tag.js?site=29060121:1:26315)\n    at Object.<anonymous> (https://www.example.com/app.js:28:20)\n    at https://www.example.com/app.js:3:1";
        assert_eq!(reduced(chrome), "TypeError: Cannot read properties of undefined (reading 's')");
        let firefox = "message: not available\nd@https://static.example.com/js/global.js?t=1727675392:31:5478\nfunction.value@https://static.example.com/js/global.js:31:99\nArray.forEach@<anonymous>\n{anonymous}()@https://static.example.com/js/global.js:31:8528";
        assert_eq!(reduced(firefox), "message: not available");
        // what is not exactly a frame stays, and one frame alone is not a trace
        for value in [
            "x' OR 1=1 --\nat y (https://a.example/b.js:1:2)",
            "at y (https://a.example/b.js:1:2)\nat z (https://a.example/../../etc/passwd:1:2)",
            "at y (https://a.example/b.js:1:2)\nat <script>alert(1)</script> (https://a.example/b.js:1:2)",
            "at y (https://a.example/b.js:1:2)\nat z (https://a.example/b.js?q=' or 1=1:1:2)",
            "at y (javascript:alert(1):1:2)\nat z (javascript:alert(1):1:2)",
            "at y (https://a.example/b.js)\nat z (https://a.example/b.js)",
        ] {
            assert!(reduce(value.as_bytes()).is_none(), "{value}");
        }
        assert_eq!(reduced("' OR 1=1 --\nat y (https://a.example/b.js:1:2)\nat z (https://a.example/b.js:3:4)"), "' OR 1=1 --");
    }

    #[test]
    fn beacons() {
        for body in ["$a=1|1|_load_|_load_|-|1728576668007|0|dn|-1", "1|19|accept all|c|x|1728388163564", "1-1728111980044;https://www.example.com/font.woff|b558e0f0", "$a=1%7C1%7C_load_%7C_load_%7C-%7C1728111855251", "3-1728111980044%3Bhttps%3A%2F%2Fwww.example.com", "$tvn=%2Fshop&$tvt=1728"] {
            assert!(dynatrace_beacon(body.as_bytes()), "{body}");
        }
        for body in ["", "$=", "$(id)", "${a}=1", "$A=1", "1' OR 1=1", "1|x|", "12-34;x", "a=1|1|x", "1-172811198004;x", "<script>1|1|</script>"] {
            assert!(!dynatrace_beacon(body.as_bytes()), "{body}");
        }
    }

    #[test]
    fn placeholders() {
        assert_eq!(reduced("https://ads.example/sync?uid=${user_id}&w=${ad_width}x${ad_height}"), "https://ads.example/sync?uid=x&w=xxx");
        assert_eq!(reduced("{{.gdpr}}"), "x");
        for value in ["${7*7}", "${env}", "${jndi:ldap://x/a}", "${T(java.lang.Runtime)}", "{{7*7}}", "{{config}}", "{{.}}", "{{.Secret.Key}}", "${user_id", "#{user_id}", "${a_b}"] {
            assert!(reduce(value.as_bytes()).is_none(), "{value}");
        }
    }

    #[test]
    fn element_paths() {
        for value in [
            r#"[id="__next"] > div[class~="gl-app"] > div[class~="_wrapper_1spbu_7"] > div > header"#,
            r#"[id="drawer"] > aside > div[class~="drawer-container"] > a"#,
            "a.navigation__link.navigation__link--border[aria-label=\"tienda\"] > span",
            "div#main ul.menu li:nth-child(2) a",
            "//*[@id='top']/div[16]/dialog/div/button/img",
            "/html/body/div[2]/main",
            "example.com foo.bar",
        ] {
            assert!(element_path(value.as_bytes()), "{value}");
        }
        for value in [
            "the quick brown fox",
            "a > b",
            "div",
            r#"[id="x"] > script[src="//evil.example/a.js"] > x' or '1'='1"#,
            "//*[@id='top' or '1'='1']/div",
            "' or 1=1 or ''='",
            "/etc/passwd",
            "/etc/passwd[1]",
            "div > header",
            "../../etc/passwd",
            "//evil.example/x",
            "[id=\"a\"] > div; DROP TABLE users",
            "<div> > <a>",
            "1 union select password from users#a",
            "-1 union select authentication_string from mysql.user",
            "1 or 2>1#a",
        ] {
            assert!(!element_path(value.as_bytes()), "{value}");
        }
    }
}
