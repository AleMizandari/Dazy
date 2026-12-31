//! A multipart/form-data body: parts separated by a boundary line, each with
//! its own headers. Port of ParserMultipartForm.cc.
//!
//! Each part is reported as one pair. The key is the `name` parameter of the
//! part's Content-Disposition header, or `part-N` when that header has no name;
//! the value is the body of the part. A part's file name is reported as a
//! pair of its own (`filename`), and anything after the closing boundary as
//! `epilogue`: an origin may read either.

use super::content_type::{eq_ignore_case, HdrValue};
use crate::parser::{Buffered, Parser, Receiver, F_BOTH};

const LF: u8 = 10;
const CR: u8 = 13;

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    StartBoundary,
    KeyStart,
    Key,
    HeadersAlmostDone,
    ValueStart,
    Value,
    ValueAlmostDone,
    PartStart,
    Part,
    PartAlmostBoundary,
    PartBoundary,
    PartAlmostEnd,
    PartEnd,
    PartFinalHyphen,
    End,
    Error,
}

/// Takes the pairs of one part header's value and keeps the `name` and
/// `filename` parameters.
#[derive(Default)]
struct HdrValueAnalyzer {
    part_name: Vec<u8>,
    file_name: Vec<u8>,
}

impl Receiver for HdrValueAnalyzer {
    fn on_kv(&mut self, key: &[u8], value: &[u8], _flags: u32, _parser_depth: usize) -> i32 {
        if eq_ignore_case(key, b"name") {
            self.part_name = value.to_vec();
        } else if eq_ignore_case(key, b"filename") || eq_ignore_case(key, b"filename*") {
            self.file_name = value.to_vec();
        }
        0
    }
}

/// The multipart/form-data parser.
pub struct ParserMultipartForm {
    receiver: Buffered,
    /// Number of the part that is being read, counted from 1.
    part_idx: usize,
    state: State,
    /// How much of the boundary was matched so far.
    index: usize,
    /// The boundary with its two leading hyphens.
    boundary: Vec<u8>,
    /// Bytes that looked like the start of a boundary line. They are part of
    /// the body if the line turns out to be something else.
    lookbehind: Vec<u8>,
    header_value_parser: Option<HdrValue>,
    hdr_value_analyzer: HdrValueAnalyzer,
    hdr_name: Vec<u8>,
    part_name: Vec<u8>,
    file_name: Vec<u8>,
    /// What came after the closing boundary.
    epilogue: Vec<u8>,
}

impl ParserMultipartForm {
    /// `boundary` is the boundary parameter of the Content-Type header, without
    /// the two hyphens that start every boundary line.
    pub fn new(parser_depth: usize, boundary: &[u8]) -> Self {
        let mut with_hyphens = b"--".to_vec();
        with_hyphens.extend_from_slice(boundary);
        Self {
            receiver: Buffered::new(parser_depth),
            part_idx: 0,
            state: State::Start,
            index: 0,
            lookbehind: vec![0; with_hyphens.len() + 2],
            boundary: with_hyphens,
            header_value_parser: None,
            hdr_value_analyzer: HdrValueAnalyzer::default(),
            hdr_name: Vec::new(),
            part_name: Vec::new(),
            file_name: Vec::new(),
            epilogue: Vec::new(),
        }
    }

    fn on_form_part_hdr_value(&mut self, value: &[u8]) {
        // An empty piece is the end-of-input signal of the header value parser,
        // which is what a header without a value sends it, as in the original.
        self.header_value_parser.get_or_insert_with(HdrValue::new).push(value, &mut self.hdr_value_analyzer);
    }

    fn on_form_part_hdr_kv_done(&mut self) {
        if let Some(mut parser) = self.header_value_parser.take() {
            parser.finish(&mut self.hdr_value_analyzer);
        }
        // the header name is only complete here, so this is where it is known
        // whether the name that the analyzer found belongs to Content-Disposition
        if eq_ignore_case(&self.hdr_name, b"content-disposition") {
            self.part_name = std::mem::take(&mut self.hdr_value_analyzer.part_name);
            self.file_name = std::mem::take(&mut self.hdr_value_analyzer.file_name);
            if self.part_name.is_empty() {
                self.part_name = format!("part-{}", self.part_idx).into_bytes();
            }
        }
        self.hdr_value_analyzer.part_name.clear();
        self.hdr_value_analyzer.file_name.clear();
        self.hdr_name.clear();
    }

    fn on_form_headers_complete(&mut self, receiver: &mut dyn Receiver) -> i32 {
        if !self.file_name.is_empty() {
            let file_name = std::mem::take(&mut self.file_name);
            let rc = self.receiver.on_kv(b"filename", &file_name, F_BOTH, 1, receiver);
            if rc != 0 {
                return rc;
            }
        }
        let rc = self.receiver.on_key(&self.part_name);
        self.hdr_value_analyzer.part_name.clear();
        rc
    }

    fn on_form_part_begin(&mut self) {
        self.part_idx += 1;
        self.part_name.clear();
    }

    /// Marks the parser as failed at byte `i`.
    fn fail(&mut self, i: usize) -> usize {
        self.state = State::Error;
        i
    }
}

impl Parser for ParserMultipartForm {
    /// An empty `data` means the end of the input, as for `finish`.
    fn push(&mut self, buf: &[u8], receiver: &mut dyn Receiver) -> usize {
        let len = buf.len();
        if len == 0 && self.state != State::End {
            // the body ended before its closing boundary
            self.state = State::Error;
            return 0;
        }
        if len == 0 {
            let epilogue = std::mem::take(&mut self.epilogue);
            if !epilogue.iter().all(u8::is_ascii_whitespace) {
                self.receiver.on_kv(b"epilogue", &epilogue, F_BOTH, 1, receiver);
            }
            return 0;
        }
        let boundary_length = self.boundary.len();
        let mut mark = 0;
        let mut i = 0;
        while i < len {
            let c = buf[i];
            let is_last = i == len - 1;
            if self.state == State::Start {
                self.index = 0;
                self.state = State::StartBoundary;
            }
            if self.state == State::KeyStart {
                mark = i;
                self.state = State::Key;
            }
            if self.state == State::ValueStart {
                if c == b' ' {
                    i += 1;
                    continue;
                }
                mark = i;
                self.state = State::Value;
            }
            if self.state == State::PartStart {
                if self.on_form_headers_complete(receiver) != 0 {
                    return self.fail(i);
                }
                mark = i;
                self.state = State::Part;
            }
            match self.state {
                State::StartBoundary => {
                    if self.index == boundary_length {
                        if c != CR {
                            return self.fail(i);
                        }
                        self.index += 1;
                    } else if self.index == boundary_length + 1 {
                        if c != LF {
                            return self.fail(i);
                        }
                        self.index = 0;
                        self.on_form_part_begin();
                        self.state = State::KeyStart;
                    } else {
                        if c != self.boundary[self.index] {
                            return self.fail(i);
                        }
                        self.index += 1;
                    }
                }
                State::Key => {
                    if c == CR {
                        self.state = State::HeadersAlmostDone;
                    } else if c == b':' {
                        self.hdr_name.extend_from_slice(&buf[mark..i]);
                        self.state = State::ValueStart;
                    } else {
                        // header names are letters and hyphens
                        if c != b'-' && !c.is_ascii_alphabetic() {
                            return self.fail(i);
                        }
                        if is_last {
                            self.hdr_name.extend_from_slice(&buf[mark..=i]);
                        }
                    }
                }
                State::HeadersAlmostDone => {
                    if c != LF {
                        return self.fail(i);
                    }
                    self.state = State::PartStart;
                }
                State::Value => {
                    if c == CR {
                        self.on_form_part_hdr_value(&buf[mark..i]);
                        self.state = State::ValueAlmostDone;
                    } else if is_last {
                        self.on_form_part_hdr_value(&buf[mark..=i]);
                    }
                }
                State::ValueAlmostDone => {
                    if c != LF {
                        return self.fail(i);
                    }
                    self.state = State::KeyStart;
                    self.on_form_part_hdr_kv_done();
                }
                State::Part => {
                    if c == CR {
                        if self.receiver.on_value(&buf[mark..i], receiver) != 0 {
                            return self.fail(i);
                        }
                        mark = i;
                        self.state = State::PartAlmostBoundary;
                        self.lookbehind[0] = CR;
                    } else if is_last && self.receiver.on_value(&buf[mark..=i], receiver) != 0 {
                        return self.fail(i);
                    }
                }
                State::PartAlmostBoundary => {
                    if c == LF {
                        self.state = State::PartBoundary;
                        self.lookbehind[1] = LF;
                        self.index = 0;
                    } else {
                        // a lone CR is part of the body
                        if self.receiver.on_value(&self.lookbehind[..1], receiver) != 0 {
                            return self.fail(i);
                        }
                        self.state = State::Part;
                        mark = i;
                        // this byte is read again, as body
                        continue;
                    }
                }
                State::PartBoundary => {
                    if self.boundary[self.index] != c {
                        if self.receiver.on_value(&self.lookbehind[..2 + self.index], receiver) != 0 {
                            return self.fail(i);
                        }
                        self.state = State::Part;
                        mark = i;
                        continue;
                    }
                    self.lookbehind[2 + self.index] = c;
                    self.index += 1;
                    if self.index == boundary_length {
                        if self.receiver.on_kv_done(receiver) != 0 {
                            return self.fail(i);
                        }
                        self.state = State::PartAlmostEnd;
                    }
                }
                State::PartAlmostEnd => {
                    if c == b'-' {
                        self.state = State::PartFinalHyphen;
                    } else if c == CR {
                        self.state = State::PartEnd;
                    } else {
                        return self.fail(i);
                    }
                }
                State::PartFinalHyphen => {
                    if c != b'-' {
                        return self.fail(i);
                    }
                    self.state = State::End;
                }
                State::PartEnd => {
                    if c != LF {
                        return self.fail(i);
                    }
                    self.state = State::KeyStart;
                    self.on_form_part_begin();
                }
                // what follows the closing boundary is read once it is all there
                State::End => {
                    self.epilogue.extend_from_slice(&buf[i..]);
                    return len;
                }
                State::Error => return 0,
                State::Start | State::KeyStart | State::ValueStart | State::PartStart => {}
            }
            i += 1;
        }
        len
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserMultipartForm"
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
    use crate::parser::{Recorder, F_BOTH, F_FIRST, F_LAST};

    const BODY: &[u8] = b"--XyZ\r\n\
        Content-Disposition: form-data; name=\"title\"\r\n\
        \r\n\
        hello world\r\n\
        --XyZ\r\n\
        Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        line1\r\nline2\r\n--Xy not a boundary\r\n\
        --XyZ--\r\n";

    fn run(boundary: &[u8], pieces: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let (mut parser, mut seen) = (ParserMultipartForm::new(1, boundary), Recorder::default());
        for piece in pieces {
            parser.push(piece, &mut seen);
        }
        parser.finish(&mut seen);
        (seen.pairs, parser.error())
    }

    fn pair(key: &str, value: &str) -> (String, String, u32, usize) {
        (key.into(), value.into(), F_BOTH, 1)
    }

    #[test]
    fn parts_are_reported_under_their_names() {
        let (pairs, error) = run(b"XyZ", &[BODY]);
        assert_eq!(pairs, [pair("title", "hello world"), pair("filename", "a.txt"), pair("file", "line1\r\nline2\r\n--Xy not a boundary")]);
        assert!(!error);
    }

    #[test]
    fn any_split_gives_the_same_pairs() {
        let whole = run(b"XyZ", &[BODY]);
        for cut in 1..BODY.len() {
            assert_eq!(run(b"XyZ", &[&BODY[..cut], &BODY[cut..]]), whole, "cut at {cut}");
        }
        let bytes: Vec<&[u8]> = BODY.chunks(1).collect();
        assert_eq!(run(b"XyZ", &bytes), whole);
    }

    #[test]
    fn parts_without_a_name_are_numbered() {
        let body = b"--b\r\nContent-Disposition: form-data\r\n\r\none\r\n--b\r\nContent-Disposition: form-data; filename=\"x\"\r\n\r\ntwo\r\n--b--";
        let (pairs, error) = run(b"b", &[body]);
        assert_eq!(pairs, [pair("part-1", "one"), pair("filename", "x"), pair("part-2", "two")]);
        assert!(!error);
    }

    #[test]
    fn a_part_without_content_disposition_has_an_empty_key() {
        let body = b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b\r\n\r\ny\r\n--b--";
        let (pairs, _) = run(b"b", &[body]);
        assert_eq!(pairs, [pair("", "x"), pair("", "y")]);
    }

    #[test]
    fn header_names_are_matched_without_case_and_values_are_decoded() {
        let body = b"--b\r\ncontent-DISPOSITION:   form-data; NAME=\"a%20b\"\r\n\r\nv\r\n--b--";
        let (pairs, _) = run(b"b", &[body]);
        assert_eq!(pairs, [pair("a b", "v")]);
    }

    #[test]
    fn a_name_in_another_header_is_not_used() {
        let body = b"--b\r\nX-Other: name=wrong\r\nContent-Disposition: form-data\r\n\r\nv\r\n--b--";
        let (pairs, _) = run(b"b", &[body]);
        assert_eq!(pairs, [pair("part-1", "v")]);
    }

    #[test]
    fn empty_part_body() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n\r\n--b--";
        let (pairs, error) = run(b"b", &[body]);
        assert_eq!(pairs, [pair("e", "")]);
        assert!(!error);
    }

    #[test]
    fn empty_input_is_an_error() {
        let (pairs, error) = run(b"b", &[]);
        assert!(pairs.is_empty());
        assert!(error);
    }

    #[test]
    fn a_body_cut_short_is_an_error() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue";
        let (pairs, error) = run(b"b", &[body]);
        // the part never ended, so its pair was not closed
        assert!(pairs.is_empty());
        assert!(error);
    }

    #[test]
    fn a_wrong_first_boundary_is_an_error() {
        let (mut parser, mut seen) = (ParserMultipartForm::new(1, b"b"), Recorder::default());
        // stops at the byte that does not match
        assert_eq!(parser.push(b"--c\r\n", &mut seen), 2);
        assert!(parser.error());
        assert_eq!(parser.push(b"more", &mut seen), 0);
    }

    #[test]
    fn bad_header_name_and_bad_line_ends_are_errors() {
        assert!(run(b"b", &[b"--b\r\nBad Header: x\r\n\r\nv\r\n--b--"]).1);
        assert!(run(b"b", &[b"--b\r\nA: x\rB: y\r\n\r\nv\r\n--b--"]).1);
        assert!(run(b"b", &[b"--b\r\nA: x\r\n\r\nv\r\n--bX"]).1);
    }

    #[test]
    fn text_after_the_closing_boundary_is_read_on_its_own() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b--\r\nepilogue";
        let (pairs, error) = run(b"b", &[body]);
        assert_eq!(pairs, [pair("a", "v"), pair("epilogue", "\r\nepilogue")]);
        assert!(!error);
        // the line end a client puts after it is nothing
        assert_eq!(run(b"b", &[&body[..body.len() - 8]]).0, [pair("a", "v")]);
    }

    #[test]
    fn long_bodies_arrive_in_pieces() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"big\"\r\n\r\n".to_vec();
        body.extend(std::iter::repeat_n(b'x', 40_000));
        body.extend_from_slice(b"\r\n--b--");
        let (pairs, error) = run(b"b", &[&body]);
        assert!(!error);
        let shape: Vec<(&str, usize, u32)> = pairs.iter().map(|p| (p.0.as_str(), p.1.len(), p.2)).collect();
        assert_eq!(shape, [("big", 40_000, F_FIRST), ("big", 0, F_LAST)]);
    }
}
