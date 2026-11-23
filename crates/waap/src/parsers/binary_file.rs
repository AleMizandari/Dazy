//! Skips over an image or a PDF. Port of ParserBinaryFile.cc.
//!
//! Nothing inside such a file is scanned. The parser only checks that the file
//! really ends the way its format ends (or, for base64, that it is all base64
//! up to the padding) and then reports one empty value under the key
//! `BinaryFileSkip`. Anything else is an error, so that the content gets
//! looked at by other means.

use crate::parser::{Buffered, Parser, Receiver};
use crate::parsers::util::{BinaryFileType, find};
use crate::unescape::is_alpha_ascii_fast;

/// Input shorter than this is not taken for a file.
const MIN_HEADER_LOOKUP: usize = 16;
/// The file signature has to start within this many bytes.
const MAX_HEADER_LOOKUP: usize = 64;
/// The end marker is searched in this many bytes at the end of a buffer.
const MAX_TAIL_LOOKUP: usize = 20;

const KEY: &[u8] = b"BinaryFileSkip";

/// First and last bytes of each format, in the order of `BinaryFileType`.
const HEAD_TAIL: [(BinaryFileType, &[u8], &[u8]); 3] = [
    (BinaryFileType::Png, b"\x89PNG\r\n\x1a\n", b"IEND\xae\x42\x60\x82"),
    (BinaryFileType::Jpeg, b"\xff\xd8\xff", b"\xff\xd9"),
    (BinaryFileType::Pdf, b"%PDF-", b"%%EOF"),
];

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Body,
    End,
    Error,
}

pub struct ParserBinaryFile {
    out: Buffered,
    state: State,
    is_base64: bool,
    file_type: BinaryFileType,
}

impl ParserBinaryFile {
    pub fn new(parser_depth: usize, is_base64: bool, file_type: BinaryFileType) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, is_base64, file_type }
    }

    /// Tells which known file format `buf` starts with, if any.
    pub fn detect_binary_file_header(buf: &[u8]) -> BinaryFileType {
        if buf.len() < MIN_HEADER_LOOKUP {
            return BinaryFileType::None;
        }
        let search = &buf[..buf.len().min(MAX_HEADER_LOOKUP)];
        for (file_type, head, _) in HEAD_TAIL {
            if let Some(pos) = find(search, head) {
                // the first signature found decides, even when too little follows it
                return if buf.len() - pos >= MIN_HEADER_LOOKUP { file_type } else { BinaryFileType::None };
            }
        }
        BinaryFileType::None
    }

    fn skip_pair(&mut self, receiver: &mut dyn Receiver) -> bool {
        if self.out.on_key(KEY) != 0 || self.out.on_value(b"", receiver) != 0 {
            self.state = State::Error;
            return false;
        }
        true
    }
}

impl Parser for ParserBinaryFile {
    /// An empty `data` means the end of the input, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if self.state == State::Error {
            return 0;
        }
        if data.is_empty() {
            if self.state == State::End {
                self.out.on_kv_done(receiver);
            } else if self.is_base64 {
                // base64 without padding has no end marker to wait for
                if self.skip_pair(receiver) {
                    self.out.on_kv_done(receiver);
                }
            } else {
                self.state = State::Error;
            }
            return 0;
        }

        let Some(&(_, _, tail)) = HEAD_TAIL.iter().find(|entry| entry.0 == self.file_type) else {
            self.state = State::Error;
            return 0;
        };

        if self.state != State::End {
            self.state = State::Body;
            if self.is_base64 {
                let mut padding_found = false;
                for &c in data {
                    if c == b'=' {
                        padding_found = true;
                        break;
                    }
                    if !(is_alpha_ascii_fast(c) || c.is_ascii_digit() || c == b'/' || c == b'+') {
                        self.state = State::Error;
                        return 0;
                    }
                }
                if !padding_found {
                    return data.len();
                }
            } else {
                let tail_lookup_offset = data.len().saturating_sub(MAX_TAIL_LOOKUP);
                if find(&data[tail_lookup_offset..], tail).is_none() {
                    return data.len();
                }
            }
            self.state = State::End;
        }

        // Every buffer that arrives from the end marker on adds the key once more.
        if !self.skip_pair(receiver) {
            return 0;
        }
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserBinaryFile"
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
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    fn parse(is_base64: bool, file_type: BinaryFileType, chunks: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let mut parser = ParserBinaryFile::new(TEST_DEPTH, is_base64, file_type);
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nxxxxxxxxxxxxxxxxIEND\xaeB`\x82";

    #[test]
    fn a_complete_file_is_skipped() {
        assert_eq!(parse(false, BinaryFileType::Png, &[PNG]), (vec![pair("BinaryFileSkip", "")], false));
        assert_eq!(parse(false, BinaryFileType::Pdf, &[b"%PDF-1.4 body %%EOF\n"]), (vec![pair("BinaryFileSkip", "")], false));
    }

    #[test]
    fn the_end_marker_is_only_found_inside_one_buffer() {
        let (head, tail) = PNG.split_at(20);
        assert_eq!(parse(false, BinaryFileType::Png, &[head, tail]), (vec![pair("BinaryFileSkip", "")], false));
        let (head, tail) = PNG.split_at(PNG.len() - 2);
        assert_eq!(parse(false, BinaryFileType::Png, &[head, tail]), (vec![], true));
    }

    #[test]
    fn buffers_after_the_end_repeat_the_key() {
        assert_eq!(parse(false, BinaryFileType::Png, &[PNG, b"more"]), (vec![pair("BinaryFileSkipBinaryFileSkip", "")], false));
    }

    #[test]
    fn the_end_marker_has_to_be_in_the_last_twenty_bytes() {
        let mut jpeg = b"\xff\xd8\xffxxxxxxxxxxxx\xff\xd9".to_vec();
        jpeg.extend_from_slice(&[b'x'; 18]);
        assert_eq!(parse(false, BinaryFileType::Jpeg, &[&jpeg]), (vec![pair("BinaryFileSkip", "")], false));
        jpeg.push(b'x');
        assert_eq!(parse(false, BinaryFileType::Jpeg, &[&jpeg]), (vec![], true));
    }

    #[test]
    fn an_incomplete_or_unknown_file_is_an_error() {
        assert_eq!(parse(false, BinaryFileType::Pdf, &[b"%PDF-1.4 body"]), (vec![], true));
        assert_eq!(parse(false, BinaryFileType::None, &[b"%PDF-1.4 body %%EOF"]), (vec![], true));
        assert_eq!(parse(false, BinaryFileType::Png, &[]), (vec![], true));
    }

    #[test]
    fn base64_ends_at_the_padding_or_at_the_end() {
        assert_eq!(parse(true, BinaryFileType::Png, &[b"iVBORw0KGgoAAAA"]), (vec![pair("BinaryFileSkip", "")], false));
        assert_eq!(parse(true, BinaryFileType::Png, &[b"iVBORw0KGgo", b"AAAA==", b"zzz"]), (vec![pair("BinaryFileSkipBinaryFileSkip", "")], false));
        assert_eq!(parse(true, BinaryFileType::Png, &[]), (vec![pair("BinaryFileSkip", "")], false));
        assert_eq!(parse(true, BinaryFileType::Png, &[b"iVBOR w0K"]), (vec![], true));
    }

    #[test]
    fn push_returns_what_it_took() {
        let mut seen = crate::parser::Recorder::default();
        let mut parser = ParserBinaryFile::new(TEST_DEPTH, false, BinaryFileType::Png);
        assert_eq!(parser.push(PNG, &mut seen), PNG.len());
        let mut parser = ParserBinaryFile::new(TEST_DEPTH, true, BinaryFileType::Png);
        assert_eq!(parser.push(b"a b", &mut seen), 0);
        assert_eq!(parser.push(b"ab", &mut seen), 0);
    }

    #[test]
    fn file_types_are_detected_by_their_first_bytes() {
        let detect = ParserBinaryFile::detect_binary_file_header;
        assert_eq!(detect(PNG), BinaryFileType::Png);
        assert_eq!(detect(b"\xff\xd8\xff0123456789abcdef"), BinaryFileType::Jpeg);
        assert_eq!(detect(b"junk %PDF-1.4 0123456789"), BinaryFileType::Pdf);
        // too short, too little after the signature, signature too far in
        assert_eq!(detect(b"%PDF-1.4"), BinaryFileType::None);
        assert_eq!(detect(b"0123456789 %PDF-1.4"), BinaryFileType::None);
        let mut late = vec![b' '; 60];
        late.extend_from_slice(b"%PDF-1.4 0123456789abcdef");
        assert_eq!(detect(&late), BinaryFileType::None);
        late.drain(..1);
        assert_eq!(detect(&late), BinaryFileType::Pdf);
        // PNG is tried first, wherever the signatures are
        assert_eq!(detect(b"%PDF-\x89PNG\r\n\x1a\n0123456789abcdef"), BinaryFileType::Png);
        assert_eq!(detect(b""), BinaryFileType::None);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserBinaryFile::new(0, false, BinaryFileType::Png);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserBinaryFile", 1, false));
    }
}
