//! Skips over a PDF file. Port of ParserPDF.cc.
//!
//! Nothing inside the file is scanned. If the input ends with `%%EOF`,
//! possibly followed by line ends, spaces or zero bytes, one empty value is
//! reported under the key `PDF`; otherwise the input was not a complete PDF
//! and that is an error.

use crate::parser::{Buffered, Parser, Receiver};

/// The end marker is searched in this many bytes at the end of a buffer.
const MAX_PDF_TAIL_LOOKUP: usize = 20;
const PDF_TAIL: &[u8] = b"%%EOF";

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Body,
    Error,
}

pub struct ParserPdf {
    out: Buffered,
    state: State,
    /// How much of the end marker, and of the padding after it, was matched.
    tail_offset: usize,
}

impl ParserPdf {
    pub fn new(parser_depth: usize) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, tail_offset: 0 }
    }
}

impl Parser for ParserPdf {
    /// An empty `data` means the end of the input, as in the original.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if self.state == State::Error {
            return 0;
        }
        if data.is_empty() {
            if self.state == State::Body && self.tail_offset >= PDF_TAIL.len() {
                if self.out.on_key(b"PDF") != 0 || self.out.on_value(b"", receiver) != 0 {
                    self.state = State::Error;
                    return 0;
                }
                self.out.on_kv_done(receiver);
            } else {
                self.state = State::Error;
            }
            return 0;
        }

        self.state = State::Body;
        let mut i = data.len().saturating_sub(MAX_PDF_TAIL_LOOKUP);
        while i < data.len() {
            let c = data[i];
            if self.tail_offset < PDF_TAIL.len() {
                if c == PDF_TAIL[self.tail_offset] {
                    self.tail_offset += 1;
                } else {
                    self.tail_offset = 0;
                }
            } else if matches!(c, b'\r' | b'\n' | b' ' | 0) {
                self.tail_offset += 1;
            } else {
                // not padding: this byte may start a new end marker
                self.tail_offset = 0;
                continue;
            }
            i += 1;
        }
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
    }

    fn name(&self) -> &'static str {
        "ParserPDF"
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

    fn parse(chunks: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let mut parser = ParserPdf::new(TEST_DEPTH);
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    fn skipped() -> (Vec<(String, String, u32, usize)>, bool) {
        (vec![pair("PDF", "")], false)
    }

    #[test]
    fn a_complete_file_is_skipped() {
        assert_eq!(parse(&[b"%PDF-1.7 stuff %%EOF"]), skipped());
        assert_eq!(parse(&[b"%PDF-1.7 stuff %%EOF\r\n\x00 "]), skipped());
        assert_eq!(parse(&[b"%PDF-1.7 stuff %%EOF\n%%EOF"]), skipped());
    }

    #[test]
    fn the_end_marker_may_span_buffers() {
        assert_eq!(parse(&[b"%PDF-1.7 stuff %%E", b"OF\n", b"\n"]), skipped());
        let bytes: Vec<&[u8]> = b"%PDF-1.7 stuff %%EOF\n".chunks(1).collect();
        assert_eq!(parse(&bytes), skipped());
    }

    #[test]
    fn anything_else_at_the_end_is_an_error() {
        assert_eq!(parse(&[b"%PDF-1.7 stuff"]), (vec![], true));
        assert_eq!(parse(&[b"%PDF-1.7 stuff %%EOF\nx"]), (vec![], true));
        // a third percent sign does not start the marker over
        assert_eq!(parse(&[b"%PDF-1.7 stuff %%%EOF"]), (vec![], true));
        assert_eq!(parse(&[]), (vec![], true));
    }

    #[test]
    fn only_the_last_twenty_bytes_of_a_buffer_are_looked_at() {
        let mut padded = b"%%EOF".to_vec();
        padded.extend_from_slice(&[b' '; 15]);
        assert_eq!(parse(&[&padded]), skipped());
        padded.push(b' ');
        assert_eq!(parse(&[&padded]), (vec![], true));
    }

    #[test]
    fn push_returns_what_it_took() {
        let (mut parser, mut seen) = (ParserPdf::new(TEST_DEPTH), crate::parser::Recorder::default());
        assert_eq!(parser.push(b"%PDF-1.7", &mut seen), 8);
        parser.finish(&mut seen);
        assert!(parser.error());
        assert_eq!(parser.push(b"%%EOF", &mut seen), 0);
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserPdf::new(0);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserPDF", 1, false));
    }
}
