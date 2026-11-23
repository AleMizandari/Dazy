//! Unpacks gzip (or zlib) compressed data and reports what was inside as one
//! value under the key `gzip`. Port of ParserGzip.cc, and of the part of
//! compression_utils.cc it uses.
//!
//! The original hands the data to zlib's `inflate`, set up to accept both a
//! gzip and a zlib wrapper. Here the wrapper is read by hand, with the checks
//! zlib makes, and the compressed data inside goes through `flate2`. The
//! input has to be exactly one complete stream: data after its end, or an end
//! that never comes, is an error.

use crate::parser::{Buffered, Parser, Receiver};
use flate2::{Crc, Decompress, FlushDecompress, Status};

/// The header flags of RFC 1952.
const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;
const RESERVED: u8 = 0xe0;

/// The original unpacks into a buffer of this size, again and again.
const WORK_SPACE: usize = 4096;
/// How often in one piece of input the decompressor may come back empty-handed.
const MAX_RETRIES: u32 = 3;

/// Where in the stream the next byte belongs.
#[derive(Clone, Copy, PartialEq)]
enum Stage {
    /// The first two bytes, which tell gzip from zlib.
    Magic,
    /// Method, flags, time, extra flags and system.
    GzipFixed,
    GzipExtraLen,
    GzipExtra(usize),
    GzipName,
    GzipComment,
    GzipHeaderCrc,
    /// The four bytes that name the preset dictionary of a zlib stream.
    ZlibDictId,
    /// The compressed data.
    Body,
    /// The checksum of the unpacked data and, in gzip, its length.
    Trailer,
    Done,
}

/// The stream is damaged.
struct Corrupt;

/// The checksum of a zlib stream.
struct Adler32 {
    a: u32,
    b: u32,
}

impl Adler32 {
    fn update(&mut self, data: &[u8]) {
        // short enough runs that the sums cannot overflow before the modulo
        for run in data.chunks(5552) {
            for &byte in run {
                self.a += u32::from(byte);
                self.b += self.a;
            }
            self.a %= 65521;
            self.b %= 65521;
        }
    }

    fn sum(&self) -> u32 {
        self.b << 16 | self.a
    }
}

struct Inflater {
    stage: Stage,
    /// The stream has the gzip wrapper, not the zlib one.
    gzip: bool,
    /// Bytes of a header or trailer field that is not complete yet.
    held: Vec<u8>,
    flags: u8,
    /// Gzip: over the header while that is read, then over the unpacked data.
    crc: Crc,
    /// Zlib: over the unpacked data.
    adler: Adler32,
    inflate: Decompress,
}

impl Inflater {
    fn new() -> Self {
        Self {
            stage: Stage::Magic,
            gzip: false,
            held: Vec::new(),
            flags: 0,
            crc: Crc::new(),
            adler: Adler32 { a: 1, b: 0 },
            inflate: Decompress::new(false),
        }
    }

    /// Moves input into `held` until that has `want` bytes. False if the input
    /// ran out first.
    fn hold(&mut self, input: &mut &[u8], want: usize) -> bool {
        let take = (want - self.held.len()).min(input.len());
        self.held.extend_from_slice(&input[..take]);
        *input = &input[take..];
        self.held.len() == want
    }

    /// Goes on to what follows the header field with the flag `done`. The
    /// optional fields come in a fixed order, and the data after the last.
    fn field_done(&mut self, done: u8) {
        let order = [(FEXTRA, Stage::GzipExtraLen), (FNAME, Stage::GzipName), (FCOMMENT, Stage::GzipComment), (FHCRC, Stage::GzipHeaderCrc)];
        let from = order.iter().position(|field| field.0 == done).map_or(0, |at| at + 1);
        self.stage = order[from..].iter().find(|field| self.flags & field.0 != 0).map_or(Stage::Body, |field| field.1);
        if self.stage == Stage::Body {
            // from here on the checksum is that of the unpacked data
            self.crc.reset();
        }
    }

    /// Runs the decompressor the way the original does: as long as there is
    /// input, not as long as there is output. What does not fit in the last
    /// round comes out with the next input. Returns how much input was taken
    /// and whether the compressed data ended.
    fn run(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<(usize, bool), Corrupt> {
        let mut work_space = [0; WORK_SPACE];
        let (mut taken, mut retries) = (0, 0);
        while taken < input.len() {
            let (in_before, out_before) = (self.inflate.total_in(), self.inflate.total_out());
            let status = self.inflate.decompress(&input[taken..], &mut work_space, FlushDecompress::None).map_err(|_| Corrupt)?;
            if status == Status::BufError {
                return Err(Corrupt);
            }
            taken += (self.inflate.total_in() - in_before) as usize;
            let unpacked = (self.inflate.total_out() - out_before) as usize;
            if unpacked != 0 {
                output.extend_from_slice(&work_space[..unpacked]);
            } else {
                retries += 1;
                if retries > MAX_RETRIES {
                    return Err(Corrupt);
                }
            }
            if status == Status::StreamEnd {
                return Ok((taken, true));
            }
        }
        Ok((taken, false))
    }

    /// Takes more of the stream and appends what it unpacks to `output`.
    /// Returns whether the stream is complete; input after that is ignored.
    fn feed(&mut self, mut input: &[u8], output: &mut Vec<u8>) -> Result<bool, Corrupt> {
        loop {
            if self.stage == Stage::Done {
                return Ok(true);
            }
            if input.is_empty() {
                return Ok(false);
            }
            match self.stage {
                Stage::Magic => {
                    if !self.hold(&mut input, 2) {
                        continue;
                    }
                    let (first, second) = (self.held[0], self.held[1]);
                    if (first, second) == (0x1f, 0x8b) {
                        self.gzip = true;
                        self.crc.update(&self.held);
                        self.stage = Stage::GzipFixed;
                    } else {
                        // zlib: check bits, deflate method, window size
                        let check = u32::from(first) << 8 | u32::from(second);
                        if !check.is_multiple_of(31) || first & 0x0f != 8 || first >> 4 > 7 {
                            return Err(Corrupt);
                        }
                        self.stage = if second & 0x20 != 0 { Stage::ZlibDictId } else { Stage::Body };
                    }
                    self.held.clear();
                }
                Stage::GzipFixed => {
                    let complete = self.hold(&mut input, 8);
                    // method and flags are checked as soon as both are there
                    if self.held.len() >= 2 && (self.held[0] != 8 || self.held[1] & RESERVED != 0) {
                        return Err(Corrupt);
                    }
                    if complete {
                        self.flags = self.held[1];
                        self.crc.update(&self.held);
                        self.held.clear();
                        self.field_done(0);
                    }
                }
                Stage::GzipExtraLen => {
                    if self.hold(&mut input, 2) {
                        self.crc.update(&self.held);
                        let len = usize::from(self.held[0]) | usize::from(self.held[1]) << 8;
                        self.held.clear();
                        self.stage = Stage::GzipExtra(len);
                    }
                }
                Stage::GzipExtra(left) => {
                    let skip = left.min(input.len());
                    self.crc.update(&input[..skip]);
                    input = &input[skip..];
                    if left == skip {
                        self.field_done(FEXTRA);
                    } else {
                        self.stage = Stage::GzipExtra(left - skip);
                    }
                }
                Stage::GzipName | Stage::GzipComment => {
                    // a text that ends with a zero byte
                    let end = input.iter().position(|&c| c == 0);
                    let skip = end.map_or(input.len(), |at| at + 1);
                    self.crc.update(&input[..skip]);
                    input = &input[skip..];
                    if end.is_some() {
                        self.field_done(if self.stage == Stage::GzipName { FNAME } else { FCOMMENT });
                    }
                }
                Stage::GzipHeaderCrc => {
                    if self.hold(&mut input, 2) {
                        let stored = u32::from(self.held[0]) | u32::from(self.held[1]) << 8;
                        if stored != self.crc.sum() & 0xffff {
                            return Err(Corrupt);
                        }
                        self.held.clear();
                        self.field_done(FHCRC);
                    }
                }
                Stage::ZlibDictId => {
                    // there is no dictionary to give, but zlib only says so
                    // once it has read which one is asked for
                    if self.hold(&mut input, 4) {
                        return Err(Corrupt);
                    }
                }
                Stage::Body => {
                    let unpacked_from = output.len();
                    let (taken, ended) = self.run(input, output)?;
                    if self.gzip {
                        self.crc.update(&output[unpacked_from..]);
                    } else {
                        self.adler.update(&output[unpacked_from..]);
                    }
                    input = &input[taken..];
                    if ended {
                        self.stage = Stage::Trailer;
                    }
                }
                Stage::Trailer => {
                    let complete = self.hold(&mut input, if self.gzip { 8 } else { 4 });
                    let field = |at: usize| [self.held[at], self.held[at + 1], self.held[at + 2], self.held[at + 3]];
                    if self.gzip {
                        // the checksum is checked as soon as it is there
                        if self.held.len() >= 4 && u32::from_le_bytes(field(0)) != self.crc.sum() {
                            return Err(Corrupt);
                        }
                        if complete && u32::from_le_bytes(field(4)) != self.inflate.total_out() as u32 {
                            return Err(Corrupt);
                        }
                    } else if complete && u32::from_be_bytes(field(0)) != self.adler.sum() {
                        return Err(Corrupt);
                    }
                    if complete {
                        self.stage = Stage::Done;
                    }
                }
                Stage::Done => {}
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Forward,
    Done,
    Error,
}

pub struct ParserGzip {
    out: Buffered,
    state: State,
    stream: Inflater,
}

impl ParserGzip {
    pub fn new(parser_depth: usize) -> Self {
        Self { out: Buffered::new(parser_depth), state: State::Start, stream: Inflater::new() }
    }
}

impl Parser for ParserGzip {
    /// An empty `data` flushes what was unpacked so far. Unlike `finish` it
    /// does not check that the stream was complete.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize {
        if data.is_empty() {
            // nothing is reported when nothing was ever pushed
            if self.state != State::Start && self.out.on_kv_done(receiver) != 0 {
                self.state = State::Error;
            }
            return 0;
        }

        if self.state == State::Start {
            if self.out.on_key(b"gzip") != 0 {
                self.state = State::Error;
                return 0;
            }
            self.state = State::Forward;
        }
        match self.state {
            State::Forward => {
                let mut unpacked = Vec::new();
                match self.stream.feed(data, &mut unpacked) {
                    // what a damaged piece unpacked to before the damage is dropped
                    Err(Corrupt) => self.state = State::Error,
                    Ok(complete) => {
                        if !unpacked.is_empty() && self.out.on_value(&unpacked, receiver) != 0 {
                            self.state = State::Error;
                        } else if complete {
                            self.state = State::Done;
                        }
                    }
                }
                data.len()
            }
            // data after the end of the stream
            State::Done => {
                self.state = State::Error;
                0
            }
            _ => 0,
        }
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        self.push(&[], receiver);
        if self.state != State::Done {
            self.state = State::Error;
        }
    }

    fn name(&self) -> &'static str {
        "ParserGzip"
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
    use crate::parser::{F_FIRST, F_LAST, Recorder};
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    /// "hello hello hello gzip" as written by gzip, by zlib, and by gzip with
    /// every optional header field.
    const GZIP: &[u8] = &[31, 139, 8, 0, 0, 0, 0, 0, 2, 19, 203, 72, 205, 201, 201, 87, 200, 64, 34, 211, 171, 50, 11, 0, 71, 58, 89, 28, 22, 0, 0, 0];
    const ZLIB: &[u8] = &[120, 218, 203, 72, 205, 201, 201, 87, 200, 64, 34, 211, 171, 50, 11, 0, 95, 139, 8, 87];
    const GZIP_FULL_HEADER: &[u8] = &[
        31, 139, 8, 30, 0, 0, 0, 0, 0, 3, 3, 0, 120, 121, 122, 110, 97, 109, 101, 0, 99, 111, 109, 109, 101, 110, 116, 0, 164, 187, 203, 72, 205, 201, 201, 87, 200, 64, 34,
        211, 171, 50, 11, 0, 71, 58, 89, 28, 22, 0, 0, 0,
    ];
    const TEXT: &str = "hello hello hello gzip";

    fn parse(chunks: &[&[u8]]) -> (Vec<(String, String, u32, usize)>, bool) {
        let mut parser = ParserGzip::new(TEST_DEPTH);
        let pairs = run(&mut parser, chunks);
        (pairs, parser.error())
    }

    fn unpacked() -> (Vec<(String, String, u32, usize)>, bool) {
        (vec![pair("gzip", TEXT)], false)
    }

    #[test]
    fn gzip_and_zlib_streams_are_unpacked() {
        assert_eq!(parse(&[GZIP]), unpacked());
        assert_eq!(parse(&[ZLIB]), unpacked());
        assert_eq!(parse(&[GZIP_FULL_HEADER]), unpacked());
    }

    #[test]
    fn the_stream_may_be_cut_anywhere() {
        for stream in [GZIP, ZLIB, GZIP_FULL_HEADER] {
            let bytes: Vec<&[u8]> = stream.chunks(1).collect();
            assert_eq!(parse(&bytes), unpacked());
            for at in 1..stream.len() {
                let (head, tail) = stream.split_at(at);
                assert_eq!(parse(&[head, tail]), unpacked(), "cut at {at}");
            }
        }
    }

    #[test]
    fn nothing_pushed_is_an_error_without_a_pair() {
        assert_eq!(parse(&[]), (vec![], true));
    }

    #[test]
    fn a_stream_that_does_not_end_is_an_error() {
        for stream in [GZIP, ZLIB] {
            let (pairs, error) = parse(&[&stream[..stream.len() - 1]]);
            assert!(error);
            assert_eq!(pairs, [pair("gzip", TEXT)]);
        }
        assert_eq!(parse(&[&GZIP[..5]]), (vec![pair("gzip", "")], true));
    }

    #[test]
    fn data_after_the_end_is_an_error() {
        // in the same buffer it goes unnoticed, in the next one it does not
        let mut longer = GZIP.to_vec();
        longer.extend_from_slice(b"junk");
        assert_eq!(parse(&[&longer]), unpacked());
        let (mut parser, mut seen) = (ParserGzip::new(TEST_DEPTH), Recorder::default());
        assert_eq!(parser.push(GZIP, &mut seen), GZIP.len());
        assert!(!parser.error());
        assert_eq!(parser.push(b"junk", &mut seen), 0);
        assert!(parser.error());
    }

    #[test]
    fn damaged_wrappers_are_errors() {
        let damaged = |stream: &[u8], at: usize| {
            let mut copy = stream.to_vec();
            copy[at] ^= 0x40;
            let (mut parser, mut seen) = (ParserGzip::new(TEST_DEPTH), Recorder::default());
            parser.push(&copy, &mut seen);
            parser.error()
        };
        // method, reserved flag, data checksum, length
        assert!(damaged(GZIP, 2));
        assert!(damaged(GZIP, 3));
        assert!(damaged(GZIP, GZIP.len() - 8));
        assert!(damaged(GZIP, GZIP.len() - 1));
        // header checksum
        assert!(damaged(GZIP_FULL_HEADER, 28));
        // zlib: header check, data checksum
        assert!(damaged(ZLIB, 1));
        assert!(damaged(ZLIB, ZLIB.len() - 1));
        // neither gzip nor zlib
        assert!(damaged(b"plain text", 9));
    }

    #[test]
    fn a_zlib_stream_that_wants_a_dictionary_is_an_error() {
        let (mut parser, mut seen) = (ParserGzip::new(TEST_DEPTH), Recorder::default());
        parser.push(&[0x78, 0xbb, 1, 2, 3], &mut seen);
        assert!(!parser.error());
        parser.push(&[4], &mut seen);
        assert!(parser.error());
    }

    #[test]
    fn long_content_arrives_in_pieces() {
        // 100000 times `a`: a short head and tail around a long run of zero bytes
        let head = [31, 139, 8, 0, 0, 0, 0, 0, 2, 19, 237, 193, 49, 1, 0, 0, 0, 194, 160, 172, 235, 95, 194, 26, 30, 64, 1];
        let tail = [175, 6, 135, 250, 226, 27, 160, 134, 1, 0];
        let stream = [&head[..], &[0; 96], &tail[..]].concat();
        let (pairs, error) = parse(&[&stream]);
        assert!(!error);
        assert!(pairs.iter().all(|p| p.0 == "gzip" && p.1.bytes().all(|c| c == b'a')));
        assert_eq!(pairs.iter().map(|p| p.1.len()).sum::<usize>(), 100_000);
        assert_eq!(pairs.first().map(|p| p.2), Some(F_FIRST));
        assert_eq!(pairs.last().map(|p| p.2), Some(F_LAST));
    }

    #[test]
    fn name_and_depth() {
        let parser = ParserGzip::new(0);
        assert_eq!((parser.name(), parser.depth(), parser.error()), ("ParserGzip", 1, false));
    }
}
