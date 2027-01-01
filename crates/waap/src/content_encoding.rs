//! Takes a request body out of the `Content-Encoding` it was sent in, piece by
//! piece, so what is inspected is what the origin will read.
//!
//! Nothing unpacked is kept here: it is handed on in small pieces as it comes
//! out, so a body that unpacks to gigabytes costs time, which the deadline
//! bounds, and not memory.

use brotli::{BrotliDecompressStream, BrotliResult, BrotliState};
use alloc_stdlib::StandardAlloc;
use flate2::{Decompress, FlushDecompress, Status};
use std::time::Instant;
use zstd::stream::raw::{DParameter, Decoder as ZstdDecoder, Operation};

/// Unpacked data is handed on in pieces of at most this size.
const PIECE: usize = 16 * 1024;
/// Codings one on top of the other; more than any client has a reason to send.
const MAX_CODINGS: usize = 3;
/// The largest window zstd may ask for, 8 MB: what RFC 9659 allows in HTTP.
const ZSTD_WINDOW_LOG: u32 = 23;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Coding {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// What a request's `Content-Encoding` says of its body.
#[derive(Clone, Debug, PartialEq)]
pub enum Encoding {
    /// The body is as it reads.
    Plain,
    /// In the order they were applied.
    Packed(Codings),
    /// Something this does not know how to undo.
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Codings(Vec<Coding>);

impl Encoding {
    /// Reads the values of all the request's `Content-Encoding` headers.
    pub fn of<'v>(values: impl Iterator<Item = &'v [u8]>) -> Self {
        let mut codings = Vec::new();
        for name in values.flat_map(|value| value.split(|&b| b == b',')) {
            codings.push(match name.trim_ascii().to_ascii_lowercase().as_slice() {
                b"gzip" | b"x-gzip" => Coding::Gzip,
                b"deflate" => Coding::Deflate,
                b"br" => Coding::Brotli,
                b"zstd" => Coding::Zstd,
                // names in use that leave the body readable: the chunk framing
                // and protocol of AWS clients, and a charset put here by mistake
                b"" | b"identity" | b"none" | b"aws-chunked" | b"amz-1.0" | b"utf-8" | b"utf8" => continue,
                _ => return Self::Unknown,
            });
        }
        match codings.len() {
            0 => Self::Plain,
            1..=MAX_CODINGS => Self::Packed(Codings(codings)),
            _ => Self::Unknown,
        }
    }
}

/// Why unpacking stopped.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stop {
    /// The data is not what its coding says, or goes on after its end.
    Corrupt,
    /// The deadline passed.
    Late,
    /// The receiver wants no more.
    Full,
}

type Out<'o> = &'o mut dyn FnMut(&[u8]) -> Result<(), Stop>;

enum Stage {
    Gzip(Decompress),
    /// Sent with the zlib wrapper, as it should be, or without, as some
    /// clients do; the first two bytes tell, and are held until both are here.
    DeflateStart(Vec<u8>),
    Deflate(Decompress),
    Brotli(Box<BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>>),
    Zstd(ZstdDecoder<'static>),
}

/// One coding being undone.
struct Layer {
    stage: Stage,
    /// The data so far is a whole stream.
    complete: bool,
}

/// What one call of a decompressor did.
struct Step {
    taken: usize,
    made: usize,
    ended: bool,
}

fn gunzip() -> Decompress {
    Decompress::new_gzip(15)
}

impl Layer {
    fn new(coding: Coding) -> Result<Self, Stop> {
        let stage = match coding {
            Coding::Gzip => Stage::Gzip(gunzip()),
            Coding::Deflate => Stage::DeflateStart(Vec::with_capacity(2)),
            Coding::Brotli => {
                let mut state = BrotliState::new(StandardAlloc::default(), StandardAlloc::default(), StandardAlloc::default());
                // windows past 16 MB are not part of `br`
                state.large_window = false;
                Stage::Brotli(Box::new(state))
            }
            Coding::Zstd => {
                let mut decoder = ZstdDecoder::new().map_err(|_| Stop::Corrupt)?;
                decoder.set_parameter(DParameter::WindowLogMax(ZSTD_WINDOW_LOG)).map_err(|_| Stop::Corrupt)?;
                Stage::Zstd(decoder)
            }
        };
        Ok(Self { stage, complete: false })
    }

    fn step(&mut self, input: &[u8], output: &mut [u8]) -> Result<Step, Stop> {
        match &mut self.stage {
            Stage::Gzip(inflate) | Stage::Deflate(inflate) => {
                let (taken, made) = (inflate.total_in(), inflate.total_out());
                let status = inflate.decompress(input, output, FlushDecompress::None).map_err(|_| Stop::Corrupt)?;
                Ok(Step { taken: (inflate.total_in() - taken) as usize, made: (inflate.total_out() - made) as usize, ended: status == Status::StreamEnd })
            }
            Stage::Brotli(state) => {
                let (mut left, mut taken, mut room, mut made, mut total) = (input.len(), 0, output.len(), 0, 0);
                let result = BrotliDecompressStream(&mut left, &mut taken, input, &mut room, &mut made, output, &mut total, state);
                match result {
                    BrotliResult::ResultFailure => Err(Stop::Corrupt),
                    result => Ok(Step { taken, made, ended: matches!(result, BrotliResult::ResultSuccess) }),
                }
            }
            Stage::Zstd(decoder) => {
                let status = decoder.run_on_buffers(input, output).map_err(|_| Stop::Corrupt)?;
                Ok(Step { taken: status.bytes_read, made: status.bytes_written, ended: status.remaining == 0 })
            }
            Stage::DeflateStart(_) => unreachable!("left before the first step"),
        }
    }

    /// Takes all of `input` and hands on all that comes out of it.
    fn feed(&mut self, input: &[u8], deadline: Option<Instant>, out: Out) -> Result<(), Stop> {
        if input.is_empty() {
            return Ok(());
        }
        if let Stage::DeflateStart(held) = &mut self.stage {
            held.extend_from_slice(input);
            let [first, second, ..] = held[..] else {
                return Ok(());
            };
            let wrapped = first & 0x0f == 8 && first >> 4 <= 7 && u16::from_be_bytes([first, second]).is_multiple_of(31);
            let held = std::mem::take(held);
            self.stage = Stage::Deflate(Decompress::new(wrapped));
            return self.run(&held, deadline, out);
        }
        self.run(input, deadline, out)
    }

    fn run(&mut self, mut input: &[u8], deadline: Option<Instant>, out: Out) -> Result<(), Stop> {
        let mut piece = [0; PIECE];
        loop {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(Stop::Late);
            }
            if self.complete {
                if input.is_empty() {
                    return Ok(());
                }
                match &mut self.stage {
                    // several streams in a row read as one, here and at the origin
                    Stage::Gzip(inflate) => *inflate = gunzip(),
                    Stage::Zstd(_) => {}
                    _ => return Err(Stop::Corrupt),
                }
                self.complete = false;
            }
            let step = self.step(input, &mut piece)?;
            input = &input[step.taken..];
            self.complete = step.ended;
            if step.made > 0 {
                out(&piece[..step.made])?;
            }
            // room left over: nothing more is waiting to come out
            if !step.ended && input.is_empty() && step.made < piece.len() {
                return Ok(());
            }
            if !step.ended && step.taken == 0 && step.made == 0 {
                return Err(Stop::Corrupt);
            }
        }
    }
}

/// Undoes a body's codings as it arrives.
pub struct Decoder {
    /// The last one applied comes first.
    layers: Vec<Layer>,
    started: bool,
}

impl Decoder {
    pub fn new(codings: &Codings) -> Result<Self, Stop> {
        Ok(Self { layers: codings.0.iter().rev().map(|&coding| Layer::new(coding)).collect::<Result<_, _>>()?, started: false })
    }

    /// Takes the next piece of the body; `out` gets what it unpacks to, in
    /// pieces of at most 16 KB.
    pub fn push(&mut self, input: &[u8], deadline: Option<Instant>, out: Out) -> Result<(), Stop> {
        fn through(layers: &mut [Layer], input: &[u8], deadline: Option<Instant>, out: Out) -> Result<(), Stop> {
            match layers.split_first_mut() {
                None => out(input),
                Some((layer, rest)) => layer.feed(input, deadline, &mut |piece| through(rest, piece, deadline, out)),
            }
        }
        self.started |= !input.is_empty();
        through(&mut self.layers, input, deadline, out)
    }

    /// The body has ended: whether every coding had its whole stream. A body
    /// without a byte is no stream, and nothing to read either.
    pub fn finish(&self) -> Result<(), Stop> {
        if !self.started || self.layers.iter().all(|layer| layer.complete) {
            return Ok(());
        }
        Err(Stop::Corrupt)
    }
}

/// The memory undoing `codings` may keep for as long as a body arrives: the
/// windows. `start` is how the body begins, where Brotli names its window; one
/// out of sight, under another coding, counts at its largest. Never more than
/// one window of the largest size: the default room of one address.
pub fn memory(codings: &Codings, start: &[u8]) -> usize {
    let outermost = codings.0.len() - 1;
    let window = |(at, coding): (usize, &Coding)| match coding {
        // no more than a connection's buffers
        Coding::Gzip | Coding::Deflate => 0,
        Coding::Brotli if at == outermost => 1 << start.first().map_or(24, |&first| brotli_window(first)),
        Coding::Brotli => 1 << 24,
        Coding::Zstd => 1 << ZSTD_WINDOW_LOG,
    };
    codings.0.iter().enumerate().map(window).sum::<usize>().min(1 << 24)
}

/// The window's size as a power of two, from a stream's first byte (RFC 7932, 9.1).
fn brotli_window(first: u8) -> u32 {
    match (first & 1, first >> 1 & 7, first >> 4 & 7) {
        (0, _, _) => 16,
        (_, 0, 0) => 17,
        (_, 0, n) => 8 + u32::from(n),
        (_, n, _) => 17 + u32::from(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    fn pack(coding: &str, data: &[u8]) -> Vec<u8> {
        let level = flate2::Compression::default();
        match coding {
            "gzip" => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "zlib" => {
                let mut e = flate2::write::ZlibEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "raw" => {
                let mut e = flate2::write::DeflateEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "br" => {
                let mut out = Vec::new();
                brotli::CompressorWriter::new(&mut out, 4096, 5, 22).write_all(data).unwrap();
                out
            }
            "zstd" => zstd::encode_all(data, 3).unwrap(),
            other => panic!("{other}"),
        }
    }

    fn unpack(header: &str, body: &[u8], cut: usize) -> Result<Vec<u8>, Stop> {
        let Encoding::Packed(codings) = Encoding::of([header.as_bytes()].into_iter()) else { panic!("{header}") };
        let (mut decoder, mut out) = (Decoder::new(&codings)?, Vec::new());
        for piece in body.chunks(cut) {
            decoder.push(piece, None, &mut |piece| {
                out.extend_from_slice(piece);
                Ok(())
            })?;
        }
        decoder.finish().map(|()| out)
    }

    /// Long enough to need more than one piece of output, and not one repeat.
    fn text() -> Vec<u8> {
        (0..12_000u32).flat_map(|n| format!("{} ", n.wrapping_mul(2_654_435_761)).into_bytes()).collect()
    }

    const KINDS: [(&str, &str); 5] = [("gzip", "gzip"), ("deflate", "zlib"), ("deflate", "raw"), ("br", "br"), ("zstd", "zstd")];

    #[test]
    fn every_coding_is_undone_however_the_body_is_cut() {
        for data in [&b"q=1"[..], &text(), &vec![b'a'; 300_000]] {
            for (header, kind) in KINDS {
                let packed = pack(kind, data);
                for cut in [1, 2, 7, 1000, usize::MAX] {
                    assert!(unpack(header, &packed, cut).as_deref() == Ok(data), "{kind}, {} bytes, cut at {cut}", data.len());
                }
            }
        }
    }

    #[test]
    fn codings_are_undone_last_first() {
        let packed = pack("br", &pack("gzip", b"hello"));
        assert_eq!(unpack("gzip, br", &packed, 3).unwrap(), b"hello");
        assert_eq!(unpack("br, gzip", &packed, 3), Err(Stop::Corrupt));
    }

    #[test]
    fn streams_in_a_row_are_all_read() {
        for kind in ["gzip", "zstd"] {
            let packed = [pack(kind, b"harmless "), pack(kind, b"attack")].concat();
            for cut in [1, usize::MAX] {
                assert_eq!(unpack(kind, &packed, cut).unwrap(), b"harmless attack", "{kind}");
            }
        }
    }

    #[test]
    fn what_is_cut_short_damaged_or_goes_on_is_corrupt() {
        for (header, kind) in KINDS {
            let packed = pack(kind, &text());
            assert_eq!(unpack(header, &packed[..packed.len() - 1], usize::MAX), Err(Stop::Corrupt), "{kind} cut short");
            assert_eq!(unpack(header, &[&packed[..], b"&q=attack"].concat(), usize::MAX), Err(Stop::Corrupt), "{kind} with more behind it");
            assert_eq!(unpack(header, b"{\"q\":\"not packed at all\"}", usize::MAX), Err(Stop::Corrupt), "{kind} that is not");
        }
    }

    #[test]
    fn a_body_that_unpacks_without_end_stops_when_told() {
        for (header, kind) in KINDS {
            let bomb = pack(kind, &vec![0; 32 << 20]);
            let Encoding::Packed(codings) = Encoding::of([header.as_bytes()].into_iter()) else { panic!() };
            let mut seen = 0;
            let stopped = Decoder::new(&codings).unwrap().push(&bomb, None, &mut |piece| {
                assert!(piece.len() <= PIECE);
                seen += piece.len();
                if seen > 100_000 { Err(Stop::Full) } else { Ok(()) }
            });
            assert_eq!(stopped, Err(Stop::Full), "{kind}");
            assert!(seen <= 100_000 + PIECE, "{kind}");
            let past = Instant::now() - Duration::from_millis(1);
            assert_eq!(Decoder::new(&codings).unwrap().push(&bomb, Some(past), &mut |_| Ok(())), Err(Stop::Late), "{kind}");
        }
    }

    #[test]
    fn a_brotli_body_counts_for_the_window_it_names() {
        for window in [10, 16, 17, 18, 22, 24] {
            let mut packed = Vec::new();
            brotli::CompressorWriter::new(&mut packed, 4096, 5, window).write_all(&text()).unwrap();
            let Encoding::Packed(br) = Encoding::of([&b"br"[..]].into_iter()) else { panic!() };
            // the encoder may name a smaller window than asked for, never a larger
            assert!(memory(&br, &packed) <= 1 << window.max(16), "{window}");
            assert_eq!(memory(&br, &[]), 1 << 24);
        }
        for header in ["gzip, br", "br, gzip", "br, zstd", "br, br"] {
            let Encoding::Packed(codings) = Encoding::of([header.as_bytes()].into_iter()) else { panic!() };
            assert!(memory(&codings, b"\x0f") <= 1 << 24, "{header}");
        }
        assert_eq!([0x0b, 0x0c, 0x0f, 0x01, 0x11, 0x21].map(brotli_window), [22, 16, 24, 17, 9, 10]);
    }

    #[test]
    fn zstd_may_not_ask_for_more_window_than_http_allows() {
        let mut e = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        e.window_log(27).unwrap();
        e.write_all(&text()).unwrap();
        assert_eq!(unpack("zstd", &e.finish().unwrap(), usize::MAX), Err(Stop::Corrupt));
    }

    #[test]
    fn the_header_is_read_as_origins_read_it() {
        let of = |values: &[&str]| Encoding::of(values.iter().map(|v| v.as_bytes()));
        let packed = |codings: &[Coding]| Encoding::Packed(Codings(codings.to_vec()));
        for plain in [&[][..], &[""], &["identity"], &["UTF-8"], &["aws-chunked"]] {
            assert_eq!(of(plain), Encoding::Plain, "{plain:?}");
        }
        assert_eq!(of(&["X-GZip"]), packed(&[Coding::Gzip]));
        assert_eq!(of(&["aws-chunked, gzip"]), packed(&[Coding::Gzip]));
        assert_eq!(of(&["gzip ,\tBR"]), packed(&[Coding::Gzip, Coding::Brotli]));
        assert_eq!(of(&["gzip", "br"]), packed(&[Coding::Gzip, Coding::Brotli]));
        for unknown in [&["snappy"][..], &["compress"], &["gzip, xz"], &["gzip, gzip, gzip, gzip"]] {
            assert_eq!(of(unknown), Encoding::Unknown, "{unknown:?}");
        }
    }
}
