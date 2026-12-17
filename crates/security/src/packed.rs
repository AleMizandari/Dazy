//! Gzip for answers that are mostly fixed text, such as the challenge page and
//! the sensor's script: the fixed parts are compressed once, and each answer
//! only frames the few values put between them, as stored deflate blocks.

use crc32fast::Hasher;
use flate2::{Compress, Compression, FlushCompress};

const HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
/// A last, empty block: what ends the deflate stream.
const END: [u8; 2] = [0x03, 0x00];

struct Fixed {
    len: usize,
    crc: Hasher,
    /// Deflated on its own and flushed to a byte boundary, so it can be put
    /// next to anything.
    deflated: Vec<u8>,
}

pub struct Packed {
    fixed: Vec<Fixed>,
}

impl Packed {
    /// The fixed parts of a text, in order; the values go between them.
    pub fn new(fixed: &[&str]) -> Self {
        let fixed = fixed
            .iter()
            .map(|text| {
                let mut crc = Hasher::new();
                crc.update(text.as_bytes());
                Fixed { len: text.len(), crc, deflated: deflate(text.as_bytes()) }
            })
            .collect();
        Self { fixed }
    }

    /// The whole text, gzipped: `values[i]` between fixed parts `i` and `i + 1`.
    pub fn gzip(&self, values: &[&str]) -> Vec<u8> {
        debug_assert_eq!(values.len() + 1, self.fixed.len());
        let size = self.fixed.iter().map(|f| f.deflated.len()).sum::<usize>() + values.iter().map(|v| v.len() + 5).sum::<usize>();
        let mut out = Vec::with_capacity(HEADER.len() + size + END.len() + 8);
        out.extend_from_slice(&HEADER);
        let mut crc = Hasher::new();
        let mut len = 0usize;
        for (i, fixed) in self.fixed.iter().enumerate() {
            out.extend_from_slice(&fixed.deflated);
            crc.combine(&fixed.crc);
            len += fixed.len;
            if let Some(value) = values.get(i) {
                stored(&mut out, value.as_bytes());
                crc.update(value.as_bytes());
                len += value.len();
            }
        }
        out.extend_from_slice(&END);
        out.extend_from_slice(&crc.finalize().to_le_bytes());
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out
    }
}

fn deflate(text: &[u8]) -> Vec<u8> {
    let mut compress = Compress::new(Compression::best(), false);
    let mut out = Vec::with_capacity(text.len() / 2 + 64);
    loop {
        let read = compress.total_in() as usize;
        compress.compress_vec(&text[read..], &mut out, FlushCompress::Full).expect("deflating in memory");
        if compress.total_in() as usize == text.len() && out.len() < out.capacity() {
            return out;
        }
        out.reserve(out.capacity().max(64));
    }
}

/// Uncompressed deflate blocks, each up to 65535 bytes.
fn stored(out: &mut Vec<u8>, data: &[u8]) {
    for chunk in data.chunks(u16::MAX as usize) {
        let len = chunk.len() as u16;
        out.push(0);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn gunzip(data: &[u8]) -> String {
        let mut text = String::new();
        flate2::read::GzDecoder::new(data).read_to_string(&mut text).unwrap();
        text
    }

    #[test]
    fn unpacks_to_the_text_with_its_values() {
        let packed = Packed::new(&["<p>", "</p><b>", "</b>"]);
        assert_eq!(gunzip(&packed.gzip(&["hello", "world"])), "<p>hello</p><b>world</b>");
        assert_eq!(gunzip(&packed.gzip(&["", ""])), "<p></p><b></b>");
    }

    #[test]
    fn large_parts_and_values() {
        let fixed = "abc".repeat(70_000);
        let value = "x".repeat(140_000);
        let packed = Packed::new(&[&fixed, &fixed]);
        assert_eq!(gunzip(&packed.gzip(&[&value])), format!("{fixed}{value}{fixed}"));
    }

    #[test]
    fn fixed_parts_are_compressed() {
        let fixed = "the same words again and again ".repeat(1000);
        let packed = Packed::new(&[&fixed, ""]);
        assert!(packed.gzip(&["v"]).len() < fixed.len() / 10);
    }
}
