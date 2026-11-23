//! Protocol Buffers, the wire format of gRPC and of many binary APIs. Not in
//! the original, which reads such a body as binary and looks only at its longer
//! runs of text, in a mode that drops short keywords: an attack in a string
//! field went mostly unseen.
//!
//! Each string field is reported as a value under its field number, nested
//! messages under the dotted path of numbers (`2.1`), so they are judged like
//! the fields of a JSON body. Numbers are left out. gRPC's frames (a flag byte
//! and a length before each message) are taken off first. Input that turns out
//! not to be Protocol Buffers is read the way the binary parser reads it.

use crate::parser::{Buffered, Parser, Receiver};
use crate::parsers::binary::ParserBinary;

/// More than this is not kept: the rest is read as binary.
const MAX_SIZE: usize = 4 << 20;
/// Messages nested deeper than this are reported as they are.
const MAX_NESTING: usize = 16;

pub struct ParserProtobuf {
    out: Buffered,
    parser_depth: usize,
    data: Vec<u8>,
    error: bool,
}

impl ParserProtobuf {
    pub fn new(parser_depth: usize) -> Self {
        Self { out: Buffered::new(parser_depth), parser_depth, data: Vec::new(), error: false }
    }

    /// Whether the start of a value reads as Protocol Buffers, with or without
    /// gRPC framing; the start may end inside a field.
    pub fn plausible(start: &[u8]) -> bool {
        let start = grpc_frames(start).and_then(|frames| frames.first().copied()).unwrap_or(start);
        let mut fields = 0;
        let mut at = 0;
        while at < start.len() {
            match field(start, at) {
                Some(Field { end, .. }) => {
                    fields += 1;
                    at = end;
                }
                // cut off in the middle of a field: fine if it began well
                None => return fields > 0 && truncated_field(start, at),
            }
        }
        fields > 0
    }

    fn report(&mut self, message: &[u8], path: &str, nesting: usize, receiver: &mut dyn Receiver) -> i32 {
        let mut at = 0;
        while let Some(Field { number, bytes, end }) = field(message, at) {
            at = end;
            let Some(bytes) = bytes else { continue };
            let key = if path.is_empty() { number.to_string() } else { format!("{path}.{number}") };
            let nested = !is_text(bytes) && nesting < MAX_NESTING && whole_message(bytes);
            let code = if nested {
                self.report(bytes, &key, nesting + 1, receiver)
            } else {
                self.out.on_key(key.as_bytes()) | self.out.on_value(bytes, receiver) | self.out.on_kv_done(receiver)
            };
            if code != 0 {
                return code;
            }
        }
        0
    }
}

impl Parser for ParserProtobuf {
    fn push(&mut self, data: &[u8], _receiver: &mut dyn Receiver) -> usize {
        if self.data.len() + data.len() > MAX_SIZE {
            self.error = true;
            return 0;
        }
        self.data.extend_from_slice(data);
        data.len()
    }

    fn finish(&mut self, receiver: &mut dyn Receiver) {
        let data = std::mem::take(&mut self.data);
        let messages = grpc_frames(&data).unwrap_or_else(|| vec![&data[..]]);
        if !self.error && messages.iter().all(|m| whole_message(m)) {
            for message in messages {
                if self.report(message, "", 0, receiver) != 0 {
                    self.error = true;
                    return;
                }
            }
            return;
        }
        // not Protocol Buffers after all
        let mut binary = ParserBinary::new(self.parser_depth);
        binary.push(&data, receiver);
        binary.finish(receiver);
    }

    fn name(&self) -> &'static str {
        "ParserProtobuf"
    }

    fn error(&self) -> bool {
        self.error
    }

    fn depth(&self) -> usize {
        1
    }
}

struct Field<'a> {
    number: u64,
    /// The content of a length-delimited field; `None` for numbers.
    bytes: Option<&'a [u8]>,
    end: usize,
}

fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The field at `at`, if a whole and well-formed one is there.
fn field(data: &[u8], mut at: usize) -> Option<Field<'_>> {
    let tag = varint(data, &mut at)?;
    let number = tag >> 3;
    if number == 0 || number > (1 << 29) - 1 {
        return None;
    }
    let bytes = match tag & 7 {
        0 => {
            varint(data, &mut at)?;
            None
        }
        1 => {
            at = at.checked_add(8).filter(|end| *end <= data.len())?;
            None
        }
        5 => {
            at = at.checked_add(4).filter(|end| *end <= data.len())?;
            None
        }
        2 => {
            let len = usize::try_from(varint(data, &mut at)?).ok()?;
            let end = at.checked_add(len).filter(|end| *end <= data.len())?;
            let bytes = &data[at..end];
            at = end;
            Some(bytes)
        }
        // groups (3, 4) are long deprecated, 6 and 7 do not exist
        _ => return None,
    };
    Some(Field { number, bytes, end: at })
}

/// A field whose tag and length are sound but whose content runs past the end.
fn truncated_field(data: &[u8], mut at: usize) -> bool {
    let Some(tag) = varint(data, &mut at) else { return true };
    let number = tag >> 3;
    number != 0 && matches!(tag & 7, 0 | 1 | 2 | 5)
}

/// Whether all of `data` is a sequence of well-formed fields.
fn whole_message(data: &[u8]) -> bool {
    let mut at = 0;
    while at < data.len() {
        match field(data, at) {
            Some(f) => at = f.end,
            None => return false,
        }
    }
    !data.is_empty()
}

/// Text rather than a nested message: no control characters. Bytes above
/// ASCII count as text even where they are not valid UTF-8, since attacks spell
/// characters in overlong forms (`\xc0\xae` for `.`).
fn is_text(bytes: &[u8]) -> bool {
    bytes.iter().all(|c| *c >= 0x20 && *c != 0x7f || matches!(c, b'\t' | b'\n' | b'\r'))
}

/// The messages of a gRPC body: each behind a byte saying whether it is
/// compressed and four bytes of length. `None` unless the frames fit exactly
/// and none is compressed.
fn grpc_frames(data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut frames = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let header = data.get(at..at + 5)?;
        if header[0] != 0 {
            return None;
        }
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let start = at + 5;
        frames.push(data.get(start..start + len)?);
        at = start + len;
    }
    (!frames.is_empty()).then_some(frames)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::{TEST_DEPTH, pair, run};

    fn parse(chunks: &[&[u8]]) -> Vec<(String, String, u32, usize)> {
        run(&mut ParserProtobuf::new(TEST_DEPTH), chunks)
    }

    /// field 1 = 150, field 2 = "' or 1=1--", field 3 = { field 1 = "id" }, field 4 = 0
    const MESSAGE: &[u8] = b"\x08\x96\x01\x12\x0a' or 1=1--\x1a\x04\x0a\x02id\x20\x00";

    #[test]
    fn string_fields_are_values() {
        assert_eq!(parse(&[MESSAGE]), [pair("2", "' or 1=1--"), pair("3.1", "id")]);
        let bytes: Vec<&[u8]> = MESSAGE.chunks(3).collect();
        assert_eq!(parse(&bytes), [pair("2", "' or 1=1--"), pair("3.1", "id")]);
    }

    #[test]
    fn text_in_any_encoding_stays_text() {
        let message = b"\x12\x08\xc0\xae\xc0\xae/etc";
        // one value under the field's own number, not pieces of a nested message
        let parsed = parse(&[message]);
        assert_eq!((parsed.len(), parsed[0].0.as_str()), (1, "2"));
    }

    #[test]
    fn grpc_frames_are_taken_off() {
        let mut body = vec![0, 0, 0, 0, MESSAGE.len() as u8];
        body.extend_from_slice(MESSAGE);
        body.extend_from_slice(&[0, 0, 0, 0, 4, 0x12, 0x02, b'o', b'k']);
        assert_eq!(parse(&[&body]), [pair("2", "' or 1=1--"), pair("3.1", "id"), pair("2", "ok")]);
        assert!(ParserProtobuf::plausible(&body));
    }

    #[test]
    fn what_is_not_protobuf_is_read_as_binary() {
        assert!(!ParserProtobuf::plausible(b"\x00\x00hello"));
        assert!(ParserProtobuf::plausible(&MESSAGE[..8]));
        assert_eq!(parse(&[b"\x07\x00\x00some longer text\x00"]), [pair("text", "some longer text")]);
    }
}
