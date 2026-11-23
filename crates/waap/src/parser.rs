//! What every content parser has in common. Port of ParserBase.h / ParserBase.cc.
//!
//! A parser is fed the bytes of one value and reports the key/value pairs it
//! finds in them to a receiver. The receiver is passed in with every call
//! instead of being kept by the parser, so a receiver can own the parsers it
//! feeds.

/// This is the first piece of a value.
pub const F_FIRST: u32 = 0x01;
/// This is the last piece of a value.
pub const F_LAST: u32 = 0x02;
/// The whole value in one piece.
pub const F_BOTH: u32 = F_FIRST | F_LAST;
/// The value has no name of its own.
pub const F_UNNAMED: u32 = 0x04;
/// A piece from the middle of a long value.
pub const F_MIDDLE: u32 = 0x00;

/// Longest key that is kept.
const MAX_KEY_SIZE: usize = 64 * 1024;
/// A value is handed on in pieces once it grows past this.
const MAX_VALUE_SIZE: usize = 16 * 1024;
const MAX_PROCESSING_BUFFER_SIZE: usize = 64 * 1024;

/// Takes the pairs a parser finds. A non-zero return is an error code that the
/// parser passes back to whoever called it.
pub trait Receiver {
    fn on_kv(&mut self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize) -> i32;
}

pub trait Parser {
    /// Feeds more input. Returns how many bytes were consumed.
    fn push(&mut self, data: &[u8], receiver: &mut dyn Receiver) -> usize;
    /// No more input is coming.
    fn finish(&mut self, receiver: &mut dyn Receiver);
    fn name(&self) -> &'static str;
    /// The input was not what this parser reads.
    fn error(&self) -> bool;
    fn depth(&self) -> usize;
}

/// Collects a key and a value that arrive in pieces, and hands them to a
/// receiver as pairs: long values in several pieces, marked first, middle, last.
pub struct Buffered {
    flags: u32,
    key: Vec<u8>,
    value: Vec<u8>,
    parser_depth: usize,
}

impl Buffered {
    pub fn new(parser_depth: usize) -> Self {
        Self { flags: F_FIRST, key: Vec::new(), value: Vec::new(), parser_depth }
    }

    pub fn on_key(&mut self, key: &[u8]) -> i32 {
        if self.key.len() + key.len() < MAX_KEY_SIZE {
            self.key.extend_from_slice(key);
        }
        0
    }

    pub fn on_value(&mut self, mut value: &[u8], receiver: &mut dyn Receiver) -> i32 {
        let mut rc = 0;
        while !value.is_empty() {
            let fill = value.len().min(MAX_PROCESSING_BUFFER_SIZE - self.value.len());
            self.value.extend_from_slice(&value[..fill]);
            value = &value[fill..];
            if self.value.len() >= MAX_VALUE_SIZE {
                let piece = receiver.on_kv(&self.key, &self.value, self.flags, self.parser_depth);
                if piece != 0 {
                    rc = piece;
                }
                self.value.clear();
                self.flags &= !F_FIRST;
            }
        }
        rc
    }

    /// The pair is complete. Called even for an empty remainder, so the receiver
    /// always sees the piece marked last.
    pub fn on_kv_done(&mut self, receiver: &mut dyn Receiver) -> i32 {
        self.flags |= F_LAST;
        let rc = receiver.on_kv(&self.key, &self.value, self.flags, self.parser_depth);
        self.clear();
        rc
    }

    /// A complete pair, passed straight through.
    pub fn on_kv(&mut self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize, receiver: &mut dyn Receiver) -> i32 {
        receiver.on_kv(key, value, flags, parser_depth)
    }

    pub fn clear(&mut self) {
        self.flags = F_FIRST;
        self.key.clear();
        self.value.clear();
    }

    pub fn accumulated_key(&self) -> &[u8] {
        &self.key
    }

    pub fn accumulated_value(&self) -> &[u8] {
        &self.value
    }
}

/// Records everything it is given. For the parsers' tests.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Recorder {
    pub pairs: Vec<(String, String, u32, usize)>,
}

#[cfg(test)]
impl Receiver for Recorder {
    fn on_kv(&mut self, key: &[u8], value: &[u8], flags: u32, parser_depth: usize) -> i32 {
        self.pairs.push((String::from_utf8_lossy(key).into_owned(), String::from_utf8_lossy(value).into_owned(), flags, parser_depth));
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_values_arrive_whole() {
        let (mut buffered, mut seen) = (Buffered::new(3), Recorder::default());
        buffered.on_key(b"na");
        buffered.on_key(b"me");
        buffered.on_value(b"val", &mut seen);
        buffered.on_value(b"ue", &mut seen);
        buffered.on_kv_done(&mut seen);
        assert_eq!(seen.pairs, [("name".into(), "value".into(), F_BOTH, 3)]);
        // and it is ready for the next pair
        buffered.on_kv_done(&mut seen);
        assert_eq!(seen.pairs[1], (String::new(), String::new(), F_BOTH, 3));
    }

    #[test]
    fn long_values_arrive_in_pieces() {
        let (mut buffered, mut seen) = (Buffered::new(0), Recorder::default());
        buffered.on_key(b"k");
        buffered.on_value(&vec![b'a'; 40 * 1024], &mut seen);
        buffered.on_value(&[b'b'; 100], &mut seen);
        buffered.on_kv_done(&mut seen);
        let shape: Vec<(usize, u32)> = seen.pairs.iter().map(|p| (p.1.len(), p.2)).collect();
        assert_eq!(shape, [(40 * 1024, F_FIRST), (100, F_LAST)]);
    }
}
