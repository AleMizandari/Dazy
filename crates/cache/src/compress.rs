//! Compressing responses at the edge, before they are cached.
//!
//! A response the origin sends uncompressed is compressed on its way through
//! for a visitor who accepts brotli or gzip, and is cached compressed. Each
//! encoding is its own cached copy (the key varies by the encoding a visitor
//! gets, see `policy::variance`), so a hit costs no compression at all, and
//! the origin is asked for one encoding at a time (`upstream_encoding`).
//!
//! What is already compressed (images, video, archives, woff fonts) is left
//! as it is, and so is anything the origin marks `no-transform`, a partial
//! response, and a stream of events (compressing would hold events back).

use alloc_stdlib::heap_alloc::WrapBox;
use brotli::enc::BrotliAlloc;
use brotli::Allocator;
use bytes::Bytes;
use http::header;
use pingora_cache::cache_control::CacheControl;
use pingora_error::{ErrorType, OrErr, Result};
use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use pingora_http::ResponseHeader;
use serde::Deserialize;

/// A site's compression, as configured.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Compression {
    /// Compress responses for clients that take it.
    pub enabled: bool,
    /// Smaller responses are sent as they are: what they would save does not
    /// pay for the encoding's own header.
    pub min_bytes: u64,
    /// 1 (fastest) to 9 (smallest).
    pub gzip_level: u32,
    /// For responses compressed on the way through and not kept.
    pub brotli_level: u32,
    /// For responses that go into the cache: compressed once, sent many times.
    pub brotli_level_cached: u32,
}

impl Default for Compression {
    fn default() -> Self {
        Self { enabled: true, min_bytes: 256, gzip_level: 6, brotli_level: 4, brotli_level_cached: 8 }
    }
}

impl Compression {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=9).contains(&self.gzip_level) {
            return Err("compression.gzip_level: 1 to 9".into());
        }
        if !(1..=11).contains(&self.brotli_level) || !(1..=11).contains(&self.brotli_level_cached) {
            return Err("compression.brotli_level, brotli_level_cached: 1 to 11".into());
        }
        Ok(())
    }
}

/// Types worth compressing. Anything else is either compressed already
/// (images, media, archives, woff) or unknown.
fn compressible_type(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if essence == "text/event-stream" {
        return false;
    }
    essence.starts_with("text/")
        || essence.ends_with("+json")
        || essence.ends_with("+xml")
        || matches!(
            essence.as_str(),
            "application/json"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/xml"
                | "application/xhtml+xml"
                | "application/wasm"
                | "application/graphql-response+json"
                | "application/x-ndjson"
                | "application/x-font-ttf"
                | "application/x-font-otf"
                | "application/vnd.ms-fontobject"
                | "application/x-httpd-php"
                | "font/ttf"
                | "font/otf"
                | "font/eot"
                | "image/svg+xml"
                | "image/x-icon"
                | "image/vnd.microsoft.icon"
                | "image/bmp"
        )
}

/// Whether a response would be compressed for a visitor who accepts it: then
/// it varies by `Accept-Encoding`, whether or not this visitor gets it
/// compressed.
pub fn compressible(resp: &ResponseHeader, settings: &Compression) -> bool {
    if !settings.enabled || resp.headers.contains_key(header::CONTENT_ENCODING) || resp.headers.contains_key(header::CONTENT_RANGE) {
        return false;
    }
    let status = resp.status.as_u16();
    if status < 200 || matches!(status, 204 | 206 | 304) {
        return false;
    }
    let content_type = resp.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !compressible_type(content_type) {
        return false;
    }
    let length = resp.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    if length.is_some_and(|length| length < settings.min_bytes) {
        return false;
    }
    !CacheControl::from_resp_headers(resp).is_some_and(|cc| cc.has_key("no-transform"))
}

/// What the origin is asked for, given the encoding the visitor would get
/// (`policy::encoding`): that one, or nothing compressed. The copy cached
/// under that encoding is then either what the visitor accepts or plain.
pub fn upstream_encoding(visitor: &str) -> &'static str {
    match visitor {
        "br" => "br",
        "gzip" => "gzip",
        _ => "identity",
    }
}

/// Adds `Accept-Encoding` to the response's `Vary`, unless it is there.
pub fn vary_on_encoding(resp: &mut ResponseHeader) -> Result<()> {
    let present = resp.headers.get_all(header::VARY).iter().any(|v| {
        v.to_str().unwrap_or("").split(',').any(|name| {
            let name = name.trim();
            name == "*" || name.eq_ignore_ascii_case("accept-encoding")
        })
    });
    if !present {
        resp.append_header(header::VARY, "Accept-Encoding")?;
    }
    Ok(())
}

/// Brotli's window: 1 MB, as much as a page or bundle needs, without each
/// response in flight holding more.
const BROTLI_WINDOW: u32 = 20;
/// The least window brotli has.
const BROTLI_MIN_WINDOW: u32 = 10;

/// A window as large as the body when its length is known: every encoder's
/// memory is cleared before use, and a megabyte cleared for a 5 KB page cost
/// more than compressing it.
fn brotli_window(resp: &ResponseHeader) -> u32 {
    let length = resp.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    length.map_or(BROTLI_WINDOW, |length| (u64::BITS - length.max(1).leading_zeros()).clamp(BROTLI_MIN_WINDOW, BROTLI_WINDOW))
}

/// What brotli's working memory kept for reuse may come to, per thread.
const SPARE_BYTES: usize = 16 << 20;

/// Freed buffers of brotli's encoders, by element type and length, and their
/// size in all.
type Spare = (HashMap<(TypeId, usize), Vec<Box<dyn Any>>>, usize);

thread_local! {
    static SPARE: RefCell<Spare> = RefCell::default();
}

/// Brotli's allocator, giving its encoders the memory earlier ones freed.
/// Fresh memory costs more than the compressing: an encoder takes more than a
/// megabyte (window, hash table) and touches all of it, and the kernel hands
/// those pages out anew for every response, 150 µs for a 5 KB page.
#[derive(Default)]
struct Reuse;

impl<T: Clone + Default + 'static> Allocator<T> for Reuse {
    type AllocatedMemory = WrapBox<T>;

    fn alloc_cell(&mut self, len: usize) -> WrapBox<T> {
        let spare = SPARE.with_borrow_mut(|(spare, bytes)| {
            let found = spare.get_mut(&(TypeId::of::<T>(), len))?.pop()?;
            *bytes -= len * size_of::<T>();
            found.downcast::<Box<[T]>>().ok()
        });
        match spare {
            Some(mut cells) => {
                cells.fill(T::default());
                Vec::from(*cells).into()
            }
            None => vec![T::default(); len].into(),
        }
    }

    fn free_cell(&mut self, cells: WrapBox<T>) {
        let cells: Box<[T]> = cells.into();
        let size = cells.len() * size_of::<T>();
        SPARE.with_borrow_mut(|(spare, bytes)| {
            if size > 0 && *bytes + size <= SPARE_BYTES {
                *bytes += size;
                spare.entry((TypeId::of::<T>(), cells.len())).or_default().push(Box::new(cells));
            }
        });
    }
}

impl BrotliAlloc for Reuse {}

type BrotliWriter = brotli::enc::writer::CompressorWriterCustomAlloc<Vec<u8>, WrapBox<u8>, Reuse>;

/// Compresses one response's body as it passes. (Pingora's own encoders are
/// not used: its brotli one never ends its stream, which strict decoders
/// refuse.)
pub struct Encoder {
    inner: Inner,
}

enum Inner {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    /// Taken at the end, which closes the stream.
    Brotli(Option<Box<BrotliWriter>>),
}

impl Encoder {
    /// Starts compressing a response that is `compressible`, for a visitor
    /// who gets `encoding`, and changes its head to match. None when there is
    /// nothing to do for that encoding.
    pub fn start(resp: &mut ResponseHeader, encoding: &str, settings: &Compression, cached: bool) -> Result<Option<Self>> {
        let inner = match encoding {
            "br" => {
                let level = if cached { settings.brotli_level_cached } else { settings.brotli_level };
                let buffer = <Reuse as Allocator<u8>>::alloc_cell(&mut Reuse, 4096);
                Inner::Brotli(Some(Box::new(BrotliWriter::new(Vec::new(), buffer, Reuse, level, brotli_window(resp)))))
            }
            "gzip" => Inner::Gzip(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(settings.gzip_level))),
            _ => return Ok(None),
        };
        resp.insert_header(header::CONTENT_ENCODING, encoding)?;
        // the length is known only at the end; a range of the plain body no
        // longer means anything
        resp.remove_header(&header::CONTENT_LENGTH);
        resp.remove_header(&header::ACCEPT_RANGES);
        if resp.version != http::Version::HTTP_10 {
            resp.insert_header(header::TRANSFER_ENCODING, "chunked")?;
        }
        // the same bytes no more: a strong validator becomes a weak one
        if let Some(etag) = resp.headers.get(header::ETAG).map(|v| v.as_bytes().to_vec()) {
            if etag.starts_with(b"\"") {
                resp.insert_header(header::ETAG, [b"W/".as_slice(), &etag].concat())?;
            } else if !etag.starts_with(b"W/") {
                resp.remove_header(&header::ETAG);
            }
        }
        Ok(Some(Self { inner }))
    }

    /// Compresses one piece of body; at the end, what the encoder still holds.
    pub fn feed(&mut self, body: &mut Option<Bytes>, end: bool) -> Result<()> {
        let input = body.as_deref().unwrap_or_default();
        if input.is_empty() && !end {
            return Ok(());
        }
        let output = match &mut self.inner {
            Inner::Gzip(gzip) => {
                gzip.write_all(input).or_err(ErrorType::InternalError, "compressing")?;
                if end {
                    gzip.try_finish().or_err(ErrorType::InternalError, "compressing")?;
                }
                std::mem::take(gzip.get_mut())
            }
            Inner::Brotli(slot) => {
                let Some(brotli) = slot else { return Ok(()) };
                brotli.write_all(input).or_err(ErrorType::InternalError, "compressing")?;
                match end {
                    true => slot.take().map(|b| b.into_inner()).unwrap_or_default(),
                    false => std::mem::take(brotli.get_mut()),
                }
            }
        };
        *body = (!output.is_empty()).then(|| Bytes::from(output));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn response(content_type: &str, length: Option<usize>) -> ResponseHeader {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Type", content_type).unwrap();
        if let Some(length) = length {
            resp.insert_header("Content-Length", length.to_string()).unwrap();
        }
        resp
    }

    #[test]
    fn what_is_compressed() {
        let on = Compression::default();
        assert!(compressible(&response("text/html; charset=utf-8", Some(5000)), &on));
        assert!(compressible(&response("application/javascript", None), &on));
        assert!(compressible(&response("application/ld+json", Some(400)), &on));
        assert!(compressible(&response("image/svg+xml", Some(4000)), &on));
        // compressed already, or a stream, or too small
        assert!(!compressible(&response("image/png", Some(5000)), &on));
        assert!(!compressible(&response("font/woff2", Some(5000)), &on));
        assert!(!compressible(&response("application/zip", Some(5000)), &on));
        assert!(!compressible(&response("text/event-stream", None), &on));
        assert!(!compressible(&response("text/css", Some(100)), &on));
        assert!(!compressible(&response("", Some(5000)), &on));

        let mut encoded = response("text/css", Some(5000));
        encoded.insert_header("Content-Encoding", "gzip").unwrap();
        assert!(!compressible(&encoded, &on));
        let mut kept_as_is = response("text/css", Some(5000));
        kept_as_is.insert_header("Cache-Control", "public, no-transform").unwrap();
        assert!(!compressible(&kept_as_is, &on));
        let mut partial = response("text/css", Some(5000));
        partial.set_status(206).unwrap();
        assert!(!compressible(&partial, &on));
        assert!(!compressible(&response("text/css", Some(5000)), &Compression { enabled: false, ..on }));
    }

    fn brotli(text: &str, level: u32) -> String {
        let settings = Compression { brotli_level: level, ..Compression::default() };
        let mut resp = response("text/html", Some(text.len()));
        let mut encoder = Encoder::start(&mut resp, "br", &settings, false).unwrap().expect("an encoder");
        let (mut body, mut end) = (Some(Bytes::copy_from_slice(text.as_bytes())), None);
        encoder.feed(&mut body, false).unwrap();
        encoder.feed(&mut end, true).unwrap();
        let out = [body.unwrap_or_default(), end.unwrap_or_default()].concat();
        let mut plain = String::new();
        brotli::Decompressor::new(out.as_slice(), 4096).read_to_string(&mut plain).unwrap();
        plain
    }

    #[test]
    fn brotli_memory_is_used_again_and_bounded() {
        let pages: Vec<String> = (0..50).map(|i| format!("<p>page {i}: {}</p>", "warm and light ".repeat(i * 40 + 1))).collect();
        for level in [1, 4, 8, 11] {
            for page in &pages {
                assert_eq!(&brotli(page, level), page);
            }
        }
        SPARE.with_borrow(|(spare, bytes)| {
            assert!(!spare.is_empty() && *bytes <= SPARE_BYTES);
            let counted: usize = spare.iter().map(|((_, len), kept)| kept.len() * len).sum();
            assert!(counted > 0);
        });
    }

    #[test]
    fn a_body_is_compressed_and_its_head_follows() {
        let settings = Compression::default();
        let text = "body { color: red; margin: 0 auto; }\n".repeat(200);
        for encoding in ["gzip", "br"] {
            let mut resp = response("text/css", Some(text.len()));
            resp.insert_header("ETag", "\"v1\"").unwrap();
            resp.insert_header("Accept-Ranges", "bytes").unwrap();
            let mut encoder = Encoder::start(&mut resp, encoding, &settings, true).unwrap().expect("an encoder");
            assert_eq!(resp.headers.get("content-encoding").unwrap(), encoding);
            assert_eq!(resp.headers.get("etag").unwrap(), "W/\"v1\"");
            assert!(resp.headers.get("content-length").is_none() && resp.headers.get("accept-ranges").is_none());

            let mut out = Vec::new();
            let pieces: Vec<&[u8]> = text.as_bytes().chunks(1000).collect();
            for (i, piece) in pieces.iter().enumerate() {
                let mut body = Some(Bytes::copy_from_slice(piece));
                encoder.feed(&mut body, false).unwrap();
                out.extend_from_slice(body.as_deref().unwrap_or_default());
                if i == pieces.len() - 1 {
                    let mut end = None;
                    encoder.feed(&mut end, true).unwrap();
                    out.extend_from_slice(end.as_deref().unwrap_or_default());
                }
            }
            assert!(out.len() < text.len() / 10, "{encoding}: {} bytes", out.len());
            let mut plain = String::new();
            match encoding {
                "gzip" => flate2::read::GzDecoder::new(out.as_slice()).read_to_string(&mut plain).unwrap(),
                _ => brotli::Decompressor::new(out.as_slice(), 4096).read_to_string(&mut plain).unwrap(),
            };
            assert_eq!(plain, text);
        }
        let mut resp = response("text/css", Some(text.len()));
        assert!(Encoder::start(&mut resp, "", &settings, false).unwrap().is_none());
        assert!(resp.headers.get("content-encoding").is_none());
    }

    #[test]
    fn the_brotli_window_fits_the_body_even_when_its_length_is_wrong() {
        let window = |length: Option<usize>| brotli_window(&response("text/html", length));
        assert_eq!((window(Some(0)), window(Some(5500)), window(Some(8192)), window(Some(50 << 20)), window(None)), (10, 13, 14, 20, 20));
        let text = "<p>a page longer than its origin said</p>".repeat(500);
        let mut resp = response("text/html", Some(100));
        let mut encoder = Encoder::start(&mut resp, "br", &Compression::default(), false).unwrap().expect("an encoder");
        let (mut body, mut end) = (Some(Bytes::from(text.clone())), None);
        encoder.feed(&mut body, false).unwrap();
        encoder.feed(&mut end, true).unwrap();
        let out = [body.unwrap_or_default(), end.unwrap_or_default()].concat();
        let mut plain = String::new();
        brotli::Decompressor::new(out.as_slice(), 4096).read_to_string(&mut plain).unwrap();
        assert_eq!(plain, text);
    }

    #[test]
    fn vary_is_added_once() {
        let mut resp = response("text/css", None);
        vary_on_encoding(&mut resp).unwrap();
        vary_on_encoding(&mut resp).unwrap();
        assert_eq!(resp.headers.get_all("vary").iter().count(), 1);
        let mut resp = response("text/css", None);
        resp.insert_header("Vary", "Origin, accept-encoding").unwrap();
        vary_on_encoding(&mut resp).unwrap();
        assert_eq!(resp.headers.get_all("vary").iter().count(), 1);
    }
}
