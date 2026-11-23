//! A whole request through content inspection: request line, headers and a
//! body of any content type, the body arriving in pieces of any size. Fails on
//! any panic; `-timeout` catches a request that takes too long.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use waf_waap::engine::{Inspector, Tuning};
use waf_waap::model::Model;

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let path = std::env::var("WAAP_MODEL").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../model/advanced/waap.data").into());
    Model::load(&path).expect("model loads")
});
static TUNING: LazyLock<Tuning> = LazyLock::new(Tuning::default);

const CONTENT_TYPES: &[&str] = &[
    "",
    "application/json",
    "application/xml",
    "text/xml; charset=utf-16",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=XyZ",
    "text/html",
    "application/graphql",
    "application/x-protobuf",
    "application/grpc",
    "text/plain",
    "application/csp-report",
    "application/vnd.ms-sync.wbxml",
    "application/octet-stream",
];

const HEADER_NAMES: &[&str] = &["Cookie", "Referer", "User-Agent", "Authorization", "X-Forwarded-For", "Accept", "X-Custom", "Content-Encoding"];

#[derive(Arbitrary, Debug)]
struct Request<'a> {
    uri: &'a [u8],
    content_type: u8,
    headers: Vec<(u8, &'a [u8])>,
    body: &'a [u8],
    /// Pieces the body arrives in; 0 means whole.
    piece: u8,
}

fuzz_target!(|request: Request<'_>| {
    let content_type = CONTENT_TYPES[usize::from(request.content_type) % CONTENT_TYPES.len()];
    let mut headers: Vec<(&[u8], &[u8])> =
        request.headers.iter().take(16).map(|(name, value)| (HEADER_NAMES[usize::from(*name) % HEADER_NAMES.len()].as_bytes(), *value)).collect();
    if !content_type.is_empty() {
        headers.push((b"Content-Type", content_type.as_bytes()));
    }
    let path = std::str::from_utf8(request.uri).unwrap_or("/").split(['?', ';']).next().unwrap_or("/");
    let mut inspector = Inspector::new(&MODEL, &TUNING, path);
    inspector.head(request.uri, headers.iter().copied());
    if !request.body.is_empty() {
        let piece = if request.piece == 0 { request.body.len() } else { usize::from(request.piece) };
        request.body.chunks(piece).for_each(|chunk| inspector.body(chunk));
        inspector.end_body();
    }
    let _ = inspector.into_worst();
});
