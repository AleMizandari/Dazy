//! Each content parser on its own, fed in pieces of any size and finished, so
//! that the states between pieces are reached. Fails on any panic.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use waf_waap::parser::{Parser, Receiver};
use waf_waap::parsers::{
    binary::ParserBinary, confluence::ParserConfluence, content_type::ContentTypeParser, delimiter::ParserDelimiter, gql::ParserGql,
    gzip::ParserGzip, hdr_value::ParserHdrValue, html::ParserHtml, json::ParserJson, multipart_form::ParserMultipartForm,
    pairs::ParserPairs, pdf::ParserPdf, percent_encode::ParserPercentEncode, php_serialized::ParserPhpSerialized,
    protobuf::ParserProtobuf, raw::ParserRaw, screened_json::ParserScreenedJson, url_encode::ParserUrlEncode, xml::ParserXml,
};

struct Discard;

impl Receiver for Discard {
    fn on_kv(&mut self, key: &[u8], value: &[u8], _flags: u32, _parser_depth: usize) -> i32 {
        std::hint::black_box((key, value));
        0
    }
}

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    parser: u8,
    piece: u8,
    data: &'a [u8],
}

fn parser(which: u8) -> Box<dyn Parser> {
    match which % 19 {
        0 => Box::new(ParserBinary::new(1)),
        1 => Box::new(ParserConfluence::new(1)),
        2 => Box::new(ContentTypeParser::new()),
        3 => Box::new(ParserDelimiter::new(1, b';', "sem")),
        4 => Box::new(ParserGql::new(1)),
        5 => Box::new(ParserGzip::new(1)),
        6 => Box::new(ParserHdrValue::new()),
        7 => Box::new(ParserHtml::new(1)),
        8 => Box::new(ParserJson::new(1)),
        9 => Box::new(ParserMultipartForm::new(1, b"XyZ")),
        10 => Box::new(ParserPairs::new(1, b'&', true, true)),
        11 => Box::new(ParserPdf::new(1)),
        12 => Box::new(ParserPercentEncode::new(1)),
        13 => Box::new(ParserPhpSerialized::new(1)),
        14 => Box::new(ParserProtobuf::new(1)),
        15 => Box::new(ParserRaw::new(1, b"body")),
        16 => Box::new(ParserScreenedJson::new(1)),
        17 => Box::new(ParserUrlEncode::new(1, b'&', true, true)),
        _ => Box::new(ParserXml::new(1)),
    }
}

fuzz_target!(|input: Input<'_>| {
    let mut parser = parser(input.parser);
    let piece = if input.piece == 0 { input.data.len().max(1) } else { usize::from(input.piece) };
    for chunk in input.data.chunks(piece) {
        parser.push(chunk, &mut Discard);
        if parser.error() {
            return;
        }
    }
    parser.finish(&mut Discard);
});
