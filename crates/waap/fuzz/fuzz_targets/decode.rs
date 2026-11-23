//! The decoding every value goes through, and the checks of our own on top
//! of the model. Fails on any panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use waf_waap::{extra, unescape, value_stats::ValueStats};

fuzz_target!(|data: &[u8]| {
    std::hint::black_box(unescape::unescape(data));
    std::hint::black_box(ValueStats::new(data));
    std::hint::black_box((
        extra::log4shell(data),
        extra::unwrap_mysql_comments(data),
        extra::sql_construct(data),
        extra::parts(data),
        extra::csp_policy(data),
        extra::random_token(data),
        extra::xml_declarations(data),
        extra::markup_with_script(data),
        extra::static_asset_path(data),
    ));
});
