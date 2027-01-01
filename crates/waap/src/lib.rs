//! Attack detection for request content: a Rust port of the WAAP engine of
//! open-appsec (Apache-2.0, see NOTICE). It reads open-appsec's model file as it
//! is, so their model updates keep working.
//!
//! Nothing here knows about the proxy. Values are bytes, since nothing a client
//! sends is guaranteed to be text.

pub mod content_encoding;
pub mod deep_parser;
pub mod engine;
pub mod extra;
pub mod indicators;
pub mod key_stack;
pub mod model;
pub mod parser;
pub mod parsers;
pub mod plain;
pub mod preconditions;
pub mod regex;
pub mod reputation;
pub mod scan;
pub mod score_learning;
pub mod scores;
pub mod signatures;
pub mod source_id;
pub mod trees;
pub mod unescape;
pub mod util;
pub mod value_stats;
