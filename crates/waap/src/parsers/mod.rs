//! The content parsers: each reads one format and reports the values inside it.
//! Ports of the Parser*.cc files.

pub mod binary;
pub mod binary_file;
pub mod confluence;
pub mod content_type;
pub mod delimiter;
pub mod gql;
pub mod gzip;
pub mod hdr_value;
pub mod html;
pub mod json;
pub mod known_benign_skipper;
pub mod multipart_form;
pub mod pairs;
pub mod pdf;
pub mod percent_encode;
pub mod php_serialized;
pub mod protobuf;
pub mod raw;
pub mod screened_json;
pub mod url_encode;
pub mod xml;
pub(crate) mod util;
