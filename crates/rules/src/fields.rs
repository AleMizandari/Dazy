//! The fields rules can refer to. To add one: put the data in [`Facts`] and add a line to [`FIELDS`].

use crate::{device, functions};
use http::HeaderMap;
use std::net::IpAddr;
use std::sync::LazyLock;
use wirefilter::{Array, Bytes, CompoundType, LhsValue, Map, Scheme, SchemeBuilder, Type, TypedArray, TypedMap};

/// Everything known about one request. Borrowed, so building it copies nothing.
pub struct Facts<'a> {
    /// Without port, in lower case.
    pub host: &'a str,
    pub method: &'a str,
    /// Path and query string, the path in its normal form (see [`crate::normal`]).
    pub uri: &'a str,
    /// In its normal form.
    pub path: &'a str,
    /// Path and query string, and the path alone, as the client wrote them.
    pub raw_uri: &'a str,
    pub raw_path: &'a str,
    pub query: &'a str,
    /// `HTTP/1.1`, `HTTP/2`, ...
    pub version: &'a str,
    pub user_agent: &'a str,
    pub referer: &'a str,
    pub cookie: &'a str,
    pub headers: &'a HeaderMap,
    pub ssl: bool,
    /// The endpoint is configured as an API: clients are expected to be programs.
    pub is_api: bool,
    pub ip: IpAddr,
    /// `None` until the IP's reputation lookup has completed.
    pub ip_info: Option<IpFacts<'a>>,
    /// 1 = automated, 99 = human.
    pub bot_score: u8,
    pub bot_class: &'a str,
    /// The bot the User-Agent names, and its category (`search-engine`,
    /// `ai-crawler`, ...); empty when it names none.
    pub bot_name: &'a str,
    pub bot_category: &'a str,
    /// The address was checked to be that bot's.
    pub bot_verified: bool,
    /// Empty on plain-HTTP connections.
    pub ja3: &'a str,
    pub ja4: &'a str,
    /// What the JA4 database knows the TLS stack to be: `browser`, `library`,
    /// `tool`, `bot`, or `unknown` (also on plain HTTP); and its name, e.g.
    /// `Go crypto/tls (Go 1.27)`, empty when unknown.
    pub tls_client_kind: &'a str,
    pub tls_client_name: &'a str,
    /// Empty unless the connection is HTTP/2.
    pub h2_fingerprint: &'a str,
    /// What the browser sensor has established about this visitor: `none` (no
    /// session yet), `pending`, `clean`, `odd`, `suspicious`, `inconsistent`,
    /// `automation` or `missing`.
    pub sensor_status: &'a str,
    /// Names of the sensor's findings, e.g. `webdriver`, `timezone-ip-mismatch`.
    pub sensor_findings: &'a [&'a str],
    /// What the client did over many requests that programs do, e.g.
    /// `scanning`, `no-resources`, `ignores-cookies`, `machine-timing`, `no-navigation`.
    pub behaviour_findings: &'a [&'a str],
    /// What the content inspection found in the URL, headers and cookies: the
    /// worst value's score from 0 (nothing) to 100 (certain attack).
    pub waf_score: u8,
    /// `none`, `info`, `low`, `medium` or `high`.
    pub waf_threat: &'a str,
    /// Kinds of attack it resembles, e.g. `SQL Injection`.
    pub waf_attack_types: &'a [&'a str],
    /// Where it was found: `url`, `url_param`, `header`, `cookie`, ...
    pub waf_location: &'a str,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct IpFacts<'a> {
    pub country: &'a str,
    pub asn: u32,
    pub threat_score: u8,
    pub is_tor: bool,
    pub is_proxy: bool,
    pub is_vpn: bool,
    pub is_relay: bool,
    pub is_datacenter: bool,
    pub is_attacker: bool,
    pub is_bot: bool,
    pub is_verified_bot: bool,
}

pub(crate) struct FieldDef {
    pub name: &'static str,
    ty: fn() -> Type,
    pub get: for<'a> fn(&Facts<'a>) -> LhsValue<'a>,
}

fn bytes() -> Type {
    Type::Bytes
}

fn int() -> Type {
    Type::Int
}

fn boolean() -> Type {
    Type::Bool
}

fn ip() -> Type {
    Type::Ip
}

/// Header name -> all its values, as in Cloudflare: `http.request.headers["accept"][0]`.
fn header_map() -> Type {
    Type::Map(CompoundType::from(Type::Array(CompoundType::from(Type::Bytes))))
}

fn text_list() -> Type {
    Type::Array(CompoundType::from(Type::Bytes))
}

fn names<'a>(names: &[&'a str]) -> LhsValue<'a> {
    let mut list: TypedArray<'a, Bytes<'a>> = TypedArray::new();
    for name in names {
        list.push((*name).into());
    }
    LhsValue::Array(Array::from(list))
}

fn text(s: &str) -> LhsValue<'_> {
    LhsValue::Bytes(s.into())
}

fn headers<'a>(f: &Facts<'a>) -> LhsValue<'a> {
    let mut map: TypedMap<'a, TypedArray<'a, Bytes<'a>>> = TypedMap::new();
    for (name, value) in f.headers {
        map.get_or_insert(name.as_str().into(), TypedArray::new())
            .push(value.as_bytes().into());
    }
    LhsValue::Map(Map::from(map))
}

fn has_authorization(f: &Facts<'_>) -> bool {
    f.headers.get(http::header::AUTHORIZATION).is_some_and(|v| !v.is_empty())
}

/// Shorthand for the `ip.src.*` fields, which fall back to empty/zero/false while unknown.
macro_rules! ip_info {
    ($f:ident, $field:ident) => {
        $f.ip_info.map(|i| i.$field).unwrap_or_default()
    };
}

pub(crate) static FIELDS: &[FieldDef] = &[
    FieldDef { name: "http.host", ty: bytes, get: |f| text(f.host) },
    FieldDef { name: "http.request.method", ty: bytes, get: |f| text(f.method) },
    FieldDef { name: "http.request.uri", ty: bytes, get: |f| text(f.uri) },
    FieldDef { name: "http.request.uri.path", ty: bytes, get: |f| text(f.path) },
    FieldDef { name: "http.request.uri.query", ty: bytes, get: |f| text(f.query) },
    FieldDef { name: "raw.http.request.uri", ty: bytes, get: |f| text(f.raw_uri) },
    FieldDef { name: "raw.http.request.uri.path", ty: bytes, get: |f| text(f.raw_path) },
    FieldDef { name: "http.request.version", ty: bytes, get: |f| text(f.version) },
    FieldDef { name: "http.request.headers", ty: header_map, get: headers },
    FieldDef { name: "http.request.is_api", ty: boolean, get: |f| LhsValue::Bool(f.is_api) },
    FieldDef { name: "http.request.has_authorization", ty: boolean, get: |f| LhsValue::Bool(has_authorization(f)) },
    FieldDef { name: "http.user_agent", ty: bytes, get: |f| text(f.user_agent) },
    FieldDef { name: "http.referer", ty: bytes, get: |f| text(f.referer) },
    FieldDef { name: "http.cookie", ty: bytes, get: |f| text(f.cookie) },
    FieldDef { name: "ssl", ty: boolean, get: |f| LhsValue::Bool(f.ssl) },
    FieldDef { name: "ip.src", ty: ip, get: |f| LhsValue::Ip(f.ip) },
    FieldDef { name: "ip.src.known", ty: boolean, get: |f| LhsValue::Bool(f.ip_info.is_some()) },
    FieldDef { name: "ip.src.country", ty: bytes, get: |f| text(ip_info!(f, country)) },
    FieldDef { name: "ip.src.asnum", ty: int, get: |f| LhsValue::Int(ip_info!(f, asn).into()) },
    FieldDef { name: "ip.src.threat_score", ty: int, get: |f| LhsValue::Int(ip_info!(f, threat_score).into()) },
    FieldDef { name: "ip.src.is_tor", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_tor)) },
    FieldDef { name: "ip.src.is_proxy", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_proxy)) },
    FieldDef { name: "ip.src.is_vpn", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_vpn)) },
    FieldDef { name: "ip.src.is_relay", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_relay)) },
    FieldDef { name: "ip.src.is_datacenter", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_datacenter)) },
    FieldDef { name: "ip.src.is_attacker", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_attacker)) },
    FieldDef { name: "ip.src.is_bot", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_bot)) },
    FieldDef { name: "ip.src.is_verified_bot", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_verified_bot)) },
    FieldDef { name: "bot.score", ty: int, get: |f| LhsValue::Int(f.bot_score.into()) },
    FieldDef { name: "bot.class", ty: bytes, get: |f| text(f.bot_class) },
    FieldDef { name: "bot.name", ty: bytes, get: |f| text(f.bot_name) },
    FieldDef { name: "bot.category", ty: bytes, get: |f| text(f.bot_category) },
    FieldDef { name: "bot.verified", ty: boolean, get: |f| LhsValue::Bool(f.bot_verified) },
    FieldDef { name: "tls.ja3", ty: bytes, get: |f| text(f.ja3) },
    FieldDef { name: "tls.ja4", ty: bytes, get: |f| text(f.ja4) },
    FieldDef { name: "tls.client.kind", ty: bytes, get: |f| text(f.tls_client_kind) },
    FieldDef { name: "tls.client.name", ty: bytes, get: |f| text(f.tls_client_name) },
    FieldDef { name: "http2.fingerprint", ty: bytes, get: |f| text(f.h2_fingerprint) },
    FieldDef { name: "sensor.status", ty: bytes, get: |f| text(f.sensor_status) },
    FieldDef { name: "sensor.findings", ty: text_list, get: |f| names(f.sensor_findings) },
    FieldDef { name: "behaviour.findings", ty: text_list, get: |f| names(f.behaviour_findings) },
    FieldDef { name: "waf.score", ty: int, get: |f| LhsValue::Int(f.waf_score.into()) },
    FieldDef { name: "waf.threat", ty: bytes, get: |f| text(f.waf_threat) },
    FieldDef { name: "waf.attack_types", ty: text_list, get: |f| names(f.waf_attack_types) },
    FieldDef { name: "waf.location", ty: bytes, get: |f| text(f.waf_location) },
    FieldDef { name: "device.type", ty: bytes, get: |f| text(device::form_factor(f.user_agent)) },
    FieldDef { name: "device.os", ty: bytes, get: |f| text(device::os(f.user_agent)) },
    FieldDef { name: "device.browser", ty: bytes, get: |f| text(device::browser(f.user_agent)) },
];

pub(crate) static SCHEME: LazyLock<Scheme> = LazyLock::new(|| {
    let mut builder = SchemeBuilder::new();
    for def in FIELDS {
        builder.add_field(def.name, (def.ty)()).expect("unique field name");
    }
    functions::register(&mut builder);
    builder.build()
});

/// Names of all fields usable in expressions.
pub fn field_names() -> impl Iterator<Item = &'static str> {
    FIELDS.iter().map(|def| def.name)
}
