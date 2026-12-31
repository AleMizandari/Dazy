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

impl<'a> Facts<'a> {
    /// What a ClientHello tells. Only for rules that need no more than
    /// [`Stage::Handshake`]: the rest is empty.
    pub fn of_handshake(host: &'a str, ja3: &'a str, ja4: &'a str, client: Option<(&'a str, &'a str)>) -> Self {
        static NO_HEADERS: LazyLock<HeaderMap> = LazyLock::new(HeaderMap::new);
        let (tls_client_kind, tls_client_name) = client.unwrap_or(("unknown", ""));
        Self {
            host,
            ja3,
            ja4,
            tls_client_kind,
            tls_client_name,
            ssl: true,
            headers: &NO_HEADERS,
            method: "",
            uri: "",
            path: "",
            raw_uri: "",
            raw_path: "",
            query: "",
            version: "",
            user_agent: "",
            referer: "",
            cookie: "",
            is_api: false,
            ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
            ip_info: None,
            bot_score: 0,
            bot_class: "",
            bot_name: "",
            bot_category: "",
            bot_verified: false,
            h2_fingerprint: "",
            sensor_status: "",
            sensor_findings: &[],
            behaviour_findings: &[],
            waf_score: 0,
            waf_threat: "",
            waf_attack_types: &[],
            waf_location: "",
        }
    }
}

/// When a field is known, earliest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// From the ClientHello.
    Handshake,
    /// From the request and its address.
    Request,
    /// Once the client has been judged: `bot.score`, the sensor, its behaviour.
    Verdict,
    /// Once content inspection has read the request: `waf.*`.
    Inspection,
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
    pub doc: &'static str,
    ty: fn() -> Type,
    pub get: for<'a> fn(&Facts<'a>) -> LhsValue<'a>,
}

impl FieldDef {
    pub fn stage(&self) -> Stage {
        match self.name {
            "ssl" | "http.host" | "tls.ja3" | "tls.ja4" | "tls.client.kind" | "tls.client.name" => Stage::Handshake,
            "bot.score" | "bot.class" | "bot.verified" | "sensor.status" | "sensor.findings" | "behaviour.findings" => Stage::Verdict,
            name if name.starts_with("waf.") => Stage::Inspection,
            _ => Stage::Request,
        }
    }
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

/// Name -> all its values, as in Cloudflare: `http.request.headers["accept"][0]`.
fn text_map() -> Type {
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
    by_name(f.headers.iter().map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes())))
}

fn by_name<'a, T: Into<Bytes<'a>>>(pairs: impl Iterator<Item = (T, T)>) -> LhsValue<'a> {
    let mut map: TypedMap<'a, TypedArray<'a, Bytes<'a>>> = TypedMap::new();
    for (name, value) in pairs {
        map.get_or_insert(name.into(), TypedArray::new()).push(value.into());
    }
    LhsValue::Map(Map::from(map))
}

fn args<'a>(f: &Facts<'a>) -> LhsValue<'a> {
    by_name(form_urlencoded::parse(f.query.as_bytes()))
}

fn cookies<'a>(f: &Facts<'a>) -> LhsValue<'a> {
    by_name(f.cookie.split(';').filter_map(|pair| pair.trim().split_once('=')))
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
    FieldDef { name: "http.host", doc: "The host, without port, in lower case.", ty: bytes, get: |f| text(f.host) },
    FieldDef { name: "http.request.method", doc: "GET, POST, ...", ty: bytes, get: |f| text(f.method) },
    FieldDef { name: "http.request.uri", doc: "Path and query string, the path in its normal form.", ty: bytes, get: |f| text(f.uri) },
    FieldDef { name: "http.request.uri.path", doc: "The path in its normal form: //a, /./a, /%61, /a;x and /b/..;/a are all /a.", ty: bytes, get: |f| text(f.path) },
    FieldDef { name: "http.request.uri.query", doc: "The query string, without the '?'.", ty: bytes, get: |f| text(f.query) },
    FieldDef { name: "http.request.uri.args", doc: "Each query parameter's values by its name, decoded: any(http.request.uri.args[\"id\"][*] eq \"1\").", ty: text_map, get: args },
    FieldDef { name: "raw.http.request.uri", doc: "Path and query string as the client wrote them.", ty: bytes, get: |f| text(f.raw_uri) },
    FieldDef { name: "raw.http.request.uri.path", doc: "The path as the client wrote it.", ty: bytes, get: |f| text(f.raw_path) },
    FieldDef { name: "http.request.version", doc: "HTTP/1.1, HTTP/2, ...", ty: bytes, get: |f| text(f.version) },
    FieldDef { name: "http.request.headers", doc: "Each header's values by its lower-case name: http.request.headers[\"accept\"][0].", ty: text_map, get: headers },
    FieldDef { name: "http.request.is_api", doc: "The path is one the site names as its API, where clients are programs.", ty: boolean, get: |f| LhsValue::Bool(f.is_api) },
    FieldDef { name: "http.request.has_authorization", doc: "The request carries an Authorization header that is not empty.", ty: boolean, get: |f| LhsValue::Bool(has_authorization(f)) },
    FieldDef { name: "http.user_agent", doc: "The User-Agent header.", ty: bytes, get: |f| text(f.user_agent) },
    FieldDef { name: "http.referer", doc: "The Referer header.", ty: bytes, get: |f| text(f.referer) },
    FieldDef { name: "http.cookie", doc: "The Cookie header, whole.", ty: bytes, get: |f| text(f.cookie) },
    FieldDef { name: "http.request.cookies", doc: "Each cookie's values by its name: any(http.request.cookies[\"session\"][*] eq \"1\").", ty: text_map, get: cookies },
    FieldDef { name: "ssl", doc: "The request came over HTTPS.", ty: boolean, get: |f| LhsValue::Bool(f.ssl) },
    FieldDef { name: "ip.src", doc: "The client's address.", ty: ip, get: |f| LhsValue::Ip(f.ip) },
    FieldDef { name: "ip.src.known", doc: "Its reputation lookup has finished; until then the other ip.src fields are empty, 0 or false.", ty: boolean, get: |f| LhsValue::Bool(f.ip_info.is_some()) },
    FieldDef { name: "ip.src.country", doc: "Two-letter country code.", ty: bytes, get: |f| text(ip_info!(f, country)) },
    FieldDef { name: "ip.src.asnum", doc: "The number of the network (AS) the address is in.", ty: int, get: |f| LhsValue::Int(ip_info!(f, asn).into()) },
    FieldDef { name: "ip.src.threat_score", doc: "From 0 (nothing known against it) to 100.", ty: int, get: |f| LhsValue::Int(ip_info!(f, threat_score).into()) },
    FieldDef { name: "ip.src.is_tor", doc: "A Tor exit.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_tor)) },
    FieldDef { name: "ip.src.is_proxy", doc: "An open or commercial proxy.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_proxy)) },
    FieldDef { name: "ip.src.is_vpn", doc: "A VPN's address.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_vpn)) },
    FieldDef { name: "ip.src.is_relay", doc: "A privacy relay, such as iCloud Private Relay.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_relay)) },
    FieldDef { name: "ip.src.is_datacenter", doc: "A hosting or cloud provider's address.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_datacenter)) },
    FieldDef { name: "ip.src.is_attacker", doc: "Known to have attacked.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_attacker)) },
    FieldDef { name: "ip.src.is_bot", doc: "Known to run bots.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_bot)) },
    FieldDef { name: "ip.src.is_verified_bot", doc: "A known good bot's address, as the reputation provider has it.", ty: boolean, get: |f| LhsValue::Bool(ip_info!(f, is_verified_bot)) },
    FieldDef { name: "bot.score", doc: "From 1 (a program) to 99 (a person), from all that is known of the client.", ty: int, get: |f| LhsValue::Int(f.bot_score.into()) },
    FieldDef { name: "bot.class", doc: "What the client was taken for: browser, declared-bot, tls-mismatch, datacenter-ip, ...", ty: bytes, get: |f| text(f.bot_class) },
    FieldDef { name: "bot.name", doc: "The bot the User-Agent names: Googlebot, GPTBot, ...; empty when it names none.", ty: bytes, get: |f| text(f.bot_name) },
    FieldDef { name: "bot.category", doc: "Its category: search-engine, ai-crawler, ai-search, ai-assistant, seo, advertising, page-preview, feed-fetcher, monitoring, archiver, accessibility, webhooks, security or other.", ty: bytes, get: |f| text(f.bot_category) },
    FieldDef { name: "bot.verified", doc: "The address was checked to be the named bot's.", ty: boolean, get: |f| LhsValue::Bool(f.bot_verified) },
    FieldDef { name: "tls.ja3", doc: "The JA3 fingerprint of the TLS handshake; empty over plain HTTP.", ty: bytes, get: |f| text(f.ja3) },
    FieldDef { name: "tls.ja4", doc: "The JA4 fingerprint of the TLS handshake; empty over plain HTTP.", ty: bytes, get: |f| text(f.ja4) },
    FieldDef { name: "tls.client.kind", doc: "What the JA4 fingerprint is known to be: browser, library, tool, bot or unknown.", ty: bytes, get: |f| text(f.tls_client_kind) },
    FieldDef { name: "tls.client.name", doc: "The TLS stack's name, e.g. Go crypto/tls; empty when unknown.", ty: bytes, get: |f| text(f.tls_client_name) },
    FieldDef { name: "http2.fingerprint", doc: "The HTTP/2 settings fingerprint; empty unless the connection is HTTP/2.", ty: bytes, get: |f| text(f.h2_fingerprint) },
    FieldDef { name: "sensor.status", doc: "What the browser sensor has established: none, pending, clean, odd, suspicious, inconsistent, automation or missing.", ty: bytes, get: |f| text(f.sensor_status) },
    FieldDef { name: "sensor.findings", doc: "What the sensor found, e.g. webdriver, timezone-ip-mismatch.", ty: text_list, get: |f| names(f.sensor_findings) },
    FieldDef { name: "behaviour.findings", doc: "What the client did over many requests: scanning, no-resources, ignores-cookies, machine-timing, no-navigation.", ty: text_list, get: |f| names(f.behaviour_findings) },
    FieldDef { name: "waf.score", doc: "From 0 (nothing) to 100 (certain attack), from content inspection.", ty: int, get: |f| LhsValue::Int(f.waf_score.into()) },
    FieldDef { name: "waf.threat", doc: "none, info, low, medium or high.", ty: bytes, get: |f| text(f.waf_threat) },
    FieldDef { name: "waf.attack_types", doc: "Kinds of attack the request resembles, e.g. SQL Injection.", ty: text_list, get: |f| names(f.waf_attack_types) },
    FieldDef { name: "waf.location", doc: "Where it was found: url, url_param, header, cookie, ...", ty: bytes, get: |f| text(f.waf_location) },
    FieldDef { name: "device.type", doc: "From the User-Agent: desktop, mobile, tablet or other.", ty: bytes, get: |f| text(device::form_factor(f.user_agent)) },
    FieldDef { name: "device.os", doc: "From the User-Agent: windows, macos, linux, chromeos, android, ios or other.", ty: bytes, get: |f| text(device::os(f.user_agent)) },
    FieldDef { name: "device.browser", doc: "From the User-Agent: chrome, safari, firefox, edge, opera or other.", ty: bytes, get: |f| text(device::browser(f.user_agent)) },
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

/// Every field: its name, the kind of value it holds, and what it is.
pub fn fields() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    FIELDS.iter().map(|def| (def.name, kind((def.ty)()), def.doc))
}

pub(crate) fn kind(ty: Type) -> &'static str {
    match ty {
        Type::Bytes => "text",
        Type::Int => "number",
        Type::Bool => "boolean",
        Type::Ip => "ip",
        Type::Array(_) => "list",
        Type::Map(_) => "map",
    }
}
