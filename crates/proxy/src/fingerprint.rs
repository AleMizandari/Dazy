//! TLS client fingerprints (JA3, JA4) computed from the raw ClientHello.

use pingora::tls::hash::{hash, MessageDigest};
use pingora::tls::ssl::{ClientHello, Ssl, SslRef};
use std::fmt::Write;
use std::sync::{Arc, LazyLock, OnceLock};

type SslIndex = boring::ex_data::Index<Ssl, Arc<ClientInfo>>;

static INFO_INDEX: LazyLock<SslIndex> =
    LazyLock::new(|| Ssl::new_ex_index().expect("allocate SSL ex_data index"));

/// What we learned about a client connection. Shared by all requests on it.
#[derive(Debug, Default)]
pub struct ClientInfo {
    pub ja3: String,
    pub ja4: String,
    /// Akamai-style HTTP/2 fingerprint; set once the first request arrives.
    pub h2: OnceLock<String>,
}

/// BoringSSL ClientHello hook: fingerprint and stash the result on the connection.
pub fn on_client_hello(mut hello: ClientHello<'_>) {
    let Some(parsed) = Hello::parse(hello.as_bytes()) else {
        return;
    };
    let info = ClientInfo {
        ja3: parsed.ja3(),
        ja4: parsed.ja4(),
        h2: OnceLock::new(),
    };
    hello.ssl_mut().set_ex_data(*INFO_INDEX, Arc::new(info));
}

pub fn client_info(ssl: &SslRef) -> Option<Arc<ClientInfo>> {
    ssl.ex_data(*INFO_INDEX).cloned()
}

const EXT_SNI: u16 = 0;
const EXT_GROUPS: u16 = 10;
const EXT_POINT_FORMATS: u16 = 11;
const EXT_SIG_ALGS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_VERSIONS: u16 = 43;

/// The parts of a ClientHello the fingerprints need, in wire order.
struct Hello<'a> {
    version: u16,
    ciphers: Vec<u16>,
    extensions: Vec<(u16, &'a [u8])>,
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (head, tail) = b.split_at(n);
    *b = tail;
    Some(head)
}

fn take_u8(b: &mut &[u8]) -> Option<usize> {
    take(b, 1).map(|v| v[0] as usize)
}

fn take_u16(b: &mut &[u8]) -> Option<u16> {
    take(b, 2).map(|v| u16::from_be_bytes([v[0], v[1]]))
}

fn u16_list(b: &[u8]) -> impl Iterator<Item = u16> + '_ {
    b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]))
}

/// RFC 8701 placeholder values (0x0a0a, 0x1a1a, ...) that clients sprinkle in at random.
fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn join<T>(items: impl IntoIterator<Item = T>, sep: &str, mut fmt: impl FnMut(&mut String, T)) -> String {
    let mut s = String::new();
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            s.push_str(sep);
        }
        fmt(&mut s, item);
    }
    s
}

/// First 12 hex chars of SHA-256, as JA4 uses; all zeros for empty input.
fn sha12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".into();
    }
    let digest = hash(MessageDigest::sha256(), input.as_bytes()).expect("sha256");
    hex(&digest[..6])
}

impl<'a> Hello<'a> {
    /// `b` is the ClientHello body, without the 4-byte handshake header.
    fn parse(mut b: &'a [u8]) -> Option<Self> {
        let b = &mut b;
        let version = take_u16(b)?;
        take(b, 32)?; // random
        let n = take_u8(b)?;
        take(b, n)?; // session id
        let n = take_u16(b)? as usize;
        let ciphers = u16_list(take(b, n)?).collect();
        let n = take_u8(b)?;
        take(b, n)?; // compression methods

        let mut extensions = Vec::new();
        if let Some(n) = take_u16(b) {
            let mut ext = take(b, n as usize)?;
            while !ext.is_empty() {
                let ty = take_u16(&mut ext)?;
                let n = take_u16(&mut ext)? as usize;
                extensions.push((ty, take(&mut ext, n)?));
            }
        }
        Some(Self {
            version,
            ciphers,
            extensions,
        })
    }

    fn ext(&self, ty: u16) -> Option<&'a [u8]> {
        self.extensions.iter().find(|e| e.0 == ty).map(|e| e.1)
    }

    /// Body of an extension that is a u16-length-prefixed list of u16 values.
    fn ext_u16_list(&self, ty: u16) -> impl Iterator<Item = u16> + 'a {
        u16_list(self.ext(ty).and_then(|b| b.get(2..)).unwrap_or(&[]))
    }

    /// MD5 of `version,ciphers,extensions,curves,point_formats` in wire order, GREASE removed.
    fn ja3(&self) -> String {
        let dec = |s: &mut String, v: u16| {
            let _ = write!(s, "{v}");
        };
        let no_grease = |v: &u16| !is_grease(*v);
        let formats = self.ext(EXT_POINT_FORMATS).and_then(|b| b.get(1..)).unwrap_or(&[]);
        let raw = format!(
            "{},{},{},{},{}",
            self.version,
            join(self.ciphers.iter().copied().filter(no_grease), "-", dec),
            join(self.extensions.iter().map(|e| e.0).filter(no_grease), "-", dec),
            join(self.ext_u16_list(EXT_GROUPS).filter(no_grease), "-", dec),
            join(formats.iter().map(|f| *f as u16), "-", dec),
        );
        hex(&hash(MessageDigest::md5(), raw.as_bytes()).expect("md5"))
    }

    /// JA4: `t13d1516h2_<ciphers>_<extensions+sigalgs>`. Lists are sorted, so it survives
    /// the extension-order shuffling that breaks JA3.
    fn ja4(&self) -> String {
        let hex4 = |s: &mut String, v: u16| {
            let _ = write!(s, "{v:04x}");
        };
        let version = self
            .ext(EXT_VERSIONS)
            .and_then(|b| b.get(1..))
            .and_then(|b| u16_list(b).filter(|v| !is_grease(*v)).max())
            .unwrap_or(self.version);
        let version = match version {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            _ => "00",
        };
        let sni = if self.ext(EXT_SNI).is_some() { 'd' } else { 'i' };

        let mut ciphers: Vec<u16> = self.ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
        let mut exts: Vec<u16> = self.extensions.iter().map(|e| e.0).filter(|e| !is_grease(*e)).collect();
        let counts = format!("{:02}{:02}", ciphers.len().min(99), exts.len().min(99));

        ciphers.sort_unstable();
        exts.retain(|e| *e != EXT_SNI && *e != EXT_ALPN);
        exts.sort_unstable();
        let mut ext_part = join(exts, ",", hex4);
        let sig_algs = join(self.ext_u16_list(EXT_SIG_ALGS), ",", hex4);
        if !sig_algs.is_empty() {
            ext_part.push('_');
            ext_part.push_str(&sig_algs);
        }

        format!(
            "t{version}{sni}{counts}{}_{}_{}",
            self.alpn_tag(),
            sha12(&join(ciphers, ",", hex4)),
            sha12(&ext_part),
        )
    }

    /// First and last character of the first ALPN protocol ("h2", "h1" for http/1.1, "00" if none).
    fn alpn_tag(&self) -> String {
        let first = self.ext(EXT_ALPN).and_then(|b| {
            let mut b = b.get(2..)?;
            let n = take_u8(&mut b)?;
            take(&mut b, n)
        });
        match first {
            Some([a, .., z]) | Some([a @ z]) if a.is_ascii_alphanumeric() && z.is_ascii_alphanumeric() => {
                format!("{}{}", *a as char, *z as char)
            }
            Some(proto) if !proto.is_empty() => {
                let h = hex(proto);
                format!("{}{}", &h[..1], &h[h.len() - 1..])
            }
            _ => "00".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ty.to_be_bytes().to_vec();
        v.extend((body.len() as u16).to_be_bytes());
        v.extend(body);
        v
    }

    fn u16s(vals: &[u16]) -> Vec<u8> {
        vals.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    /// A u16 list behind a length prefix of `prefix` bytes.
    fn list(prefix: usize, vals: &[u16]) -> Vec<u8> {
        let body = u16s(vals);
        let mut v = (body.len() as u32).to_be_bytes()[4 - prefix..].to_vec();
        v.extend(body);
        v
    }

    fn hello(version: u16, ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
        let mut v = version.to_be_bytes().to_vec();
        v.extend([0u8; 32]);
        v.push(0);
        v.extend(list(2, ciphers));
        v.extend([1, 0]);
        let exts = exts.concat();
        v.extend((exts.len() as u16).to_be_bytes());
        v.extend(exts);
        v
    }

    #[test]
    fn grease() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(0x0a1a) && !is_grease(0x1301));
    }

    // Example from the JA3 README
    #[test]
    fn ja3_reference() {
        let bytes = hello(
            769,
            &[47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
            &[
                ext(0, b""),
                ext(10, &list(2, &[23, 24, 25])),
                ext(11, &[1, 0]),
            ],
        );
        let h = Hello::parse(&bytes).unwrap();
        assert_eq!(h.ja3(), "ada70206e40642a3e4461f35503241d5");
    }

    // Example from the JA4 spec (Chrome, with GREASE and shuffled extensions)
    #[test]
    fn ja4_reference() {
        let ciphers = [
            0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let sig_algs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
        let mut versions = vec![6];
        versions.extend(u16s(&[0x2a2a, 0x0304, 0x0303]));
        let exts = [
            ext(0x3a3a, b""),
            ext(0x001b, b""),
            ext(0x0000, b""),
            ext(0x0033, b""),
            ext(0x0010, &[0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']),
            ext(0x4469, b""),
            ext(0x0017, b""),
            ext(0x002d, b""),
            ext(0x000d, &list(2, &sig_algs)),
            ext(0x0005, b""),
            ext(0x0023, b""),
            ext(0x0012, b""),
            ext(0x002b, &versions),
            ext(0xff01, b""),
            ext(0x000b, b""),
            ext(0x000a, b""),
            ext(0x0015, b""),
        ];
        let bytes = hello(0x0303, &ciphers, &exts);
        let h = Hello::parse(&bytes).unwrap();
        assert_eq!(h.ja4(), "t13d1516h2_8daaf6152771_e5627efa2ab1");
    }

    #[test]
    fn ja4_minimal() {
        let bytes = hello(0x0303, &[], &[]);
        let h = Hello::parse(&bytes).unwrap();
        assert_eq!(h.ja4(), "t12i000000_000000000000_000000000000");
        assert!(Hello::parse(&bytes[..20]).is_none());
    }
}
