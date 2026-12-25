//! The messages between `mcp` and the `net` service (plan 18, "split fetcher", task P7-1).
//!
//! One request and one reply per connection. A frame is a 4 byte big-endian length and then the
//! payload. Every read is bounded and strict: a short payload, a length over its cap, an unknown
//! tag, a string that is not UTF-8 and bytes left over are all errors. Nothing here parses a page.
//! The `net` side has already read the page: this module only carries the typed result.
//!
//! Errors keep their meaning across the wire. A `&'static str` of an error is sent as an index into
//! a fixed table, so text from the network can never travel in an error, and an index that is not in
//! the table is refused.

use std::fmt;
use std::io;
use std::time::Duration;

use onion_researcher_core::cert::{MAX_CHAIN, Trust};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::client::{ConnectError, FetchError, Limits, Method, Outcome, Page};
use crate::socks::SocksError;
use crate::tls::{Probe, TlsError};

/// Biggest request frame. A request holds one host, one path and two credentials.
pub const MAX_REQUEST: usize = 4096;
/// Biggest reply frame: the decompressed body cap of [`Limits`] and room for the rest.
pub const MAX_REPLY: usize = 6 * 1024 * 1024 + 64 * 1024;
/// Longest text of a reply field (media type, charset, date, location).
const MAX_FIELD: usize = 1024;
/// Longest certificate of a probe reply. A TLS handshake message cannot hold more.
const MAX_CERT: usize = 64 * 1024;

const OP_FETCH: u8 = 1;
const OP_PROBE: u8 = 2;
const OP_GREET: u8 = 3;

/// Why a frame was refused. The text is fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Short,
    TooLong,
    BadTag,
    BadText,
    Trailing,
    Io,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Short => "frame is too short",
            Self::TooLong => "frame or field is too long",
            Self::BadTag => "unknown tag in frame",
            Self::BadText => "field is not valid text",
            Self::Trailing => "bytes left after the frame",
            Self::Io => "frame could not be read or written",
        })
    }
}

impl std::error::Error for WireError {}

/// A fetch of one URL. `host`, `port` and `path_and_query` are checked again by the service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub method: Method,
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub user: Vec<u8>,
    pub password: Vec<u8>,
    /// Caps the caller asks for. The service never goes above its own defaults.
    pub limits: LimitsWire,
}

/// [`Limits`] as numbers. A smaller number is honored, a bigger one is cut to the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsWire {
    pub deadline_ms: u32,
    pub max_compressed: u32,
    pub max_decompressed: u32,
    pub max_ratio: u32,
    pub max_headers: u32,
    pub max_header_bytes: u32,
}

impl LimitsWire {
    pub fn from_limits(l: &Limits) -> Self {
        let n = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
        Self {
            deadline_ms: u32::try_from(l.deadline.as_millis()).unwrap_or(u32::MAX),
            max_compressed: n(l.max_compressed),
            max_decompressed: n(l.max_decompressed),
            max_ratio: n(l.max_ratio),
            max_headers: n(l.max_headers),
            max_header_bytes: n(l.max_header_bytes),
        }
    }

    /// The limits to use: each value is the smaller of the request and `cap`.
    pub fn clamp_to(&self, cap: &Limits) -> Limits {
        let n = |v: u32, c: usize| usize::try_from(v).map_or(c, |v| v.min(c));
        Limits {
            deadline: Duration::from_millis(u64::from(self.deadline_ms)).min(cap.deadline),
            max_compressed: n(self.max_compressed, cap.max_compressed),
            max_decompressed: n(self.max_decompressed, cap.max_decompressed),
            max_ratio: n(self.max_ratio, cap.max_ratio),
            max_headers: n(self.max_headers, cap.max_headers),
            max_header_bytes: n(self.max_header_bytes, cap.max_header_bytes),
        }
    }
}

/// A look at the certificates of one host on port 443.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRequest {
    pub host: String,
    pub user: Vec<u8>,
    pub password: Vec<u8>,
    pub deadline_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Fetch(FetchRequest),
    Probe(ProbeRequest),
    /// A SOCKS5 greeting to the proxy and nothing else (self-check item 4).
    Greet,
}

#[derive(Debug)]
pub enum Reply {
    Fetch(Result<Outcome, ConnectError>),
    Probe(Result<Probe, ConnectError>),
    Greet(Result<(), ConnectError>),
}

// Fixed texts of errors. Index 0 of each table is the fallback for a text not in the table.
const PROTOCOL_TEXTS: [&str; 7] = [
    "proxy is not SOCKS5",
    "bad auth reply version",
    "bad connect reply version",
    "bad address type in reply",
    "reserved byte is not zero",
    "proxy chose a method we did not offer",
    "net service sent a malformed reply",
];
const ARGUMENT_TEXTS: [&str; 3] = [
    "host must be 1 to 255 bytes",
    "isolation credentials must be 1 to 255 bytes",
    "net service refused the request",
];
const HTTP_TEXTS: [&str; 5] = [
    "http error",
    "malformed or oversized response head",
    "connection closed early",
    "timeout",
    "invalid request",
];
/// The text of an error that `net` refused before any dial.
pub const REFUSED: &str = ARGUMENT_TEXTS[2];
const MALFORMED: &str = PROTOCOL_TEXTS[6];

const IO_KINDS: [io::ErrorKind; 13] = [
    io::ErrorKind::Other,
    io::ErrorKind::ConnectionRefused,
    io::ErrorKind::ConnectionReset,
    io::ErrorKind::NotConnected,
    io::ErrorKind::AddrNotAvailable,
    io::ErrorKind::TimedOut,
    io::ErrorKind::HostUnreachable,
    io::ErrorKind::NetworkUnreachable,
    io::ErrorKind::UnexpectedEof,
    io::ErrorKind::BrokenPipe,
    io::ErrorKind::PermissionDenied,
    io::ErrorKind::NotFound,
    io::ErrorKind::ConnectionAborted,
];

const TLS_ERRORS: [TlsError; 7] = [
    TlsError::Config,
    TlsError::BadName,
    TlsError::CertificateUntrusted,
    TlsError::CertificateNameMismatch,
    TlsError::CertificateExpired,
    TlsError::CertificateInvalid,
    TlsError::Handshake,
];

const TRUSTS: [Trust; 7] = [
    Trust::Trusted,
    Trust::UntrustedIssuer,
    Trust::NameMismatch,
    Trust::Expired,
    Trust::NotYetValid,
    Trust::Invalid,
    Trust::ChainOnly,
];

fn index_of(table: &[&str], text: &str) -> u8 {
    table
        .iter()
        .position(|t| *t == text)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(0)
}

fn text_at(table: &'static [&'static str], i: u8) -> Result<&'static str, WireError> {
    table.get(usize::from(i)).copied().ok_or(WireError::BadTag)
}

/// Every literal text of an error variant in `source` is in the tables above. A test feeds it
/// the source of the net crate, so a new text cannot silently turn into the fallback.
pub fn missing_texts(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (prefix, table) in [
        ("Protocol(\"", &PROTOCOL_TEXTS[..]),
        ("BadArgument(\"", &ARGUMENT_TEXTS[..]),
        ("Http(\"", &HTTP_TEXTS[..]),
    ] {
        let mut rest = source;
        while let Some(at) = rest.find(prefix) {
            rest = &rest[at + prefix.len()..];
            if let Some(end) = rest.find('"')
                && !table.contains(&&rest[..end])
            {
                out.push(rest[..end].to_owned());
            }
        }
    }
    out
}

// ---- writing ----

#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn flag(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    /// 0 to 255 bytes.
    fn bytes8(&mut self, v: &[u8]) -> Result<(), WireError> {
        self.u8(u8::try_from(v.len()).map_err(|_| WireError::TooLong)?);
        self.0.extend_from_slice(v);
        Ok(())
    }
    /// Up to [`MAX_FIELD`] bytes.
    fn text(&mut self, v: &str) -> Result<(), WireError> {
        if v.len() > MAX_FIELD {
            return Err(WireError::TooLong);
        }
        self.u16(u16::try_from(v.len()).map_err(|_| WireError::TooLong)?);
        self.0.extend_from_slice(v.as_bytes());
        Ok(())
    }
    fn opt_text(&mut self, v: Option<&str>) -> Result<(), WireError> {
        self.flag(v.is_some());
        v.map_or(Ok(()), |t| self.text(t))
    }
    fn blob(&mut self, v: &[u8], max: usize) -> Result<(), WireError> {
        if v.len() > max {
            return Err(WireError::TooLong);
        }
        self.u32(u32::try_from(v.len()).map_err(|_| WireError::TooLong)?);
        self.0.extend_from_slice(v);
        Ok(())
    }
}

// ---- reading ----

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::Short);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?.first().copied().unwrap_or(0))
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| WireError::Short)?;
        Ok(u16::from_be_bytes(b))
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| WireError::Short)?;
        Ok(u32::from_be_bytes(b))
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| WireError::Short)?;
        Ok(u64::from_be_bytes(b))
    }
    fn flag(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::BadTag),
        }
    }
    fn bytes8(&mut self) -> Result<Vec<u8>, WireError> {
        let n = usize::from(self.u8()?);
        Ok(self.take(n)?.to_vec())
    }
    fn text(&mut self) -> Result<String, WireError> {
        let n = usize::from(self.u16()?);
        if n > MAX_FIELD {
            return Err(WireError::TooLong);
        }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| WireError::BadText)
    }
    fn opt_text(&mut self) -> Result<Option<String>, WireError> {
        if self.flag()? {
            self.text().map(Some)
        } else {
            Ok(None)
        }
    }
    fn blob(&mut self, max: usize) -> Result<Vec<u8>, WireError> {
        let n = usize::try_from(self.u32()?).map_err(|_| WireError::TooLong)?;
        if n > max {
            return Err(WireError::TooLong);
        }
        Ok(self.take(n)?.to_vec())
    }
    fn end(self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }
}

// ---- requests ----

impl Request {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut o = Out::default();
        match self {
            Self::Fetch(r) => {
                o.u8(OP_FETCH);
                o.u8(match r.method {
                    Method::Get => 0,
                    Method::Head => 1,
                });
                o.flag(r.https);
                o.bytes8(r.host.as_bytes())?;
                o.u16(r.port);
                o.text(&r.path_and_query)?;
                o.bytes8(&r.user)?;
                o.bytes8(&r.password)?;
                let l = &r.limits;
                for v in [
                    l.deadline_ms,
                    l.max_compressed,
                    l.max_decompressed,
                    l.max_ratio,
                    l.max_headers,
                    l.max_header_bytes,
                ] {
                    o.u32(v);
                }
            }
            Self::Probe(r) => {
                o.u8(OP_PROBE);
                o.bytes8(r.host.as_bytes())?;
                o.bytes8(&r.user)?;
                o.bytes8(&r.password)?;
                o.u32(r.deadline_ms);
            }
            Self::Greet => o.u8(OP_GREET),
        }
        if o.0.len() > MAX_REQUEST {
            return Err(WireError::TooLong);
        }
        Ok(o.0)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let mut r = In(payload);
        let req = match r.u8()? {
            OP_FETCH => {
                let method = match r.u8()? {
                    0 => Method::Get,
                    1 => Method::Head,
                    _ => return Err(WireError::BadTag),
                };
                let https = r.flag()?;
                let host = String::from_utf8(r.bytes8()?).map_err(|_| WireError::BadText)?;
                let port = r.u16()?;
                let path_and_query = r.text()?;
                let user = r.bytes8()?;
                let password = r.bytes8()?;
                let limits = LimitsWire {
                    deadline_ms: r.u32()?,
                    max_compressed: r.u32()?,
                    max_decompressed: r.u32()?,
                    max_ratio: r.u32()?,
                    max_headers: r.u32()?,
                    max_header_bytes: r.u32()?,
                };
                Self::Fetch(FetchRequest {
                    method,
                    https,
                    host,
                    port,
                    path_and_query,
                    user,
                    password,
                    limits,
                })
            }
            OP_PROBE => Self::Probe(ProbeRequest {
                host: String::from_utf8(r.bytes8()?).map_err(|_| WireError::BadText)?,
                user: r.bytes8()?,
                password: r.bytes8()?,
                deadline_ms: r.u32()?,
            }),
            OP_GREET => Self::Greet,
            _ => return Err(WireError::BadTag),
        };
        r.end()?;
        Ok(req)
    }

    fn op(&self) -> u8 {
        match self {
            Self::Fetch(_) => OP_FETCH,
            Self::Probe(_) => OP_PROBE,
            Self::Greet => OP_GREET,
        }
    }
}

// ---- replies ----

fn put_error(o: &mut Out, e: &ConnectError) {
    match e {
        ConnectError::Socks(s) => {
            o.u8(0);
            match s {
                SocksError::BadArgument(t) => {
                    o.u8(0);
                    o.u8(index_of(&ARGUMENT_TEXTS, t));
                }
                SocksError::Io(e) => {
                    o.u8(1);
                    o.u8(IO_KINDS
                        .iter()
                        .position(|k| *k == e.kind())
                        .and_then(|i| u8::try_from(i).ok())
                        .unwrap_or(0));
                }
                SocksError::Deadline => o.u8(2),
                SocksError::Protocol(t) => {
                    o.u8(3);
                    o.u8(index_of(&PROTOCOL_TEXTS, t));
                }
                SocksError::AuthRejected => o.u8(4),
                SocksError::Refused(code) => {
                    o.u8(5);
                    o.u8(*code);
                }
            }
        }
        ConnectError::Tls(t) => {
            o.u8(1);
            o.u8(TLS_ERRORS
                .iter()
                .position(|k| k == t)
                .and_then(|i| u8::try_from(i).ok())
                .unwrap_or(0));
        }
        ConnectError::Fetch(f) => {
            o.u8(2);
            match f {
                FetchError::Deadline => o.u8(0),
                FetchError::Http(t) => {
                    o.u8(1);
                    o.u8(index_of(&HTTP_TEXTS, t));
                }
                FetchError::UnsupportedEncoding => o.u8(2),
                FetchError::BadEncoding => o.u8(3),
                FetchError::CompressionBomb => o.u8(4),
            }
        }
    }
}

fn get_error(r: &mut In<'_>) -> Result<ConnectError, WireError> {
    Ok(match r.u8()? {
        0 => ConnectError::Socks(match r.u8()? {
            0 => SocksError::BadArgument(text_at(&ARGUMENT_TEXTS, r.u8()?)?),
            1 => {
                let kind = IO_KINDS
                    .get(usize::from(r.u8()?))
                    .copied()
                    .ok_or(WireError::BadTag)?;
                SocksError::Io(io::Error::from(kind))
            }
            2 => SocksError::Deadline,
            3 => SocksError::Protocol(text_at(&PROTOCOL_TEXTS, r.u8()?)?),
            4 => SocksError::AuthRejected,
            5 => SocksError::Refused(r.u8()?),
            _ => return Err(WireError::BadTag),
        }),
        1 => ConnectError::Tls(
            TLS_ERRORS
                .get(usize::from(r.u8()?))
                .copied()
                .ok_or(WireError::BadTag)?,
        ),
        2 => ConnectError::Fetch(match r.u8()? {
            0 => FetchError::Deadline,
            1 => FetchError::Http(text_at(&HTTP_TEXTS, r.u8()?)?),
            2 => FetchError::UnsupportedEncoding,
            3 => FetchError::BadEncoding,
            4 => FetchError::CompressionBomb,
            _ => return Err(WireError::BadTag),
        }),
        _ => return Err(WireError::BadTag),
    })
}

fn put_outcome(o: &mut Out, v: &Outcome) -> Result<(), WireError> {
    match v {
        Outcome::Page(p) => {
            o.u8(0);
            o.u16(p.status);
            o.text(&p.media_type)?;
            o.opt_text(p.charset.as_deref())?;
            o.blob(&p.body, MAX_REPLY)?;
            o.flag(p.truncated);
            o.u32(u32::try_from(p.compressed_len).map_err(|_| WireError::TooLong)?);
            o.u64(u64::try_from(p.elapsed.as_micros()).unwrap_or(u64::MAX));
            o.opt_text(p.date.as_deref())?;
        }
        Outcome::Redirect { status, location } => {
            o.u8(1);
            o.u16(*status);
            o.opt_text(location.as_deref())?;
        }
        Outcome::OtherType {
            status,
            media_type,
            content_length,
        } => {
            o.u8(2);
            o.u16(*status);
            o.text(media_type)?;
            o.flag(content_length.is_some());
            if let Some(n) = content_length {
                o.u64(*n);
            }
        }
    }
    Ok(())
}

fn get_outcome(r: &mut In<'_>) -> Result<Outcome, WireError> {
    Ok(match r.u8()? {
        0 => Outcome::Page(Page {
            status: r.u16()?,
            media_type: r.text()?,
            charset: r.opt_text()?,
            body: r.blob(MAX_REPLY)?,
            truncated: r.flag()?,
            compressed_len: usize::try_from(r.u32()?).map_err(|_| WireError::TooLong)?,
            elapsed: Duration::from_micros(r.u64()?),
            date: r.opt_text()?,
        }),
        1 => Outcome::Redirect {
            status: r.u16()?,
            location: r.opt_text()?,
        },
        2 => Outcome::OtherType {
            status: r.u16()?,
            media_type: r.text()?,
            content_length: if r.flag()? { Some(r.u64()?) } else { None },
        },
        _ => return Err(WireError::BadTag),
    })
}

fn put_probe(o: &mut Out, p: &Probe) -> Result<(), WireError> {
    if p.chain.len() > MAX_CHAIN {
        return Err(WireError::TooLong);
    }
    o.u8(u8::try_from(p.chain.len()).map_err(|_| WireError::TooLong)?);
    for der in &p.chain {
        o.blob(der, MAX_CERT)?;
    }
    o.u32(u32::try_from(p.chain_len).map_err(|_| WireError::TooLong)?);
    o.u8(TRUSTS
        .iter()
        .position(|t| *t == p.trust)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(5));
    o.flag(p.complete);
    Ok(())
}

fn get_probe(r: &mut In<'_>) -> Result<Probe, WireError> {
    let count = usize::from(r.u8()?);
    if count > MAX_CHAIN {
        return Err(WireError::TooLong);
    }
    let mut chain = Vec::with_capacity(count);
    for _ in 0..count {
        chain.push(r.blob(MAX_CERT)?);
    }
    Ok(Probe {
        chain,
        chain_len: usize::try_from(r.u32()?).map_err(|_| WireError::TooLong)?,
        trust: TRUSTS
            .get(usize::from(r.u8()?))
            .copied()
            .ok_or(WireError::BadTag)?,
        complete: r.flag()?,
    })
}

impl Reply {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut o = Out::default();
        match self {
            Self::Fetch(res) => {
                o.u8(OP_FETCH);
                match res {
                    Ok(v) => {
                        o.u8(0);
                        put_outcome(&mut o, v)?;
                    }
                    Err(e) => {
                        o.u8(1);
                        put_error(&mut o, e);
                    }
                }
            }
            Self::Probe(res) => {
                o.u8(OP_PROBE);
                match res {
                    Ok(v) => {
                        o.u8(0);
                        put_probe(&mut o, v)?;
                    }
                    Err(e) => {
                        o.u8(1);
                        put_error(&mut o, e);
                    }
                }
            }
            Self::Greet(res) => {
                o.u8(OP_GREET);
                match res {
                    Ok(()) => o.u8(0),
                    Err(e) => {
                        o.u8(1);
                        put_error(&mut o, e);
                    }
                }
            }
        }
        if o.0.len() > MAX_REPLY {
            return Err(WireError::TooLong);
        }
        Ok(o.0)
    }

    /// Reads a reply to `request`. A reply for another operation is refused.
    pub fn decode(request: &Request, payload: &[u8]) -> Result<Self, WireError> {
        let mut r = In(payload);
        if r.u8()? != request.op() {
            return Err(WireError::BadTag);
        }
        let ok = match r.u8()? {
            0 => true,
            1 => false,
            _ => return Err(WireError::BadTag),
        };
        let reply = match request {
            Request::Fetch(_) => Self::Fetch(if ok {
                Ok(get_outcome(&mut r)?)
            } else {
                Err(get_error(&mut r)?)
            }),
            Request::Probe(_) => Self::Probe(if ok {
                Ok(get_probe(&mut r)?)
            } else {
                Err(get_error(&mut r)?)
            }),
            Request::Greet => Self::Greet(if ok { Ok(()) } else { Err(get_error(&mut r)?) }),
        };
        r.end()?;
        Ok(reply)
    }
}

/// The error a caller shows for a reply that could not be read.
pub fn malformed() -> ConnectError {
    ConnectError::Socks(SocksError::Protocol(MALFORMED))
}

// ---- frames ----

/// Writes one frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    payload: &[u8],
) -> Result<(), WireError> {
    let len = u32::try_from(payload.len()).map_err(|_| WireError::TooLong)?;
    w.write_all(&len.to_be_bytes())
        .await
        .map_err(|_| WireError::Io)?;
    w.write_all(payload).await.map_err(|_| WireError::Io)?;
    w.flush().await.map_err(|_| WireError::Io)
}

/// Reads one frame of at most `max` bytes. The length is checked before any byte is allocated.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>, WireError> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await.map_err(|_| WireError::Io)?;
    let len = usize::try_from(u32::from_be_bytes(head)).map_err(|_| WireError::TooLong)?;
    if len > max {
        return Err(WireError::TooLong);
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.map_err(|_| WireError::Short)?;
    Ok(buf)
}
