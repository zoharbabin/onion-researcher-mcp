//! Hardened HTTP/1.1 client over an open tunnel (plan §7.2).
//!
//! `GET` and `HEAD` only. A small fixed header set, no cookies, no validators,
//! no `Referer`. Every read is bounded: head size, header count, compressed
//! size, decompressed size, compression ratio, total time. Network text never
//! appears in an error. The caller decides policy; this module only fetches.

use std::fmt;
use std::io::Read;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper::header::{
    ACCEPT, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, DATE,
    HOST, LOCATION, USER_AGENT,
};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

/// Fixed request fingerprint (plan §7.5). Pinned per release.
const UA: &str = "onion-researcher";
const ACCEPT_VALUE: &str =
    "text/html, text/plain;q=0.9, application/json;q=0.8, application/xml;q=0.8, */*;q=0.1";
/// hyper requires at least 8192 for the connection buffer.
const MAX_BUF: usize = 32 * 1024;
/// Below this output size the ratio cap is not applied (tiny bodies compress well).
const RATIO_FLOOR: usize = 64 * 1024;
const MAX_LOCATION: usize = 512;
/// An HTTP date is 29 bytes. A longer `Date` value is dropped.
const MAX_DATE: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub deadline: Duration,
    pub max_compressed: usize,
    pub max_decompressed: usize,
    pub max_ratio: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
}

impl Default for Limits {
    /// Plan §7.2: 2 MB compressed, 5 MB decompressed, 64 headers, 16 KB, 60 s.
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(60),
            max_compressed: 2 * 1024 * 1024,
            max_decompressed: 5 * 1024 * 1024,
            max_ratio: 100,
            max_headers: 64,
            max_header_bytes: 16 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
}

/// What to ask for. `host` and `path_and_query` must already be validated.
#[derive(Clone, Debug)]
pub struct Request1<'a> {
    pub method: Method,
    pub host: &'a str,
    pub port: u16,
    /// Default port for the scheme, so the `Host` header omits it.
    pub default_port: u16,
    pub path_and_query: &'a str,
}

#[derive(Debug)]
pub struct Page {
    pub status: u16,
    /// Lowercased media type without parameters, for example `text/html`.
    pub media_type: String,
    /// Value of the `charset` parameter, lowercased, if any.
    pub charset: Option<String>,
    pub body: Vec<u8>,
    /// The body was cut at a size limit.
    pub truncated: bool,
    pub compressed_len: usize,
    pub elapsed: Duration,
    /// The `Date` header, if it is short printable ASCII. Not parsed here.
    /// The startup self-check compares it with the local clock.
    pub date: Option<String>,
}

#[derive(Debug)]
pub enum Outcome {
    Page(Page),
    /// 3xx. The caller decides whether to follow. `location` is `None` when absent or unusable.
    Redirect {
        status: u16,
        location: Option<String>,
    },
    /// A type we do not read. Type and size only.
    OtherType {
        status: u16,
        media_type: String,
        content_length: Option<u64>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    Deadline,
    /// hyper classified the failure. The text is fixed, never from the network.
    Http(&'static str),
    UnsupportedEncoding,
    BadEncoding,
    CompressionBomb,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadline => f.write_str("deadline exceeded"),
            Self::Http(m) => f.write_str(m),
            Self::UnsupportedEncoding => f.write_str("unsupported content-encoding"),
            Self::BadEncoding => f.write_str("body is not valid gzip"),
            Self::CompressionBomb => f.write_str("decompression ratio cap exceeded"),
        }
    }
}

impl std::error::Error for FetchError {}

fn classify(e: &hyper::Error) -> FetchError {
    // `is_parse_too_large` needs hyper's `server` feature, so a too-large head
    // reports as a parse error here. It is still refused.
    FetchError::Http(if e.is_parse() {
        "malformed or oversized response head"
    } else if e.is_incomplete_message() {
        "connection closed early"
    } else if e.is_timeout() {
        "timeout"
    } else {
        "http error"
    })
}

/// Types we read: HTML, plain text, JSON, XML and feeds (plan §7.2).
fn readable(media_type: &str) -> bool {
    matches!(
        media_type,
        "text/html"
            | "application/xhtml+xml"
            | "text/plain"
            | "application/json"
            | "text/xml"
            | "application/xml"
            | "application/rss+xml"
            | "application/atom+xml"
            | "application/feed+json"
    ) || media_type.ends_with("+json")
        || media_type.ends_with("+xml")
}

fn split_content_type(raw: &str) -> (String, Option<String>) {
    let mut parts = raw.split(';');
    let media = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    let charset = parts.find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim().eq_ignore_ascii_case("charset"))
            .then(|| v.trim().trim_matches('"').to_ascii_lowercase())
    });
    (media, charset.filter(|c| !c.is_empty() && c.len() <= 32))
}

/// Sends one request over `io` and reads the answer, all inside `limits.deadline`.
pub async fn fetch_over<S>(io: S, req: &Request1<'_>, limits: Limits) -> Result<Outcome, FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    tokio::time::timeout(limits.deadline, exchange(io, req, limits, start))
        .await
        .map_err(|_| FetchError::Deadline)?
}

/// Aborts the connection task when the exchange ends or is cancelled.
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn exchange<S>(
    io: S,
    req: &Request1<'_>,
    limits: Limits,
    start: Instant,
) -> Result<Outcome, FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_headers(limits.max_headers)
        .max_header_size(limits.max_header_bytes)
        .max_buf_size(MAX_BUF)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(io))
        .await
        .map_err(|e| classify(&e))?;
    let _guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let host_header = if req.port == req.default_port {
        req.host.to_owned()
    } else {
        format!("{}:{}", req.host, req.port)
    };
    let request = Request::builder()
        .method(match req.method {
            Method::Get => hyper::Method::GET,
            Method::Head => hyper::Method::HEAD,
        })
        .uri(req.path_and_query)
        .header(HOST, host_header)
        .header(USER_AGENT, UA)
        .header(ACCEPT, ACCEPT_VALUE)
        .header(ACCEPT_ENCODING, "gzip")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| FetchError::Http("invalid request"))?;

    let resp = sender
        .send_request(request)
        .await
        .map_err(|e| classify(&e))?;
    let status = resp.status().as_u16();
    let headers = resp.headers();

    if resp.status().is_redirection() {
        let location = headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .filter(|s| {
                !s.is_empty() && s.len() <= MAX_LOCATION && s.bytes().all(|b| b.is_ascii_graphic())
            })
            .map(str::to_owned);
        return Ok(Outcome::Redirect { status, location });
    }

    // Two Date headers are ambiguous: keep neither.
    let date = Some(headers.get_all(DATE))
        .filter(|all| all.iter().count() == 1)
        .and_then(|all| all.iter().next())
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() <= MAX_DATE && s.bytes().all(|b| (0x20..0x7f).contains(&b)))
        .map(str::to_owned);

    let raw_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let (media_type, charset) = split_content_type(raw_type);
    if !readable(&media_type) && req.method == Method::Get {
        let content_length = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok());
        let media_type = if media_type.is_empty() {
            "unknown".to_owned()
        } else {
            media_type
        };
        return Ok(Outcome::OtherType {
            status,
            media_type: media_type.chars().take(64).collect(),
            content_length,
        });
    }

    let gzip = match headers
        .get(CONTENT_ENCODING)
        .map(|v| v.to_str().map(str::to_ascii_lowercase))
    {
        None => false,
        Some(Ok(e)) if e == "identity" => false,
        Some(Ok(e)) if e == "gzip" || e == "x-gzip" => true,
        Some(_) => return Err(FetchError::UnsupportedEncoding),
    };

    let mut body = resp.into_body();
    let mut raw = Vec::new();
    let mut truncated = false;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| classify(&e))?;
        if let Ok(data) = frame.into_data() {
            let room = limits.max_compressed - raw.len();
            if data.len() > room {
                raw.extend_from_slice(&data[..room]);
                truncated = true;
                break;
            }
            raw.extend_from_slice(&data);
        }
    }
    let compressed_len = raw.len();

    let body = if gzip && !raw.is_empty() {
        let (out, cut) = gunzip(&raw, &limits, truncated)?;
        truncated |= cut;
        out
    } else {
        raw
    };
    Ok(Outcome::Page(Page {
        status,
        media_type,
        charset,
        body,
        truncated,
        compressed_len,
        elapsed: start.elapsed(),
        date,
    }))
}

/// Decompresses up to the output cap. Returns the bytes and whether the cap cut them.
/// `input_cut` says the compressed input was itself truncated, so a short stream is expected.
fn gunzip(raw: &[u8], limits: &Limits, input_cut: bool) -> Result<(Vec<u8>, bool), FetchError> {
    let mut dec = flate2::read::GzDecoder::new(raw);
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => return Ok((out, false)),
            Ok(n) => {
                if out.len() + n > limits.max_decompressed {
                    let take = limits.max_decompressed - out.len();
                    out.extend_from_slice(&buf[..take]);
                    return Ok((out, true));
                }
                out.extend_from_slice(&buf[..n]);
                if out.len() > RATIO_FLOOR && out.len() / raw.len().max(1) > limits.max_ratio {
                    return Err(FetchError::CompressionBomb);
                }
            }
            Err(_) if input_cut && !out.is_empty() => return Ok((out, true)),
            Err(_) => return Err(FetchError::BadEncoding),
        }
    }
}

/// Why [`Fetcher::fetch`] failed.
#[derive(Debug)]
pub enum ConnectError {
    Socks(crate::socks::SocksError),
    Tls(crate::tls::TlsError),
    Fetch(FetchError),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks(e) => e.fmt(f),
            Self::Tls(e) => e.fmt(f),
            Self::Fetch(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Dials the proxy, optionally wraps the tunnel in TLS, and fetches. One
/// deadline covers all three steps. A fetcher made with [`Fetcher::net`] sends the same request
/// to the `net` service instead, and dials nothing itself.
pub struct Fetcher {
    link: Link,
}

enum Link {
    Socks {
        proxy: std::net::SocketAddr,
        tls: tokio_rustls::TlsConnector,
        /// The roots that a certificate probe judges a chain by.
        roots: rustls::RootCertStore,
    },
    Net(&'static std::path::Path),
}

impl Fetcher {
    /// Trusts the Mozilla root set.
    pub fn new(proxy: std::net::SocketAddr) -> Result<Self, crate::tls::TlsError> {
        Ok(Self {
            link: Link::Socks {
                proxy,
                tls: crate::tls::connector()?,
                roots: crate::tls::mozilla_roots(),
            },
        })
    }

    /// Sends every request to the `net` service at this socket. No TLS runs on this side.
    pub fn net(socket: &'static std::path::Path) -> Self {
        Self {
            link: Link::Net(socket),
        }
    }

    /// The fetcher for an [`Upstream`](crate::remote::Upstream).
    pub fn for_upstream(up: crate::remote::Upstream) -> Result<Self, crate::tls::TlsError> {
        match up {
            crate::remote::Upstream::Socks(addr) => Self::new(addr),
            crate::remote::Upstream::Net(path) => Ok(Self::net(path)),
        }
    }

    /// The Mozilla root set for probes.
    pub fn with_tls(proxy: std::net::SocketAddr, tls: tokio_rustls::TlsConnector) -> Self {
        Self {
            link: Link::Socks {
                proxy,
                tls,
                roots: crate::tls::mozilla_roots(),
            },
        }
    }

    /// Trusts these roots, for requests and for probes. Tests use it with a throwaway CA.
    pub fn with_roots(
        proxy: std::net::SocketAddr,
        roots: rustls::RootCertStore,
    ) -> Result<Self, crate::tls::TlsError> {
        Ok(Self {
            link: Link::Socks {
                proxy,
                tls: crate::tls::connector_with_roots(roots.clone())?,
                roots,
            },
        })
    }

    /// Dials `host` on port 443 through the proxy and reads the certificates it shows, under one
    /// deadline. Nothing is sent after the handshake. See [`crate::tls::probe`].
    pub async fn probe_certificates(
        &self,
        host: &str,
        iso: &crate::socks::Isolation,
        deadline: Duration,
    ) -> Result<crate::tls::Probe, ConnectError> {
        let (proxy, roots) = match &self.link {
            Link::Socks { proxy, roots, .. } => (*proxy, roots),
            Link::Net(socket) => {
                let (user, password) = iso.parts();
                let req = crate::wire::Request::Probe(crate::wire::ProbeRequest {
                    host: host.to_owned(),
                    user: user.to_vec(),
                    password: password.to_vec(),
                    deadline_ms: u32::try_from(deadline.as_millis()).unwrap_or(u32::MAX),
                });
                return match crate::remote::call(socket, &req, deadline).await? {
                    crate::wire::Reply::Probe(r) => r,
                    _ => Err(crate::wire::malformed()),
                };
            }
        };
        let start = Instant::now();
        let stream = crate::socks::dial(proxy, host, 443, iso, deadline)
            .await
            .map_err(ConnectError::Socks)?;
        tokio::time::timeout(
            deadline.saturating_sub(start.elapsed()),
            crate::tls::probe(roots.clone(), host, stream),
        )
        .await
        .map_err(|_| ConnectError::Fetch(FetchError::Deadline))?
        .map_err(ConnectError::Tls)
    }

    pub async fn fetch(
        &self,
        req: &Request1<'_>,
        https: bool,
        iso: &crate::socks::Isolation,
        limits: Limits,
    ) -> Result<Outcome, ConnectError> {
        let (proxy, tls) = match &self.link {
            Link::Socks { proxy, tls, .. } => (*proxy, tls),
            Link::Net(socket) => {
                let (user, password) = iso.parts();
                let wire_req = crate::wire::Request::Fetch(crate::wire::FetchRequest {
                    method: req.method,
                    https,
                    host: req.host.to_owned(),
                    port: req.port,
                    path_and_query: req.path_and_query.to_owned(),
                    user: user.to_vec(),
                    password: password.to_vec(),
                    limits: crate::wire::LimitsWire::from_limits(&limits),
                });
                return match crate::remote::call(socket, &wire_req, limits.deadline).await? {
                    crate::wire::Reply::Fetch(r) => r,
                    _ => Err(crate::wire::malformed()),
                };
            }
        };
        let start = Instant::now();
        let stream = crate::socks::dial(proxy, req.host, req.port, iso, limits.deadline)
            .await
            .map_err(ConnectError::Socks)?;
        let left = |l: Limits| Limits {
            deadline: l.deadline.saturating_sub(start.elapsed()),
            ..l
        };
        if https {
            let tls = tokio::time::timeout(
                left(limits).deadline,
                crate::tls::connect(tls, req.host, stream),
            )
            .await
            .map_err(|_| ConnectError::Fetch(FetchError::Deadline))?
            .map_err(ConnectError::Tls)?;
            fetch_over(tls, req, left(limits)).await
        } else {
            fetch_over(stream, req, left(limits)).await
        }
        .map_err(ConnectError::Fetch)
    }
}
