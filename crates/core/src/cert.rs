//! Certificate facts for the HTTPS certificate report of `onion_verify` (plan 13.1).
//!
//! The network layer hands over the DER bytes of the chain an onion service presented, the
//! verdict of the TLS stack on that chain and the time. This module reads facts out of the bytes
//! and builds a report. No I/O, no clock, no dependency: a strict, bounded DER reader written for
//! hostile input.
//!
//! What the reader does not do: it checks no signature and no chain. The verdict on the chain
//! comes from the TLS stack (`Trust`), and the signature of the handshake was checked there too.
//! A name or an issuer in the report is a claim the certificate makes, not a fact about the site.
//!
//! Rules for every input, tested with known-false cases:
//!
//! - One certificate is at most [`MAX_CERT_BYTES`]. Lengths are definite and minimal, tags are one
//!   byte, nothing may follow the certificate, and a read never goes past its parent.
//! - A chain is read up to [`MAX_CHAIN`] certificates. The report says how many were presented.
//! - Every string of the certificate (names, subject, issuer) is network text. It leaves this
//!   module sanitized and cut to [`MAX_TEXT_CHARS`]. No value of the certificate is a code.
//! - A bad certificate is an `Err` entry in the report, never a panic and never a partial value.

use std::fmt;

use crate::audit::Digest;
use crate::sanitize;

/// Largest certificate read. A bigger one is `TooLarge`.
pub const MAX_CERT_BYTES: usize = 16 * 1024;
/// Certificates of a chain that are read.
pub const MAX_CHAIN: usize = 8;
/// Names kept from the subject alternative names. The total is counted.
pub const MAX_NAMES: usize = 32;
/// Longest text shown, in characters.
pub const MAX_TEXT_CHARS: usize = 200;
/// Attributes of a distinguished name that are shown. The rest are counted in the text.
const MAX_NAME_ATTRS: usize = 24;
/// Longest dotted OID shown.
const MAX_OID_CHARS: usize = 64;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8: u8 = 0x0C;
const TAG_PRINTABLE: u8 = 0x13;
const TAG_T61: u8 = 0x14;
const TAG_IA5: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_BMP: u8 = 0x1E;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_VERSION: u8 = 0xA0;
const TAG_EXTENSIONS: u8 = 0xA3;
const TAG_DNS_NAME: u8 = 0x82;

const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

/// What the TLS stack decided about the chain, with the Mozilla root set and the host as the
/// server name. The first failure it met. Set by the network layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Trusted,
    /// No chain to a trusted root. A self-issued certificate lands here.
    UntrustedIssuer,
    NameMismatch,
    Expired,
    NotYetValid,
    /// Any other failure of the chain.
    Invalid,
    /// The chain is good, but the server did not prove that it holds the key of the first
    /// certificate (the handshake did not finish). It is never a verdict of trust. Set by
    /// [`report`], never by the network layer.
    ChainOnly,
}

impl Trust {
    pub fn code(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::UntrustedIssuer => "untrusted_issuer",
            Self::NameMismatch => "name_mismatch",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::Invalid => "invalid",
            Self::ChainOnly => "chain_only",
        }
    }
}

/// Why a certificate could not be read. Fixed text, never a value from the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertError {
    TooLarge,
    Truncated,
    BadLength,
    BadTag,
    Unsupported,
    BadTime,
    BadValidity,
    BadName,
    BadKey,
    BadExtension,
    DuplicateExtension,
    SignatureAlgorithmMismatch,
    TrailingData,
}

impl CertError {
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Truncated => "truncated",
            Self::BadLength => "bad_length",
            Self::BadTag => "bad_tag",
            Self::Unsupported => "unsupported",
            Self::BadTime => "bad_time",
            Self::BadValidity => "bad_validity",
            Self::BadName => "bad_name",
            Self::BadKey => "bad_key",
            Self::BadExtension => "bad_extension",
            Self::DuplicateExtension => "duplicate_extension",
            Self::SignatureAlgorithmMismatch => "signature_algorithm_mismatch",
            Self::TrailingData => "trailing_data",
        }
    }
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "certificate is too large",
            Self::Truncated => "certificate is cut short",
            Self::BadLength => "certificate has a bad length field",
            Self::BadTag => "certificate has an unexpected element",
            Self::Unsupported => "certificate uses an unsupported form",
            Self::BadTime => "certificate has a bad time value",
            Self::BadValidity => "certificate ends before it starts",
            Self::BadName => "certificate has a bad name",
            Self::BadKey => "certificate has a bad public key",
            Self::BadExtension => "certificate has a bad extension",
            Self::DuplicateExtension => "certificate repeats an extension",
            Self::SignatureAlgorithmMismatch => "certificate names two signature algorithms",
            Self::TrailingData => "certificate has data after its end",
        })
    }
}

impl std::error::Error for CertError {}

/// Where "now" falls against the validity period of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Valid,
    Expired,
    NotYetValid,
}

impl Validity {
    pub fn code(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
        }
    }
}

/// The facts of one certificate. Strings are sanitized and cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    /// 1, 2 or 3.
    pub version: u8,
    pub subject: String,
    pub issuer: String,
    /// The subject and the issuer are the same bytes. It does not prove a signature by its own
    /// key: nothing here checks one.
    pub self_issued: bool,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub validity: Validity,
    /// DNS names of the subject alternative names, at most [`MAX_NAMES`].
    pub names: Vec<String>,
    pub names_total: usize,
    /// One of all the DNS names of this certificate (not only the [`MAX_NAMES`] shown) is the host
    /// asked for: exact, or one label by `*.` over at least two more labels. False when
    /// [`parse`] is used, which has no host. [`report`] sets it for every certificate it reads.
    pub covers_host: bool,
    /// `basicConstraints` says this is a CA.
    pub ca: bool,
    pub key_algorithm: &'static str,
    /// Size of an RSA modulus or of the curve. `None` for a key of another kind.
    pub key_bits: Option<u32>,
    pub signature_algorithm: &'static str,
    /// SHA-256 of the whole DER certificate.
    pub sha256: Digest,
}

/// The report of one probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertReport {
    pub trust: Trust,
    /// The handshake ended well, so the server proved it holds the key of the first certificate.
    /// When false the certificates are what the server sent and nothing more.
    pub handshake_complete: bool,
    /// Certificates the server presented.
    pub chain_len: usize,
    /// Facts or an error for each of the first [`MAX_CHAIN`] certificates. The first one is the
    /// end entity.
    pub certs: Vec<Result<CertFacts, CertError>>,
    /// Fixed codes for what the reader noticed. See [`warnings`].
    pub warnings: Vec<&'static str>,
}

impl CertReport {
    /// The end entity, when it could be read.
    pub fn leaf(&self) -> Option<&CertFacts> {
        self.certs.first().and_then(|c| c.as_ref().ok())
    }

    /// The network text of the report, for one untrusted block. One line for each fact, numbered
    /// by the position in the chain. Every value was sanitized.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for (i, c) in self.certs.iter().enumerate() {
            let Ok(f) = c else { continue };
            let n = i + 1;
            out.push_str(&format!("cert {n} subject: {}\n", f.subject));
            out.push_str(&format!("cert {n} issuer: {}\n", f.issuer));
            for name in &f.names {
                out.push_str(&format!("cert {n} name: {name}\n"));
            }
        }
        out.trim_end().to_owned()
    }
}

/// Reads one DER certificate. `now` is Unix seconds. `covers_host` stays false: use
/// [`parse_for`] to give a host.
pub fn parse(der: &[u8], now: i64) -> Result<CertFacts, CertError> {
    parse_for(der, now, "")
}

/// Like [`parse`], and `covers_host` is computed from every DNS name of the certificate.
pub fn parse_for(der: &[u8], now: i64, host: &str) -> Result<CertFacts, CertError> {
    if der.len() > MAX_CERT_BYTES {
        return Err(CertError::TooLarge);
    }
    let mut top = Reader::new(der);
    let cert = top.expect(TAG_SEQUENCE)?;
    if !top.is_empty() {
        return Err(CertError::TrailingData);
    }
    let mut cert = Reader::new(cert);
    let tbs = cert.expect(TAG_SEQUENCE)?;
    let outer_alg = cert.element(TAG_SEQUENCE)?;
    let sig = cert.expect(TAG_BIT_STRING)?;
    if sig.is_empty() || !cert.is_empty() {
        return Err(CertError::BadTag);
    }

    let mut tbs = Reader::new(tbs);
    let version = match tbs.optional(TAG_VERSION)? {
        None => 1,
        Some(v) => {
            let mut v = Reader::new(v);
            let n = v.expect(TAG_INTEGER)?;
            if !v.is_empty() {
                return Err(CertError::TrailingData);
            }
            match n {
                [0] => 1,
                [1] => 2,
                [2] => 3,
                _ => return Err(CertError::Unsupported),
            }
        }
    };
    if tbs.expect(TAG_INTEGER)?.is_empty() {
        return Err(CertError::BadLength);
    }
    let inner_alg = tbs.element(TAG_SEQUENCE)?;
    if inner_alg.raw != outer_alg.raw {
        return Err(CertError::SignatureAlgorithmMismatch);
    }
    let issuer = tbs.element(TAG_SEQUENCE)?;
    let mut validity = Reader::new(tbs.expect(TAG_SEQUENCE)?);
    let not_before = time(&validity.any()?)?;
    let not_after = time(&validity.any()?)?;
    if !validity.is_empty() {
        return Err(CertError::TrailingData);
    }
    if not_after < not_before {
        return Err(CertError::BadValidity);
    }
    let subject = tbs.element(TAG_SEQUENCE)?;
    let (key_algorithm, key_bits) = public_key(tbs.expect(TAG_SEQUENCE)?)?;
    // Unique identifiers, then the extensions. A certificate older than version 3 has none.
    tbs.optional(0x81)?;
    tbs.optional(0x82)?;
    let mut names = Vec::new();
    let mut names_total = 0;
    let mut ca = false;
    let mut covers_host = false;
    if let Some(ext) = tbs.optional(TAG_EXTENSIONS)? {
        if version < 3 {
            return Err(CertError::BadExtension);
        }
        let exts = extensions(ext, host)?;
        covers_host = exts.covers_host;
        names_total = exts.names_total;
        names = exts.names;
        ca = exts.ca;
    }
    if !tbs.is_empty() {
        return Err(CertError::TrailingData);
    }

    Ok(CertFacts {
        version,
        subject: distinguished_name(subject.content)?,
        issuer: distinguished_name(issuer.content)?,
        self_issued: subject.raw == issuer.raw,
        not_before,
        not_after,
        validity: if now < not_before {
            Validity::NotYetValid
        } else if now > not_after {
            Validity::Expired
        } else {
            Validity::Valid
        },
        names,
        names_total,
        covers_host,
        ca,
        key_algorithm,
        key_bits,
        signature_algorithm: signature_algorithm(outer_alg.content),
        sha256: Digest::sha256(der),
    })
}

/// Builds the report of one probe. `chain` is every certificate the server sent, in order, and
/// `chain_len` how many it sent (the caller may keep fewer bytes than that). `host` is the
/// address that was asked for. `now` is Unix seconds.
pub fn report<C: AsRef<[u8]>>(
    chain: &[C],
    chain_len: usize,
    trust: Trust,
    handshake_complete: bool,
    host: &str,
    now: i64,
) -> CertReport {
    let certs: Vec<Result<CertFacts, CertError>> = chain
        .iter()
        .take(MAX_CHAIN)
        .map(|c| parse_for(c.as_ref(), now, host))
        .collect();
    let chain_len = chain_len.max(chain.len());
    // A chain that checks out says nothing while the server has not proved the key.
    let trust = if trust == Trust::Trusted && !handshake_complete {
        Trust::ChainOnly
    } else {
        trust
    };
    let mut r = CertReport {
        trust,
        handshake_complete,
        chain_len,
        certs,
        warnings: Vec::new(),
    };
    r.warnings = warnings(&r);
    r
}

/// Fixed codes for what a reader of the report should look at first.
fn warnings(r: &CertReport) -> Vec<&'static str> {
    let mut w = Vec::new();
    if r.certs.is_empty() {
        w.push("no_certificate");
    }
    if !r.handshake_complete {
        w.push("handshake_incomplete");
    }
    if !matches!(r.trust, Trust::Trusted | Trust::ChainOnly) {
        w.push("chain_not_trusted");
    }
    if r.chain_len > MAX_CHAIN {
        w.push("chain_cut");
    }
    if r.certs.iter().any(Result::is_err) {
        w.push("certificate_unreadable");
    }
    if let Some(l) = r.leaf() {
        match l.validity {
            Validity::Valid => {}
            Validity::Expired => w.push("leaf_expired"),
            Validity::NotYetValid => w.push("leaf_not_yet_valid"),
        }
        if l.self_issued {
            w.push("leaf_self_issued");
        }
        if !l.covers_host {
            w.push("host_not_in_names");
        }
        if l.ca {
            w.push("leaf_is_ca");
        }
        if matches!(l.signature_algorithm, "sha1_rsa" | "md5_rsa") {
            w.push("weak_signature");
        }
        if l.key_algorithm == "rsa" && l.key_bits.is_some_and(|b| b < 2048) {
            w.push("short_rsa_key");
        }
    }
    w
}

/// True when one of `names` is `host`, or `*.` and the host without its first label.
#[cfg(test)]
fn covers(names: &[String], host: &str) -> bool {
    names.iter().any(|n| covers_name(n, host))
}

/// One name against the host. A wildcard is the first label only, and the rest must be at least
/// two labels with no `*` in it, so `*.onion` covers nothing (the same as a browser).
fn covers_name(name: &str, host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let (name, host) = (name.to_ascii_lowercase(), host.to_ascii_lowercase());
    name == host
        || name.strip_prefix("*.").is_some_and(|rest| {
            rest.contains('.')
                && !rest.contains('*')
                && !rest.starts_with('.')
                && !rest.ends_with('.')
                && host
                    .split_once('.')
                    .is_some_and(|(label, tail)| !label.is_empty() && tail == rest)
        })
}

struct Element<'a> {
    tag: u8,
    content: &'a [u8],
    /// Header and content.
    raw: &'a [u8],
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn peek(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// The next element, of any tag. One-byte tags, definite and minimal lengths of up to three
    /// bytes. The content never runs past the parent.
    fn any(&mut self) -> Result<Element<'a>, CertError> {
        let tag = *self.buf.first().ok_or(CertError::Truncated)?;
        if tag & 0x1F == 0x1F {
            return Err(CertError::Unsupported);
        }
        let first = *self.buf.get(1).ok_or(CertError::Truncated)?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7F);
            if n == 0 || n > 3 {
                return Err(CertError::BadLength);
            }
            let bytes = self.buf.get(2..2 + n).ok_or(CertError::Truncated)?;
            let len = bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            // Minimal form: no leading zero byte, and a short length is not written long.
            if bytes.first() == Some(&0) || len < 0x80 {
                return Err(CertError::BadLength);
            }
            (len, 2 + n)
        };
        let end = header.checked_add(len).ok_or(CertError::BadLength)?;
        let raw = self.buf.get(..end).ok_or(CertError::Truncated)?;
        let content = raw.get(header..).ok_or(CertError::Truncated)?;
        self.buf = self.buf.get(end..).unwrap_or_default();
        Ok(Element { tag, content, raw })
    }

    fn element(&mut self, tag: u8) -> Result<Element<'a>, CertError> {
        let e = self.any()?;
        if e.tag == tag {
            Ok(e)
        } else {
            Err(CertError::BadTag)
        }
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], CertError> {
        Ok(self.element(tag)?.content)
    }

    /// The content of the next element when it has this tag, and nothing consumed otherwise.
    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, CertError> {
        if self.peek() == Some(tag) {
            self.expect(tag).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// UTCTime and GeneralizedTime in Zulu form with seconds, and nothing else.
fn time(e: &Element<'_>) -> Result<i64, CertError> {
    let (digits, long_year) = match (e.tag, e.content.len()) {
        (TAG_UTC_TIME, 13) => (e.content.get(..12), false),
        (TAG_GENERALIZED_TIME, 15) => (e.content.get(..14), true),
        _ => return Err(CertError::BadTime),
    };
    let digits = digits.ok_or(CertError::BadTime)?;
    if e.content.last() != Some(&b'Z') || !digits.iter().all(u8::is_ascii_digit) {
        return Err(CertError::BadTime);
    }
    let num = |from: usize, len: usize| -> Result<i64, CertError> {
        digits
            .get(from..from + len)
            .map(|d| d.iter().fold(0i64, |a, b| a * 10 + i64::from(b - b'0')))
            .ok_or(CertError::BadTime)
    };
    let (year, rest) = if long_year {
        (num(0, 4)?, 4)
    } else {
        let yy = num(0, 2)?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    };
    let (month, day) = (num(rest, 2)?, num(rest + 2, 2)?);
    let (hour, minute, second) = (num(rest + 4, 2)?, num(rest + 6, 2)?, num(rest + 8, 2)?);
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(CertError::BadTime);
    }
    if day < 1 || day > days_in_month(year, month) {
        return Err(CertError::BadTime);
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the civil date (proleptic Gregorian calendar).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

struct Extensions {
    names: Vec<String>,
    names_total: usize,
    covers_host: bool,
    ca: bool,
}

/// The two extensions the report reads. Each may appear once. The others are skipped, but the
/// whole list must be well formed.
fn extensions(content: &[u8], host: &str) -> Result<Extensions, CertError> {
    let mut wrapper = Reader::new(content);
    let mut list = Reader::new(wrapper.expect(TAG_SEQUENCE)?);
    if !wrapper.is_empty() {
        return Err(CertError::TrailingData);
    }
    let mut out = Extensions {
        names: Vec::new(),
        names_total: 0,
        covers_host: false,
        ca: false,
    };
    let (mut seen_san, mut seen_bc) = (false, false);
    while !list.is_empty() {
        let mut ext = Reader::new(list.expect(TAG_SEQUENCE)?);
        let oid = ext.expect(TAG_OID)?;
        ext.optional(TAG_BOOLEAN)?;
        let value = ext.expect(TAG_OCTET_STRING)?;
        if !ext.is_empty() {
            return Err(CertError::TrailingData);
        }
        if oid == OID_SAN {
            if std::mem::replace(&mut seen_san, true) {
                return Err(CertError::DuplicateExtension);
            }
            let mut names = Reader::new(Reader::new(value).expect(TAG_SEQUENCE)?);
            while !names.is_empty() {
                let n = names.any()?;
                if n.tag == TAG_DNS_NAME {
                    out.names_total += 1;
                    // Every name counts here, not only the ones kept for the report.
                    out.covers_host |= covers_name(&String::from_utf8_lossy(n.content), host);
                    if out.names.len() < MAX_NAMES {
                        out.names.push(clean(&String::from_utf8_lossy(n.content)));
                    }
                }
            }
        } else if oid == OID_BASIC_CONSTRAINTS {
            if std::mem::replace(&mut seen_bc, true) {
                return Err(CertError::DuplicateExtension);
            }
            let mut bc = Reader::new(Reader::new(value).expect(TAG_SEQUENCE)?);
            if let Some(b) = bc.optional(TAG_BOOLEAN)? {
                out.ca = b.len() == 1 && b.first() != Some(&0);
            }
        }
    }
    Ok(out)
}

/// An RSA key gives its modulus size, an elliptic curve key its curve size.
fn public_key(spki: &[u8]) -> Result<(&'static str, Option<u32>), CertError> {
    let mut r = Reader::new(spki);
    let mut alg = Reader::new(r.expect(TAG_SEQUENCE)?);
    let bits = r.expect(TAG_BIT_STRING)?;
    if !r.is_empty() {
        return Err(CertError::TrailingData);
    }
    let oid = alg.expect(TAG_OID)?;
    let (unused, key) = bits.split_first().ok_or(CertError::BadKey)?;
    if *unused != 0 {
        return Err(CertError::BadKey);
    }
    match oid {
        // rsaEncryption
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] => {
            let mut k = Reader::new(Reader::new(key).expect(TAG_SEQUENCE)?);
            let modulus = k.expect(TAG_INTEGER)?;
            k.expect(TAG_INTEGER)?;
            if !k.is_empty() {
                return Err(CertError::TrailingData);
            }
            let sig = modulus
                .iter()
                .position(|b| *b != 0)
                .and_then(|i| modulus.get(i..))
                .ok_or(CertError::BadKey)?;
            let top = sig.first().map_or(0, |b| 8 - b.leading_zeros());
            let bits = (sig.len() - 1) * 8 + top as usize;
            Ok(("rsa", u32::try_from(bits).ok()))
        }
        // id-ecPublicKey, with the curve as the parameter
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] => {
            let curve = alg.expect(TAG_OID)?;
            Ok(match curve {
                [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => ("ecdsa_p256", Some(256)),
                [0x2B, 0x81, 0x04, 0x00, 0x22] => ("ecdsa_p384", Some(384)),
                [0x2B, 0x81, 0x04, 0x00, 0x23] => ("ecdsa_p521", Some(521)),
                _ => ("ecdsa_other", None),
            })
        }
        [0x2B, 0x65, 0x70] => Ok(("ed25519", Some(256))),
        [0x2B, 0x65, 0x71] => Ok(("ed448", Some(456))),
        _ => Ok(("other", None)),
    }
}

/// The name of the algorithm in the `signatureAlgorithm` field, from its OID.
fn signature_algorithm(alg: &[u8]) -> &'static str {
    let Ok(oid) = Reader::new(alg).expect(TAG_OID) else {
        return "other";
    };
    match oid {
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04] => "md5_rsa",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05] => "sha1_rsa",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A] => "rsa_pss",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B] => "sha256_rsa",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C] => "sha384_rsa",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D] => "sha512_rsa",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02] => "ecdsa_sha256",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03] => "ecdsa_sha384",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04] => "ecdsa_sha512",
        [0x2B, 0x65, 0x70] => "ed25519",
        [0x2B, 0x65, 0x71] => "ed448",
        _ => "other",
    }
}

/// `label=value` pairs of a distinguished name, in order, as one sanitized line. A value cannot
/// pass for another pair: its separators are escaped.
fn distinguished_name(content: &[u8]) -> Result<String, CertError> {
    let mut rdns = Reader::new(content);
    let mut parts: Vec<String> = Vec::new();
    let mut more = 0usize;
    while !rdns.is_empty() {
        let mut set = Reader::new(rdns.expect(TAG_SET)?);
        if set.is_empty() {
            return Err(CertError::BadName);
        }
        while !set.is_empty() {
            let mut pair = Reader::new(set.expect(TAG_SEQUENCE)?);
            let oid = pair.expect(TAG_OID)?;
            let value = pair.any()?;
            if !pair.is_empty() {
                return Err(CertError::TrailingData);
            }
            if parts.len() >= MAX_NAME_ATTRS {
                more += 1;
                continue;
            }
            parts.push(format!(
                "{}={}",
                attribute_label(oid),
                escape(&string_value(&value))
            ));
        }
    }
    let mut line = parts.join(", ");
    if more > 0 {
        line.push_str(&format!(", +{more} more"));
    }
    Ok(clean(&line))
}

fn attribute_label(oid: &[u8]) -> String {
    let known = match oid {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x05] => "serialNumber",
        [0x55, 0x04, 0x06] => "C",
        [0x55, 0x04, 0x07] => "L",
        [0x55, 0x04, 0x08] => "ST",
        [0x55, 0x04, 0x0A] => "O",
        [0x55, 0x04, 0x0B] => "OU",
        [0x55, 0x04, 0x0F] => "businessCategory",
        [0x55, 0x04, 0x61] => "organizationIdentifier",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01] => "emailAddress",
        [
            0x2B,
            0x06,
            0x01,
            0x04,
            0x01,
            0x82,
            0x37,
            0x3C,
            0x02,
            0x01,
            0x03,
        ] => "jurisdictionC",
        _ => return dotted(oid),
    };
    known.to_owned()
}

/// An OID as dotted numbers. A value that does not fit gives a fixed marker.
fn dotted(oid: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut acc: u64 = 0;
    for b in oid {
        let Some(next) = acc
            .checked_mul(128)
            .and_then(|a| a.checked_add(u64::from(b & 0x7F)))
        else {
            return "[oid]".to_owned();
        };
        acc = next;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let (a, rest) = match acc {
                    0..=39 => (0, acc),
                    40..=79 => (1, acc - 40),
                    _ => (2, acc - 80),
                };
                arcs.push(a);
                arcs.push(rest);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    if acc != 0 || arcs.is_empty() {
        return "[oid]".to_owned();
    }
    let s = arcs
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    if s.len() > MAX_OID_CHARS {
        "[oid]".to_owned()
    } else {
        s
    }
}

/// The text of a name attribute. A string type that is not read gives a fixed marker.
fn string_value(e: &Element<'_>) -> String {
    match e.tag {
        TAG_UTF8 | TAG_PRINTABLE | TAG_IA5 => String::from_utf8_lossy(e.content).into_owned(),
        // T61String is read as Latin-1, which is what the certificates in use mean by it.
        TAG_T61 => e.content.iter().map(|b| char::from(*b)).collect(),
        TAG_BMP if e.content.len().is_multiple_of(2) => {
            let units: Vec<u16> = e
                .content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_be_bytes(*p))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => "[unreadable]".to_owned(),
    }
}

/// Puts a backslash before the characters that separate pairs in the line.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    *Digest::sha256(data).as_bytes()
}

/// Sanitizes network text, cuts it, and sanitizes the cut (a cut can end inside a form the
/// sanitizer would have rewritten). A line break or a tab becomes a space first, so a value
/// cannot start a line of its own in [`CertReport::text`].
fn clean(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let once = sanitize::sanitize(&flat, sha256).text;
    let cut: String = once.chars().take(MAX_TEXT_CHARS).collect();
    sanitize::sanitize(&cut, sha256).text
}

#[cfg(test)]
mod tests;
