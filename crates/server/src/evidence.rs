//! Evidence records of fetches: the signing key, the signature, the check, and the in-memory
//! store that offers a raw body as a compressed MCP resource (plan 13.5, task P6-4). The record
//! itself and its canonical bytes are in `core::evidence`.
//!
//! # The key
//!
//! An Ed25519 seed in a file the operator makes, like the state key: 64 lowercase hex characters
//! and at most one line feed. `ONION_EVIDENCE_KEY_FILE` names it, and without that variable it is
//! `evidence.key` in the config folder. No file means unsigned records. A file that exists and
//! cannot be used stops the start (`evidence_key_*`), so the operator never believes records are
//! signed when they are not. The server writes no key and makes none (invariant 10).
//!
//! The seed lives in a `Zeroizing` buffer. The key pair of the crypto library is built for one
//! signature and dropped at once, so the library holds the secret only while it signs. Nothing
//! here prints a seed: `SigningKey` has a fixed `Debug`, errors carry fixed codes, and a seed
//! never reaches a log line or a result. Whether `aws-lc` wipes its own copy when it frees it is
//! not checked.
//!
//! # What a signature shows
//!
//! That a holder of the key signed these bytes. With the public key from a trusted copy
//! (`evidence-verify --key`) it shows the record came from this install and was not changed. The
//! record carries the public key too, so a check without `--key` shows only that the record is
//! consistent with the key it names.
//!
//! # The body resource
//!
//! The raw body is gzip, then base64 in the MCP blob. It is raw, unredacted and not sanitized, so
//! it is offered only when the effective redaction level is `off` (which the policy flag
//! `allow_unredacted` already guards). At any other level the record has no resource and says
//! `resource_omitted: redaction_on`. Compression keeps hostile text out of any model's view, so
//! the body is for the person who files the evidence and not for a model: do not decompress it
//! into a prompt. The body is named by a `resource_link` block of the `onion_fetch` result, never
//! by `resources/list`: the list is the constant list of static documents (`resources.rs`), because
//! MCP says a list must not change as a side effect of other requests. Every read of a body leaves an audit line (fixed code, keyed host hash, size). Only the last [`MAX_ITEMS`] bodies are kept, in memory, at most
//! [`MAX_TOTAL_BYTES`] together. Nothing is written to disk, and the ids are random: a resource
//! URI holds no text from the network (invariants 10, 15 and 20).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use onion_researcher_core::audit::Digest;
use onion_researcher_core::evidence::{self as core_evidence, Record, RecordError, Second, Seen};
use onion_researcher_core::frame as core_frame;
use rmcp::model::{ContentBlock, Resource};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::hex;
use crate::state_store::{check_plain_after, check_plain_before};

/// The key file in the config folder, when the variable is not set.
pub const DEFAULT_KEY_FILE: &str = "evidence.key";
/// The name of the `resource_link` block that points at a kept body.
const LINK_NAME: &str = "evidence-body";
const LINK_DESCRIPTION: &str = "Gzip of the raw body of one onion_fetch with evidence. For a person who files evidence: do not decompress it into a prompt.";

/// The `resource_link` content block for the `evidence` object of a fetch result, or `None` when
/// the record has no kept body. Fixed name and description: no host, URL or page text, and the
/// URI holds a random id (invariants 15 and 20).
pub fn resource_link(evidence: &Value) -> Option<ContentBlock> {
    let r = evidence.get("resource")?;
    let uri = r.get("uri")?.as_str()?;
    let mut link = Resource::new(uri, LINK_NAME)
        .with_description(LINK_DESCRIPTION)
        .with_mime_type(MIME);
    if let Some(n) = r.get("bytes").and_then(Value::as_u64) {
        link = link.with_size(n);
    }
    Some(ContentBlock::resource_link(link))
}
/// Names the key file.
pub const KEY_FILE_ENV: &str = "ONION_EVIDENCE_KEY_FILE";
/// Largest key file.
const MAX_KEY_FILE_BYTES: u64 = 256;
/// The tool version a record carries.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Start of every resource URI.
pub const URI_PREFIX: &str = "onion-evidence://";
/// MIME type of a stored body.
pub const MIME: &str = "application/gzip";
/// Bodies the store keeps.
pub const MAX_ITEMS: usize = 8;
/// Largest compressed body the store accepts.
pub const MAX_ITEM_BYTES: usize = 6 * 1024 * 1024;
/// Most compressed bytes the store holds.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Largest body `evidence-verify` unpacks: the fetch limit (plan 7.2).
pub const MAX_BODY_BYTES: usize = 5 * 1024 * 1024;
const ALG: &str = "ed25519";

/// Why the key could not be used. Fixed codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// `ONION_EVIDENCE_KEY_FILE` names a file that is not there.
    Missing,
    /// A link, or not a regular file.
    NotRegular,
    /// Every user can write the file.
    Writable,
    /// Not 64 lowercase hex characters, or not a usable seed.
    Bad,
    Io,
}

impl KeyError {
    pub const fn code(self) -> &'static str {
        match self {
            KeyError::Missing => "evidence_key_missing",
            KeyError::NotRegular => "evidence_key_not_regular_file",
            KeyError::Writable => "evidence_key_file_writable",
            KeyError::Bad => "evidence_key_bad",
            KeyError::Io => "evidence_key_io",
        }
    }
}

/// The Ed25519 key that signs records.
pub struct SigningKey {
    seed: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, KeyError> {
        let seed = Zeroizing::new(seed);
        let pair =
            Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|_| KeyError::Bad)?;
        let public = <[u8; 32]>::try_from(pair.public_key().as_ref()).map_err(|_| KeyError::Bad)?;
        Ok(SigningKey { seed, public })
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], KeyError> {
        let pair =
            Ed25519KeyPair::from_seed_unchecked(self.seed.as_slice()).map_err(|_| KeyError::Bad)?;
        let sig = pair.try_sign(msg).map_err(|_| KeyError::Bad)?;
        <[u8; 64]>::try_from(sig.as_ref()).map_err(|_| KeyError::Bad)
    }
}

/// The key for this run. `env_value` is `ONION_EVIDENCE_KEY_FILE`. With it unset, a missing
/// `evidence.key` means no key. With it set, a missing file is an error.
pub fn load_at_start(
    config_dir: &Path,
    env_value: Option<std::ffi::OsString>,
) -> Result<Option<SigningKey>, KeyError> {
    let named = env_value.filter(|v| !v.is_empty());
    let path: PathBuf = match &named {
        Some(v) => PathBuf::from(v),
        None => config_dir.join(DEFAULT_KEY_FILE),
    };
    match load_key(&path) {
        Err(KeyError::Missing) if named.is_none() => Ok(None),
        other => other.map(Some),
    }
}

/// Reads the seed file. A link, a file of the wrong kind and a file every user can write are
/// refused. A file that others can read is accepted, as for the state key: the container, not
/// the file mode, keeps other users out.
pub fn load_key(path: &Path) -> Result<SigningKey, KeyError> {
    let store = |_| KeyError::NotRegular;
    check_plain_before(path, false).map_err(store)?;
    let file = File::open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => KeyError::Missing,
        _ => KeyError::Io,
    })?;
    let meta = check_plain_after(&file, path).map_err(store)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return Err(KeyError::Writable);
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let mut buf = Zeroizing::new(Vec::new());
    let read = file
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| KeyError::Io)?;
    if read as u64 > MAX_KEY_FILE_BYTES {
        return Err(KeyError::Bad);
    }
    let text = std::str::from_utf8(&buf).map_err(|_| KeyError::Bad)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let seed = Zeroizing::new(hex::decode::<32>(text).ok_or(KeyError::Bad)?);
    SigningKey::from_seed(*seed)
}

// ----------------------------------------------------------------------------- record as JSON

/// Why a record did not verify. Fixed codes, never a value from the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The JSON is not an evidence object of this version.
    Malformed,
    /// A value of the record is not allowed (`core::evidence`).
    Record(RecordError),
    /// The signature does not match the record, or is not a signature.
    BadSignature,
    /// The record is signed by another key than `--key`.
    KeyMismatch,
    /// `--key` was given and the record has no signature.
    NotSigned,
    /// The body file does not hash to the record.
    BodyMismatch,
    /// The body file unpacks to more than [`MAX_BODY_BYTES`].
    BodyTooLarge,
    /// The body file is not gzip.
    BodyNotGzip,
}

impl VerifyError {
    pub const fn code(self) -> &'static str {
        match self {
            VerifyError::Malformed => "evidence_malformed",
            VerifyError::Record(e) => e.code(),
            VerifyError::BadSignature => "evidence_bad_signature",
            VerifyError::KeyMismatch => "evidence_key_mismatch",
            VerifyError::NotSigned => "evidence_not_signed",
            VerifyError::BodyMismatch => "evidence_body_mismatch",
            VerifyError::BodyTooLarge => "evidence_body_too_large",
            VerifyError::BodyNotGzip => "evidence_body_not_gzip",
        }
    }
}

fn seen_json(s: &Seen) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("status".into(), json!(s.status));
    m.insert("body_bytes".into(), json!(s.body_bytes));
    m.insert("body_truncated".into(), json!(s.body_truncated));
    m.insert("body_sha256".into(), json!(s.body_sha256.to_hex()));
    m.insert("text_sha256".into(), json!(s.text_sha256.to_hex()));
    m
}

/// The record as the tool shows it. `fetched_at_utc` is derived, and the check reads it back.
pub fn record_json(r: &Record) -> Value {
    let mut m = Map::new();
    m.insert("format".into(), json!(core_evidence::VERSION_LINE));
    m.insert("url".into(), json!(r.url));
    if let Some(u) = &r.final_url {
        m.insert("final_url".into(), json!(u));
    }
    m.insert("fetched_at".into(), json!(r.fetched_at));
    m.insert(
        "fetched_at_utc".into(),
        json!(core_evidence::utc(r.fetched_at)),
    );
    for (key, v) in [
        ("content_type", &r.content_type),
        ("charset", &r.charset),
        ("date", &r.date),
    ] {
        if let Some(v) = v {
            m.insert(key.into(), json!(v));
        }
    }
    m.insert("redaction".into(), json!(r.redaction));
    m.insert("first".into(), Value::Object(seen_json(&r.first)));
    match &r.second {
        None => {}
        Some(Second::Skipped(code)) => {
            m.insert("second".into(), json!({ "skipped": code }));
        }
        Some(Second::Done(s)) => {
            m.insert("second".into(), Value::Object(seen_json(s)));
        }
    }
    m.insert("tool_version".into(), json!(r.tool_version));
    for (key, v) in [("image_mcp", &r.image_mcp), ("image_arti", &r.image_arti)] {
        if let Some(d) = v {
            m.insert(key.into(), json!(d.to_hex()));
        }
    }
    Value::Object(m)
}

/// Rejects a key that is not allowed and a missing required key.
fn keys(obj: &Map<String, Value>, required: &[&str], optional: &[&str]) -> Result<(), VerifyError> {
    let known = |k: &str| required.contains(&k) || optional.contains(&k);
    if obj.keys().any(|k| !known(k)) || required.iter().any(|k| !obj.contains_key(*k)) {
        return Err(VerifyError::Malformed);
    }
    Ok(())
}

fn text(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, VerifyError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(VerifyError::Malformed),
    }
}

fn required_text(obj: &Map<String, Value>, key: &str) -> Result<String, VerifyError> {
    text(obj, key)?.ok_or(VerifyError::Malformed)
}

fn digest(obj: &Map<String, Value>, key: &str) -> Result<Digest, VerifyError> {
    Digest::from_hex(&required_text(obj, key)?).ok_or(VerifyError::Malformed)
}

fn seen_from(obj: &Map<String, Value>, extra: &[&str]) -> Result<Seen, VerifyError> {
    let required = [
        "status",
        "body_bytes",
        "body_truncated",
        "body_sha256",
        "text_sha256",
    ];
    keys(obj, &required, extra)?;
    Ok(Seen {
        status: obj
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(VerifyError::Malformed)?,
        body_bytes: obj
            .get("body_bytes")
            .and_then(Value::as_u64)
            .ok_or(VerifyError::Malformed)?,
        body_truncated: obj
            .get("body_truncated")
            .and_then(Value::as_bool)
            .ok_or(VerifyError::Malformed)?,
        body_sha256: digest(obj, "body_sha256")?,
        text_sha256: digest(obj, "text_sha256")?,
    })
}

/// The record from the JSON of [`record_json`]. Strict: an unknown key, a missing key, a wrong
/// type or a `fetched_at_utc` that is not the date of `fetched_at` is `Malformed`.
/// The URL of a record as the tool shows it is one block, so a path that copies a link of the
/// page cannot sit in a result as plain text. The signed text is the one inside. A value that is
/// not a block is taken as it is, as in a record saved by an older build. The header may carry
/// `source=evidence_url` or, as in a record saved before the codes, no code. Any other code is
/// `Malformed`.
fn unframe_url(shown: &str) -> Result<String, VerifyError> {
    let Some(rest) = shown.strip_prefix("<<<UNTRUSTED_CONTENT nonce=") else {
        return Ok(shown.to_owned());
    };
    let (nonce, rest) = rest.split_at_checked(32).ok_or(VerifyError::Malformed)?;
    if !core_frame::is_valid_nonce(nonce) {
        return Err(VerifyError::Malformed);
    }
    // The header of this build names the code. A record saved before the code existed has none.
    let header = format!(" source={}>>>\n", core_frame::Source::EvidenceUrl.code());
    let inner = rest
        .strip_prefix(header.as_str())
        .or_else(|| rest.strip_prefix(">>>\n"))
        .and_then(|r| r.strip_suffix(&format!("\n<<<END_UNTRUSTED_CONTENT nonce={nonce}>>>")))
        .ok_or(VerifyError::Malformed)?;
    Ok(inner.to_owned())
}

pub fn record_from_json(v: &Value) -> Result<Record, VerifyError> {
    let obj = v.as_object().ok_or(VerifyError::Malformed)?;
    keys(
        obj,
        &[
            "format",
            "url",
            "fetched_at",
            "fetched_at_utc",
            "redaction",
            "first",
            "tool_version",
        ],
        &[
            "final_url",
            "content_type",
            "charset",
            "date",
            "second",
            "image_mcp",
            "image_arti",
        ],
    )?;
    if required_text(obj, "format")? != core_evidence::VERSION_LINE {
        return Err(VerifyError::Malformed);
    }
    let fetched_at = obj
        .get("fetched_at")
        .and_then(Value::as_u64)
        .ok_or(VerifyError::Malformed)?;
    if required_text(obj, "fetched_at_utc")? != core_evidence::utc(fetched_at) {
        return Err(VerifyError::Malformed);
    }
    let first = match obj.get("first") {
        Some(Value::Object(f)) => seen_from(f, &[])?,
        _ => return Err(VerifyError::Malformed),
    };
    let second = match obj.get("second") {
        None => None,
        Some(Value::Object(s)) if s.contains_key("skipped") => {
            keys(s, &["skipped"], &[])?;
            Some(Second::Skipped(required_text(s, "skipped")?))
        }
        Some(Value::Object(s)) => Some(Second::Done(seen_from(s, &[])?)),
        Some(_) => return Err(VerifyError::Malformed),
    };
    let image = |key: &str| match obj.get(key) {
        None => Ok(None),
        Some(_) => digest(obj, key).map(Some),
    };
    Ok(Record {
        url: unframe_url(&required_text(obj, "url")?)?,
        final_url: text(obj, "final_url")?,
        fetched_at,
        content_type: text(obj, "content_type")?,
        charset: text(obj, "charset")?,
        date: text(obj, "date")?,
        redaction: required_text(obj, "redaction")?,
        first,
        second,
        tool_version: required_text(obj, "tool_version")?,
        image_mcp: image("image_mcp")?,
        image_arti: image("image_arti")?,
    })
}

/// A checked record.
#[derive(Debug)]
pub struct Verified {
    pub record: Record,
    /// The key that signed it. `None` for an unsigned record.
    pub key: Option<[u8; 32]>,
}

/// Checks the `evidence` object of a fetch result: the record and its signature. `trusted` is a
/// public key from a copy the caller trusts: the record must be signed by it. An unsigned record
/// passes only when no key is trusted, and then `Verified::key` is `None`.
pub fn verify(evidence: &Value, trusted: Option<&[u8; 32]>) -> Result<Verified, VerifyError> {
    let obj = evidence.as_object().ok_or(VerifyError::Malformed)?;
    keys(
        obj,
        &["record", "signature"],
        &[
            "resource",
            "resource_omitted",
            "comparison",
            "headers_dropped",
        ],
    )?;
    // Not signed, and a list of fixed codes: anything else is not an honest copy of a result.
    if let Some(shown) = obj.get("headers_dropped") {
        let ok = shown.as_array().is_some_and(|a| {
            a.iter()
                .all(|v| matches!(v.as_str(), Some("content_type" | "charset" | "date")))
        });
        if !ok {
            return Err(VerifyError::Malformed);
        }
    }
    let record = record_from_json(obj.get("record").ok_or(VerifyError::Malformed)?)?;
    let bytes = record.canonical().map_err(VerifyError::Record)?;
    // `comparison` is not signed, but it is a function of the record, so it is recomputed. A
    // value that the record does not give is not an honest copy of the result.
    if let Some(shown) = obj.get("comparison") {
        let want = match (record.same_body(), record.same_text()) {
            (Some(b), Some(t)) => Some(json!({ "same_body": b, "same_text": t })),
            _ => None,
        };
        if want.as_ref() != Some(shown) {
            return Err(VerifyError::Malformed);
        }
    }
    let sig = match obj.get("signature") {
        Some(Value::Null) if trusted.is_some() => return Err(VerifyError::NotSigned),
        Some(Value::Null) => return Ok(Verified { record, key: None }),
        Some(Value::Object(s)) => s,
        _ => return Err(VerifyError::Malformed),
    };
    keys(sig, &["alg", "public_key", "value"], &[])?;
    if required_text(sig, "alg")? != ALG {
        return Err(VerifyError::Malformed);
    }
    let public =
        hex::decode::<32>(&required_text(sig, "public_key")?).ok_or(VerifyError::Malformed)?;
    let value = hex::decode::<64>(&required_text(sig, "value")?).ok_or(VerifyError::Malformed)?;
    if trusted.is_some_and(|t| *t != public) {
        return Err(VerifyError::KeyMismatch);
    }
    UnparsedPublicKey::new(&ED25519, public)
        .verify(bytes.as_bytes(), &value)
        .map_err(|_| VerifyError::BadSignature)?;
    Ok(Verified {
        record,
        key: Some(public),
    })
}

/// Checks that `gz` is the body of `record`: gzip that unpacks to at most [`MAX_BODY_BYTES`], of
/// the length and the SHA-256 the record names.
pub fn check_body(record: &Record, gz: &[u8]) -> Result<(), VerifyError> {
    let body = gunzip(gz, MAX_BODY_BYTES)?;
    let same_len = u64::try_from(body.len()).is_ok_and(|n| n == record.first.body_bytes);
    if same_len && Digest::sha256(&body) == record.first.body_sha256 {
        Ok(())
    } else {
        Err(VerifyError::BodyMismatch)
    }
}

// ----------------------------------------------------------------------------- gzip, base64

/// Gzip of `data`, with no time in the header, so the same body gives the same bytes.
pub fn gzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

/// Unpacks `gz`, and stops at `max` bytes: a bomb costs at most `max` bytes of memory.
pub fn gunzip(gz: &[u8], max: usize) -> Result<Vec<u8>, VerifyError> {
    let mut out = Vec::new();
    let limit = u64::try_from(max).map_err(|_| VerifyError::BodyTooLarge)?;
    GzDecoder::new(gz)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|_| VerifyError::BodyNotGzip)?;
    if out.len() > max {
        return Err(VerifyError::BodyTooLarge);
    }
    Ok(out)
}

/// Standard base64 with padding (RFC 4648), the form of an MCP blob.
pub fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ----------------------------------------------------------------------------- the store

struct Item {
    id: String,
    gz: Vec<u8>,
    /// The host of the page, for the audit line of a read. It never leaves the process.
    host: String,
}

/// The last compressed bodies of this session. See the module docs.
#[derive(Default)]
pub struct EvidenceStore {
    items: Mutex<VecDeque<Item>>,
}

/// Why a body was not kept.
pub const OMIT_TOO_LARGE: &str = "too_large";
pub const OMIT_SEALED: &str = "sealed";
/// The effective redaction level is not `off`: the raw body would bypass redaction.
pub const OMIT_REDACTION_ON: &str = "redaction_on";
pub const OMIT_COMPRESS: &str = "not_compressed";

impl EvidenceStore {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Item>> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `gz` under `id`. The oldest bodies go until it fits. A body over the item cap is
    /// refused and nothing is dropped.
    pub fn put(&self, id: String, gz: Vec<u8>, host: &str) -> Result<(), &'static str> {
        if gz.len() > MAX_ITEM_BYTES {
            return Err(OMIT_TOO_LARGE);
        }
        let mut items = self.lock();
        let held = |items: &VecDeque<Item>| items.iter().map(|i| i.gz.len()).sum::<usize>();
        while items.len() >= MAX_ITEMS || held(&items) + gz.len() > MAX_TOTAL_BYTES {
            items.pop_front();
        }
        items.push_back(Item {
            id,
            gz,
            host: host.to_owned(),
        });
        Ok(())
    }

    /// `(uri, compressed size)` of every kept body, oldest first. The server never lists them.
    #[cfg(test)]
    pub fn list(&self) -> Vec<(String, usize)> {
        self.lock()
            .iter()
            .map(|i| (format!("{URI_PREFIX}{}", i.id), i.gz.len()))
            .collect()
    }

    /// The compressed body for `uri`. The URI must be exactly the prefix and 32 lowercase hex
    /// characters, so nothing else is ever looked up.
    pub fn read(&self, uri: &str) -> Option<(Vec<u8>, String)> {
        let id = uri.strip_prefix(URI_PREFIX)?;
        hex::decode::<16>(id)?;
        self.lock()
            .iter()
            .find(|i| i.id == id)
            .map(|i| (i.gz.clone(), i.host.clone()))
    }
}

// ----------------------------------------------------------------------------- the kit

/// What a fetch needs to issue evidence: the key (or none), the store and the image digests.
pub struct Kit {
    key: Option<SigningKey>,
    store: std::sync::Arc<EvidenceStore>,
    pub image_mcp: Option<Digest>,
    pub image_arti: Option<Digest>,
}

impl Default for Kit {
    fn default() -> Self {
        Kit::new(None, std::sync::Arc::default(), None, None)
    }
}

impl Kit {
    pub fn new(
        key: Option<SigningKey>,
        store: std::sync::Arc<EvidenceStore>,
        image_mcp: Option<Digest>,
        image_arti: Option<Digest>,
    ) -> Self {
        Kit {
            key,
            store,
            image_mcp,
            image_arti,
        }
    }

    /// The `evidence` object of a result: the record, its signature (`null` with no key), the
    /// body resource when one is kept, and the comparison of two fetches. `body` is the random id
    /// of the resource, the raw body and the host (for the audit line of a read), or the fixed
    /// code that says why the caller must not get it (`OMIT_SEALED`, `OMIT_REDACTION_ON`). A
    /// record that fails its checks gives `{"error": <code>}`.
    pub fn issue(&self, record: &Record, body: Result<(&str, &[u8], &str), &'static str>) -> Value {
        let bytes = match record.canonical() {
            Ok(b) => b,
            Err(e) => return json!({ "error": e.code() }),
        };
        let signature = match &self.key {
            None => Value::Null,
            Some(k) => match k.sign(bytes.as_bytes()) {
                Ok(sig) => json!({
                    "alg": ALG,
                    "public_key": hex::encode(k.public()),
                    "value": hex::encode(&sig),
                }),
                Err(e) => return json!({ "error": e.code() }),
            },
        };
        let mut out = Map::new();
        out.insert("record".into(), record_json(record));
        out.insert("signature".into(), signature);
        let kept = match body {
            Err(why) => Err(why),
            Ok((id, raw, host)) => gzip(raw).ok_or(OMIT_COMPRESS).and_then(|gz| {
                let size = gz.len();
                self.store.put(id.to_owned(), gz, host).map(|()| (id, size))
            }),
        };
        match kept {
            Ok((id, size)) => {
                out.insert(
                    "resource".into(),
                    json!({
                        "uri": format!("{URI_PREFIX}{id}"),
                        "mime_type": MIME,
                        "bytes": size,
                    }),
                );
            }
            Err(why) => {
                out.insert("resource_omitted".into(), json!(why));
            }
        }
        if let (Some(b), Some(t)) = (record.same_body(), record.same_text()) {
            out.insert(
                "comparison".into(),
                json!({ "same_body": b, "same_text": t }),
            );
        }
        Value::Object(out)
    }

    pub fn store(&self) -> &EvidenceStore {
        &self.store
    }
}

#[cfg(test)]
mod tests;
