//! Watcher state records (plan 12, task P5-1).
//!
//! Pure code: no file, no clock, no random source. The caller reads and writes lines and passes
//! entropy in. Crypto choices are in `plans/DECISIONS.md` (O-6).
//!
//! # Keys
//!
//! A [`RootKey`] (32 bytes, from a Docker secret) and a random per-engagement [`Salt`] give two
//! keys with HKDF-SHA256: one for the AEAD and one for keyed hashes ([`EngagementKeys`]). The
//! engagement id is part of the HKDF `info`. Deleting the salt and the log is a purge: the root
//! key alone cannot read the records. Keys have no `Debug` output and are zeroized on drop.
//!
//! # Record
//!
//! One record is one line of lowercase hex over these bytes:
//!
//! | Bytes | Field |
//! |---|---|
//! | 1 | version (`1`) |
//! | 8 | `seq`, big endian, counted from 0 |
//! | 32 | `prev`: SHA-256 of the previous record (32 zero bytes for the first) |
//! | 16 | entropy, drawn by the caller for this record |
//! | rest | XChaCha20-Poly1305 ciphertext and 16 byte tag |
//!
//! The nonce is `seq || entropy`. `seq` comes from the [`Appender`], which counts up and cannot
//! hand out one value twice. The entropy covers a restore from a backup, where a new writer
//! would reuse a `seq`. The associated data is a domain label, the engagement id, the version,
//! `seq` and `prev`. A record cannot move to another engagement or position, and a flipped bit
//! in any field fails the tag or the chain.
//!
//! # What the chain cannot show
//!
//! A cut at a record boundary and a roll back to an older, valid copy leave a valid log. Pass the
//! [`Head`] the reader saw last as the anchor and both are caught.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{Digest, hex_decode, hex_encode, hmac_sha256};
use crate::grading::Id;

/// Version byte of a record.
pub const VERSION: u8 = 1;
/// Longest payload of one record.
pub const MAX_PAYLOAD: usize = 256 * 1024;
/// Random bytes per record.
pub const ENTROPY_LEN: usize = 16;
const HEADER_LEN: usize = 1 + 8 + 32 + ENTROPY_LEN;
const TAG_LEN: usize = 16;

/// Length of the line [`Appender::seal`] returns for a payload of `payload_len` bytes, without
/// the line feed: the header, the payload and the tag, in hex. A writer uses it to know the size
/// of a file before it seals it.
pub const fn sealed_line_len(payload_len: usize) -> usize {
    2 * (HEADER_LEN + payload_len + TAG_LEN)
}
const AAD_LABEL: &[u8] = b"onion-researcher/state/v1";
const AEAD_INFO: &[u8] = b"onion-researcher/state/v1/aead/";
const HASH_INFO: &[u8] = b"onion-researcher/state/v1/hash/";

/// Why a state operation failed. Each has a fixed [`code`](ErrorKind::code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// A line is not lowercase hex of a record, or is too short.
    Malformed,
    /// The version byte is not [`VERSION`].
    BadVersion,
    /// `seq` is not the next number: a record was removed, moved or replayed.
    OutOfSequence,
    /// `prev` is not the hash of the record before.
    BrokenChain,
    /// The tag failed: a changed bit, a wrong key, or a record from another engagement.
    Authentication,
    /// The log has fewer records than the anchor: it was cut or rolled back.
    BehindAnchor,
    /// The log has as many records as the anchor, or more, but not the anchor's history.
    AnchorMismatch,
    PayloadTooLarge,
    /// No more `seq` values.
    SeqExhausted,
    /// A key file is not 64 lowercase hex characters, or HKDF refused.
    BadKey,
}

impl ErrorKind {
    pub const fn code(self) -> &'static str {
        match self {
            ErrorKind::Malformed => "state_malformed",
            ErrorKind::BadVersion => "state_bad_version",
            ErrorKind::OutOfSequence => "state_out_of_sequence",
            ErrorKind::BrokenChain => "state_broken_chain",
            ErrorKind::Authentication => "state_authentication_failed",
            ErrorKind::BehindAnchor => "state_behind_anchor",
            ErrorKind::AnchorMismatch => "state_anchor_mismatch",
            ErrorKind::PayloadTooLarge => "state_payload_too_large",
            ErrorKind::SeqExhausted => "state_seq_exhausted",
            ErrorKind::BadKey => "state_bad_key",
        }
    }
}

/// An error and, when one record caused it, that record's position (from 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateError {
    pub kind: ErrorKind,
    pub record: Option<u64>,
}

impl StateError {
    pub const fn new(kind: ErrorKind, record: Option<u64>) -> Self {
        StateError { kind, record }
    }
}

/// Number of records and the hash of the last one. The state of a log after a read, and the
/// anchor a later read is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub count: u64,
    pub hash: Digest,
}

impl Head {
    pub const EMPTY: Head = Head {
        count: 0,
        hash: Digest::GENESIS,
    };
}

/// A decrypted record.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub payload: Vec<u8>,
}

// Payload bytes stay out of debug output.
impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Record(seq {}, {} bytes)", self.seq, self.payload.len())
    }
}

/// The secret from the Docker secret file. Zeroized on drop.
pub struct RootKey(Zeroizing<[u8; 32]>);

impl RootKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        RootKey(Zeroizing::new(bytes))
    }

    /// 64 lowercase hex characters, with at most one trailing line feed (what `openssl rand
    /// -hex 32 > file` writes).
    pub fn from_hex(text: &str) -> Result<Self, StateError> {
        let text = text.strip_suffix('\n').unwrap_or(text);
        let mut raw = hex_decode::<32>(text).ok_or(StateError::new(ErrorKind::BadKey, None))?;
        let key = RootKey(Zeroizing::new(raw));
        raw.zeroize();
        Ok(key)
    }
}

impl RootKey {
    /// A 32-byte key for one named purpose (HKDF-SHA256, no salt, `purpose` as the info), so a
    /// use of the root key outside the state store never shares key bytes with the store.
    pub(crate) fn derive_purpose_key(
        &self,
        purpose: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, StateError> {
        let hk = Hkdf::<Sha256>::new(None, self.0.as_slice());
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(purpose, out.as_mut_slice())
            .map_err(|_| StateError::new(ErrorKind::BadKey, None))?;
        Ok(out)
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(..)")
    }
}

/// Random bytes stored with an engagement's log. Deleting them is the purge.
#[derive(Clone, PartialEq, Eq)]
pub struct Salt([u8; 32]);

impl Salt {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Salt(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Salt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Salt(..)")
    }
}

/// The two keys of one engagement. Zeroized on drop.
pub struct EngagementKeys {
    id: Id,
    aead: Zeroizing<[u8; 32]>,
    hash: Zeroizing<[u8; 32]>,
}

impl EngagementKeys {
    pub fn derive(root: &RootKey, salt: &Salt, id: &Id) -> Result<Self, StateError> {
        let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), root.0.as_slice());
        let expand = |label: &[u8]| -> Result<Zeroizing<[u8; 32]>, StateError> {
            let mut info = label.to_vec();
            info.extend_from_slice(id.as_str().as_bytes());
            let mut out = Zeroizing::new([0u8; 32]);
            hk.expand(&info, out.as_mut_slice())
                .map_err(|_| StateError::new(ErrorKind::BadKey, None))?;
            Ok(out)
        };
        Ok(EngagementKeys {
            id: id.clone(),
            aead: expand(AEAD_INFO)?,
            hash: expand(HASH_INFO)?,
        })
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    /// Keyed hash for the seen-set: the first 16 bytes of HMAC-SHA256 over the length of
    /// `domain` (8 bytes, big endian), `domain` and `data`. The same input gives the same hash
    /// in every run of this engagement. The length prefix keeps the split between `domain` and
    /// `data` unambiguous, so no two (domain, data) pairs share a message, even when either
    /// holds a zero byte.
    pub fn keyed_hash(&self, domain: &str, data: &[u8]) -> [u8; 16] {
        let mut msg = Vec::with_capacity(8 + domain.len() + data.len());
        msg.extend_from_slice(&(domain.len() as u64).to_be_bytes());
        msg.extend_from_slice(domain.as_bytes());
        msg.extend_from_slice(data);
        let full = hmac_sha256(&self.hash, &msg);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, StateError> {
        XChaCha20Poly1305::new_from_slice(self.aead.as_slice())
            .map_err(|_| StateError::new(ErrorKind::BadKey, None))
    }

    fn aad(&self, seq: u64, prev: &Digest) -> Vec<u8> {
        let id = self.id.as_str().as_bytes();
        let mut aad = Vec::with_capacity(AAD_LABEL.len() + id.len() + 42);
        aad.extend_from_slice(AAD_LABEL);
        aad.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
        aad.extend_from_slice(id);
        aad.push(VERSION);
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(prev.as_bytes());
        aad
    }
}

impl std::fmt::Debug for EngagementKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EngagementKeys(..)")
    }
}

/// The nonce of a record. `seq` first, so two records of one log never share one.
fn nonce_for(seq: u64, entropy: &[u8; ENTROPY_LEN]) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&seq.to_be_bytes());
    n[8..].copy_from_slice(entropy);
    n
}

fn xnonce(n: &[u8; 24]) -> Result<XNonce, StateError> {
    XNonce::try_from(n.as_slice()).map_err(|_| StateError::new(ErrorKind::BadKey, None))
}

/// Seals records. It holds the next `seq`, which only goes up: one appender never uses a nonce
/// twice. Build it from the [`Head`] that a full read returned, and only in the one process that
/// writes the log.
#[derive(Debug)]
pub struct Appender {
    head: Head,
}

impl Appender {
    pub const fn new(head: Head) -> Self {
        Appender { head }
    }

    pub const fn head(&self) -> Head {
        self.head
    }

    /// The line to append (no line feed). The head moves only when this returns `Ok`.
    pub fn seal(
        &mut self,
        keys: &EngagementKeys,
        entropy: [u8; ENTROPY_LEN],
        payload: &[u8],
    ) -> Result<String, StateError> {
        let seq = self.head.count;
        if payload.len() > MAX_PAYLOAD {
            return Err(StateError::new(ErrorKind::PayloadTooLarge, Some(seq)));
        }
        let next = seq
            .checked_add(1)
            .ok_or(StateError::new(ErrorKind::SeqExhausted, Some(seq)))?;
        let prev = self.head.hash;
        let nonce = xnonce(&nonce_for(seq, &entropy))?;
        let aad = keys.aad(seq, &prev);
        let sealed = keys
            .cipher()?
            .encrypt(
                &nonce,
                Payload {
                    msg: payload,
                    aad: &aad,
                },
            )
            .map_err(|_| StateError::new(ErrorKind::Authentication, Some(seq)))?;
        let mut bytes = Vec::with_capacity(HEADER_LEN + sealed.len());
        bytes.push(VERSION);
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(prev.as_bytes());
        bytes.extend_from_slice(&entropy);
        bytes.extend_from_slice(&sealed);
        self.head = Head {
            count: next,
            hash: Digest::sha256(&bytes),
        };
        Ok(hex_encode(&bytes))
    }
}

/// Reads a log with the keys: checks every record's shape, `seq`, `prev` and tag, in order. With
/// an `anchor`, also that the log still holds the history the anchor saw. The first failure is
/// returned.
pub fn open<'a, I>(
    keys: &EngagementKeys,
    lines: I,
    anchor: Option<&Head>,
) -> Result<(Head, Vec<Record>), StateError>
where
    I: IntoIterator<Item = &'a str>,
{
    walk(Some(keys), lines, anchor)
}

/// The same checks without a key (no tag check). For a reader that holds no key.
pub fn verify_chain<'a, I>(lines: I, anchor: Option<&Head>) -> Result<Head, StateError>
where
    I: IntoIterator<Item = &'a str>,
{
    walk(None, lines, anchor).map(|(head, _)| head)
}

fn walk<'a, I>(
    keys: Option<&EngagementKeys>,
    lines: I,
    anchor: Option<&Head>,
) -> Result<(Head, Vec<Record>), StateError>
where
    I: IntoIterator<Item = &'a str>,
{
    let cipher = keys.map(EngagementKeys::cipher).transpose()?;
    let mut head = Head::EMPTY;
    let mut records = Vec::new();
    for line in lines {
        check_anchor(&head, anchor)?;
        let at = Some(head.count);
        let fail = |kind| StateError::new(kind, at);
        let bytes = decode(line).ok_or_else(|| fail(ErrorKind::Malformed))?;
        if bytes.first() != Some(&VERSION) {
            return Err(fail(ErrorKind::BadVersion));
        }
        let (seq, prev, entropy, sealed) =
            split(&bytes).ok_or_else(|| fail(ErrorKind::Malformed))?;
        if seq != head.count {
            return Err(fail(ErrorKind::OutOfSequence));
        }
        if prev != head.hash {
            return Err(fail(ErrorKind::BrokenChain));
        }
        if let (Some(keys), Some(cipher)) = (keys, &cipher) {
            let aad = keys.aad(seq, &prev);
            let payload = cipher
                .decrypt(
                    &xnonce(&nonce_for(seq, &entropy))?,
                    Payload {
                        msg: sealed,
                        aad: &aad,
                    },
                )
                .map_err(|_| fail(ErrorKind::Authentication))?;
            records.push(Record { seq, payload });
        }
        head = Head {
            count: seq.saturating_add(1),
            hash: Digest::sha256(&bytes),
        };
    }
    check_anchor(&head, anchor)?;
    if let Some(a) = anchor
        && head.count < a.count
    {
        return Err(StateError::new(ErrorKind::BehindAnchor, None));
    }
    Ok((head, records))
}

/// At the anchor's count the running hash must be the anchor's.
fn check_anchor(head: &Head, anchor: Option<&Head>) -> Result<(), StateError> {
    match anchor {
        Some(a) if a.count == head.count && a.hash != head.hash => {
            Err(StateError::new(ErrorKind::AnchorMismatch, None))
        }
        _ => Ok(()),
    }
}

fn decode(line: &str) -> Option<Vec<u8>> {
    let s = line.as_bytes();
    if !s.len().is_multiple_of(2) || s.len() < 2 * (HEADER_LEN + TAG_LEN) {
        return None;
    }
    let (pairs, _) = s.as_chunks::<2>();
    pairs
        .iter()
        .map(|p| Some((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

type Parts<'a> = (u64, Digest, [u8; ENTROPY_LEN], &'a [u8]);

fn split(bytes: &[u8]) -> Option<Parts<'_>> {
    let seq = u64::from_be_bytes(bytes.get(1..9)?.try_into().ok()?);
    let prev = Digest::from_bytes(bytes.get(9..41)?.try_into().ok()?);
    let entropy = bytes.get(41..HEADER_LEN)?.try_into().ok()?;
    let sealed = bytes.get(HEADER_LEN..)?;
    (sealed.len() >= TAG_LEN).then_some((seq, prev, entropy, sealed))
}

// Beside the module, not in a `state/` folder: that name is the operator state path, which
// tooling and ignore rules treat as private.
#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
