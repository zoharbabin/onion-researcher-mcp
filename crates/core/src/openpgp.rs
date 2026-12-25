//! OpenPGP signature checks for the OMG files (plan 13.1, task P6-1). Verify only: no signing, no
//! key generation, no encryption, no key store. Pure code: the caller passes the text and the
//! time. The one dependency is `aws-lc-rs`, which the tree already holds as the TLS provider. It
//! does the RSA and Ed25519 maths and the SHA-2 and SHA-1 hashes. The format is read here.
//!
//! RFC 9580 (OpenPGP) is the reference. Section numbers in the comments are those of RFC 9580.
//! Its v4 formats are identical to RFC 4880 for everything this module reads.
//!
//! # What it reads
//!
//! | Input | Accepted |
//! |---|---|
//! | Public keys (`/pgp.txt`) | Armored `PUBLIC KEY BLOCK`s. Version 4 primary keys, RSA of 2048 to 8192 bits and EdDSALegacy over Ed25519 |
//! | Signed text (`/mirrors.txt`, `/canary.txt`) | One cleartext signed message (section 7) with exactly one version 4 text signature (type 0x01), SHA-256, SHA-384 or SHA-512 |
//!
//! Everything else is refused with a fixed [`Error`] code: version 3 and 6 keys, DSA, ECDSA,
//! Ed448, SHA-1 and weaker hashes, subkeys as signers, detached and binary signatures, packets
//! with partial or indefinite lengths.
//!
//! # What a good result means
//!
//! A [`Signed`] result says that one key from the list the caller passed made one signature over
//! exactly the text returned. It says nothing about who holds the key. The caller decides what
//! the key is worth (the OMG module compares it with the fingerprints an operator pinned).
//!
//! # Rules held by tests with known-false inputs
//!
//! - The text returned is the text that was signed: canonical line endings, trailing space and
//!   tab removed (section 7.1), dash escapes removed (section 7.2). Nothing before the header or
//!   after the signature is returned, and any such text refuses the message.
//! - Control characters other than tab, and text that is not UTF-8, refuse the message.
//! - Only a `Hash:` armor header may stand before the text, and only with a well formed list.
//! - One signature only. A second one refuses the message, so a good signature cannot hide a bad
//!   one and a bad one cannot hide behind a good one.
//! - A key is picked by its full fingerprint when the signature names one (subpacket 33), and by
//!   trying the listed keys otherwise. A key ID is never a reason to accept a key: the signature
//!   has to verify under the key.
//! - A signature must be made after its key, not in the future (an hour of clock skew is
//!   allowed) and not past its own expiry. A key that is revoked or expired at `now`, or that
//!   states it cannot sign, is not used.
//! - Key expiry and revocation come only from self signatures that verify under the key. The
//!   newest verified one decides. A key whose self signatures do not verify (or use SHA-1) has
//!   [`Key::self_signed`] false and no known expiry. The caller must say so.
//! - Unhashed subpackets are never read. Duplicated or truncated subpackets, and critical
//!   subpackets of an unknown type, refuse the signature.
//!
//! # Limits
//!
//! - A key revoked or expired in a way the site did not publish cannot be seen. This module
//!   knows only what the key block it was given says.
//! - Signing subkeys are not used. A message signed by a subkey gives `no_matching_key`.
//! - Local time only: the caller's clock decides what "now" is.

mod armor;
mod cleartext;
mod key;
mod packet;
mod sig;

#[cfg(test)]
mod tests;

pub use key::{Key, KeyFile, read_keys};

use aws_lc_rs::digest;

/// Largest input read, in bytes. A caller cuts earlier, to its own cap.
pub const MAX_INPUT_BYTES: usize = 512 * 1024;
/// Keys read from one file. More are counted as truncated.
pub const MAX_KEYS: usize = 8;
/// Armored blocks read from one file.
pub const MAX_BLOCKS: usize = 8;
/// Packets read from one block.
pub const MAX_PACKETS: usize = 512;
/// A signature may be this far in the future, in seconds. It covers clock skew.
pub const SKEW_SECS: u64 = 3600;

/// Why a file, a key or a signature is not accepted. The code is fixed and holds no input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A file or a line over its size cap.
    TooLarge,
    /// No armor header line where one is required.
    ArmorMissing,
    /// A damaged armor block: headers, base64 or the tail line.
    ArmorBad,
    /// The data stops inside a packet or a field.
    Truncated,
    /// A packet or field that breaks the format.
    BadPacket,
    /// A packet type that has no place here.
    UnexpectedPacket,
    /// Text before the cleartext header.
    UnsignedPrefix,
    /// A cleartext header line that is not a well formed `Hash:` line.
    BadHeader,
    /// A line of the signed text starts with `-` and is not dash escaped.
    BadEscape,
    /// The signed text is not UTF-8, or holds a control character other than tab.
    BadText,
    /// Anything but white space after the signature block.
    TrailingData,
    /// The message holds no signature packet.
    NoSignature,
    /// More than one signature packet.
    MultipleSignatures,
    /// A signature or key version other than 4.
    UnsupportedVersion,
    /// A signature type other than a text signature (0x01).
    UnsupportedType,
    /// A public key algorithm other than RSA or EdDSALegacy over Ed25519.
    UnsupportedAlgorithm,
    /// A hash other than SHA-256, SHA-384 or SHA-512.
    WeakHash,
    /// An RSA key under 2048 bits or over 8192 bits.
    WeakKey,
    /// A critical subpacket of a type this module does not know.
    UnknownCritical,
    /// The signature does not verify.
    BadSignature,
    /// No listed key matches the signature.
    NoMatchingKey,
    /// The key expired before `now`.
    KeyExpired,
    /// A verified revocation signature of the key.
    KeyRevoked,
    /// The key says it may not sign.
    KeyCannotSign,
    /// The signature expired before `now`.
    SignatureExpired,
    /// The signature was made after `now` plus the skew.
    SignatureFromFuture,
    /// The signature is older than its key.
    SignatureBeforeKey,
}

impl Error {
    /// A code of at most 40 characters: `a-z`, `0-9` and `_`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::ArmorMissing => "armor_missing",
            Self::ArmorBad => "armor_bad",
            Self::Truncated => "truncated",
            Self::BadPacket => "bad_packet",
            Self::UnexpectedPacket => "unexpected_packet",
            Self::UnsignedPrefix => "unsigned_prefix",
            Self::BadHeader => "bad_header",
            Self::BadEscape => "bad_escape",
            Self::BadText => "bad_text",
            Self::TrailingData => "trailing_data",
            Self::NoSignature => "no_signature",
            Self::MultipleSignatures => "multiple_signatures",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedType => "unsupported_type",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::WeakHash => "weak_hash",
            Self::WeakKey => "weak_key",
            Self::UnknownCritical => "unknown_critical",
            Self::BadSignature => "bad_signature",
            Self::NoMatchingKey => "no_matching_key",
            Self::KeyExpired => "key_expired",
            Self::KeyRevoked => "key_revoked",
            Self::KeyCannotSign => "key_cannot_sign",
            Self::SignatureExpired => "signature_expired",
            Self::SignatureFromFuture => "signature_from_future",
            Self::SignatureBeforeKey => "signature_before_key",
        }
    }
}

/// A version 4 key fingerprint: SHA-1 of the key packet (section 5.5.4.2).
///
/// SHA-1 names the key here. It does not protect anything: a fingerprint a person pinned is
/// compared in full, and finding another key with the same fingerprint is a second preimage
/// attack.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 20]);

impl Fingerprint {
    /// 40 hexadecimal characters in either case. White space, colons and a `0x` prefix are not
    /// accepted: normalize first (the policy loader does).
    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 20];
        for (slot, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
            *slot = hex_value(pair[0])? << 4 | hex_value(pair[1])?;
        }
        Some(Self(out))
    }

    /// The form an operator copies from `gpg --fingerprint`: 40 hexadecimal digits that may carry
    /// spaces, colons or a `0x` prefix.
    pub fn parse_loose(s: &str) -> Option<Self> {
        let digits: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect();
        let digits = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
            .unwrap_or(&digits);
        Self::from_hex(digits)
    }

    /// 40 upper case hexadecimal characters, the form `gpg --fingerprint` prints without spaces.
    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let mut s = String::with_capacity(40);
        for b in self.0 {
            s.push(char::from(DIGITS[usize::from(b >> 4)]));
            s.push(char::from(DIGITS[usize::from(b & 15)]));
        }
        s
    }

    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    pub(crate) fn of_key_body(body: &[u8]) -> Option<Self> {
        let len = u16::try_from(body.len()).ok()?;
        let mut data = Vec::with_capacity(body.len() + 3);
        data.push(0x99);
        data.extend_from_slice(&len.to_be_bytes());
        data.extend_from_slice(body);
        let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
        Some(Self(d.as_ref().try_into().ok()?))
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// A verified cleartext signed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The signed text: LF line endings, trailing space and tab removed, dash escapes removed.
    /// Network text. Nothing in it has been judged beyond UTF-8 and control characters.
    pub text: String,
    /// The key that made the signature.
    pub signer: Fingerprint,
    /// The signature creation time, Unix seconds.
    pub created: u64,
}

/// Verifies one cleartext signed message against `keys` at time `now` (Unix seconds).
///
/// The result is `Ok` only when the message is well formed, holds exactly one signature, and that
/// signature verifies, over exactly the returned text, under a key of `keys` that is not revoked,
/// not expired and allowed to sign.
pub fn verify_cleartext(input: &str, keys: &[Key], now: u64) -> Result<Signed, Error> {
    let msg = cleartext::split(input)?;
    let sig = sig::parse(&msg.signature)?;
    if sig.kind != sig::TYPE_TEXT {
        return Err(Error::UnsupportedType);
    }
    let Some(name) = sig.hash_name() else {
        return Err(Error::WeakHash);
    };
    // 7.1: the header names the hashes of the signatures. A header that does not name the one
    // that was used is a message gpg refuses too.
    if !msg.hashes.is_empty() && !msg.hashes.iter().any(|h| h == name) {
        return Err(Error::BadHeader);
    }
    sig.check_times(now)?;
    let mut first_failure = None;
    let mut candidates = 0usize;
    for key in keys {
        if sig.issuer.is_some_and(|fp| fp != key.fingerprint) {
            continue;
        }
        candidates += 1;
        // The signature first: a forged signature must not be reported as an expired key.
        if let Err(e) = sig.verify(key, &[&msg.canonical]) {
            first_failure.get_or_insert(e);
            continue;
        }
        key.check_usable(now, sig.created)?;
        return Ok(Signed {
            text: msg.text,
            signer: key.fingerprint,
            created: u64::from(sig.created),
        });
    }
    Err(if candidates == 0 {
        Error::NoMatchingKey
    } else {
        first_failure.unwrap_or(Error::BadSignature)
    })
}
