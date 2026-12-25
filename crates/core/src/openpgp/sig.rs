//! Version 4 signature packets (RFC 9580 section 5.2): the fields, the subpackets that matter
//! and the check of the signature itself.

use aws_lc_rs::digest;
use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::{self, UnparsedPublicKey};

use super::key::{Key, Material};
use super::packet::Reader;
use super::{Error, Fingerprint, SKEW_SECS};

/// Text signature of a canonical document (5.2.1.2). The only kind a cleartext message may hold.
pub(super) const TYPE_TEXT: u8 = 0x01;
/// Certification signatures of a User ID (5.2.1.4 to 5.2.1.7).
pub(super) const TYPE_CERT_FIRST: u8 = 0x10;
pub(super) const TYPE_CERT_LAST: u8 = 0x13;
/// Direct key signature (5.2.1.10).
pub(super) const TYPE_DIRECT_KEY: u8 = 0x1F;
/// Key revocation signature (5.2.1.11).
pub(super) const TYPE_KEY_REVOCATION: u8 = 0x20;

const ALGO_RSA: u8 = 1;
const ALGO_RSA_SIGN_ONLY: u8 = 3;
const ALGO_EDDSA_LEGACY: u8 = 22;

const SUB_CREATION_TIME: u8 = 2;
const SUB_SIGNATURE_EXPIRATION: u8 = 3;
const SUB_KEY_EXPIRATION: u8 = 9;
const SUB_KEY_FLAGS: u8 = 27;
const SUB_ISSUER_FINGERPRINT: u8 = 33;
/// Subpackets this module knows by name, so that a critical bit on them is not an unknown
/// critical subpacket (5.2.3.7: a recognized subpacket need not be implemented).
const SUB_KNOWN: [u8; 22] = [
    4, 5, 6, 7, 11, 12, 16, 20, 21, 22, 23, 24, 25, 26, 28, 29, 30, 31, 32, 35, 39, 10,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    /// Hash algorithm IDs of table 23: 8, 9 and 10. SHA-1, MD5 and RIPEMD-160 are not checked,
    /// and neither are SHA-224 and the SHA-3 forms, which no OMG site uses. A signature with
    /// such a hash can never make a message or a key binding valid. See [`Sig::weak`].
    const fn from_id(id: u8) -> Option<Self> {
        match id {
            8 => Some(Self::Sha256),
            9 => Some(Self::Sha384),
            10 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn algorithm(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        }
    }

    fn rsa(self) -> signature::RsaParameters {
        match self {
            Self::Sha256 => signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Sha384 => signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Sha512 => signature::RSA_PKCS1_2048_8192_SHA512,
        }
    }
}

/// One parsed signature packet.
#[derive(Clone, Debug)]
pub(super) struct Sig {
    pub kind: u8,
    algo: u8,
    /// `None` for a hash this module does not check.
    hash: Option<Hash>,
    /// The hash is not one this module checks, so the signature cannot be verified. It can still
    /// narrow trust in a key (a revocation, a shorter life, no signing flag), because a weak hash
    /// must never be able to hide a revocation.
    pub weak: bool,
    /// Signature creation time, from the hashed area (required there).
    pub created: u32,
    /// Seconds after `created`, from the hashed area. `None` or zero: never.
    expires: Option<u32>,
    /// Key expiry, seconds after the key was made. `None` when the subpacket is absent.
    pub key_expires: Option<u32>,
    pub key_flags: Option<u8>,
    /// The full fingerprint of the signing key, when the hashed area names one.
    pub issuer: Option<Fingerprint>,
    /// The packet body from the version octet to the end of the hashed subpackets.
    prefix: Vec<u8>,
    left16: [u8; 2],
    /// The signature MPIs: one for RSA, two (R and S) for EdDSALegacy.
    mpis: Vec<Vec<u8>>,
}

/// Reads one signature packet body.
pub(super) fn parse(body: &[u8]) -> Result<Sig, Error> {
    let mut r = Reader::new(body);
    if r.u8()? != 4 {
        return Err(Error::UnsupportedVersion);
    }
    let kind = r.u8()?;
    let algo = r.u8()?;
    let hash_id = r.u8()?;
    let hashed_len = usize::from(r.u16()?);
    let hashed = r.bytes(hashed_len)?;
    let prefix = body.get(..6 + hashed_len).ok_or(Error::Truncated)?.to_vec();
    // The unhashed area is skipped: nothing in it is covered by the signature, so nothing in it
    // is believed (5.2.3.8).
    let unhashed_len = usize::from(r.u16()?);
    r.bytes(unhashed_len)?;
    let left16: [u8; 2] = r.bytes(2)?.try_into().map_err(|_| Error::Truncated)?;
    let mpis = match algo {
        ALGO_RSA | ALGO_RSA_SIGN_ONLY => vec![r.mpi()?.0.to_vec()],
        ALGO_EDDSA_LEGACY => vec![r.mpi()?.0.to_vec(), r.mpi()?.0.to_vec()],
        _ => return Err(Error::UnsupportedAlgorithm),
    };
    if !r.is_empty() {
        return Err(Error::BadPacket);
    }
    let hash = Hash::from_id(hash_id);
    let subs = subpackets(hashed)?;
    Ok(Sig {
        kind,
        algo,
        hash,
        weak: hash.is_none(),
        created: subs.created.ok_or(Error::BadPacket)?,
        expires: subs.expires,
        key_expires: subs.key_expires,
        key_flags: subs.key_flags,
        issuer: subs.issuer,
        prefix,
        left16,
        mpis,
    })
}

#[derive(Default)]
struct Subpackets {
    created: Option<u32>,
    expires: Option<u32>,
    key_expires: Option<u32>,
    key_flags: Option<u8>,
    issuer: Option<Fingerprint>,
}

/// The hashed subpackets (5.2.3.7). The five that decide something are read. A second copy of
/// one of them, a bad length, or a critical subpacket of an unknown type refuses the signature.
fn subpackets(area: &[u8]) -> Result<Subpackets, Error> {
    let mut out = Subpackets::default();
    let mut r = Reader::new(area);
    while !r.is_empty() {
        let first = r.u8()?;
        let len = match first {
            0..=191 => usize::from(first),
            192..=254 => ((usize::from(first) - 192) << 8) + usize::from(r.u8()?) + 192,
            255 => usize::try_from(r.u32()?).map_err(|_| Error::BadPacket)?,
        };
        // The length covers the type octet.
        let len = len.checked_sub(1).ok_or(Error::BadPacket)?;
        let ty = r.u8()?;
        let data = r.bytes(len)?;
        let critical = ty & 0x80 != 0;
        let ty = ty & 0x7f;
        let word = |d: &[u8]| -> Result<u32, Error> {
            let b: [u8; 4] = d.try_into().map_err(|_| Error::BadPacket)?;
            Ok(u32::from_be_bytes(b))
        };
        let once = |slot: &mut Option<u32>, v: u32| -> Result<(), Error> {
            if slot.replace(v).is_some() {
                return Err(Error::BadPacket);
            }
            Ok(())
        };
        match ty {
            SUB_CREATION_TIME => once(&mut out.created, word(data)?)?,
            SUB_SIGNATURE_EXPIRATION => once(&mut out.expires, word(data)?)?,
            SUB_KEY_EXPIRATION => once(&mut out.key_expires, word(data)?)?,
            SUB_KEY_FLAGS => {
                let flags = *data.first().ok_or(Error::BadPacket)?;
                if out.key_flags.replace(flags).is_some() {
                    return Err(Error::BadPacket);
                }
            }
            SUB_ISSUER_FINGERPRINT => {
                // 5.2.3.35: the key version, then the fingerprint. A version 4 signature names a
                // version 4 key, whose fingerprint has 20 octets.
                let (version, fp) = data.split_first().ok_or(Error::BadPacket)?;
                if *version != 4 || fp.len() != 20 || out.issuer.is_some() {
                    return Err(Error::BadPacket);
                }
                let mut bytes = [0u8; 20];
                bytes.copy_from_slice(fp);
                out.issuer = Some(Fingerprint(bytes));
            }
            t if SUB_KNOWN.contains(&t) => {}
            _ if critical => return Err(Error::UnknownCritical),
            _ => {}
        }
    }
    Ok(out)
}

impl Sig {
    /// The checks that need only `now`: not from the future, not expired.
    pub(super) fn check_times(&self, now: u64) -> Result<(), Error> {
        let created = u64::from(self.created);
        if created > now.saturating_add(SKEW_SECS) {
            return Err(Error::SignatureFromFuture);
        }
        if let Some(e) = self.expires.filter(|e| *e != 0)
            && created + u64::from(e) <= now
        {
            return Err(Error::SignatureExpired);
        }
        Ok(())
    }

    /// The name of the hash in a `Hash:` header, for a hash this module checks.
    pub(super) fn hash_name(&self) -> Option<&'static str> {
        self.hash.map(|h| match h {
            Hash::Sha256 => "SHA256",
            Hash::Sha384 => "SHA384",
            Hash::Sha512 => "SHA512",
        })
    }

    /// The bytes that the hash covers: the document parts, then the trailer (5.2.4).
    fn hashed_bytes(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut msg: Vec<u8> = parts.concat();
        msg.extend_from_slice(&self.prefix);
        // A second version octet, 0xFF, and the length of the signature packet from the version
        // octet to the end of the hashed subpackets, as 4 octets.
        msg.push(4);
        msg.push(0xFF);
        let len = u32::try_from(self.prefix.len()).unwrap_or(u32::MAX);
        msg.extend_from_slice(&len.to_be_bytes());
        msg
    }

    /// Checks the signature over `parts` (concatenated) with `key`. Only the cryptography and the
    /// left 16 bits of the digest are judged here. Time and key state are the caller's.
    pub(super) fn verify(&self, key: &Key, parts: &[&[u8]]) -> Result<(), Error> {
        let hash = self.hash.ok_or(Error::WeakHash)?;
        let msg = self.hashed_bytes(parts);
        let digest = digest::digest(hash.algorithm(), &msg);
        if digest.as_ref().get(..2) != Some(&self.left16[..]) {
            return Err(Error::BadSignature);
        }
        match (&key.material, self.algo) {
            (Material::Rsa { n, e }, ALGO_RSA | ALGO_RSA_SIGN_ONLY) => {
                let raw = self.mpis.first().ok_or(Error::BadSignature)?;
                // The MPI drops leading zero octets. The check wants the length of the modulus.
                let sig = left_pad(raw, n.len()).ok_or(Error::BadSignature)?;
                PublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(&hash.rsa(), &msg, &sig)
                .map_err(|_| Error::BadSignature)
            }
            (Material::Ed25519(point), ALGO_EDDSA_LEGACY) => {
                // 5.2.3.3.1: two MPIs, R and S, 32 octets each. 12.7: the digest is the message.
                let (r, s) = (self.mpis.first(), self.mpis.get(1));
                let (Some(r), Some(s)) = (r, s) else {
                    return Err(Error::BadSignature);
                };
                let mut raw = left_pad(r, 32).ok_or(Error::BadSignature)?;
                raw.extend(left_pad(s, 32).ok_or(Error::BadSignature)?);
                UnparsedPublicKey::new(&signature::ED25519, point)
                    .verify(digest.as_ref(), &raw)
                    .map_err(|_| Error::BadSignature)
            }
            _ => Err(Error::BadSignature),
        }
    }
}

/// `data` with leading zero octets up to `len`. `None` when it is longer.
fn left_pad(data: &[u8], len: usize) -> Option<Vec<u8>> {
    let gap = len.checked_sub(data.len())?;
    let mut out = vec![0u8; gap];
    out.extend_from_slice(data);
    Some(out)
}
