//! Version 4 primary public keys and their self signatures (RFC 9580 sections 5.5 and 10.1).
//!
//! The self signatures give three facts: revocation, expiry and the key flags. Each is taken only
//! from a signature that verifies under the key itself. A signature that does not verify says
//! nothing, in either direction.

use super::packet::{
    self, Packet, Reader, TAG_MARKER, TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SIGNATURE, TAG_TRUST,
    TAG_USER_ATTRIBUTE, TAG_USER_ID,
};
use super::sig::{self, TYPE_CERT_FIRST, TYPE_CERT_LAST, TYPE_DIRECT_KEY, TYPE_KEY_REVOCATION};
use super::{Error, Fingerprint, MAX_KEYS, armor};

/// The curve OID of Ed25519Legacy without its tag and length (table 19).
const OID_ED25519_LEGACY: [u8; 9] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const ALGO_RSA: u8 = 1;
const ALGO_RSA_SIGN_ONLY: u8 = 3;
const ALGO_EDDSA_LEGACY: u8 = 22;
/// Key flag (5.2.3.29): the key may sign data.
const FLAG_SIGN: u8 = 0x02;
/// RSA modulus sizes accepted (12.4 forbids under 2048 bits, and the maths library stops at 8192).
const RSA_MIN_BITS: u32 = 2048;
const RSA_MAX_BITS: u32 = 8192;
/// Signature checks per key that are not revocations. A hostile key block can carry thousands of
/// signatures. A signature that names another key as its issuer costs no check and no budget, so
/// the many certifications of a key made by other people do not use it up.
const MAX_SELF_SIG_CHECKS: usize = 16;
/// Revocation checks per key. Counted apart, so a revocation that comes after many other
/// signatures is still read.
const MAX_REVOCATION_CHECKS: usize = 16;

/// The public part of a key.
#[derive(Clone, Debug)]
pub(super) enum Material {
    /// Big-endian, no leading zero octets.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ed25519([u8; 32]),
}

/// A primary public key, with what its own signatures say.
#[derive(Clone, Debug)]
pub struct Key {
    pub fingerprint: Fingerprint,
    /// Creation time, Unix seconds.
    pub created: u32,
    pub(super) material: Material,
    /// The key packet body. The self signatures hash it.
    body: Vec<u8>,
    /// A self signature of this key verifies (any of them, so a key with an old SHA-1 one reads
    /// false). Without one, `expires_at` and `can_sign` are unknown, not "none".
    pub self_signed: bool,
    /// A revocation signature that verifies under this key.
    pub revoked: bool,
    /// From the newest verified self signature: creation time plus the key expiration time.
    pub expires_at: Option<u64>,
    /// From the newest verified self signature that has key flags. `None` when none has.
    pub can_sign: Option<bool>,
    /// A newer signature of the key by a hash this module does not check (SHA-1 and others)
    /// says something about expiry or signing that could not be verified. Whatever it narrows is
    /// applied (`expires_at`, `can_sign`, `revoked`), and what it might widen is not. The key
    /// binding is not proven, so a level that needs a proven key must not rely on it.
    pub unverifiable_binding: bool,
}

impl Key {
    /// `rsa` or `ed25519`.
    pub const fn algorithm(&self) -> &'static str {
        match self.material {
            Material::Rsa { .. } => "rsa",
            Material::Ed25519(_) => "ed25519",
        }
    }

    /// The size of the key in bits: the modulus for RSA, 256 for Ed25519.
    pub fn bits(&self) -> u32 {
        match &self.material {
            Material::Rsa { n, .. } => {
                let len = u32::try_from(n.len()).unwrap_or(u32::MAX);
                n.first().map_or(0, |top| {
                    len.saturating_sub(1)
                        .saturating_mul(8)
                        .saturating_add(8 - top.leading_zeros())
                })
            }
            Material::Ed25519(_) => 256,
        }
    }

    /// Whether the key may be used for a signature made at `created`, at time `now`.
    pub(super) fn check_usable(&self, now: u64, created: u32) -> Result<(), Error> {
        if self.revoked {
            return Err(Error::KeyRevoked);
        }
        if self.expires_at.is_some_and(|e| e <= now) {
            return Err(Error::KeyExpired);
        }
        if self.can_sign == Some(false) {
            return Err(Error::KeyCannotSign);
        }
        if created < self.created {
            return Err(Error::SignatureBeforeKey);
        }
        Ok(())
    }

    /// The hashed form of the key in a signature over it (5.2.4): `0x99`, a 2-octet length, the
    /// key packet body.
    fn framing(&self) -> Vec<u8> {
        let len = u16::try_from(self.body.len()).unwrap_or(u16::MAX);
        let mut out = vec![0x99];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

/// The keys of one file.
#[derive(Debug, Default)]
pub struct KeyFile {
    /// Usable keys, no two with one fingerprint.
    pub keys: Vec<Key>,
    /// Armored public key blocks found.
    pub blocks: usize,
    /// One code per block that could not be read.
    pub rejected_blocks: Vec<Error>,
    /// One code per primary key that was read and not kept (a version, algorithm or size this
    /// module does not use).
    pub skipped_keys: Vec<Error>,
    /// Blocks of another type (a private key block) that were skipped unread.
    pub other_blocks: usize,
    /// Keys or blocks over the caps were not read.
    pub truncated: bool,
}

/// Reads every public key block of a `/pgp.txt` body.
pub fn read_keys(text: &str) -> KeyFile {
    let found = armor::blocks(text, "PUBLIC KEY BLOCK");
    let mut out = KeyFile {
        blocks: found.found.len(),
        other_blocks: found.other,
        truncated: found.truncated,
        ..KeyFile::default()
    };
    for block in found.found {
        let data = match block {
            Ok(d) => d,
            Err(e) => {
                out.rejected_blocks.push(e);
                continue;
            }
        };
        match packet::packets(&data) {
            Ok(packets) => read_block(&packets, &mut out),
            Err(e) => out.rejected_blocks.push(e),
        }
    }
    out
}

/// Signature checks made for the key being read.
#[derive(Default)]
struct Checks {
    other: usize,
    revocation: usize,
}

/// Where the signatures that follow belong.
enum Target<'a> {
    /// The primary key, before any User ID.
    Key,
    /// The latest User ID packet.
    UserId(&'a [u8]),
    /// A subkey, a user attribute or a key this module does not use.
    Other,
}

fn read_block(packets: &[Packet<'_>], out: &mut KeyFile) {
    let mut current: Option<Key> = None;
    let mut target = Target::Other;
    let mut self_sigs: Vec<sig::Sig> = Vec::new();
    let mut checks = Checks::default();
    for p in packets {
        match p.tag {
            TAG_PUBLIC_KEY => {
                finish(current.take(), &mut self_sigs, out);
                checks = Checks::default();
                match parse_key(p.body) {
                    Ok(k) => {
                        current = Some(k);
                        target = Target::Key;
                    }
                    Err(e) => {
                        out.skipped_keys.push(e);
                        target = Target::Other;
                    }
                }
            }
            TAG_PUBLIC_SUBKEY | TAG_USER_ATTRIBUTE => target = Target::Other,
            TAG_USER_ID => target = Target::UserId(p.body),
            TAG_SIGNATURE => {
                let Some(key) = current.as_mut() else {
                    continue;
                };
                if let Some(s) = self_signature(key, &target, p.body, &mut checks) {
                    self_sigs.push(s);
                }
            }
            TAG_MARKER | TAG_TRUST => {}
            // Anything else has no place in a public key block. Keys read before it stay.
            _ => {
                out.rejected_blocks.push(Error::UnexpectedPacket);
                break;
            }
        }
    }
    finish(current.take(), &mut self_sigs, out);
}

/// A signature of `target` that this key made and that verifies. Revocation is set on the key at
/// once. The others are returned, to be sorted by time.
fn self_signature(
    key: &mut Key,
    target: &Target<'_>,
    body: &[u8],
    checks: &mut Checks,
) -> Option<sig::Sig> {
    let s = sig::parse(body).ok()?;
    if s.issuer.is_some_and(|fp| fp != key.fingerprint) {
        return None;
    }
    let (used, max) = if s.kind == TYPE_KEY_REVOCATION {
        (&mut checks.revocation, MAX_REVOCATION_CHECKS)
    } else {
        (&mut checks.other, MAX_SELF_SIG_CHECKS)
    };
    if *used >= max {
        return None;
    }
    *used += 1;
    let framed = key.framing();
    let uid_part: Vec<u8>;
    let parts: Vec<&[u8]> = match (s.kind, target) {
        (TYPE_KEY_REVOCATION | TYPE_DIRECT_KEY, _) => vec![&framed],
        (TYPE_CERT_FIRST..=TYPE_CERT_LAST, Target::UserId(uid)) => {
            // 5.2.4: 0xB4, a 4-octet length, the User ID.
            let len = u32::try_from(uid.len()).ok()?;
            let mut v = vec![0xB4];
            v.extend_from_slice(&len.to_be_bytes());
            v.extend_from_slice(uid);
            uid_part = v;
            vec![&framed, &uid_part]
        }
        _ => return None,
    };
    match s.verify(key, &parts) {
        Ok(()) => {}
        // A hash that is not checked: the signature cannot be believed, but a revocation, a
        // shorter life or a missing signing flag in it can only lower trust, so a weak hash
        // never hides them. Anything it might widen is ignored by `finish`.
        Err(Error::WeakHash) => {}
        Err(_) => return None,
    }
    if s.kind == TYPE_KEY_REVOCATION {
        key.revoked = true;
        return None;
    }
    Some(s)
}

/// Applies the newest verified self signature and keeps the key.
fn finish(key: Option<Key>, sigs: &mut Vec<sig::Sig>, out: &mut KeyFile) {
    let sigs = std::mem::take(sigs);
    let Some(mut key) = key else {
        return;
    };
    let (weak, sigs): (Vec<sig::Sig>, Vec<sig::Sig>) = sigs.into_iter().partition(|s| s.weak);
    // The newest decides. Of two with one time, the later in the file (`max_by_key` keeps the
    // last of equal items).
    let newest_time = sigs.iter().map(|s| s.created).max();
    if let Some(newest) = sigs.iter().max_by_key(|s| s.created) {
        key.self_signed = true;
        key.expires_at = newest
            .key_expires
            .filter(|e| *e != 0)
            .map(|e| u64::from(key.created) + u64::from(e));
        // Flags: the newest signature that carries them.
        key.can_sign = sigs
            .iter()
            .filter(|s| s.key_flags.is_some())
            .max_by_key(|s| s.created)
            .and_then(|s| s.key_flags)
            .map(|f| f & FLAG_SIGN != 0);
    }
    // A signature with a hash that is not checked, and that is not older than the newest one
    // that is, could be the one that decides. Its narrowing is applied. Its widening is not.
    for w in weak {
        if newest_time.is_some_and(|t| w.created < t)
            || (w.key_expires.is_none() && w.key_flags.is_none())
        {
            continue;
        }
        key.unverifiable_binding = true;
        if let Some(e) = w.key_expires.filter(|e| *e != 0) {
            let at = u64::from(key.created) + u64::from(e);
            key.expires_at = Some(key.expires_at.map_or(at, |old| old.min(at)));
        }
        if w.key_flags.is_some_and(|f| f & FLAG_SIGN == 0) {
            key.can_sign = Some(false);
        }
    }
    if let Some(same) = out
        .keys
        .iter_mut()
        .find(|k| k.fingerprint == key.fingerprint)
    {
        // The same key twice: the stricter reading of each fact wins.
        same.revoked |= key.revoked;
        same.expires_at = match (same.expires_at, key.expires_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        same.can_sign = match (same.can_sign, key.can_sign) {
            (Some(a), Some(b)) => Some(a && b),
            (a, b) => a.or(b),
        };
        same.self_signed |= key.self_signed;
        same.unverifiable_binding |= key.unverifiable_binding;
    } else if out.keys.len() >= MAX_KEYS {
        out.truncated = true;
    } else {
        out.keys.push(key);
    }
}

/// A version 4 public key packet body (5.5.2.2).
fn parse_key(body: &[u8]) -> Result<Key, Error> {
    let mut r = Reader::new(body);
    if r.u8()? != 4 {
        return Err(Error::UnsupportedVersion);
    }
    let created = r.u32()?;
    let material = match r.u8()? {
        ALGO_RSA | ALGO_RSA_SIGN_ONLY => {
            let (n, bits) = r.mpi()?;
            let (e, _) = r.mpi()?;
            if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                return Err(Error::WeakKey);
            }
            Material::Rsa {
                n: n.to_vec(),
                e: e.to_vec(),
            }
        }
        ALGO_EDDSA_LEGACY => {
            // 5.5.5.5: a length octet and the curve OID, then the point as an MPI with a 0x40
            // prefix octet (11.2.2).
            let oid_len = usize::from(r.u8()?);
            if r.bytes(oid_len)? != OID_ED25519_LEGACY {
                return Err(Error::UnsupportedAlgorithm);
            }
            let (q, _) = r.mpi()?;
            let point: [u8; 32] = match q.split_first() {
                Some((0x40, rest)) => rest.try_into().map_err(|_| Error::BadPacket)?,
                _ => return Err(Error::BadPacket),
            };
            Material::Ed25519(point)
        }
        _ => return Err(Error::UnsupportedAlgorithm),
    };
    if !r.is_empty() {
        return Err(Error::BadPacket);
    }
    Ok(Key {
        fingerprint: Fingerprint::of_key_body(body).ok_or(Error::BadPacket)?,
        created,
        material,
        body: body.to_vec(),
        self_signed: false,
        revoked: false,
        expires_at: None,
        can_sign: None,
        unverifiable_binding: false,
    })
}

/// A key from the packet body of a public key packet. For tests of the signature code.
#[cfg(test)]
pub(super) fn key_from_packet_body(body: &[u8]) -> Result<Key, Error> {
    parse_key(body)
}
