//! OpenPGP test material, made at run time: keys, key blocks and cleartext signed messages.
//!
//! Keys are generated with `aws-lc-rs` in each test run. No key, signature or block is stored in
//! the repository. The builder writes version 4 packets as RFC 9580 describes them. It is a
//! second reading of the format, kept apart from the verifier in `onion-researcher-core`, and
//! the interop test of that crate checks both against `gpg`.
//!
//! Every knob exists to make a known-false input: a wrong hash, a missing issuer, a second
//! signature, a signature over other bytes.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
};

/// `0x99`, a 2-octet length and the body: how a key is hashed (RFC 9580 5.2.4, 5.5.4.2).
fn framed(body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x99];
    v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// A packet in the current format (4.2.1).
pub fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0xC0 | tag];
    match body.len() {
        0..=191 => v.push(u8::try_from(body.len()).unwrap()),
        192..=8383 => {
            let n = body.len() - 192;
            v.push(u8::try_from(n >> 8).unwrap() + 192);
            v.push(u8::try_from(n & 0xff).unwrap());
        }
        _ => {
            v.push(255);
            v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        }
    }
    v.extend_from_slice(body);
    v
}

/// An MPI of big-endian octets (3.2). Leading zeros are dropped.
pub fn mpi(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    let v = &value[start..];
    let bits = v.first().map_or(0, |t| {
        u16::try_from((v.len() - 1) * 8).unwrap() + 8 - u16::try_from(t.leading_zeros()).unwrap()
    });
    let mut out = bits.to_be_bytes().to_vec();
    out.extend_from_slice(v);
    out
}

/// Standard base64 with padding.
pub fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The CRC-24 of RFC 4880 section 6.1. GnuPG 2.4 refuses armor without the checksum line, so the
/// builder writes it, as every real tool does. The reader does not check it.
fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for byte in data {
        crc ^= u32::from(*byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Armor with a block label such as `PUBLIC KEY BLOCK`. Lines of 64 characters, and the CRC-24
/// line.
pub fn armor(label: &str, data: &[u8]) -> String {
    let b64 = base64(data);
    let mut out = format!("-----BEGIN PGP {label}-----\n\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    let crc = crc24(data).to_be_bytes();
    out.push_str(&format!("={}\n", base64(&crc[1..])));
    out.push_str(&format!("-----END PGP {label}-----\n"));
    out
}

enum Pair {
    Ed(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

/// The kind of key to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ed25519,
    Rsa2048,
}

/// A key pair with its public key packet.
pub struct Signer {
    pair: Pair,
    /// The body of the public key packet.
    pub body: Vec<u8>,
    pub created: u32,
}

/// What a key block holds besides the key.
#[derive(Clone, Debug)]
pub struct KeyOpts {
    pub uid: String,
    /// Key expiration time subpacket, seconds after the key was made.
    pub expires: Option<u32>,
    /// Key flags subpacket.
    pub flags: Option<u8>,
    /// Add a key revocation signature.
    pub revoke: bool,
    /// Hash algorithm ID of the self signatures and of the revocation.
    pub hash: u8,
    /// Time of the self signature.
    pub sig_time: u32,
    /// Write the self signature at all.
    pub self_sign: bool,
    /// More self signatures: time, key expiration time and key flags of each.
    pub more_sigs: Vec<(u32, Option<u32>, Option<u8>)>,
    /// More self signatures, made with SHA-1 whatever `hash` says: time, key expiration time and
    /// key flags of each. They come after the others.
    pub weak_sigs: Vec<(u32, Option<u32>, Option<u8>)>,
    /// Certifications of the User ID made by this many other, throwaway keys. They come before
    /// the self signature.
    pub foreign_certs: usize,
}

impl KeyOpts {
    pub fn new(created: u32) -> Self {
        Self {
            uid: "Test Key <test@example.invalid>".into(),
            expires: None,
            flags: Some(0x03),
            revoke: false,
            hash: 8,
            sig_time: created,
            self_sign: true,
            more_sigs: Vec::new(),
            weak_sigs: Vec::new(),
            foreign_certs: 0,
        }
    }
}

/// What a signature holds.
#[derive(Clone, Debug)]
pub struct SigOpts {
    pub kind: u8,
    pub created: u32,
    pub expires: Option<u32>,
    /// Hash algorithm ID. 8 is SHA-256.
    pub hash: u8,
    /// Write the issuer fingerprint subpacket (33).
    pub issuer: bool,
    /// An extra hashed subpacket: type octet (with the critical bit) and data.
    pub extra: Option<(u8, Vec<u8>)>,
    /// Write the creation time subpacket twice.
    pub twice: bool,
    /// Leave the creation time subpacket out.
    pub no_time: bool,
    /// Put the creation time in the unhashed area only.
    pub time_unhashed: bool,
    /// Flip the left 16 bits of the digest.
    pub bad_left16: bool,
}

impl SigOpts {
    pub fn text(created: u32) -> Self {
        Self {
            kind: 0x01,
            created,
            expires: None,
            hash: 8,
            issuer: true,
            extra: None,
            twice: false,
            no_time: false,
            time_unhashed: false,
            bad_left16: false,
        }
    }
}

fn subpacket(ty: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    let len = data.len() + 1;
    if len < 192 {
        v.push(u8::try_from(len).unwrap());
    } else {
        v.push(255);
        v.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
    }
    v.push(ty);
    v.extend_from_slice(data);
    v
}

impl Signer {
    pub fn new(kind: Kind, created: u32) -> Self {
        let mut body = vec![4];
        body.extend_from_slice(&created.to_be_bytes());
        let pair = match kind {
            Kind::Ed25519 => Self::ed25519_pair(&mut body, Ed25519KeyPair::generate().unwrap()),
            Kind::Rsa2048 => {
                let kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
                let (n, e) = rsa_components(kp.public_key().as_ref());
                body.push(1);
                body.extend(mpi(&n));
                body.extend(mpi(&e));
                Pair::Rsa(kp)
            }
        };
        Self {
            pair,
            body,
            created,
        }
    }

    /// An Ed25519 key made from a fixed 32 byte seed, so the same seed gives the same key and the
    /// same signatures. For tests that must repeat across runs, such as a fuzz corpus.
    pub fn ed25519_from_seed(created: u32, seed: &[u8; 32]) -> Self {
        let mut body = vec![4];
        body.extend_from_slice(&created.to_be_bytes());
        let pair = Self::ed25519_pair(
            &mut body,
            Ed25519KeyPair::from_seed_unchecked(seed).unwrap(),
        );
        Self {
            pair,
            body,
            created,
        }
    }

    /// Appends the algorithm, curve and public point of `kp` to `body`.
    fn ed25519_pair(body: &mut Vec<u8>, kp: Ed25519KeyPair) -> Pair {
        body.push(22);
        body.push(9);
        body.extend_from_slice(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]);
        let mut q = vec![0x40];
        q.extend_from_slice(kp.public_key().as_ref());
        body.extend(mpi(&q));
        Pair::Ed(kp)
    }

    /// The 20 octet fingerprint (5.5.4.2).
    pub fn fingerprint_bytes(&self) -> [u8; 20] {
        let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &framed(&self.body));
        d.as_ref().try_into().unwrap()
    }

    /// Upper case hexadecimal, 40 characters.
    pub fn fingerprint(&self) -> String {
        self.fingerprint_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect()
    }

    /// One signature packet over `parts` plus the trailer. `kind` and the options set the form.
    pub fn signature(&self, parts: &[&[u8]], o: &SigOpts) -> Vec<u8> {
        let mut hashed = Vec::new();
        if !o.no_time && !o.time_unhashed {
            hashed.extend(subpacket(2, &o.created.to_be_bytes()));
            if o.twice {
                hashed.extend(subpacket(2, &o.created.to_be_bytes()));
            }
        }
        if o.issuer {
            let mut d = vec![4];
            d.extend_from_slice(&self.fingerprint_bytes());
            hashed.extend(subpacket(33, &d));
        }
        if let Some(e) = o.expires {
            hashed.extend(subpacket(3, &e.to_be_bytes()));
        }
        if let Some((ty, data)) = &o.extra {
            hashed.extend(subpacket(*ty, data));
        }
        self.finish_signature(parts, o, hashed)
    }

    /// A key self signature or a revocation with extra hashed subpackets.
    fn signature_with(&self, parts: &[&[u8]], o: &SigOpts, mut hashed: Vec<u8>) -> Vec<u8> {
        hashed.extend(subpacket(2, &o.created.to_be_bytes()));
        let mut d = vec![4];
        d.extend_from_slice(&self.fingerprint_bytes());
        hashed.extend(subpacket(33, &d));
        self.finish_signature(parts, o, hashed)
    }

    fn finish_signature(&self, parts: &[&[u8]], o: &SigOpts, hashed: Vec<u8>) -> Vec<u8> {
        let algo = match self.pair {
            Pair::Ed(_) => 22,
            Pair::Rsa(_) => 1,
        };
        let mut prefix = vec![4, o.kind, algo, o.hash];
        prefix.extend_from_slice(&u16::try_from(hashed.len()).unwrap().to_be_bytes());
        prefix.extend_from_slice(&hashed);
        let mut msg: Vec<u8> = parts.concat();
        msg.extend_from_slice(&prefix);
        msg.extend_from_slice(&[4, 0xFF]);
        msg.extend_from_slice(&u32::try_from(prefix.len()).unwrap().to_be_bytes());
        let alg = match o.hash {
            9 => &digest::SHA384,
            10 => &digest::SHA512,
            2 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            _ => &digest::SHA256,
        };
        let d = digest::digest(alg, &msg);
        let mut left16 = [d.as_ref()[0], d.as_ref()[1]];
        if o.bad_left16 {
            left16[0] ^= 1;
        }
        let mut body = prefix;
        let mut unhashed = Vec::new();
        if o.time_unhashed {
            unhashed.extend(subpacket(2, &o.created.to_be_bytes()));
        }
        body.extend_from_slice(&u16::try_from(unhashed.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&unhashed);
        body.extend_from_slice(&left16);
        match &self.pair {
            Pair::Ed(kp) => {
                let sig = kp.sign(d.as_ref());
                let raw = sig.as_ref();
                body.extend(mpi(&raw[..32]));
                body.extend(mpi(&raw[32..]));
            }
            Pair::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public_modulus_len()];
                let padding = match o.hash {
                    9 => &RSA_PKCS1_SHA384,
                    10 => &RSA_PKCS1_SHA512,
                    _ => &RSA_PKCS1_SHA256,
                };
                kp.sign(padding, &SystemRandom::new(), &msg, &mut sig)
                    .unwrap();
                body.extend(mpi(&sig));
            }
        }
        packet(2, &body)
    }

    /// An armored key block: the key, a User ID, the self signature and optionally a revocation.
    pub fn public_block(&self, o: &KeyOpts) -> String {
        armor("PUBLIC KEY BLOCK", &self.public_packets(o))
    }

    /// The packets of a public key block, not armored. Several of them make one block with
    /// several keys.
    pub fn public_packets(&self, o: &KeyOpts) -> Vec<u8> {
        let mut data = packet(6, &self.body);
        let uid = o.uid.as_bytes();
        data.extend(packet(13, uid));
        let key = framed(&self.body);
        if o.self_sign {
            let mut uid_part = vec![0xB4];
            uid_part.extend_from_slice(&u32::try_from(uid.len()).unwrap().to_be_bytes());
            uid_part.extend_from_slice(uid);
            for _ in 0..o.foreign_certs {
                let other = Signer::new(Kind::Ed25519, self.created);
                let so = SigOpts {
                    kind: 0x13,
                    created: o.sig_time,
                    ..SigOpts::text(o.sig_time)
                };
                data.extend(other.signature_with(&[&key, &uid_part], &so, Vec::new()));
            }
            let first = (o.sig_time, o.expires, o.flags);
            let strong = std::iter::once(first)
                .chain(o.more_sigs.iter().copied())
                .map(|(t, e, f)| (t, e, f, o.hash));
            let weak = o.weak_sigs.iter().map(|(t, e, f)| (*t, *e, *f, 2));
            for (time, expires, flags, hash) in strong.chain(weak) {
                let mut sub = Vec::new();
                if let Some(e) = expires {
                    sub.extend(subpacket(9, &e.to_be_bytes()));
                }
                if let Some(f) = flags {
                    sub.extend(subpacket(27, &[f]));
                }
                let so = SigOpts {
                    kind: 0x13,
                    created: time,
                    hash,
                    ..SigOpts::text(time)
                };
                data.extend(self.signature_with(&[&key, &uid_part], &so, sub));
            }
        }
        if o.revoke {
            let so = SigOpts {
                kind: 0x20,
                created: o.sig_time,
                hash: o.hash,
                ..SigOpts::text(o.sig_time)
            };
            data.extend(self.signature_with(&[&key], &so, Vec::new()));
        }
        data
    }

    /// The public key block with default options.
    pub fn public_key(&self) -> String {
        self.public_block(&KeyOpts::new(self.created))
    }

    /// A cleartext signed message over `text` (lines separated by LF, no final LF).
    pub fn clearsign(&self, text: &str, o: &SigOpts) -> String {
        let canonical = canonical(text);
        let sig = self.signature(&[canonical.as_bytes()], o);
        let name = match o.hash {
            2 => "SHA1",
            9 => "SHA384",
            10 => "SHA512",
            _ => "SHA256",
        };
        cleartext_with(text, &[sig], Some(name))
    }
}

/// The text as the hash sees it: CRLF line endings, trailing space and tab removed.
pub fn canonical(text: &str) -> String {
    text.split('\n')
        .map(|l| l.trim_end_matches([' ', '\t']))
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// A cleartext message with these signature packets, dash escapes applied.
pub fn cleartext(text: &str, sigs: &[Vec<u8>]) -> String {
    cleartext_with(text, sigs, Some("SHA256"))
}

/// Like [`cleartext`], with the value of the `Hash:` header, or none.
pub fn cleartext_with(text: &str, sigs: &[Vec<u8>], hash_header: Option<&str>) -> String {
    let mut out = String::from("-----BEGIN PGP SIGNED MESSAGE-----\n");
    if let Some(h) = hash_header {
        out.push_str(&format!("Hash: {h}\n"));
    }
    out.push('\n');
    for line in text.split('\n') {
        if line.starts_with('-') {
            out.push_str("- ");
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&armor("SIGNATURE", &sigs.concat()));
    out
}

/// The modulus and the exponent from a DER `RSAPublicKey` (a sequence of two integers).
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn read(data: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = data[0];
        let (len, off) = match data[1] {
            l if l < 0x80 => (usize::from(l), 2),
            0x81 => (usize::from(data[2]), 3),
            _ => (usize::from(data[2]) << 8 | usize::from(data[3]), 4),
        };
        (tag, &data[off..off + len], &data[off + len..])
    }
    let (tag, seq, _) = read(der);
    assert_eq!(tag, 0x30);
    let (t1, n, rest) = read(seq);
    let (t2, e, _) = read(rest);
    assert_eq!((t1, t2), (2, 2));
    (n.to_vec(), e.to_vec())
}
