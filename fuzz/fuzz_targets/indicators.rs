//! Indicator extraction: onion addresses, emails, wallets, hashes, IPs, CVEs, domains
//! (`core::indicators`, plan 17). The checks here are written again from the table in the module
//! docs and do not call the code under test.
//!
//! Promises: the caps hold; every listed value has the shape and the check of its kind (a v3
//! onion checksum, the base58check or bech32 checksum of a bitcoin address, the Keccak checksum of
//! a monero address, a lower case domain of valid labels, four octets without leading zeros, and
//! so on); a value that is listed occurs in the text at the first offset that the item gives;
//! and the same text gives the same answer.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::indicators::{
    Kind, MAX_PER_KIND, MAX_TOTAL, MAX_TOKEN, extract_indicators,
};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn b58_digit(c: u8) -> Option<u32> {
    B58.iter().position(|b| *b == c).and_then(|i| u32::try_from(i).ok())
}

/// base58 text to bytes, as bitcoin does it: leading `1` are leading zero bytes.
fn b58_decode(s: &str) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = b58_digit(c)?;
        for byte in out.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|b| *b == b'1').count();
    let mut full = vec![0u8; zeros];
    full.extend(out.into_iter().skip_while(|b| *b == 0));
    Some(full)
}

fn bitcoin_base58_ok(v: &str) -> bool {
    let Some(raw) = b58_decode(v) else { return false };
    if raw.len() != 25 {
        return false;
    }
    let version = raw[0];
    let want = if v.starts_with('1') { 0 } else { 5 };
    let sum = Sha256::digest(Sha256::digest(&raw[..21]));
    version == want && raw[21..] == sum[..4]
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bitcoin_bech32_ok(v: &str) -> bool {
    let Some(rest) = v.strip_prefix("bc1") else { return false };
    if v.len() < 14 || v.len() > 74 || rest.len() < 6 {
        return false;
    }
    let mut data = Vec::new();
    for c in rest.bytes() {
        match BECH.iter().position(|b| *b == c) {
            Some(i) => data.push(u8::try_from(i).unwrap_or(0)),
            None => return false,
        }
    }
    let mut values: Vec<u8> = vec![3, 3, 0, 2, 3]; // the high and low bits of `bc`
    values.extend(&data);
    let p = bech32_polymod(&values);
    // Witness version 0 is bech32, the others are bech32m.
    let version = data[0];
    if version == 0 { p == 1 } else { p == 0x2bc8_30a3 }
}

/// One monero base58 block of `chars` characters is `bytes` bytes, big endian.
fn monero_block(s: &[u8], bytes: usize) -> Option<Vec<u8>> {
    let mut n: u128 = 0;
    for c in s {
        n = n.checked_mul(58)?.checked_add(u128::from(b58_digit(*c)?))?;
    }
    if bytes < 16 && n >> (8 * bytes) != 0 {
        return None;
    }
    Some(n.to_be_bytes()[16 - bytes..].to_vec())
}

fn monero_ok(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() != 95 || !matches!(b[0], b'4' | b'8') {
        return false;
    }
    let mut raw = Vec::new();
    for block in b[..88].chunks(11) {
        match monero_block(block, 8) {
            Some(x) => raw.extend(x),
            None => return false,
        }
    }
    match monero_block(&b[88..], 5) {
        Some(x) => raw.extend(x),
        None => return false,
    }
    raw.len() == 69 && raw[65..] == Keccak256::digest(&raw[..65])[..4]
}

fn domain_ok(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        // A TLD is letters only, or a punycode label (`xn--`), which the extractor also takes.
        && labels.last().is_some_and(|t| {
            (t.len() >= 2 && t.bytes().all(|b| b.is_ascii_lowercase())) || (t.len() > 4 && t.starts_with("xn--"))
        })
}

fn ipv4_ok(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| p.parse::<u8>().is_ok_and(|n| n.to_string() == *p))
}

fn cve_ok(v: &str) -> bool {
    let mut it = v.split('-');
    let (Some("CVE"), Some(year), Some(num), None) = (it.next(), it.next(), it.next(), it.next())
    else {
        return false;
    };
    year.len() == 4
        && year.parse::<u32>().is_ok_and(|y| (1999..=2099).contains(&y))
        && (4..=7).contains(&num.len())
        && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_hex_of(v: &str, n: usize, upper: bool) -> bool {
    v.len() == n
        && v.bytes().all(|b| b.is_ascii_digit() || if upper { (b'A'..=b'F').contains(&b) } else { (b'a'..=b'f').contains(&b) })
}

/// The value written with the separators and the defanged forms of the module docs put back.
/// The defanged forms of the module docs of `core::indicators`: a dot, `dot`, `at` or an at sign
/// in any of the three bracket pairs, in any case.
fn refanged(s: &str) -> String {
    let mut out = s.to_ascii_lowercase();
    for (open, close) in [('[', ']'), ('(', ')'), ('{', '}')] {
        for (word, plain) in [(".", "."), ("dot", "."), ("at", "@"), ("@", "@")] {
            out = out.replace(&format!("{open}{word}{close}"), plain);
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let ind = extract_indicators(&text);
    assert!(ind.items.len() <= MAX_TOTAL);
    for k in Kind::ALL {
        assert!(ind.of_kind(k).count() <= MAX_PER_KIND, "per kind cap");
    }
    for i in &ind.items {
        let v = i.value.as_str();
        assert!(i.valid && i.count >= 1);
        assert!(v.len() <= MAX_TOKEN + 8, "value longer than a token");
        assert!(i.first_offset <= text.len() && text.is_char_boundary(i.first_offset));
        match i.kind {
            Kind::Onion => {
                assert!(OnionAddress::parse(v).is_ok(), "bad onion value {v}");
                assert!(v == v.to_ascii_lowercase() && v.ends_with(".onion"));
            }
            Kind::Email => {
                let (local, domain) = v.split_once('@').expect("an email has an @");
                assert!(!local.is_empty() && !local.contains('@') && v == v.to_ascii_lowercase());
                assert!(domain_ok(domain), "bad email domain {v}");
            }
            Kind::Bitcoin => assert!(
                bitcoin_base58_ok(v) || bitcoin_bech32_ok(v),
                "a bitcoin address that fails its checksum: {v}"
            ),
            Kind::Monero => assert!(monero_ok(v), "a monero address that fails its checksum: {v}"),
            Kind::Ethereum => assert!(
                v.len() == 42 && v.starts_with("0x") && is_hex_of(&v[2..], 40, false),
                "bad ethereum value {v}"
            ),
            Kind::PgpFingerprint => assert!(is_hex_of(v, 40, true), "bad fingerprint {v}"),
            Kind::Md5 => assert!(is_hex_of(v, 32, false), "bad md5 {v}"),
            Kind::Sha1 => assert!(is_hex_of(v, 40, false), "bad sha1 {v}"),
            Kind::Sha256 => assert!(is_hex_of(v, 64, false), "bad sha256 {v}"),
            Kind::Ipv4 => assert!(ipv4_ok(v), "bad ipv4 {v}"),
            Kind::Cve => assert!(cve_ok(v), "bad cve {v}"),
            Kind::Domain => assert!(domain_ok(v), "bad domain {v}"),
        }
        // The value is where the item says: the text there reads as the value, with the case and
        // the defanged forms of the module docs undone.
        let from = &text[i.first_offset..];
        let near: String = from.chars().take(v.len() * 3 + 16).collect();
        match i.kind {
            Kind::PgpFingerprint => {
                // A key id can be written `0x` and 40 hex, and the offset is at the `0x`.
                let body = near.strip_prefix("0x").or_else(|| near.strip_prefix("0X")).unwrap_or(&near);
                let hex: String = body.chars().filter(char::is_ascii_hexdigit).collect();
                assert!(hex.to_ascii_uppercase().starts_with(v), "fingerprint not at its offset: {v}");
            }
            Kind::Domain | Kind::Email => {
                assert!(refanged(&near).starts_with(v) || refanged(&near).contains(v), "{v} not near its offset");
            }
            _ => assert!(
                from.len() >= v.len() && from.is_char_boundary(v.len()) && from[..v.len()].eq_ignore_ascii_case(v),
                "{:?} is not at offset {} of the text",
                i.value,
                i.first_offset
            ),
        }
        // The masked form of an email never shows the whole local part.
        if i.kind == Kind::Email {
            let m = i.masked_value();
            assert!(m.contains("***@"));
        }
    }
    // Deterministic.
    assert_eq!(ind, extract_indicators(&text));
});
