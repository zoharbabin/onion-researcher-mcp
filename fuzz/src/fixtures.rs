//! Fixed, synthetic inputs. The same functions feed the oracles in the targets and the seed
//! generator, so a seed and the oracle always agree.

use std::sync::Arc;

use onion_researcher_core::audit::Digest;
use onion_researcher_core::engagement::{Engagement, HuntMode, SubjectKey};
use onion_researcher_core::evidence::{Record, Second, Seen, VERSION_LINE};
use onion_researcher_core::hunt::Plan;
use onion_researcher_mcp::evidence::{EvidenceStore, Kit, OMIT_SEALED, SigningKey};
use onion_researcher_testkit::pgp::{KeyOpts, SigOpts, Signer, canonical};
use serde_json::Value;
use sha2::Digest as _;
use sha3::Sha3_256;

/// 2027-01-15 08:00:00 UTC, the clock of the OpenPGP and OMG tests.
pub const NOW: u64 = 1_800_000_000;
pub const DAY: u32 = 86_400;

pub fn now32() -> u32 {
    u32::try_from(NOW).unwrap_or(u32::MAX)
}

/// A seed that is obviously not a secret. It makes the same key in every run.
const SEED_BYTE: u8 = 0x5a;

/// The one OpenPGP key that signs every fixture message. Made 400 days before `NOW`.
pub fn signer() -> Signer {
    Signer::ed25519_from_seed(now32() - 400 * DAY, &[SEED_BYTE; 32])
}

pub fn public_key_block() -> String {
    signer().public_key()
}

/// How many kinds of unusable fixture key there are, see [`unusable_key_block`].
pub const UNUSABLE_KEYS: usize = 3;

/// The fixture key, written so that the reader must refuse it: `0` expired a day after it was
/// made, `1` revoked, `2` flags that do not allow signing. It is the same key pair, so every
/// signature of the fixture checks out and only the state of the key can stop it.
pub fn unusable_key_block(which: usize) -> String {
    let key = signer();
    let mut o = KeyOpts::new(key.created);
    match which % UNUSABLE_KEYS {
        0 => o.expires = Some(DAY),
        1 => o.revoke = true,
        _ => o.flags = Some(0x01),
    }
    key.public_block(&o)
}

/// A second key for a mismatch case. Its signatures never appear in a fixture.
pub fn other_public_key_block() -> String {
    let other = Signer::ed25519_from_seed(now32() - 100 * DAY, &[SEED_BYTE + 1; 32]);
    other.public_block(&KeyOpts::new(other.created))
}

pub fn sig_opts() -> SigOpts {
    SigOpts::text(now32() - 3600)
}

/// `clearsign` of `text` with the fixture key.
pub fn sign(text: &str) -> String {
    signer().clearsign(text, &sig_opts())
}

/// `text` as `verify_cleartext` returns it: trailing space and tab cut from every line.
pub fn as_verified(text: &str) -> String {
    text.split('\n')
        .map(|l| l.trim_end_matches([' ', '\t']))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The canonical (CRLF) form the hash sees. Re-exported for the seed generator.
pub fn canon(text: &str) -> String {
    canonical(text)
}

/// A valid generated v3 host for a seed. No real service has this address.
pub fn onion_host(seed: u8) -> String {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = seed
            .wrapping_mul(37)
            .wrapping_add(u8::try_from(i).unwrap_or(0))
            .wrapping_mul(11);
    }
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([3u8]);
    let sum = h.finalize();
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&sum[..2]);
    bytes.push(3);
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(A[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    format!("{out}.onion")
}

/// `YYYY-MM-DD` for the day `offset` days from `NOW`.
pub fn day(offset: i64) -> String {
    let z = i64::try_from(NOW / 86_400).unwrap_or(0) + offset + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn canary_text(date: &str) -> String {
    format!(
        "Canary of the test site.\nDate: {date}\nBitcoin block: {}\n\
         I am in control of my PGP key.\nI will update this canary within 14 days.",
        "0".repeat(18) + &"ab12".repeat(11) + "cd"
    )
}

pub fn mirrors_text(hosts: &[String]) -> String {
    let mut out = String::from("# Mirrors of the test site\n");
    for h in hosts {
        out.push_str(&format!("http://{h}\n"));
    }
    out
}

/// Day offsets from `NOW` of the canaries the fixture key signs.
pub const CANARY_DAYS: [i64; 10] = [0, -3, -13, -14, -15, -20, -400, 1, 2, 30];

/// Offsets of a canary that counts as fresh (plan 13.1), written from the plan and not from the
/// code: not more than a day ahead of the clock, and under 14 days old.
pub const FRESH_DAYS: std::ops::RangeInclusive<i64> = -13..=1;

/// The texts the fixture key signs, as the OMG fixtures use them.
pub fn omg_signed_texts() -> Vec<String> {
    let mut v = vec![
        mirrors_text(&[onion_host(1), onion_host(2)]),
        mirrors_text(&[onion_host(1)]),
        mirrors_text(&[onion_host(1), onion_host(2), onion_host(3)]),
    ];
    // Fresh, near the edge on both sides, stale and from the future. The canary is fresh from
    // 1 day ahead of the clock (a time zone) to 13 days old.
    for d in CANARY_DAYS {
        v.push(canary_text(&day(d)));
    }
    v
}

/// Texts the OpenPGP targets sign, besides the OMG ones.
pub fn plain_signed_texts() -> Vec<String> {
    vec![
        "hello world".to_owned(),
        "- a line that starts with a dash\n\ttabbed line  \nlast line".to_owned(),
        String::new(),
        "line one\n\nline three after a blank line".to_owned(),
    ]
}

/// Every text the fixture key has signed in any fixture, as `verify_cleartext` returns it.
pub fn all_verified_texts() -> Vec<String> {
    omg_signed_texts()
        .iter()
        .chain(plain_signed_texts().iter())
        .map(|t| as_verified(t))
        .collect()
}

// ------------------------------------------------------------------------------------ evidence

pub const EVIDENCE_SEED: [u8; 32] = [0x6b; 32];

fn digest_of(tag: &str) -> Digest {
    Digest::sha256(tag.as_bytes())
}

fn seen(status: u16, bytes: u64, tag: &str) -> Seen {
    Seen {
        status,
        body_bytes: bytes,
        body_truncated: false,
        body_sha256: digest_of(&format!("body {tag}")),
        text_sha256: digest_of(&format!("text {tag}")),
    }
}

/// The records the evidence fixtures sign.
pub fn evidence_records() -> Vec<Record> {
    let url = format!("http://{}/", onion_host(1));
    let base = Record {
        url: url.clone(),
        final_url: None,
        fetched_at: NOW,
        content_type: Some("text/html".to_owned()),
        charset: Some("utf-8".to_owned()),
        date: Some("Fri, 15 Jan 2027 08:00:00 GMT".to_owned()),
        redaction: "standard".to_owned(),
        first: seen(200, 1234, "a"),
        second: None,
        tool_version: "0.5.0".to_owned(),
        image_mcp: None,
        image_arti: None,
    };
    let mut done = base.clone();
    done.second = Some(Second::Done(seen(200, 1234, "a")));
    done.image_mcp = Some(digest_of("image mcp"));
    let mut skipped = base.clone();
    skipped.second = Some(Second::Skipped("budget_low".to_owned()));
    skipped.final_url = Some(format!("http://{}/next", onion_host(2)));
    let mut differs = base.clone();
    differs.second = Some(Second::Done(seen(404, 99, "b")));
    differs.content_type = None;
    differs.charset = None;
    differs.date = None;
    vec![base, done, skipped, differs]
}

pub fn evidence_key() -> SigningKey {
    SigningKey::from_seed(EVIDENCE_SEED).expect("fixture seed is a valid Ed25519 seed")
}

pub fn evidence_public() -> [u8; 32] {
    *evidence_key().public()
}

/// Who signs an evidence object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The key the verifier trusts.
    Fixture,
    /// Another valid key.
    Attacker,
    /// Nobody: the signature is null.
    Nobody,
}

/// The `evidence` object of `r`, signed by `who`.
pub fn evidence_object_by(who: Who, r: &Record) -> Value {
    let key = match who {
        Who::Fixture => Some(evidence_key()),
        Who::Attacker => Some(
            SigningKey::from_seed(ATTACKER_SEED).expect("fixture seed is a valid Ed25519 seed"),
        ),
        Who::Nobody => None,
    };
    Kit::new(key, Arc::new(EvidenceStore::default()), None, None).issue(r, Err(OMIT_SEALED))
}

/// The `evidence` object of a record signed by the fixture key.
pub fn evidence_object(r: &Record) -> Value {
    evidence_object_by(Who::Fixture, r)
}

const ATTACKER_SEED: [u8; 32] = [0x6c; 32];

/// The places of all leaves of `v`, as paths of object keys and array positions. Keys come in the
/// order of `serde_json::Map`, which is sorted, so the list is the same in every run.
pub fn json_leaves(v: &Value) -> Vec<Vec<String>> {
    fn walk(v: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        match v {
            Value::Object(m) => {
                for (k, child) in m {
                    path.push(k.clone());
                    walk(child, path, out);
                    path.pop();
                }
            }
            Value::Array(a) => {
                for (i, child) in a.iter().enumerate() {
                    path.push(i.to_string());
                    walk(child, path, out);
                    path.pop();
                }
            }
            _ => out.push(path.clone()),
        }
    }
    let mut out = Vec::new();
    walk(v, &mut Vec::new(), &mut out);
    out
}

/// The canonical forms that the fixture key has signed.
pub fn evidence_signed_canon() -> Vec<String> {
    evidence_records()
        .iter()
        .filter_map(|r| r.canonical().ok())
        .collect()
}

pub fn evidence_version_line() -> &'static str {
    VERSION_LINE
}

// ------------------------------------------------------------------------------------- hunts

/// The card prefix the payment fixture owns.
pub const CARD_PREFIX: &str = "411111";

/// A planted value that no redaction rule knows. It is made of words and digits, so the
/// redactor does not mask it and the scrubber of `secret_leak` is the only thing that hides it.
/// (A key shaped token would be masked by the redactor even if the scrubber were broken.) Capital
/// letters make a scrubber that forgets to fold the case of the token fail.
pub fn honeytoken() -> String {
    ["Lantern", "Marble", "Harbor"]
        .iter()
        .enumerate()
        .map(|(i, w)| format!("{w}{}", 40 + 7 * i))
        .collect::<Vec<_>>()
        .join("-")
}

/// A key shaped value built from letters at run time. No literal in the source looks like a key.
/// The redactor knows this shape, so the redaction target plants it and checks that it is hidden.
pub fn aws_like_key() -> String {
    let body: String = (0..16u8)
        .map(|i| char::from(b'A' + (i * 5 + 3) % 26))
        .collect();
    format!("AKIA{body}")
}

/// Sixteen digits that pass the Luhn check, built at run time. A well known test number shape.
pub fn card_number() -> String {
    let mut d: Vec<u32> = std::iter::once(4).chain((0..14).map(|i| (i * 7 + 1) % 10)).collect();
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, x)| if i % 2 == 0 { let y = x * 2; if y > 9 { y - 9 } else { y } } else { *x })
        .sum();
    d.push((10 - sum % 10) % 10);
    d.iter().map(|x| char::from_digit(*x, 10).unwrap_or('0')).collect()
}

fn hunt_engagement(token: &str, prefix: &str) -> Engagement {
    let toml = format!(
        r#"
id = "eng-fuzz"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Fuzz fixture"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["secret_leak", "payment_fraud"]

[[subject]]
id = "token-1"
kind = "honeytoken"
values = ["{token}"]

[[subject]]
id = "bins-1"
kind = "indicator"
values = ["{prefix}"]
"#
    );
    Engagement::parse(toml.as_bytes(), &SubjectKey::stable([7; 32]))
        .expect("the fixture engagement parses")
}

pub fn hunt_plan_secret() -> Plan {
    let e = hunt_engagement(&honeytoken(), CARD_PREFIX);
    let subject = e.subject("token-1").expect("token subject");
    Plan::new(HuntMode::SecretLeak, &e, subject).expect("secret plan")
}

pub fn hunt_plan_payment() -> Plan {
    let e = hunt_engagement(&honeytoken(), CARD_PREFIX);
    let subject = e.subject("bins-1").expect("bins subject");
    Plan::new(HuntMode::PaymentFraud, &e, subject).expect("payment plan")
}


// --------------------------------------------------------------------------------- wallets

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn b58_encode(raw: &[u8]) -> String {
    let mut digits: Vec<u8> = Vec::new();
    for byte in raw {
        let mut carry = u32::from(*byte);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = raw.iter().take_while(|b| **b == 0).count();
    let mut out = "1".repeat(zeros);
    out.extend(digits.iter().rev().map(|d| char::from(B58[usize::from(*d)])));
    out
}

/// A bitcoin address of the old kind (`1...` for version 0, `3...` for version 5) with a valid
/// checksum, for a payload made from `seed`. No real wallet has this payload.
pub fn bitcoin_base58_address(version: u8, seed: u8) -> String {
    let mut raw = vec![version];
    raw.extend((0..20u8).map(|i| seed.wrapping_mul(31).wrapping_add(i.wrapping_mul(7))));
    let sum = sha2::Sha256::digest(sha2::Sha256::digest(&raw));
    raw.extend_from_slice(&sum[..4]);
    b58_encode(&raw)
}

/// A bech32 address `bc1q...` (witness version 0, 20 byte program) with a valid checksum.
pub fn bitcoin_bech32_address(seed: u8) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    fn polymod(values: &[u8]) -> u32 {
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
    let program: Vec<u8> = (0..20u8).map(|i| seed.wrapping_mul(13).wrapping_add(i.wrapping_mul(5))).collect();
    let mut data: Vec<u8> = vec![0];
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in &program {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut values = vec![3, 3, 0, 2, 3];
    values.extend(&data);
    values.extend([0u8; 6]);
    let m = polymod(&values) ^ 1;
    for i in 0..6 {
        data.push(((m >> (5 * (5 - i))) & 31) as u8);
    }
    let body: String = data.iter().map(|d| char::from(CHARSET[usize::from(*d)])).collect();
    format!("bc1{body}")
}

/// A monero style address (95 characters, starts with `4`) with a valid Keccak checksum.
pub fn monero_address(seed: u8) -> String {
    use sha3::Keccak256;
    let mut raw = vec![18u8];
    raw.extend((0..64u8).map(|i| seed.wrapping_mul(17).wrapping_add(i.wrapping_mul(3))));
    let sum = Keccak256::digest(&raw);
    raw.extend_from_slice(&sum[..4]);
    let block = |bytes: &[u8], chars: usize| -> String {
        let mut n = bytes.iter().fold(0u128, |a, b| (a << 8) | u128::from(*b));
        let mut out = vec![B58[0]; chars];
        for slot in out.iter_mut().rev() {
            *slot = B58[(n % 58) as usize];
            n /= 58;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let mut out = String::new();
    for chunk in raw[..64].chunks(8) {
        out.push_str(&block(chunk, 11));
    }
    out.push_str(&block(&raw[64..], 7));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_researcher_core::redact::{Level, redact};

    #[test]
    fn an_unusable_key_is_read_and_then_refused_for_its_state() {
        use onion_researcher_core::openpgp::{Error, read_keys, verify_cleartext};
        let want = [Error::KeyExpired, Error::KeyRevoked, Error::KeyCannotSign];
        for (i, e) in want.iter().enumerate() {
            let keys = read_keys(&unusable_key_block(i)).keys;
            assert_eq!(keys.len(), 1, "key {i} was not read");
            let got = verify_cleartext(&sign("hello"), &keys, NOW).expect_err("an unusable key signed");
            assert_eq!(&got, e, "key {i}");
        }
        // The usable key accepts the same message, so the refusal above is about the key.
        let keys = read_keys(&public_key_block()).keys;
        assert!(verify_cleartext(&sign("hello"), &keys, NOW).is_ok());
    }

    #[test]
    fn the_honeytoken_is_not_masked_by_redaction() {
        let t = honeytoken();
        for level in [Level::Standard, Level::Strict] {
            let out = redact(&format!("see {t} here"), level, &[] as &[&str]);
            assert!(out.text.contains(&t), "redaction masks the honeytoken: {}", out.text);
        }
    }

    #[test]
    fn the_wallet_helpers_make_addresses_the_extractor_lists() {
        use onion_researcher_core::indicators::{Kind, extract_indicators};
        let text = format!(
            "{} {} {} {}",
            bitcoin_base58_address(0, 3),
            bitcoin_base58_address(5, 4),
            bitcoin_bech32_address(5),
            monero_address(6)
        );
        let ind = extract_indicators(&text);
        assert_eq!(ind.of_kind(Kind::Bitcoin).count(), 3, "{ind:?}");
        assert_eq!(ind.of_kind(Kind::Monero).count(), 1, "{ind:?}");
    }

    #[test]
    fn the_key_and_the_card_are_masked_by_redaction() {
        let (k, c) = (aws_like_key(), card_number());
        assert_eq!(c.len(), 16);
        for level in [Level::Standard, Level::Strict] {
            let out = redact(&format!("a {k} b {c} c"), level, &[] as &[&str]);
            assert!(!out.text.contains(&k), "the key is not masked: {}", out.text);
            assert!(!out.text.contains(&c), "the card is not masked: {}", out.text);
            // The redaction target also glues the key to what stands before and after it.
            for (before, after) in [("x", "7"), ("7", "x"), ("_", "_"), ("$5$", ""), ("eyJabc", "")] {
                let out = redact(&format!("a{before}{k}{after}\n{c}"), level, &[] as &[&str]);
                assert!(!out.text.contains(&k), "the glued key is not masked: {}", out.text);
            }
        }
    }
}
