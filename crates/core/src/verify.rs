//! Offline address checks for `onion_verify` (plan 13.1).
//!
//! Runs the checks that need no network: syntax, version, checksum, allowlist
//! membership and lookalike. The checks that need the network are listed in
//! `CHECKS_NOT_RUN`, so a caller cannot read "unverified" as "verified".
//!
//! The result never holds the raw input. `address` is the normalized host when
//! the input is valid, and `None` otherwise. Input text can be anything a model
//! or a hostile page passed in.

use crate::address::{AddressError, OnionAddress};
use crate::policy::Policy;

/// A Tor Project address. It is always in the lookalike list, so a clone of it
/// is caught even when the operator allowlist is empty.
const CANARY: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

/// The v3 version byte, the only one accepted.
const VERSION_3: u8 = 3;

/// Checks this module does not run. Fixed, in the order of the plan.
pub const CHECKS_NOT_RUN: [&str; 4] = ["omg", "key_continuity", "mirrors", "https_certificate"];

/// Summary level of plan 13.1, from lowest to highest. `verify` gives `Invalid` or `Unverified`.
/// The higher two come from the OMG check (`omg::evaluate`).
///
/// The plan's fifth level, `attested`, is not a variant. It needs the clearnet attestation of
/// plan 13.6, which is not built (decision O-2), so no code path can say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Not a valid address.
    Invalid,
    /// A valid address and nothing more is shown.
    Unverified,
    /// The site's own signed files agree: a fresh canary and a signed mirror list that names this
    /// address, under keys the site lists. Proves control of those keys, not who holds them.
    SelfConsistent,
    /// As `SelfConsistent`, and every signing key is a fingerprint the operator pinned.
    PinnedMatch,
}

impl Level {
    /// Every level that can be reported, in order.
    pub const ALL: [Self; 4] = [
        Self::Invalid,
        Self::Unverified,
        Self::SelfConsistent,
        Self::PinnedMatch,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unverified => "unverified",
            Self::SelfConsistent => "self_consistent",
            Self::PinnedMatch => "pinned_match",
        }
    }
}

/// The `onion_verify` result. Field names follow the JSON shape in
/// `plans/IMPLEMENTATION.md`. `error` is extra: a fixed reason for an invalid
/// input, with no input text in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// Normalized host, or `None` when the input is not a valid v3 address.
    pub address: Option<String>,
    /// A 56-character base32 label under `.onion`. True for a bad version or
    /// checksum, which fail later checks.
    pub syntax_valid: bool,
    /// `Some(3)` once the version byte is confirmed. `None` otherwise.
    pub version: Option<u8>,
    pub checksum_valid: bool,
    /// The host is an allowlist entry or one of its mirrors.
    pub allowlisted: bool,
    /// The pinned host this address imitates. `None` for no match, and for a
    /// pinned host itself.
    pub lookalike_of: Option<String>,
    pub level: Level,
    pub checks_not_run: &'static [&'static str],
    pub error: Option<AddressError>,
}

/// Check one address text against the policy allowlist.
pub fn verify(input: &str, policy: &Policy) -> Verification {
    match OnionAddress::parse(input) {
        Ok(addr) => {
            let pinned = pinned_list(policy);
            Verification {
                allowlisted: is_allowlisted(&addr, policy),
                lookalike_of: addr.lookalike_of(&pinned).map(|p| p.host().to_owned()),
                address: Some(addr.host().to_owned()),
                syntax_valid: true,
                version: Some(VERSION_3),
                checksum_valid: true,
                level: Level::Unverified,
                checks_not_run: &CHECKS_NOT_RUN,
                error: None,
            }
        }
        Err(e) => {
            // The parser checks the version before the checksum.
            let version_ok = matches!(e, AddressError::BadChecksum);
            Verification {
                address: None,
                syntax_valid: version_ok || matches!(e, AddressError::BadVersion),
                version: version_ok.then_some(VERSION_3),
                checksum_valid: false,
                allowlisted: false,
                lookalike_of: None,
                level: Level::Invalid,
                checks_not_run: &CHECKS_NOT_RUN,
                error: Some(e),
            }
        }
    }
}

fn is_allowlisted(addr: &OnionAddress, policy: &Policy) -> bool {
    policy
        .allow()
        .iter()
        .any(|e| e.host == addr.host() || e.mirrors.iter().any(|m| m == addr.host()))
}

/// Every allowlist host, every mirror and the canary. An entry that is not a
/// valid address is skipped: it cannot be imitated by a valid one.
fn pinned_list(policy: &Policy) -> Vec<OnionAddress> {
    policy
        .allow()
        .iter()
        .flat_map(|e| std::iter::once(&e.host).chain(&e.mirrors))
        .map(String::as_str)
        .chain(std::iter::once(CANARY))
        .filter_map(|h| OnionAddress::parse(h).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_256};

    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

    fn encode(bytes: &[u8]) -> String {
        let mut out = String::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
            }
            acc &= (1 << bits) - 1;
        }
        out
    }

    fn decode(label: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in label.bytes() {
            let v = ALPHABET.iter().position(|&a| a == c).unwrap() as u32;
            acc = (acc << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        out
    }

    fn checksum(pubkey: &[u8], version: u8) -> [u8; 2] {
        let mut h = Sha3_256::new();
        h.update(b".onion checksum");
        h.update(pubkey);
        h.update([version]);
        let d = h.finalize();
        [d[0], d[1]]
    }

    /// A host from a public key, with a correct checksum.
    fn host_for(pubkey: &[u8]) -> String {
        let mut raw = pubkey.to_vec();
        raw.extend(checksum(pubkey, 3));
        raw.push(3);
        format!("{}.onion", encode(&raw))
    }

    /// A valid address that shares its first 40 characters with `of`, built by
    /// changing the last bytes of its public key and fixing the checksum.
    fn lookalike(of: &str) -> String {
        let label = of.strip_suffix(".onion").unwrap();
        let mut key = decode(label)[..32].to_vec();
        key[31] ^= 0xff;
        host_for(&key)
    }

    fn key(seed: u8) -> Vec<u8> {
        (0..32u8)
            .map(|i| seed.wrapping_mul(31).wrapping_add(i).wrapping_mul(7))
            .collect()
    }

    fn policy_with(host: &str, mirrors: &[&str]) -> Policy {
        let list = mirrors
            .iter()
            .map(|m| format!("\"{m}\""))
            .collect::<Vec<_>>()
            .join(", ");
        Policy::from_toml(&format!(
            "[[allow]]\nhost = \"{host}\"\nmirrors = [{list}]\n"
        ))
        .unwrap()
    }

    fn not_run() -> Vec<&'static str> {
        CHECKS_NOT_RUN.to_vec()
    }

    #[test]
    fn valid_unlisted_address_is_unverified() {
        let host = host_for(&key(1));
        let v = verify(&host, &Policy::default());
        assert_eq!(v.address.as_deref(), Some(host.as_str()));
        assert!(v.syntax_valid && v.checksum_valid);
        assert_eq!(v.version, Some(3));
        assert!(!v.allowlisted);
        assert_eq!(v.lookalike_of, None);
        assert_eq!(v.level, Level::Unverified);
        assert_eq!(v.level.as_str(), "unverified");
        assert_eq!(
            v.checks_not_run,
            ["omg", "key_continuity", "mirrors", "https_certificate"]
        );
        assert_eq!(v.error, None);
    }

    #[test]
    fn input_is_normalized_before_it_is_echoed() {
        let host = host_for(&key(2));
        for input in [host.to_uppercase(), format!("{host}.")] {
            let v = verify(&input, &Policy::default());
            assert_eq!(v.address.as_deref(), Some(host.as_str()), "{input}");
        }
    }

    #[test]
    fn known_bad_addresses_are_invalid_and_never_echoed() {
        let good = host_for(&key(3));
        let label = good.strip_suffix(".onion").unwrap();
        let mut bad_sum = decode(label);
        bad_sum[33] ^= 1;
        let mut bad_ver = decode(label);
        bad_ver[34] = 2;
        // The checksum below is valid for version 2, so only the version is wrong.
        let k = key(3);
        let cs = checksum(&k, 2);
        bad_ver[32] = cs[0];
        bad_ver[33] = cs[1];
        let junk = "a".repeat(10 * 1024);

        // (input, syntax_valid, version, error)
        let table = [
            (
                format!("{}.onion", encode(&bad_sum)),
                true,
                Some(3),
                AddressError::BadChecksum,
            ),
            (
                format!("{}.onion", encode(&bad_ver)),
                true,
                None,
                AddressError::BadVersion,
            ),
            (
                "abcdefghijklmnop.onion".into(),
                false,
                None,
                AddressError::V2,
            ),
            (format!("{good}.."), false, None, AddressError::TrailingDot),
            (
                format!("xn--{}.onion", &label[4..]),
                false,
                None,
                AddressError::Idn,
            ),
            (format!("user@{good}"), false, None, AddressError::Userinfo),
            (
                format!("{}%41.onion", &label[..55]),
                false,
                None,
                AddressError::PercentEncoded,
            ),
            ("example.com".into(), false, None, AddressError::NotOnion),
            (
                format!("http://{good}/"),
                false,
                None,
                AddressError::InvalidCharacter,
            ),
            (String::new(), false, None, AddressError::Empty),
            (
                "caf\u{e9}.onion".into(),
                false,
                None,
                AddressError::NonAscii,
            ),
            (format!("www.{good}"), false, None, AddressError::Subdomain),
            (junk, false, None, AddressError::NotOnion),
        ];
        for (input, syntax, version, error) in table {
            let v = verify(&input, &Policy::default());
            let shown: String = input.chars().take(60).collect();
            assert_eq!(v.address, None, "{shown}");
            assert_eq!(v.syntax_valid, syntax, "{shown}");
            assert_eq!(v.version, version, "{shown}");
            assert!(!v.checksum_valid, "{shown}");
            assert!(!v.allowlisted, "{shown}");
            assert_eq!(v.lookalike_of, None, "{shown}");
            assert_eq!(v.level, Level::Invalid, "{shown}");
            assert_eq!(v.level.as_str(), "invalid");
            assert_eq!(v.checks_not_run.to_vec(), not_run(), "{shown}");
            assert_eq!(v.error, Some(error), "{shown}");
            // No field may hold the input text.
            assert!(
                !format!("{v:?}").contains(&input) || input.is_empty(),
                "{shown}"
            );
        }
    }

    #[test]
    fn allowlisted_host_and_mirror_are_reported() {
        let main = host_for(&key(4));
        let mirror = host_for(&key(5));
        let other = host_for(&key(6));
        let p = policy_with(&main, &[&mirror]);
        for (host, listed) in [(&main, true), (&mirror, true), (&other, false)] {
            let v = verify(host, &p);
            assert_eq!(v.allowlisted, listed, "{host}");
            assert_eq!(v.level, Level::Unverified);
        }
        // Allowlisted is not a lookalike of itself.
        assert_eq!(verify(&main, &p).lookalike_of, None);
        assert_eq!(verify(&mirror, &p).lookalike_of, None);
    }

    #[test]
    fn lookalike_of_allowlist_host_mirror_and_canary_is_reported() {
        let main = host_for(&key(7));
        let mirror = host_for(&key(8));
        let p = policy_with(&main, &[&mirror]);
        for pinned in [&main, &mirror, &CANARY.to_owned()] {
            let fake = lookalike(pinned);
            assert_ne!(&fake, pinned);
            let v = verify(&fake, &p);
            assert_eq!(v.lookalike_of.as_deref(), Some(pinned.as_str()));
            assert!(!v.allowlisted);
            assert!(v.checksum_valid);
            assert_eq!(v.level, Level::Unverified);
        }
        // The canary is pinned even when the allowlist is empty.
        let v = verify(&lookalike(CANARY), &Policy::default());
        assert_eq!(v.lookalike_of.as_deref(), Some(CANARY));
        // The canary itself is not a lookalike, and is not allowlisted by default.
        let v = verify(CANARY, &Policy::default());
        assert_eq!((v.lookalike_of, v.allowlisted), (None, false));
        // An unrelated valid address is neither.
        assert_eq!(verify(&host_for(&key(9)), &p).lookalike_of, None);
    }

    #[test]
    fn allowlist_entry_that_is_not_a_valid_address_is_not_pinned() {
        // Shape only: right length, wrong checksum. The policy parser accepts it.
        let junk = format!("{}.onion", "a".repeat(56));
        let p = policy_with(&junk, &[]);
        assert!(!p.allow().is_empty());
        let v = verify(&host_for(&key(10)), &p);
        assert_eq!(v.lookalike_of, None);
    }

    /// Small seeded generator, so the test is the same on every run.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn verify_never_panics_and_never_echoes_invalid_input() {
        let valid = host_for(&key(11));
        let policy = policy_with(&valid, &[]);
        let pieces = [
            ".",
            ".onion",
            "xn--",
            "@",
            "%",
            "%00",
            "-",
            " ",
            "\n",
            "\0",
            "/",
            ":",
            "\u{e9}",
            "\u{202e}",
            "\u{1f9c5}",
            "A",
            "z",
            "7",
            "8",
            &valid,
        ];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..5_000 {
            let mut s = String::new();
            for _ in 0..rng.below(12) {
                s.push_str(pieces[rng.below(pieces.len())]);
            }
            // Cut a valid host or flip one character of it now and then.
            if rng.below(3) == 0 {
                let mut bytes = valid.clone().into_bytes();
                let i = rng.below(bytes.len());
                bytes[i] = ALPHABET[rng.below(32)];
                s = String::from_utf8(bytes).unwrap();
            }
            let v = verify(&s, &policy);
            match &v.address {
                Some(a) => {
                    assert_eq!(v.level, Level::Unverified);
                    assert!(v.syntax_valid && v.checksum_valid && v.error.is_none());
                    assert_eq!(a.len(), 62);
                }
                None => {
                    assert_eq!(v.level, Level::Invalid);
                    assert!(!v.checksum_valid && !v.allowlisted && v.error.is_some());
                    assert_eq!(v.lookalike_of, None);
                }
            }
        }
    }
}
