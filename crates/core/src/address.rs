//! v3 onion host parsing, checksum check and lookalike check (plan 7.2, 13.1).
//!
//! An accepted host is exactly `<56 base32 chars>.onion` where the 35 decoded
//! bytes are `pubkey(32) || checksum(2) || version(1)`, the version is 3 and
//! `checksum == SHA3-256(".onion checksum" || pubkey || version)[..2]`.
//!
//! Normalization: ASCII upper case is lowered, and one trailing dot is
//! dropped. Everything else that is not a plain v3 host is refused with a
//! typed error. The parser never panics and does no I/O.

use core::fmt;

use sha3::{Digest, Sha3_256};

const SUFFIX: &str = ".onion";
const LABEL_LEN: usize = 56;
const V2_LABEL_LEN: usize = 16;
const VERSION_3: u8 = 3;
const CHECKSUM_PREFIX: &[u8] = b".onion checksum";

/// An address shares this many leading characters with a pinned one: lookalike.
const LOOKALIKE_PREFIX: usize = 6;
/// An address shares this many trailing characters with a pinned one: lookalike.
/// Every v3 label ends in `d` (the version byte), so 8 means 7 free characters.
const LOOKALIKE_SUFFIX: usize = 8;

/// Why a host was refused. Carries no input text, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// Empty input, or only a dot.
    Empty,
    /// A byte of 0x80 or more. IDN hosts must be refused, not converted.
    NonAscii,
    /// A label starts with `xn--` (punycode).
    Idn,
    /// Contains `@`: credentials in front of the host.
    Userinfo,
    /// Contains `%`: percent-encoded host.
    PercentEncoded,
    /// A character that no host may hold: space, control, `/`, `:`, `[`, `\` and so on.
    InvalidCharacter,
    /// Two or more trailing dots. One is allowed and dropped.
    TrailingDot,
    /// The host does not end in `.onion`: clearnet names, IP literals, `x.onion.example.com`.
    NotOnion,
    /// Labels in front of the 56-character label, as in `www.<label>.onion`.
    Subdomain,
    /// A 16-character label: a retired v2 address.
    V2,
    /// A label that is neither 16 nor 56 characters.
    BadLength,
    /// A label character outside `a-z2-7`.
    BadBase32,
    /// The version byte is not 3.
    BadVersion,
    /// The checksum bytes do not match the public key and version.
    BadChecksum,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty host",
            Self::NonAscii => "host is not ASCII",
            Self::Idn => "internationalized (punycode) host",
            Self::Userinfo => "host has credentials",
            Self::PercentEncoded => "host is percent-encoded",
            Self::InvalidCharacter => "host has an invalid character",
            Self::TrailingDot => "host has more than one trailing dot",
            Self::NotOnion => "host is not an onion address",
            Self::Subdomain => "host has a subdomain",
            Self::V2 => "v2 onion address",
            Self::BadLength => "onion label has the wrong length",
            Self::BadBase32 => "onion label is not base32",
            Self::BadVersion => "onion address version is not 3",
            Self::BadChecksum => "onion address checksum does not match",
        })
    }
}

impl core::error::Error for AddressError {}

/// A valid v3 onion host. The value is always lower case and `<label>.onion`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OnionAddress {
    host: String,
}

impl OnionAddress {
    /// Parse and validate a host. See the module docs for the rules.
    pub fn parse(input: &str) -> Result<Self, AddressError> {
        if input.is_empty() {
            return Err(AddressError::Empty);
        }
        if !input.is_ascii() {
            return Err(AddressError::NonAscii);
        }
        if input.contains('@') {
            return Err(AddressError::Userinfo);
        }
        if input.contains('%') {
            return Err(AddressError::PercentEncoded);
        }
        let lower = input.to_ascii_lowercase();
        if !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(AddressError::InvalidCharacter);
        }
        let host = lower.strip_suffix('.').unwrap_or(&lower);
        if host.is_empty() {
            return Err(AddressError::Empty);
        }
        if host.ends_with('.') {
            return Err(AddressError::TrailingDot);
        }
        if host.split('.').any(|l| l.starts_with("xn--")) {
            return Err(AddressError::Idn);
        }
        let label = host.strip_suffix(SUFFIX).ok_or(AddressError::NotOnion)?;
        if label.contains('.') {
            return Err(AddressError::Subdomain);
        }
        check_label(label)?;
        Ok(Self {
            host: host.to_owned(),
        })
    }

    /// `<label>.onion`, lower case.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The 56-character base32 label, without `.onion`.
    pub fn label(&self) -> &str {
        self.host.strip_suffix(SUFFIX).unwrap_or(&self.host)
    }

    /// The first pinned address this one imitates, or `None`.
    ///
    /// An address is a lookalike when it is not on the list and shares the
    /// first 6 or more characters, or the last 8 or more, with a listed one.
    pub fn lookalike_of<'a>(&self, pinned: &'a [OnionAddress]) -> Option<&'a OnionAddress> {
        if pinned.contains(self) {
            return None;
        }
        let mine = self.label().as_bytes();
        pinned.iter().find(|p| {
            let theirs = p.label().as_bytes();
            common_prefix(mine, theirs) >= LOOKALIKE_PREFIX
                || common_suffix(mine, theirs) >= LOOKALIKE_SUFFIX
        })
    }
}

impl fmt::Display for OnionAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.host)
    }
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

fn common_suffix(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// `label` is lower case ASCII without dots.
fn check_label(label: &str) -> Result<(), AddressError> {
    match label.len() {
        LABEL_LEN => {}
        V2_LABEL_LEN => return Err(AddressError::V2),
        _ => return Err(AddressError::BadLength),
    }
    let bytes = decode_base32(label)?;
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&bytes[..32]);
    let version = bytes[34];
    if version != VERSION_3 {
        return Err(AddressError::BadVersion);
    }
    if checksum(&pubkey, version) != [bytes[32], bytes[33]] {
        return Err(AddressError::BadChecksum);
    }
    Ok(())
}

/// The first 2 bytes of SHA3-256(".onion checksum" || pubkey || version).
fn checksum(pubkey: &[u8; 32], version: u8) -> [u8; 2] {
    let mut hasher = Sha3_256::new();
    hasher.update(CHECKSUM_PREFIX);
    hasher.update(pubkey);
    hasher.update([version]);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

/// RFC 4648 base32, lower case alphabet `a-z2-7`, no padding.
/// 56 characters hold exactly 280 bits: 35 bytes and nothing left over.
fn decode_base32(label: &str) -> Result<[u8; 35], AddressError> {
    let mut out = Vec::with_capacity(35);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in label.bytes() {
        let v = match b {
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return Err(AddressError::BadBase32),
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out.try_into().map_err(|_| AddressError::BadLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Tor Project address, valid independent of this module's own code.
    const TOR_PROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    /// Test-only encoder. Builds a label from raw parts so tests can make
    /// valid and broken addresses.
    fn encode_label(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let mut out = String::new();
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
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

    fn pubkey(seed: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(7);
        }
        k
    }

    fn label_from(key: &[u8; 32], sum: [u8; 2], version: u8) -> String {
        let mut bytes = key.to_vec();
        bytes.extend_from_slice(&sum);
        bytes.push(version);
        encode_label(&bytes)
    }

    /// A valid generated v3 host for a seed.
    fn valid_host(seed: u8) -> String {
        let key = pubkey(seed);
        format!("{}.onion", label_from(&key, checksum(&key, 3), 3))
    }

    #[test]
    fn tor_project_address_is_valid() {
        let a = OnionAddress::parse(TOR_PROJECT).unwrap();
        assert_eq!(a.host(), TOR_PROJECT);
        assert_eq!(a.label().len(), 56);
        assert_eq!(a.to_string(), TOR_PROJECT);
    }

    #[test]
    fn generated_addresses_are_valid() {
        for seed in 0..=255u8 {
            let h = valid_host(seed);
            assert_eq!(OnionAddress::parse(&h).unwrap().host(), h, "seed {seed}");
        }
    }

    #[test]
    fn encoder_and_decoder_agree_with_the_tor_project_address() {
        let label = TOR_PROJECT.strip_suffix(SUFFIX).unwrap();
        let bytes = decode_base32(label).unwrap();
        assert_eq!(encode_label(&bytes), label);
    }

    #[test]
    fn bad_checksum() {
        let key = pubkey(1);
        let good = checksum(&key, 3);
        for sum in [[good[0] ^ 1, good[1]], [good[0], good[1] ^ 0x80], [0, 0]] {
            let h = format!("{}.onion", label_from(&key, sum, 3));
            assert_eq!(
                OnionAddress::parse(&h),
                Err(AddressError::BadChecksum),
                "{h}"
            );
        }
        // A wrong public key under a valid checksum.
        let other = pubkey(2);
        let h = format!("{}.onion", label_from(&other, good, 3));
        assert_eq!(OnionAddress::parse(&h), Err(AddressError::BadChecksum));
    }

    #[test]
    fn bad_version() {
        let key = pubkey(3);
        for version in [0u8, 1, 2, 4, 0xff] {
            // The checksum is valid for the wrong version, so only the version is wrong.
            let h = format!(
                "{}.onion",
                label_from(&key, checksum(&key, version), version)
            );
            assert_eq!(
                OnionAddress::parse(&h),
                Err(AddressError::BadVersion),
                "version {version}"
            );
        }
    }

    #[test]
    fn v2_and_other_lengths() {
        assert_eq!(
            OnionAddress::parse("expyuzz4wqqyqhjn.onion"),
            Err(AddressError::V2)
        );
        let label = valid_host(4).strip_suffix(SUFFIX).unwrap().to_owned();
        assert_eq!(
            OnionAddress::parse(&format!("{}.onion", &label[..55])),
            Err(AddressError::BadLength)
        );
        assert_eq!(
            OnionAddress::parse(&format!("{label}a.onion")),
            Err(AddressError::BadLength)
        );
        assert_eq!(
            OnionAddress::parse(".onion"),
            Err(AddressError::BadLength),
            "empty label"
        );
        assert_eq!(OnionAddress::parse("a.onion"), Err(AddressError::BadLength));
    }

    #[test]
    fn bad_base32() {
        let label = valid_host(5).strip_suffix(SUFFIX).unwrap().to_owned();
        for bad in ['0', '1', '8', '9', '-'] {
            let h = format!("{bad}{}.onion", &label[1..]);
            assert_eq!(
                OnionAddress::parse(&h),
                Err(AddressError::BadBase32),
                "char {bad}"
            );
        }
    }

    #[test]
    fn upper_case_is_lowered() {
        let upper = TOR_PROJECT.to_ascii_uppercase();
        let a = OnionAddress::parse(&upper).unwrap();
        assert_eq!(a.host(), TOR_PROJECT);
        let mixed = format!("{}.OnIoN", &TOR_PROJECT[..56]);
        assert_eq!(OnionAddress::parse(&mixed).unwrap().host(), TOR_PROJECT);
    }

    #[test]
    fn exactly_one_trailing_dot_is_dropped() {
        let a = OnionAddress::parse(&format!("{TOR_PROJECT}.")).unwrap();
        assert_eq!(a.host(), TOR_PROJECT);
        for s in [format!("{TOR_PROJECT}.."), format!("{TOR_PROJECT}...")] {
            assert_eq!(OnionAddress::parse(&s), Err(AddressError::TrailingDot));
        }
        assert_eq!(OnionAddress::parse("."), Err(AddressError::Empty));
    }

    #[test]
    fn idn_and_non_ascii() {
        let label = &TOR_PROJECT[..56];
        for s in [
            format!("{label}.onion\u{200b}"),
            format!("\u{ff10}{}.onion", &label[1..]),
            format!("{label}.\u{43e}nion"),
            "caf\u{e9}.onion".to_owned(),
        ] {
            assert_eq!(OnionAddress::parse(&s), Err(AddressError::NonAscii), "{s}");
        }
        assert_eq!(
            OnionAddress::parse("xn--80ak6aa92e.onion"),
            Err(AddressError::Idn)
        );
        assert_eq!(
            OnionAddress::parse(&format!("xn--a.{TOR_PROJECT}")),
            Err(AddressError::Idn)
        );
    }

    #[test]
    fn userinfo() {
        for s in [
            format!("user@{TOR_PROJECT}"),
            format!("user:pw@{TOR_PROJECT}"),
            format!("{TOR_PROJECT}@evil.example"),
            format!("{TOR_PROJECT}@{TOR_PROJECT}"),
            "@".to_owned(),
        ] {
            assert_eq!(OnionAddress::parse(&s), Err(AddressError::Userinfo), "{s}");
        }
    }

    #[test]
    fn percent_encoded() {
        let label = &TOR_PROJECT[..56];
        for s in [
            format!("{label}%2eonion"),
            format!("%32{}.onion", &label[1..]),
            format!("{TOR_PROJECT}%00"),
            "%".to_owned(),
        ] {
            assert_eq!(
                OnionAddress::parse(&s),
                Err(AddressError::PercentEncoded),
                "{s}"
            );
        }
    }

    #[test]
    fn not_an_onion_host() {
        let label = &TOR_PROJECT[..56];
        for s in [
            "x.onion.example.com".to_owned(),
            format!("{TOR_PROJECT}.example.com"),
            format!("{label}.onion.example.com"),
            "example.com".to_owned(),
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
            format!("{label}.onio"),
            format!("{label}onion"),
            label.to_owned(),
        ] {
            assert_eq!(OnionAddress::parse(&s), Err(AddressError::NotOnion), "{s}");
        }
    }

    #[test]
    fn subdomains_are_refused() {
        for s in [
            format!("www.{TOR_PROJECT}"),
            format!("a.b.{TOR_PROJECT}"),
            format!(".{TOR_PROJECT}"),
            format!("a..{TOR_PROJECT}"),
        ] {
            assert_eq!(OnionAddress::parse(&s), Err(AddressError::Subdomain), "{s}");
        }
    }

    #[test]
    fn invalid_characters() {
        for s in [
            format!("{TOR_PROJECT}:80"),
            format!("{TOR_PROJECT}/path"),
            format!("{TOR_PROJECT}?q"),
            format!("{TOR_PROJECT}#f"),
            format!("{TOR_PROJECT}\\"),
            format!("{TOR_PROJECT} "),
            format!(" {TOR_PROJECT}"),
            format!("{TOR_PROJECT}\n"),
            format!("{TOR_PROJECT}\0"),
            "[::1]".to_owned(),
            "[::1]:80".to_owned(),
            format!("{}_.onion", &TOR_PROJECT[..55]),
        ] {
            assert_eq!(
                OnionAddress::parse(&s),
                Err(AddressError::InvalidCharacter),
                "{s:?}"
            );
        }
    }

    #[test]
    fn empty_input() {
        assert_eq!(OnionAddress::parse(""), Err(AddressError::Empty));
    }

    /// Finds a valid address next to `base`: its key with `tweak` applied and
    /// 4 bytes from `at` set from a counter, whose label passes `pred`.
    fn find_valid(
        base: &str,
        at: usize,
        tweak: impl Fn(&mut [u8; 32]),
        pred: impl Fn(&str) -> bool,
    ) -> Option<OnionAddress> {
        let bytes = decode_base32(&base[..56]).ok()?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[..32]);
        tweak(&mut key);
        for counter in 0..600_000u32 {
            let mut k = key;
            // Mixed, so every leading bit varies within a short search.
            let mixed = counter.wrapping_mul(0x9e37_79b1) ^ (counter >> 15);
            k[at..at + 4].copy_from_slice(&mixed.to_be_bytes());
            let label = label_from(&k, checksum(&k, 3), 3);
            if pred(&label) {
                return OnionAddress::parse(&format!("{label}.onion")).ok();
            }
        }
        None
    }

    /// A valid address that shares exactly `n` leading and fewer than 8
    /// trailing characters with `base`.
    fn with_shared_prefix(base: &str, n: usize) -> Option<OnionAddress> {
        find_valid(
            base,
            (n * 5) / 8,
            |_| {},
            |l| {
                common_prefix(l.as_bytes(), base.as_bytes()) == n
                    && common_suffix(l.as_bytes(), &base.as_bytes()[..56]) < 8
            },
        )
    }

    #[test]
    fn lookalike_on_the_list_or_unrelated_is_none() {
        let a = OnionAddress::parse(TOR_PROJECT).unwrap();
        let pinned = [a.clone()];
        assert_eq!(a.lookalike_of(&pinned), None, "listed address");
        assert_eq!(a.lookalike_of(&[]), None, "empty list");
        let far = with_shared_prefix(TOR_PROJECT, 0).unwrap();
        assert_eq!(far.lookalike_of(&pinned), None);
    }

    #[test]
    fn lookalike_prefix_threshold() {
        let pinned = [OnionAddress::parse(TOR_PROJECT).unwrap()];
        for n in [0usize, 1, 4, 5] {
            let a = with_shared_prefix(TOR_PROJECT, n).unwrap();
            assert_eq!(a.lookalike_of(&pinned), None, "{n} shared leading chars");
        }
        for n in [6usize, 7, 12] {
            let a = with_shared_prefix(TOR_PROJECT, n).unwrap();
            assert_eq!(
                a.lookalike_of(&pinned),
                Some(&pinned[0]),
                "{n} shared leading chars"
            );
        }
    }

    #[test]
    fn lookalike_suffix_threshold() {
        let pinned = [OnionAddress::parse(TOR_PROJECT).unwrap()];
        let base_label = &TOR_PROJECT.as_bytes()[..56];
        // The last 8 chars are the last 40 bits: 16 key bits, the checksum
        // and the version. A different key must still hit the same checksum,
        // so the search needs about 65k tries.
        let eight = find_valid(
            TOR_PROJECT,
            0,
            |_| {},
            |l| {
                common_suffix(l.as_bytes(), base_label) >= 8
                    && common_prefix(l.as_bytes(), base_label) < 6
            },
        )
        .unwrap();
        assert_eq!(eight.lookalike_of(&pinned), Some(&pinned[0]));
        // Flip the top bits of the 8th char from the end: exactly 7 shared.
        let seven = find_valid(
            TOR_PROJECT,
            0,
            |k| k[30] ^= 0x80,
            |l| {
                common_suffix(l.as_bytes(), base_label) == 7
                    && common_prefix(l.as_bytes(), base_label) < 6
            },
        )
        .unwrap();
        assert_eq!(seven.lookalike_of(&pinned), None);
    }

    #[test]
    fn lookalike_returns_the_first_matching_entry() {
        let a = OnionAddress::parse(TOR_PROJECT).unwrap();
        let b = OnionAddress::parse(&valid_host(11)).unwrap();
        let near_b = with_shared_prefix(b.host(), 8).unwrap();
        let pinned = [a, b];
        assert_eq!(near_b.lookalike_of(&pinned), Some(&pinned[1]));
        assert_eq!(pinned[1].lookalike_of(&pinned), None);
        assert_eq!(pinned[0].lookalike_of(&pinned), None);
    }

    // ---- never panics ----

    /// xorshift64. Small, seeded, no crate.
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

    const POOL: &[&str] = &[
        "a",
        "z",
        "2",
        "7",
        "0",
        "1",
        "8",
        "-",
        ".",
        "..",
        "@",
        "%",
        "%2e",
        "%zz",
        ":",
        "/",
        "\\",
        " ",
        "\t",
        "\n",
        "\0",
        "[",
        "]",
        "A",
        "Z",
        "xn--",
        ".onion",
        "onion",
        "\u{e9}",
        "\u{200b}",
        "\u{1f9c5}",
        "\u{ff0e}",
        "x",
    ];

    fn random_input(rng: &mut Rng) -> String {
        let mut s = String::new();
        for _ in 0..rng.below(80) {
            s.push_str(POOL[rng.below(POOL.len())]);
        }
        s
    }

    fn mutate(rng: &mut Rng, base: &str) -> String {
        let mut chars: Vec<char> = base.chars().collect();
        for _ in 0..=rng.below(4) {
            let piece = POOL[rng.below(POOL.len())];
            let at = rng.below(chars.len() + 1);
            match rng.below(4) {
                0 if !chars.is_empty() => {
                    chars.remove(at.min(chars.len() - 1));
                }
                1 => {
                    for (i, c) in piece.chars().enumerate() {
                        chars.insert((at + i).min(chars.len()), c);
                    }
                }
                2 if !chars.is_empty() => {
                    let i = at.min(chars.len() - 1);
                    chars[i] = piece.chars().next().unwrap_or('a');
                }
                _ => chars.truncate(at),
            }
        }
        chars.into_iter().collect()
    }

    #[test]
    fn parse_never_panics() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let bases = [TOR_PROJECT.to_owned(), valid_host(1), valid_host(200)];
        let mut accepted = 0usize;
        for i in 0..6000 {
            let input = if i % 2 == 0 {
                random_input(&mut rng)
            } else {
                mutate(&mut rng, &bases[i % bases.len()])
            };
            if let Ok(a) = OnionAddress::parse(&input) {
                accepted += 1;
                // An accepted value is canonical and parses to itself.
                assert_eq!(OnionAddress::parse(a.host()), Ok(a.clone()), "{input:?}");
                assert!(a.host().len() == 62 && a.host().is_ascii());
            }
        }
        assert!(accepted > 0, "generator never produced a valid host");
    }

    #[test]
    fn parse_never_panics_on_every_short_ascii_string() {
        // All strings up to length 2 over a hostile alphabet, plus long runs.
        let alphabet = ['a', '2', '.', '@', '%', '-', ':', '\0', 'X'];
        let mut inputs = vec![String::new()];
        for _ in 0..3 {
            let next: Vec<String> = inputs
                .iter()
                .flat_map(|s| alphabet.iter().map(move |c| format!("{s}{c}")))
                .collect();
            inputs.extend(next);
        }
        for s in inputs {
            let _ = OnionAddress::parse(&s);
        }
        for len in [0usize, 1, 55, 56, 57, 62, 1000, 100_000] {
            let _ = OnionAddress::parse(&"a".repeat(len));
            let _ = OnionAddress::parse(&format!("{}.onion", "7".repeat(len)));
        }
    }
}
