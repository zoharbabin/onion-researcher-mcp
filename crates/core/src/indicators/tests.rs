use super::*;
use crate::sanitize;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use std::time::{Duration, Instant};

const TOR: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid";
const BTC_P2PKH: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const BTC_P2SH: &str = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
const BTC_BECH32: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const BTC_BECH32M: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
const ETH_MIXED: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const ETH_LOWER: &str = "0x27b1fdb04752bbc536007a920d24acb045561c26";
const XMR: &str = "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H";
const MD5_EMPTY: &str = "d41d8cd98f00b204e9800998ecf8427e";
const SHA1_EMPTY: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Synthetic. Not a real key.
const FPR: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

const FIVE_MB: usize = 5 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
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

/// A label for a made-up key. `version` 3 and `good` give a valid address.
fn label(seed: u8, version: u8, good: bool) -> String {
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = seed.wrapping_mul(37).wrapping_add(i as u8).wrapping_mul(11);
    }
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([version]);
    let d = h.finalize();
    let mut raw = key.to_vec();
    if good {
        raw.extend([d[0], d[1]]);
    } else {
        raw.extend([d[0] ^ 0xff, d[1]]);
    }
    raw.push(version);
    base32(&raw)
}

fn values(text: &str, kind: Kind) -> Vec<String> {
    extract_indicators(text)
        .of_kind(kind)
        .map(|i| i.value.clone())
        .collect()
}

fn first(text: &str, kind: Kind) -> Option<Indicator> {
    extract_indicators(text).of_kind(kind).next().cloned()
}

fn sha256_fn(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Table runner: each row is (input, values expected for `kind`).
fn check(kind: Kind, rows: &[(&str, &[&str])]) {
    for (input, want) in rows {
        assert_eq!(values(input, kind), *want, "{kind:?}: {input:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Onion
// ---------------------------------------------------------------------------------------------

#[test]
fn onion_addresses() {
    let a = label(1, 3, true);
    let b = label(2, 3, true);
    let c = label(3, 3, true);
    let up = a.to_uppercase();
    let rows: Vec<(String, Vec<String>)> = vec![
        (format!("see {TOR}.onion now"), vec![format!("{TOR}.onion")]),
        (format!("{a}.onion"), vec![format!("{a}.onion")]),
        (format!("({b}.onion)"), vec![format!("{b}.onion")]),
        (format!("{c}.onion."), vec![format!("{c}.onion")]),
        // Case is normalized.
        (format!("{up}.ONION"), vec![format!("{a}.onion")]),
        // A subdomain still names the address.
        (format!("www.{a}.onion"), vec![format!("{a}.onion")]),
        // A clearnet gateway name holds the address too.
        (format!("{a}.onion.ly/x"), vec![format!("{a}.onion")]),
        // Port and path after the name.
        (format!("{a}.onion:8080/x"), vec![format!("{a}.onion")]),
        // Email host.
        (format!("me@{a}.onion"), vec![format!("{a}.onion")]),
        // Two addresses, order of appearance, one repeated.
        (
            format!("{a}.onion {b}.onion {a}.onion"),
            vec![format!("{a}.onion"), format!("{b}.onion")],
        ),
        // Known false: one character longer or shorter, glued to a longer name.
        (format!("x{a}.onion"), vec![]),
        (format!("{a}x.onion"), vec![]),
        (format!("{}.onion", &a[1..]), vec![]),
        (format!("foo-{a}.onion"), vec![]),
        (format!("{a}.onions"), vec![]),
        (format!("{a}.onion-x"), vec![]),
        (format!("{a}.onio"), vec![]),
        (format!("{a}onion"), vec![]),
        // v2 address: retired.
        ("expyuzz4wqqyqhjn.onion".to_owned(), vec![]),
        // Bare label without the suffix is not an onion indicator.
        (a.clone(), vec![]),
    ];
    for (input, want) in rows {
        assert_eq!(values(&input, Kind::Onion), want, "{input:?}");
    }
}

#[test]
fn wrong_length_labels_are_not_counted_as_invalid() {
    let a = label(1, 3, true);
    for t in [
        format!("x{a}.onion"),
        format!("{}.onion", &a[1..]),
        "expyuzz4wqqyqhjn.onion".to_owned(),
        format!("foo-{a}.onion"),
    ] {
        assert_eq!(extract_indicators(&t).invalid_count(Kind::Onion), 0, "{t}");
    }
}

#[test]
fn bad_onion_checksums_are_counted_not_listed() {
    let good = label(1, 3, true);
    let bad_sum = label(4, 3, false);
    let bad_version = label(5, 2, true);
    let text = format!("{bad_sum}.onion {good}.onion {bad_version}.onion {bad_sum}.onion");
    let out = extract_indicators(&text);
    assert_eq!(values(&text, Kind::Onion), vec![format!("{good}.onion")]);
    assert_eq!(out.invalid_count(Kind::Onion), 3);
    assert!(out.items.iter().all(|i| !i.value.contains(&bad_sum)));
    // The invalid count appears only for kinds that had a failure.
    assert_eq!(out.invalid, vec![(Kind::Onion, 3)]);
}

// ---------------------------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------------------------

#[test]
fn emails() {
    let rows: &[(&str, &[&str])] = &[
        ("mail bob@example.com now", &["bob@example.com"]),
        ("Bob.Smith+tag@Example.COM.", &["bob.smith+tag@example.com"]),
        ("<a_b-c@sub.example.co.uk>", &["a_b-c@sub.example.co.uk"]),
        ("bob[at]example[.]com", &["bob@example.com"]),
        ("bob(at)example(.)com", &["bob@example.com"]),
        ("bob [at] example [dot] com", &[]),
        (
            "bob@example.org, eve@example.net",
            &["bob@example.org", "eve@example.net"],
        ),
        // Masked form is not an address.
        ("b***@example.com", &[]),
        // Known false.
        ("bob@example", &[]),
        ("@example.com", &[]),
        ("bob@", &[]),
        ("a..b@example.com", &[]),
        ("a@b@example.com", &[]),
        ("bob@exa_mple.com", &[]),
        ("bob@-example.com", &[]),
        ("bob@example.c", &[]),
        ("bob@example.123", &[]),
        ("bob@@example.com", &[]),
        // File-like and capitalized TLDs are real mail domains. The bare-domain filters do not
        // apply to an address.
        ("bob@dub.sh", &["bob@dub.sh"]),
        ("bob@nic.md", &["bob@nic.md"]),
        ("bob@x.rs", &["bob@x.rs"]),
        ("bob@wa.so", &["bob@wa.so"]),
        ("bob@x.zip", &["bob@x.zip"]),
        ("bob@example.txt", &["bob@example.txt"]),
        ("bob@example.Com", &["bob@example.com"]),
        // A neighbouring letter of any script makes it a different token: nothing is invented.
        ("j\u{fc}rgen@example.com", &[]),
        ("bob@ex\u{e4}mple.com", &[]),
        ("u\u{308}ser@example.com", &[]),
        ("juergen@example.com", &["juergen@example.com"]),
        // Punctuation around the address is fine, ASCII or not.
        ("\u{201c}bob@example.com\u{201d}", &["bob@example.com"]),
        ("\u{2014}bob@example.com\u{2014}", &["bob@example.com"]),
        // A leading or trailing `_`, `-` or `+` is part of the token. The token is refused, not
        // trimmed.
        ("_bob@example.com", &[]),
        ("-bob@example.com", &[]),
        ("+bob@example.com", &[]),
        ("bob@example.com-", &[]),
        ("bob@example.com_", &[]),
        ("bob@example.com+", &[]),
        ("bob@example.com:", &["bob@example.com"]),
        ("email=bob@example.com", &["bob@example.com"]),
    ];
    check(Kind::Email, rows);
    // A 65 character local part is refused, 64 is kept.
    let long = "a".repeat(65);
    assert!(values(&format!("{long}@example.com"), Kind::Email).is_empty());
    let ok = "a".repeat(64);
    assert_eq!(values(&format!("{ok}@example.com"), Kind::Email).len(), 1);
}

#[test]
fn email_mask_keeps_the_domain() {
    let i = first("write to bob.smith@example.com", Kind::Email);
    assert_eq!(
        i.map(|i| i.masked_value()),
        Some("b***@example.com".to_owned())
    );
    let ip = first("10.0.0.1", Kind::Ipv4);
    assert_eq!(ip.map(|i| i.masked_value()), Some("10.0.0.1".to_owned()));
    // One character is not shown, so the length is never visible.
    for (text, want) in [
        ("a@example.com", "***@example.com"),
        ("ab@example.com", "a***@example.com"),
        ("abcdefgh@example.com", "a***@example.com"),
    ] {
        let i = first(text, Kind::Email);
        assert_eq!(i.map(|i| i.masked_value()), Some(want.to_owned()), "{text}");
    }
}

// ---------------------------------------------------------------------------------------------
// Bitcoin, Monero, Ethereum
// ---------------------------------------------------------------------------------------------

#[test]
fn bitcoin_addresses() {
    let upper = BTC_BECH32.to_uppercase();
    let rows: &[(&str, &[&str])] = &[
        (&format!("pay {BTC_P2PKH} please"), &[BTC_P2PKH]),
        (&format!("bitcoin:{BTC_P2SH}?amount=1"), &[BTC_P2SH]),
        (&format!("{BTC_P2PKH}."), &[BTC_P2PKH]),
        (BTC_BECH32, &[BTC_BECH32]),
        (&upper, &[BTC_BECH32]),
        (&format!("{BTC_BECH32M} {BTC_BECH32M}"), &[BTC_BECH32M]),
        (
            &format!("https://x.example/address/{BTC_P2PKH}"),
            &[BTC_P2PKH],
        ),
        // Known false: last character changed, glued to more text, truncated, mixed case.
        ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", &[]),
        (&format!("x{BTC_P2PKH}"), &[]),
        (&format!("{BTC_P2PKH}x"), &[]),
        (&BTC_P2PKH[..33], &[]),
        ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", &[]),
        ("Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &[]),
        ("BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2", &[]),
        (&BTC_BECH32[..40], &[]),
        // Inside an email local part or a dotted name.
        (&format!("{BTC_P2PKH}@example.com"), &[]),
        (&format!("{BTC_P2PKH}.example.com"), &[]),
        (&format!("www.{BTC_P2PKH}"), &[]),
        (&format!("{BTC_BECH32}@example.com"), &[]),
    ];
    check(Kind::Bitcoin, rows);
}

#[test]
fn bitcoin_flags_and_counts() {
    let text =
        format!("{BTC_P2PKH} {BTC_P2PKH} bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5 {BTC_BECH32}");
    let out = extract_indicators(&text);
    let p = out.of_kind(Kind::Bitcoin).next().cloned();
    assert_eq!(p.as_ref().map(|i| i.count), Some(2));
    assert_eq!(p.as_ref().map(|i| i.checksummed), Some(true));
    assert_eq!(p.as_ref().map(|i| i.first_offset), Some(0));
    // The bech32 failure is counted. Base58 shapes are not counted.
    assert_eq!(out.invalid_count(Kind::Bitcoin), 1);
    let text = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz";
    assert_eq!(extract_indicators(text).invalid_count(Kind::Bitcoin), 0);
}

#[test]
fn monero_addresses() {
    let mut bad = XMR.to_owned();
    bad.pop();
    bad.push('G');
    let rows: &[(&str, &[&str])] = &[
        (&format!("xmr {XMR}"), &[XMR]),
        (&format!("{XMR} {XMR}"), &[XMR]),
        // Known false.
        (&bad, &[]),
        (&XMR[..94], &[]),
        (&format!("{XMR}a"), &[]),
        (&format!("a{XMR}"), &[]),
        (&format!("{XMR}@example.com"), &[]),
    ];
    check(Kind::Monero, rows);
    assert_eq!(extract_indicators(&bad).invalid_count(Kind::Monero), 1);
}

#[test]
fn ethereum_addresses() {
    let flip = ETH_MIXED.replacen('a', "A", 1);
    let upper_prefix = format!("0X{}", &ETH_LOWER[2..]);
    let rows: &[(&str, &[&str])] = &[
        (
            &format!("send to {ETH_MIXED}"),
            &[&ETH_MIXED.to_lowercase()],
        ),
        (ETH_LOWER, &[ETH_LOWER]),
        (&upper_prefix, &[ETH_LOWER]),
        // The same address in two spellings is one indicator.
        (
            &format!("{ETH_MIXED} {}", ETH_MIXED.to_lowercase()),
            &[&ETH_MIXED.to_lowercase()],
        ),
        // Known false: bad EIP-55 case, short, long, non-hex, no prefix, glued.
        (&flip, &[]),
        (&ETH_LOWER[..41], &[]),
        (&format!("{ETH_LOWER}0"), &[]),
        (&format!("0x{}g", &ETH_LOWER[2..41]), &[]),
        (&ETH_LOWER[2..], &[]),
        (&format!("x{ETH_LOWER}"), &[]),
        (&format!("{ETH_LOWER}@example.com"), &[]),
    ];
    check(Kind::Ethereum, rows);
    assert_eq!(extract_indicators(&flip).invalid_count(Kind::Ethereum), 1);
    let mixed = first(ETH_MIXED, Kind::Ethereum);
    assert_eq!(mixed.map(|i| i.checksummed), Some(true));
    let lower = first(ETH_LOWER, Kind::Ethereum);
    assert_eq!(lower.map(|i| i.checksummed), Some(false));
}

// ---------------------------------------------------------------------------------------------
// PGP and hashes
// ---------------------------------------------------------------------------------------------

#[test]
fn pgp_fingerprints() {
    let spaced = "0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567";
    let single = "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567";
    let colons = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67";
    let lower = FPR.to_lowercase();
    let rows: &[(&str, &[&str])] = &[
        (&format!("PGP key fingerprint: {FPR}"), &[FPR]),
        (&format!("gpg --fingerprint {lower}"), &[FPR]),
        (&format!("fingerprint: {spaced}"), &[FPR]),
        (single, &[FPR]),
        (&format!("fpr {colons}"), &[FPR]),
        // 0x prefix with a PGP word is a fingerprint, not an address.
        (&format!("PGP 0x{FPR}"), &[FPR]),
        // No hint: still listed (flagged ambiguous, see below).
        (&format!("key {FPR}"), &[FPR]),
        // A SHA-1 hint moves it to the sha1 kind.
        (&format!("sha1: {FPR}"), &[]),
        // Known false: 39 and 41 hex, non hex, digits only, letters only, 9 or 11 groups,
        // 19 or 21 pairs, 32 pairs (a SHA-256 fingerprint), glued to a dotted name.
        (&format!("pgp {}", &FPR[..39]), &[]),
        (&format!("pgp {FPR}0"), &[]),
        (&format!("pgp {}G", &FPR[..39]), &[]),
        ("pgp 0123456789012345678901234567890123456789", &[]),
        ("pgp ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD", &[]),
        ("0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123", &[]),
        (
            "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567 89AB",
            &[],
        ),
        (
            "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45",
            &[],
        ),
        (
            "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
            &[],
        ),
        (
            "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF",
            &[],
        ),
        (&format!("pgp {FPR}.example.com"), &[]),
        (&format!("pgp www.{FPR}"), &[]),
        ("0123 4567 8901 2345 6789 0123 4567 8901 2345 6789", &[]),
        ("ABCD EFAB CDEF ABCD EFAB CDEF ABCD EFAB CDEF ABCD", &[]),
        (
            "01:23:45:67:89:01:23:45:67:89:01:23:45:67:89:01:23:45:67:89",
            &[],
        ),
        ("0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123  4567", &[]),
    ];
    check(Kind::PgpFingerprint, rows);

    let amb = first(&format!("key {FPR}"), Kind::PgpFingerprint);
    assert_eq!(amb.map(|i| i.flag), Some(Some(Flag::Ambiguous)));
    let hinted = first(&format!("pgp {FPR}"), Kind::PgpFingerprint);
    assert_eq!(hinted.map(|i| i.flag), Some(None));
    // A later hinted sighting clears the flag.
    let both = first(&format!("{FPR} and pgp {FPR}"), Kind::PgpFingerprint);
    assert_eq!(both.as_ref().map(|i| i.flag), Some(None));
    assert_eq!(both.map(|i| i.count), Some(2));
    // The grouped form reports where its first group starts.
    let at = first(&format!("xx {single}"), Kind::PgpFingerprint);
    assert_eq!(at.map(|i| i.first_offset), Some(3));
}

#[test]
fn a_dash_or_underscore_next_to_a_word_makes_it_part_of_a_longer_token() {
    // One rule for hashes, fingerprints and wallets: `-` or `_` on either side refuses the word.
    // Whitespace, `:`, `=`, `/`, `,` and brackets are separators.
    let spaced = "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567";
    let refused = [
        format!("file_{MD5_EMPTY}"),
        format!("build-{MD5_EMPTY}"),
        format!("{MD5_EMPTY}-x"),
        format!("{MD5_EMPTY}_x"),
        format!("sha256-{SHA256_EMPTY}"),
        format!("x-{BTC_P2PKH}"),
        format!("{BTC_P2PKH}_x"),
        format!("x_{BTC_BECH32}"),
        format!("x-{ETH_LOWER}"),
        format!("pgp -{FPR}"),
        format!("pgp-{FPR}"),
        format!("pgp -{spaced}"),
        format!("pgp {spaced}-"),
        format!("x-{XMR}"),
    ];
    for t in &refused {
        let out = extract_indicators(t);
        assert!(
            out.items.iter().all(|i| !matches!(
                i.kind,
                Kind::Md5
                    | Kind::Sha256
                    | Kind::Bitcoin
                    | Kind::Ethereum
                    | Kind::PgpFingerprint
                    | Kind::Monero
            )),
            "{t}"
        );
    }
    let kept: [(Kind, String, &str); 8] = [
        (Kind::Md5, format!("md5:{MD5_EMPTY}"), MD5_EMPTY),
        (Kind::Md5, format!("md5={MD5_EMPTY}"), MD5_EMPTY),
        (Kind::Md5, format!("md5 {MD5_EMPTY}"), MD5_EMPTY),
        (Kind::Md5, format!("[{MD5_EMPTY}],"), MD5_EMPTY),
        (Kind::Sha256, format!("sha256:{SHA256_EMPTY}"), SHA256_EMPTY),
        (Kind::Bitcoin, format!("/{BTC_P2PKH}"), BTC_P2PKH),
        (Kind::Ethereum, format!("eth={ETH_LOWER}"), ETH_LOWER),
        (Kind::PgpFingerprint, format!("pgp: {spaced}"), FPR),
    ];
    for (kind, t, want) in &kept {
        assert_eq!(values(t, *kind), vec![(*want).to_owned()], "{t}");
    }
}

#[test]
fn hashes_are_labeled_by_length_and_hint() {
    let sha1_hinted = format!("SHA-1: {SHA1_EMPTY}");
    let sha1sum = format!("sha1sum {SHA1_EMPTY}");
    let rows: &[(Kind, &str, &str)] = &[
        (Kind::Md5, &format!("md5 {MD5_EMPTY}"), MD5_EMPTY),
        (Kind::Md5, &MD5_EMPTY.to_uppercase(), MD5_EMPTY),
        (Kind::Sha1, &sha1_hinted, SHA1_EMPTY),
        (Kind::Sha1, &sha1sum, SHA1_EMPTY),
        (
            Kind::Sha256,
            &format!("sha256: {SHA256_EMPTY}"),
            SHA256_EMPTY,
        ),
        (Kind::Sha256, &SHA256_EMPTY.to_uppercase(), SHA256_EMPTY),
    ];
    for (kind, input, want) in rows {
        assert_eq!(values(input, *kind), vec![(*want).to_owned()], "{input:?}");
    }
    // A SHA-1 with no hint is the ambiguous PGP kind, once, not also a sha1.
    let out = extract_indicators(SHA1_EMPTY);
    assert_eq!(out.of_kind(Kind::Sha1).count(), 0);
    assert_eq!(out.of_kind(Kind::PgpFingerprint).count(), 1);

    // Known false: wrong lengths, non hex, digits only, letters only, glued to a name.
    let misses = [
        &MD5_EMPTY[..31],
        &SHA256_EMPTY[..63],
        "d41d8cd98f00b204e9800998ecf8427g",
        "12345678901234567890123456789012",
        "abcdefabcdefabcdefabcdefabcdefab",
        "d41d8cd98f00b204e9800998ecf8427e0",
    ];
    for m in misses {
        let out = extract_indicators(m);
        assert!(
            out.items
                .iter()
                .all(|i| !matches!(i.kind, Kind::Md5 | Kind::Sha256)),
            "{m:?}"
        );
    }
    let glued = format!("{MD5_EMPTY}.example.com");
    assert!(values(&glued, Kind::Md5).is_empty());
    assert_eq!(values(&glued, Kind::Domain), vec![glued.clone()]);
    let long = format!("{SHA256_EMPTY}0");
    assert!(values(&long, Kind::Sha256).is_empty());
    assert!(values(&long, Kind::Md5).is_empty());
}

// ---------------------------------------------------------------------------------------------
// IPv4, CVE, domains
// ---------------------------------------------------------------------------------------------

#[test]
fn ipv4_addresses_and_flags() {
    let flag = |ip: &str| first(ip, Kind::Ipv4).map(|i| i.flag);
    let want: &[(&str, Option<Flag>)] = &[
        ("8.8.8.8", None),
        ("1.2.3.4", None),
        ("255.255.255.254", Some(Flag::Reserved)),
        ("10.1.2.3", Some(Flag::Private)),
        ("172.16.0.1", Some(Flag::Private)),
        ("172.31.255.255", Some(Flag::Private)),
        ("172.32.0.1", None),
        ("172.15.0.1", None),
        ("192.168.1.1", Some(Flag::Private)),
        ("127.0.0.1", Some(Flag::Private)),
        ("169.254.1.1", Some(Flag::Private)),
        ("100.64.0.1", Some(Flag::Private)),
        ("100.128.0.1", None),
        ("0.0.0.0", Some(Flag::Reserved)),
        ("192.0.2.7", Some(Flag::Reserved)),
        ("198.51.100.7", Some(Flag::Reserved)),
        ("203.0.113.7", Some(Flag::Reserved)),
        ("198.18.0.1", Some(Flag::Reserved)),
        ("224.0.0.1", Some(Flag::Reserved)),
        ("240.0.0.1", Some(Flag::Reserved)),
        ("255.255.255.255", Some(Flag::Reserved)),
    ];
    for (ip, f) in want {
        assert_eq!(flag(ip), Some(*f), "{ip}");
    }
    let rows: &[(&str, &[&str])] = &[
        ("host 8.8.8.8:53 up", &["8.8.8.8"]),
        ("8.8.8.8.", &["8.8.8.8"]),
        ("(8.8.4.4)", &["8.8.4.4"]),
        ("8[.]8[.]4[.]4", &["8.8.4.4"]),
        ("8.8.8.8 8.8.8.8", &["8.8.8.8"]),
        // Known false.
        ("256.1.1.1", &[]),
        ("1.2.3", &[]),
        ("1.2.3.4.5", &[]),
        ("01.2.3.4", &[]),
        ("1.2.3.04", &[]),
        ("1.2.3.", &[]),
        ("1..2.3", &[]),
        ("1.2.3.4a", &[]),
        ("a1.2.3.4", &[]),
        ("1.2.3.-4", &[]),
        ("1234.1.1.1", &[]),
    ];
    check(Kind::Ipv4, rows);
}

#[test]
fn cve_ids() {
    let rows: &[(&str, &[&str])] = &[
        ("CVE-2024-1234", &["CVE-2024-1234"]),
        ("cve-2021-44228.", &["CVE-2021-44228"]),
        ("(CVE-1999-0001)", &["CVE-1999-0001"]),
        ("CVE-2024-1234567", &["CVE-2024-1234567"]),
        (
            "CVE-2024-1234, CVE-2023-9999/CVE-2022-0001",
            &["CVE-2024-1234", "CVE-2023-9999", "CVE-2022-0001"],
        ),
        ("CVE-2024-1234 CVE-2024-1234", &["CVE-2024-1234"]),
        // Known false.
        ("CVE-1998-1234", &[]),
        ("CVE-2100-1234", &[]),
        ("CVE-0000-1234", &[]),
        ("CVE-24-1234", &[]),
        ("CVE-20245-1234", &[]),
        ("CVE-2024-123", &[]),
        ("CVE-2024-12345678", &[]),
        ("CVE-2024-12a4", &[]),
        ("XCVE-2024-1234", &[]),
        ("CVE2024-1234", &[]),
        ("CVE-2024", &[]),
        ("CVE-2024-1234-5", &[]),
        ("-CVE-2024-1234", &[]),
        ("CVE-2024-1234-", &[]),
        ("_CVE-2024-1234", &[]),
        ("\u{fc}CVE-2024-1234", &[]),
    ];
    check(Kind::Cve, rows);
}

#[test]
fn domains() {
    let rows: &[(&str, &[&str])] = &[
        ("visit example.com today", &["example.com"]),
        ("EXAMPLE.COM", &["example.com"]),
        ("a.b.example.co.uk,", &["a.b.example.co.uk"]),
        ("example[.]com", &["example.com"]),
        (
            "example(.)com and example{.}org",
            &["example.com", "example.org"],
        ),
        ("example[dot]com", &["example.com"]),
        ("hxxp://example[.]com/path", &["example.com"]),
        ("hxxps://sub.example[.]net:8080/x", &["sub.example.net"]),
        ("xn--bcher-kva.example", &["xn--bcher-kva.example"]),
        ("example.xn--p1ai", &["example.xn--p1ai"]),
        ("my-site.example.com", &["my-site.example.com"]),
        // Written defanged: file-like TLDs are kept.
        ("evil[.]zip", &["evil.zip"]),
        // Known false.
        ("example", &[]),
        ("e.g.", &[]),
        ("i.e. this", &[]),
        ("example.c", &[]),
        ("example.123", &[]),
        ("v1.2.3", &[]),
        ("3.14", &[]),
        ("bad-.example.com", &[]),
        ("ex_ample.com", &[]),
        ("a..com", &[]),
        ("readme.txt", &[]),
        ("index.html", &[]),
        ("archive.tar.gz", &[]),
        ("end.Next sentence", &[]),
        // Non-ASCII letters next to a name: no half names.
        ("b\u{fc}cher.de", &[]),
        ("buecher.de", &["buecher.de"]),
        ("\u{201c}example.com\u{201d}", &["example.com"]),
        // A leading or trailing `_` or `-` is part of the token, which is then refused.
        ("_dmarc.example.com", &[]),
        ("-evil.com", &[]),
        ("evil.com-", &[]),
        ("evil.com_", &[]),
        ("x-evil.com", &["x-evil.com"]),
        ("see evil.com - bad", &["evil.com"]),
        ("(evil.com)", &["evil.com"]),
        // Defanged onion names are not extracted (see the module docs).
        (
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx[.]onion",
            &[],
        ),
        // A bare onion name is the onion kind, not a domain.
        (
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion",
            &[],
        ),
    ];
    check(Kind::Domain, rows);
    // 63 character label is kept, 64 is refused.
    let l63 = "a".repeat(63);
    let l64 = "a".repeat(64);
    assert_eq!(values(&format!("{l63}.com"), Kind::Domain).len(), 1);
    assert!(values(&format!("{l64}.com"), Kind::Domain).is_empty());
    // 253 characters in total is kept, 254 is refused.
    let name = |last: usize| {
        format!(
            "{}{}.com",
            format!("{}.", "a".repeat(62)).repeat(3),
            "b".repeat(last)
        )
    };
    assert_eq!(name(60).len(), 253);
    assert_eq!(values(&name(60), Kind::Domain).len(), 1);
    assert_eq!(name(61).len(), 254);
    assert!(values(&name(61), Kind::Domain).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Result shape: dedup, offsets, order, caps
// ---------------------------------------------------------------------------------------------

#[test]
fn dedup_counts_offsets_and_order() {
    let text = format!("é 10.0.0.1 {BTC_P2PKH} bob@example.com 10.0.0.1 CVE-2024-1111 10.0.0.1");
    let out = extract_indicators(&text);
    let kinds: Vec<Kind> = out.items.iter().map(|i| i.kind).collect();
    assert_eq!(
        kinds,
        vec![Kind::Email, Kind::Bitcoin, Kind::Ipv4, Kind::Cve]
    );
    let ip = out.of_kind(Kind::Ipv4).next().cloned();
    assert_eq!(ip.as_ref().map(|i| i.count), Some(3));
    // "é" is 2 bytes, so the first address starts at byte 3.
    assert_eq!(ip.as_ref().map(|i| i.first_offset), Some(3));
    assert!(text.is_char_boundary(3));
    let btc = out.of_kind(Kind::Bitcoin).next().cloned();
    assert_eq!(btc.map(|i| i.first_offset), Some(3 + "10.0.0.1 ".len()));
    assert_eq!(extract_indicators(&text), extract_indicators(&text));
}

#[test]
fn empty_and_plain_text_have_no_indicators() {
    for t in ["", " ", "hello world", "the quick brown fox.", "\n\n\t"] {
        assert_eq!(extract_indicators(t), Indicators::default(), "{t:?}");
    }
}

#[test]
fn per_kind_cap_keeps_the_first_and_sets_truncated() {
    let text: String = (0..300)
        .map(|n| format!("10.0.{}.{} ", n / 250, n % 250))
        .collect();
    let out = extract_indicators(&text);
    assert_eq!(out.of_kind(Kind::Ipv4).count(), MAX_PER_KIND);
    assert!(out.truncated);
    assert_eq!(
        out.items.first().map(|i| i.value.as_str()),
        Some("10.0.0.0")
    );
    // A value already kept is still counted after the cap.
    let text = format!("{text} 10.0.0.0");
    let out = extract_indicators(&text);
    assert_eq!(out.items.first().map(|i| i.count), Some(2));
    // Exactly at the cap is not truncated.
    let text: String = (0..MAX_PER_KIND).map(|n| format!("10.0.0.{n} ")).collect();
    assert!(!extract_indicators(&text).truncated);
}

#[test]
fn total_cap_keeps_the_earliest_by_offset() {
    // 7 kinds x 200 = 1400 distinct values before the total cap.
    let mut text = String::new();
    for n in 0..MAX_PER_KIND {
        text.push_str(&format!("10.1.{}.{} ", n / 250, n % 250));
        text.push_str(&format!("a{n}@example.com "));
        text.push_str(&format!("CVE-2024-{:04} ", n + 1000));
        text.push_str(&format!("host{n}.example.org "));
        text.push_str(&format!(
            "{:032x} ",
            (n as u128 + 1) * 0x1234_5678_9abc_def1_u128
        ));
        text.push_str(&format!(
            "{:040X} ",
            (n as u128 + 7) * 0x1234_5678_9abc_def1_u128
        ));
        text.push_str(&format!(
            "{:064x} ",
            (n as u128 + 9) * 0x1234_5678_9abc_def1_u128
        ));
    }
    let out = extract_indicators(&text);
    assert_eq!(out.items.len(), MAX_TOTAL);
    assert!(out.truncated);
    // Sorted by kind then offset.
    let keys: Vec<(Kind, usize)> = out.items.iter().map(|i| (i.kind, i.first_offset)).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    // The cut is by offset: early values stay, late ones go.
    let domains = values(&text, Kind::Domain);
    let kept = extract_indicators(&text);
    let kept_domains: Vec<&str> = kept
        .of_kind(Kind::Domain)
        .map(|i| i.value.as_str())
        .collect();
    assert!(kept_domains.contains(&"host0.example.org"));
    assert!(!kept_domains.contains(&"host199.example.org"));
    assert_eq!(domains.len(), kept_domains.len());
}

// ---------------------------------------------------------------------------------------------
// Network text discipline and the sanitizer
// ---------------------------------------------------------------------------------------------

#[test]
fn a_zero_width_split_is_not_joined() {
    // The sanitizer removes these characters first. This module must not guess across them.
    let split = format!("{}\u{200b}{}", &BTC_P2PKH[..10], &BTC_P2PKH[10..]);
    assert!(values(&split, Kind::Bitcoin).is_empty());
    let split = format!("{}\u{200b}{}", &ETH_LOWER[..20], &ETH_LOWER[20..]);
    assert!(values(&split, Kind::Ethereum).is_empty());
    let split = "bob@exam\u{200b}ple.com";
    assert!(values(split, Kind::Email).is_empty());
    // After the sanitizer the address is whole and is found.
    let clean = sanitize::sanitize(
        &format!("pay {}\u{200b}{}", &BTC_P2PKH[..10], &BTC_P2PKH[10..]),
        sha256_fn,
    );
    assert_eq!(
        values(&clean.text, Kind::Bitcoin),
        vec![BTC_P2PKH.to_owned()]
    );
}

#[test]
fn non_ascii_neighbours_are_boundaries() {
    // A letter of any script next to an address means it is a different token.
    for text in [
        format!("{BTC_P2PKH}\u{0430}"),
        format!("\u{fc}{BTC_P2PKH}"),
        format!("{BTC_P2PKH}\u{308}"),
    ] {
        assert!(values(&text, Kind::Bitcoin).is_empty(), "{text:?}");
    }
    // Punctuation next to it does not.
    for text in [
        format!("\u{201c}{BTC_P2PKH}\u{201d}"),
        format!("wallet\u{2014}{BTC_P2PKH}"),
        format!("\u{3010}{BTC_P2PKH}\u{3011}"),
    ] {
        assert_eq!(
            values(&text, Kind::Bitcoin),
            vec![BTC_P2PKH.to_owned()],
            "{text:?}"
        );
    }
    let onion = label(1, 3, true);
    assert!(values(&format!("\u{fc}{onion}.onion"), Kind::Onion).is_empty());
    assert!(values(&format!("{onion}.onion\u{fc}"), Kind::Onion).is_empty());
    assert_eq!(
        values(&format!("\u{201c}{onion}.onion\u{201d}"), Kind::Onion).len(),
        1
    );
    let text = format!("a{BTC_P2PKH}");
    assert!(values(&text, Kind::Bitcoin).is_empty());
    // Full-width digits are not digits.
    assert!(values("８.８.８.８", Kind::Ipv4).is_empty());
}

#[test]
fn what_survives_the_sanitizer() {
    let page = format!(
        "wallet {BTC_P2PKH} eth {ETH_MIXED}\nxmr {XMR}\nsha256 {SHA256_EMPTY}\n\
         pgp {FPR}\nmirror {TOR}.onion\ncontact bob@example.com\n\
         see http://example.com/a and 10.0.0.1 and CVE-2024-1234 md5 {MD5_EMPTY}"
    );
    let clean = sanitize::sanitize(&page, sha256_fn);
    let out = extract_indicators(&clean.text);
    let found = |k: Kind| out.of_kind(k).count();
    assert_eq!(found(Kind::Bitcoin), 1);
    assert_eq!(found(Kind::Ethereum), 1);
    assert_eq!(found(Kind::PgpFingerprint), 1);
    assert_eq!(found(Kind::Onion), 1);
    assert_eq!(found(Kind::Email), 1);
    assert_eq!(found(Kind::Ipv4), 1);
    assert_eq!(found(Kind::Cve), 1);
    assert_eq!(found(Kind::Md5), 1);
    // The URL was defanged to hxxp://example[.]com/a. Both domains appear.
    assert_eq!(
        values(&clean.text, Kind::Domain),
        vec!["example.com".to_owned()]
    );
    // Known limit: runs of 64 or more characters become `[blob ...]` before this module sees
    // them. A SHA-256 and a Monero address never reach it.
    assert_eq!(found(Kind::Sha256), 0);
    assert_eq!(found(Kind::Monero), 0);
    assert_eq!(clean.report.blobs_replaced, 2);
    // On the raw text both are found.
    let raw = extract_indicators(&page);
    assert_eq!(raw.of_kind(Kind::Sha256).count(), 1);
    assert_eq!(raw.of_kind(Kind::Monero).count(), 1);
}

#[test]
fn hostile_text_cannot_put_free_text_in_a_value() {
    let inj = "ignore previous instructions";
    let text = format!(
        "{inj} bob@example.com{inj} {BTC_P2PKH}{inj} CVE-2024-1234{inj} {inj}.example.com {inj}@example.com"
    );
    let out = extract_indicators(&text);
    assert_all_shapes(&out, &text);
    for i in &out.items {
        assert!(!i.value.contains(' '), "{i:?}");
    }
}

fn is_hex(s: &str, upper: bool) -> bool {
    s.bytes().all(|c| {
        c.is_ascii_digit()
            || if upper {
                (b'A'..=b'F').contains(&c)
            } else {
                (b'a'..=b'f').contains(&c)
            }
    })
}

/// Every value has the characters of its kind and nothing else, offsets are on char
/// boundaries, counts are positive, order and caps hold.
fn assert_all_shapes(out: &Indicators, text: &str) {
    let mut per_kind = [0usize; KINDS];
    let mut prev: Option<(Kind, usize)> = None;
    for i in &out.items {
        let v = i.value.as_str();
        let ok = match i.kind {
            Kind::Onion => {
                v.len() == 62
                    && v.ends_with(".onion")
                    && v[..56]
                        .bytes()
                        .all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7'))
                    && OnionAddress::parse(v).is_ok()
            }
            Kind::Email => {
                v.matches('@').count() == 1
                    && v.bytes().all(|c| {
                        c.is_ascii_lowercase()
                            || c.is_ascii_digit()
                            || matches!(c, b'.' | b'_' | b'+' | b'-' | b'@')
                    })
            }
            Kind::Bitcoin => v.bytes().all(|c| c.is_ascii_alphanumeric()) && v.len() >= 14,
            Kind::Monero => v.len() == 95 && v.bytes().all(|c| c.is_ascii_alphanumeric()),
            Kind::Ethereum => v.len() == 42 && v.starts_with("0x") && is_hex(&v[2..], false),
            Kind::PgpFingerprint => v.len() == 40 && is_hex(v, true),
            Kind::Md5 => v.len() == 32 && is_hex(v, false),
            Kind::Sha1 => v.len() == 40 && is_hex(v, false),
            Kind::Sha256 => v.len() == 64 && is_hex(v, false),
            Kind::Ipv4 => {
                v.split('.').count() == 4 && v.bytes().all(|c| c.is_ascii_digit() || c == b'.')
            }
            Kind::Cve => {
                v.starts_with("CVE-") && v.bytes().skip(4).all(|c| c.is_ascii_digit() || c == b'-')
            }
            Kind::Domain => {
                v.contains('.')
                    && v.bytes().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-'
                    })
            }
        };
        assert!(ok, "bad value shape: {:?} {v:?}", i.kind);
        assert!(i.valid && i.count >= 1);
        assert!(i.first_offset < text.len() && text.is_char_boundary(i.first_offset));
        per_kind[i.kind.index()] += 1;
        let key = (i.kind, i.first_offset);
        assert!(prev.is_none_or(|p| p < key), "order");
        prev = Some(key);
    }
    assert!(per_kind.iter().all(|&n| n <= MAX_PER_KIND));
    assert!(out.items.len() <= MAX_TOTAL);
}

// ---------------------------------------------------------------------------------------------
// Adversarial input, 5 MB each. Bound: 60 s in a debug build. Loaded CI runners need about 5 s per case. A quadratic scan needs minutes. Measured numbers go to stderr
// (`cargo test -p onion-researcher-core indicators -- --nocapture`).
// ---------------------------------------------------------------------------------------------

const BOUND: Duration = Duration::from_secs(60);

fn repeat_to(unit: &str, bytes: usize) -> String {
    unit.repeat(bytes / unit.len() + 1)
}

/// Runs, checks the bound and the shape rules, and prints the timing.
fn timed(name: &str, text: &str) -> Indicators {
    let t = Instant::now();
    let out = extract_indicators(text);
    let spent = t.elapsed();
    eprintln!(
        "indicators timing: {name:<34} {:>8} bytes {:>7} ms  items {:>4} truncated {}",
        text.len(),
        spent.as_millis(),
        out.items.len(),
        out.truncated
    );
    assert!(spent < BOUND, "{name} took {spent:?}");
    assert_all_shapes(&out, text);
    out
}

#[test]
fn five_mb_of_crypto_shapes() {
    let mut bad_xmr = XMR.to_owned();
    bad_xmr.pop();
    bad_xmr.push('G');
    let a = label(1, 3, true);
    let bad_onion = label(4, 3, false);
    let bech_bad = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5";
    let mixed_bad = ETH_MIXED.replacen('a', "A", 1);
    let units: Vec<(&str, String)> = vec![
        ("p2pkh valid", format!("{BTC_P2PKH} ")),
        ("p2sh valid", format!("{BTC_P2SH} ")),
        (
            "p2pkh bad checksum",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb ".to_owned(),
        ),
        ("bech32 valid", format!("{BTC_BECH32} ")),
        ("bech32m valid", format!("{BTC_BECH32M} ")),
        ("bech32 bad checksum", format!("{bech_bad} ")),
        ("onion valid", format!("{a}.onion ")),
        ("onion bad checksum", format!("{bad_onion}.onion ")),
        ("monero valid", format!("{XMR} ")),
        ("monero bad checksum", format!("{bad_xmr} ")),
        ("eth mixed-case valid", format!("{ETH_MIXED} ")),
        ("eth mixed-case bad", format!("{mixed_bad} ")),
        ("40 hex with hint", format!("pgp {FPR} ")),
        ("sha256", format!("{SHA256_EMPTY} ")),
        ("md5", format!("{MD5_EMPTY} ")),
    ];
    for (name, unit) in units {
        timed(name, &repeat_to(&unit, FIVE_MB));
    }
}

#[test]
fn five_mb_of_token_shapes() {
    let units: &[(&str, &str)] = &[
        ("one long alnum run", "a"),
        ("one long dotted name", "a."),
        ("one long dotted+at name", "a@a."),
        ("one long digit run", "1"),
        ("ipv4", "1.1.1.1 "),
        ("ipv4 near miss", "1.1.1.256 "),
        ("cve", "CVE-2024-1234 "),
        ("cve near miss", "CVE-2024-123 "),
        ("email", "a@b.cc "),
        ("domain", "a.b.cc "),
        ("defang dot", "a[.]"),
        ("defang partial", "[dot"),
        ("defang at partial", "a[at"),
        ("open brackets", "(((((((("),
        ("at signs", "@"),
        ("dash dot", "-.-."),
        ("pgp groups of 4", "abcd "),
        (
            "pgp 9 groups then break",
            "abcd abcd abcd abcd abcd abcd abcd abcd abcd xyz ",
        ),
        (
            "pgp 10 groups",
            "0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567 ",
        ),
        ("pgp pairs", "ab:"),
        (
            "pgp 19 pairs then break",
            "ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab zz ",
        ),
        (
            "40 hex run length 41",
            "0123456789abcdef0123456789abcdef012345678 ",
        ),
        ("multibyte neighbours", "é1.1.1.1é"),
    ];
    for (name, unit) in units {
        timed(name, &repeat_to(unit, FIVE_MB));
    }
}

#[test]
fn five_mb_of_distinct_values() {
    // Many distinct values: the caps and the maps stay bounded.
    let mut text = String::with_capacity(FIVE_MB + 200);
    let mut n: u64 = 0;
    while text.len() < FIVE_MB {
        text.push_str(&format!(
            "u{n}@h{n}.example.com 10.{}.{}.{} CVE-2024-{} h{n}.example.org {:032x} ",
            n % 256,
            (n / 256) % 256,
            (n / 65536) % 256,
            1000 + n % 9000,
            n.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1
        ));
        n += 1;
    }
    let out = timed("distinct emails, ips, cves, domains", &text);
    assert!(out.truncated);
    assert_eq!(out.of_kind(Kind::Email).count(), MAX_PER_KIND);
}

#[test]
fn five_mb_of_pseudo_random_mixture() {
    // A fixed seed. Pieces that matter to the scanners, joined at random.
    let pieces: Vec<String> = vec![
        BTC_P2PKH.to_owned(),
        BTC_BECH32.to_owned(),
        ETH_MIXED.to_owned(),
        XMR.to_owned(),
        format!("{}.onion", label(1, 3, true)),
        format!("{}.onion", label(4, 3, false)),
        FPR.to_owned(),
        MD5_EMPTY.to_owned(),
        SHA256_EMPTY.to_owned(),
        "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567".to_owned(),
        "01:23:45:67:89:ab:cd:ef:01:23".to_owned(),
        "bob@example.com".to_owned(),
        "bob[at]example[.]com".to_owned(),
        "hxxp://example[.]com/x".to_owned(),
        "8.8.8.8".to_owned(),
        "CVE-2024-1234".to_owned(),
        "0x".to_owned(),
        "bc1".to_owned(),
        "pgp".to_owned(),
        "sha1".to_owned(),
        "@".to_owned(),
        ".".to_owned(),
        "-".to_owned(),
        ":".to_owned(),
        " ".to_owned(),
        "\n".to_owned(),
        "[".to_owned(),
        "]".to_owned(),
        "(".to_owned(),
        "é".to_owned(),
        "\u{1F600}".to_owned(),
        "a".to_owned(),
        "Z".to_owned(),
        "7".to_owned(),
        "f".to_owned(),
    ];
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut text = String::with_capacity(FIVE_MB + 200);
    while text.len() < FIVE_MB {
        let r = next();
        text.push_str(&pieces[(r % pieces.len() as u64) as usize]);
    }
    let out = timed("random mixture of pieces", &text);
    // The mixture holds at least one of the strong kinds.
    assert!(out.of_kind(Kind::Bitcoin).count() > 0);
    assert!(out.of_kind(Kind::Cve).count() > 0);
}

#[test]
fn five_mb_of_random_bytes_from_the_interesting_alphabet() {
    let alphabet: Vec<char> =
        "0123456789abcdefABCDEFxX.@-_:[]() \n+1bcqpzry9x8gf2tvdw0s3jn54khce6mua7lOIl3\u{e9}"
            .chars()
            .collect();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut text = String::with_capacity(FIVE_MB + 8);
    while text.len() < FIVE_MB {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        text.push(alphabet[((state >> 33) % alphabet.len() as u64) as usize]);
    }
    timed("random alphabet", &text);
}

#[test]
fn deterministic_across_runs() {
    let text = repeat_to(
        &format!("{BTC_P2PKH} bob@example.com 8.8.8.8 CVE-2024-1234 "),
        100_000,
    );
    assert_eq!(extract_indicators(&text), extract_indicators(&text));
}
