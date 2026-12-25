//! Denylist matching and snapshot age (plan 8.1, task P3-5 core part).
//!
//! The list is Ahmia's abuse blocklist: text, one line per host, each line the
//! 32 lower case hex characters of the MD5 of the lower case host with `.onion`
//! (no scheme, path or port). MD5 is used only to match that published list.
//! It protects nothing, so a small local implementation is enough.
//!
//! This module reads no clock and no file. The caller passes bytes and time in.
//!
//! List format (strict):
//!
//! - At most 8 MiB and 500 000 entry lines. More is refused as a whole.
//! - One leading UTF-8 BOM is dropped. A line may end in `\n` or `\r\n`. Blank
//!   lines are skipped and counted.
//! - Any other line must be exactly 32 characters of `0-9a-f`. One bad line
//!   refuses the whole list, so the caller keeps its previous snapshot.
//! - Duplicates are kept once and counted.
//!
//! Matching: the input is a URL or a host. The host is lower cased, one
//! trailing dot is dropped, the port and path are ignored, and the service
//! label must be a valid v3 label (see `address`). A host is denied when it,
//! or any parent that still ends in `<label>.onion`, is on the list. So
//! `www.<label>.onion` is denied when `<label>.onion` is. Input that cannot be
//! read as an onion host gives an `InputError` and is never `Allowed`.
//!
//! Trust: `assess` reports a list with fewer than `MIN_ENTRIES` different
//! hashes as `Untrusted`: an empty or truncated download protects little. A
//! `fetched_at` in the future is `ClockSkew`, never `Fresh`. The caller decides
//! what to do with an untrusted, skewed or old snapshot.
//!
//! A denied host is never put in a result of this module. `Refusal` holds a
//! fixed status code only, so it is safe to audit and log (invariant 20).

use core::fmt;
use std::collections::HashSet;

use crate::address::{AddressError, OnionAddress};
use crate::audit::Digest;
use crate::url::MAX_URL_BYTES;

/// Largest accepted list, in bytes.
pub const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// Most entry lines accepted (duplicates count).
pub const MAX_ENTRIES: usize = 500_000;
/// A snapshot this many whole days old or older is `Warn`. Plan 8.1 gives no value.
pub const WARN_DAYS: u64 = 14;
/// A list with fewer different hashes than this is `Untrusted` (a truncated
/// download). The real list has about 60 000.
pub const MIN_ENTRIES: usize = 1000;
/// Status code of a denylist refusal (plan 17).
pub const REFUSAL_CODE: &str = "refused_denylist";

const SECONDS_PER_DAY: u64 = 86_400;
const BOM: &[u8] = b"\xEF\xBB\xBF";
const MAX_LABEL_LEN: usize = 63;

/// Why a list was refused. Counts only, no list text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListError {
    /// More than `MAX_LIST_BYTES`.
    TooLarge,
    /// More than `MAX_ENTRIES` entry lines.
    TooManyEntries,
    /// Lines that are not a 32-character lower case hex hash.
    BadLines {
        /// How many lines were bad.
        rejected: usize,
        /// Line number of the first one, counting from 1.
        first_line: usize,
    },
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("denylist is larger than the limit"),
            Self::TooManyEntries => f.write_str("denylist has more entries than the limit"),
            Self::BadLines {
                rejected,
                first_line,
            } => write!(
                f,
                "denylist has {rejected} bad line(s), the first is line {first_line}"
            ),
        }
    }
}

impl core::error::Error for ListError {}

/// What the parser saw in an accepted list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListStats {
    /// Lines in the body, blank ones included.
    pub lines: usize,
    /// Blank lines.
    pub blank: usize,
    /// Different hashes.
    pub entries: usize,
    /// Entry lines that repeated an earlier hash.
    pub duplicates: usize,
}

/// Facts about a snapshot that a caller shows or stores next to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotMeta {
    /// Unix seconds when the list was fetched.
    pub fetched_at: u64,
    /// Different hashes in the list.
    pub entries: usize,
    /// SHA-256 of the list bytes exactly as given.
    pub sha256: Digest,
}

/// The answer for input that could be read as an onion host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied,
}

/// Why input could not be read as an onion host. Carries no input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    Empty,
    /// More than 512 bytes.
    TooLong,
    NonAscii,
    /// A control character, space or backslash anywhere.
    ForbiddenCharacter,
    /// A scheme other than `http` or `https`.
    BadScheme,
    /// `@` in the authority.
    Userinfo,
    /// The port is empty, not decimal, has a leading zero, is 0, or above 65535.
    BadPort,
    /// A host character outside `a-z0-9-.`.
    BadHostCharacter,
    /// An empty label: leading dot, `..`, or two trailing dots.
    EmptyLabel,
    /// A label of more than 63 characters.
    LabelTooLong,
    /// Does not end in `.onion`, or has no label in front of it.
    NotOnion,
    /// The service label is not a valid v3 label.
    Address(AddressError),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty input"),
            Self::TooLong => f.write_str("input is longer than 512 bytes"),
            Self::NonAscii => f.write_str("input is not ASCII"),
            Self::ForbiddenCharacter => f.write_str("input has a forbidden character"),
            Self::BadScheme => f.write_str("scheme is not http or https"),
            Self::Userinfo => f.write_str("host has credentials"),
            Self::BadPort => f.write_str("port is not valid"),
            Self::BadHostCharacter => f.write_str("host has an invalid character"),
            Self::EmptyLabel => f.write_str("host has an empty label"),
            Self::LabelTooLong => f.write_str("host has a label longer than 63 characters"),
            Self::NotOnion => f.write_str("host is not an onion address"),
            Self::Address(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for InputError {}

impl From<AddressError> for InputError {
    fn from(e: AddressError) -> Self {
        Self::Address(e)
    }
}

/// A denylist refusal. It names no host, so it is safe to audit and log.
/// The caller refuses before any network call and writes the audit line with
/// the keyed host hash it already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal;

impl Refusal {
    /// The status code, `refused_denylist`.
    pub fn code(self) -> &'static str {
        REFUSAL_CODE
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("host is on the denylist")
    }
}

impl core::error::Error for Refusal {}

/// How much to trust a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Younger than `WARN_DAYS`.
    Fresh,
    /// `WARN_DAYS` old or older.
    Warn,
    /// Fewer than `MIN_ENTRIES` entries: empty or truncated. Do not rely on it.
    Untrusted,
    /// `fetched_at` is after "now", so the age is unknown. Not fresh.
    ClockSkew,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Warn => "warn",
            Self::Untrusted => "untrusted",
            Self::ClockSkew => "clock_skew",
        }
    }
}

/// Level plus the facts a caller shows next to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment {
    pub level: Level,
    /// Whole days since `fetched_at`.
    pub age_days: u64,
    /// `fetched_at` is after "now". The age is reported as 0 and the level is `ClockSkew`.
    pub clock_skew: bool,
}

/// A parsed list with its metadata.
#[derive(Clone)]
pub struct DenyList {
    hashes: HashSet<[u8; 16]>,
    meta: SnapshotMeta,
    stats: ListStats,
    min_entries: usize,
}

/// Prints the metadata and counts only. The hashes are never printed.
impl fmt::Debug for DenyList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DenyList")
            .field("meta", &self.meta)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl DenyList {
    /// Parse a list. `fetched_at` is Unix seconds. See the module docs for the format.
    /// An empty or small body gives a list that `assess` reports as `Untrusted`.
    pub fn parse(bytes: &[u8], fetched_at: u64) -> Result<Self, ListError> {
        Self::parse_limited(bytes, fetched_at, MAX_LIST_BYTES, MAX_ENTRIES, MIN_ENTRIES)
    }

    /// `parse` with the limits as arguments. Valid lines are 33 bytes, so the
    /// byte limit is reached long before the entry limit. The entry limit is a
    /// second guard, and this split lets tests reach it and use small lists.
    fn parse_limited(
        bytes: &[u8],
        fetched_at: u64,
        max_bytes: usize,
        max_entries: usize,
        min_entries: usize,
    ) -> Result<Self, ListError> {
        if bytes.len() > max_bytes {
            return Err(ListError::TooLarge);
        }
        let body = bytes.strip_prefix(BOM).unwrap_or(bytes);

        let mut hashes = HashSet::new();
        let (mut lines, mut blank, mut valid, mut rejected) = (0usize, 0usize, 0usize, 0usize);
        let mut first_bad = 0usize;
        let mut pieces = body.split(|&b| b == b'\n').peekable();
        while let Some(piece) = pieces.next() {
            // The empty piece after a final newline is not a line.
            if piece.is_empty() && pieces.peek().is_none() {
                break;
            }
            lines += 1;
            let line = piece.strip_suffix(b"\r").unwrap_or(piece);
            if line.is_empty() {
                blank += 1;
                continue;
            }
            match parse_hash(line) {
                Some(h) => {
                    valid += 1;
                    if valid > max_entries {
                        return Err(ListError::TooManyEntries);
                    }
                    hashes.insert(h);
                }
                None => {
                    if rejected == 0 {
                        first_bad = lines;
                    }
                    rejected += 1;
                }
            }
        }
        if rejected > 0 {
            return Err(ListError::BadLines {
                rejected,
                first_line: first_bad,
            });
        }

        let entries = hashes.len();
        Ok(Self {
            hashes,
            meta: SnapshotMeta {
                fetched_at,
                entries,
                sha256: Digest::sha256(bytes),
            },
            stats: ListStats {
                lines,
                blank,
                entries,
                duplicates: valid - entries,
            },
            min_entries,
        })
    }

    pub fn meta(&self) -> &SnapshotMeta {
        &self.meta
    }

    pub fn stats(&self) -> &ListStats {
        &self.stats
    }

    /// Age and trust at `now` (Unix seconds).
    pub fn assess(&self, now: u64) -> Assessment {
        let clock_skew = self.meta.fetched_at > now;
        let age_days = now.saturating_sub(self.meta.fetched_at) / SECONDS_PER_DAY;
        let level = if self.meta.entries < self.min_entries.max(1) {
            Level::Untrusted
        } else if clock_skew {
            Level::ClockSkew
        } else if age_days >= WARN_DAYS {
            Level::Warn
        } else {
            Level::Fresh
        };
        Assessment {
            level,
            age_days,
            clock_skew,
        }
    }

    /// Judge a URL or host. See the module docs for what is accepted.
    /// Unreadable input is an error, never `Allowed`.
    pub fn check(&self, input: &str) -> Result<Verdict, InputError> {
        let host = canonical_host(input)?;
        Ok(self.verdict(self.matches_with_parents(&host)))
    }

    /// Judge a validated address. A valid address has no subdomain, so only the exact host counts.
    pub fn check_address(&self, host: &OnionAddress) -> Verdict {
        self.verdict(self.contains(host.host()))
    }

    /// Refuse a denied address. Call it before any network call.
    pub fn enforce(&self, host: &OnionAddress) -> Result<(), Refusal> {
        match self.check_address(host) {
            Verdict::Allowed => Ok(()),
            Verdict::Denied => Err(Refusal),
        }
    }

    /// Remove every item whose URL is denied or unreadable. Fail closed: a URL
    /// that cannot be read could still hide a denied host. Items are
    /// reported by count only, never with their address.
    pub fn filter_hits<T>(&self, items: &mut Vec<T>, url_of: impl Fn(&T) -> &str) -> Removed {
        let mut removed = Removed::default();
        items.retain(|item| match self.check(url_of(item)) {
            Ok(Verdict::Allowed) => true,
            Ok(Verdict::Denied) => {
                removed.denied += 1;
                false
            }
            Err(_) => {
                removed.unreadable += 1;
                false
            }
        });
        removed
    }

    fn verdict(&self, denied: bool) -> Verdict {
        if denied {
            Verdict::Denied
        } else {
            Verdict::Allowed
        }
    }

    fn contains(&self, host: &str) -> bool {
        self.hashes.contains(&md5(host.as_bytes()))
    }

    /// `a.b.<label>.onion`, then `b.<label>.onion`, then `<label>.onion`.
    fn matches_with_parents(&self, host: &str) -> bool {
        let mut current = host;
        loop {
            if self.contains(current) {
                return true;
            }
            match current.split_once('.') {
                Some((_, parent)) if parent != "onion" => current = parent,
                _ => return false,
            }
        }
    }
}

/// How many items `filter_hits` removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
    pub denied: usize,
    pub unreadable: usize,
}

impl Removed {
    pub fn total(self) -> usize {
        self.denied + self.unreadable
    }
}

/// The line a list holds for `host`: 32 lower case hex characters of the MD5 of the host. The
/// host must be written the way the list does (lower case, `.onion`, no scheme or path). For
/// tests and tools that build a list. Matching never calls it with input from the network.
pub fn host_hash_hex(host: &str) -> String {
    md5(host.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn parse_hash(line: &[u8]) -> Option<[u8; 16]> {
    if line.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let (pairs, _) = line.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        *o = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// The lower case host without port, path or trailing dot. The service label
/// is a valid v3 label. Labels in front of it are kept.
fn canonical_host(input: &str) -> Result<String, InputError> {
    if input.is_empty() {
        return Err(InputError::Empty);
    }
    if input.len() > MAX_URL_BYTES {
        return Err(InputError::TooLong);
    }
    if !input.is_ascii() {
        return Err(InputError::NonAscii);
    }
    if input
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(InputError::ForbiddenCharacter);
    }

    let authority = match input.split_once("://") {
        Some((scheme, rest)) => {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(InputError::BadScheme);
            }
            &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]
        }
        None => input,
    };
    if authority.contains('@') {
        return Err(InputError::Userinfo);
    }
    let host_text = match authority.split_once(':') {
        Some((host, port)) => {
            check_port(port)?;
            host
        }
        None => authority,
    };

    let lower = host_text.to_ascii_lowercase();
    if !lower
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(InputError::BadHostCharacter);
    }
    let host = lower.strip_suffix('.').unwrap_or(&lower);
    if host.is_empty() {
        return Err(InputError::Empty);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return Err(InputError::EmptyLabel);
    }
    if labels.iter().any(|l| l.len() > MAX_LABEL_LEN) {
        // A v3 label has 56 characters, so this cannot hide a real service label.
        return Err(InputError::LabelTooLong);
    }
    let [.., service, tld] = labels.as_slice() else {
        return Err(InputError::NotOnion);
    };
    if *tld != "onion" {
        return Err(InputError::NotOnion);
    }
    OnionAddress::parse(&format!("{service}.onion"))?;
    Ok(host.to_owned())
}

fn check_port(port: &str) -> Result<(), InputError> {
    let ok = !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u32>().is_ok_and(|p| p <= 65_535);
    if ok { Ok(()) } else { Err(InputError::BadPort) }
}

/// MD5 (RFC 1321). Used only to match Ahmia's published hashes.
fn md5(data: &[u8]) -> [u8; 16] {
    // Shift amounts per round.
    #[rustfmt::skip]
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    // floor(2^32 * abs(sin(i + 1)))
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
        0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
        0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
        0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
        0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
        0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
        0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
        0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
        0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
        0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
        0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
        0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
        0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
        0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
    ];

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

    // Message, one 0x80 byte, zeros up to 56 mod 64, then the bit length as 64-bit little endian.
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let (full, rest) = data.as_chunks::<64>();
    let mut tail = rest.to_vec();
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&bit_len.to_le_bytes());

    let (tail_blocks, _) = tail.as_chunks::<64>();
    for block in full.iter().chain(tail_blocks) {
        let mut m = [0u32; 16];
        let (words, _) = block.as_chunks::<4>();
        for (w, bytes) in m.iter_mut().zip(words) {
            *w = u32::from_le_bytes(*bytes);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    let (words, _) = out.as_chunks_mut::<4>();
    for (o, word) in words.iter_mut().zip(state) {
        *o = word.to_le_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest as _, Sha3_256};

    const DAY: u64 = SECONDS_PER_DAY;
    const T0: u64 = 1_700_000_000;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn md5_hex(s: &str) -> String {
        hex(&md5(s.as_bytes()))
    }

    /// A valid generated v3 label for a seed. Not a real address.
    fn label(seed: u8) -> String {
        const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let key: Vec<u8> = (0..32u8)
            .map(|i| seed.wrapping_mul(29).wrapping_add(i).wrapping_mul(11) ^ 0x5a)
            .collect();
        let mut h = Sha3_256::new();
        h.update(b".onion checksum");
        h.update(&key);
        h.update([3u8]);
        let sum = h.finalize();
        let mut bytes = key;
        bytes.extend_from_slice(&sum[..2]);
        bytes.push(3);
        let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
        for b in bytes {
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

    fn host(seed: u8) -> String {
        format!("{}.onion", label(seed))
    }

    /// A list body with the hashes of the given hosts, one per line.
    fn list_of(hosts: &[String]) -> String {
        hosts.iter().map(|h| format!("{}\n", md5_hex(h))).collect()
    }

    fn list(hosts: &[String]) -> DenyList {
        small(list_of(hosts).as_bytes())
    }

    /// Parse with the production limits but a minimum of 1 entry, so small fixtures can be fresh.
    fn small(bytes: &[u8]) -> DenyList {
        DenyList::parse_limited(bytes, T0, MAX_LIST_BYTES, MAX_ENTRIES, 1).unwrap()
    }

    // ----- md5

    #[test]
    fn host_hash_hex_is_the_list_line() {
        assert_eq!(host_hash_hex("a"), "0cc175b9c0f1b6a831c399e269772661");
        let mut list = host_hash_hex("host.onion");
        list.push('\n');
        assert_eq!(parse_hash(list.trim_end().as_bytes()).map(|_| ()), Some(()));
    }

    #[test]
    fn md5_matches_rfc_1321_vectors() {
        let table = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, want) in table {
            assert_eq!(md5_hex(input), want, "input {input:?}");
        }
    }

    #[test]
    fn md5_matches_reference_at_block_boundaries() {
        // Reference values from the system `md5` tool, input is `n` times 'x'.
        let table = [
            (55, "04364420e25c512fd958a70738aa8f72"),
            (56, "668a72d5ba17f08e62dabcafad6db14b"),
            (63, "7dc2ca208106a2f703567bdff99d8981"),
            (64, "c1bb4f81d892b2d57947682aeb252456"),
            (65, "1bc932052302d074bdec39795fe00cf6"),
            (119, "ab347a5f68c8a443cfcddc633f12c24f"),
            (120, "fb98667f98096de92620b64f46e1c5b5"),
            (128, "d69cb61a6ee87200676eb0d4b90edbcb"),
            (1000, "398533d48111e9f664b1f64cb10c4b63"),
        ];
        for (n, want) in table {
            assert_eq!(md5_hex(&"x".repeat(n)), want, "length {n}");
        }
    }

    // ----- parsing

    #[test]
    fn parses_a_list_and_counts() {
        let hosts = [host(1), host(2), host(3)];
        let mut text = list_of(&hosts);
        text.push_str(&format!("\n{}\n", md5_hex(&hosts[0]))); // blank line and a duplicate
        let l = DenyList::parse(text.as_bytes(), T0).unwrap();
        assert_eq!(
            *l.stats(),
            ListStats {
                lines: 5,
                blank: 1,
                entries: 3,
                duplicates: 1
            }
        );
        assert_eq!(l.meta().entries, 3);
        assert_eq!(l.meta().fetched_at, T0);
        assert_eq!(l.meta().sha256, Digest::sha256(text.as_bytes()));
    }

    #[test]
    fn accepts_crlf_bom_and_missing_final_newline() {
        let hosts = [host(1), host(2)];
        let crlf = hosts
            .iter()
            .map(|h| md5_hex(h))
            .collect::<Vec<_>>()
            .join("\r\n");
        let l = DenyList::parse(crlf.as_bytes(), T0).unwrap();
        assert_eq!(l.meta().entries, 2);

        let mut bom = BOM.to_vec();
        bom.extend_from_slice(list_of(&hosts).as_bytes());
        let l = DenyList::parse(&bom, T0).unwrap();
        assert_eq!(l.meta().entries, 2);
        // The digest is over the bytes as given, BOM included.
        assert_eq!(l.meta().sha256, Digest::sha256(&bom));
        assert_eq!(l.check(&hosts[0]), Ok(Verdict::Denied));
    }

    #[test]
    fn rejects_bad_lines_and_reports_counts() {
        let good = md5_hex(&host(1));
        let upper = good.to_ascii_uppercase();
        let table: Vec<(&str, String)> = vec![
            ("uppercase hex", format!("{good}\n{upper}\n")),
            ("31 chars", format!("{good}\n{}\n", &good[..31])),
            ("33 chars", format!("{good}\n{good}0\n")),
            ("non hex", format!("{good}\n{}g\n", &good[..31])),
            ("trailing space", format!("{good}\n{good} \n")),
            ("leading space", format!("{good}\n {good}\n")),
            ("tab", format!("{good}\n{good}\t\n")),
            ("comment", format!("{good}\n# note\n")),
            ("host instead of hash", format!("{good}\n{}\n", host(2))),
            ("two hashes on a line", format!("{good}\n{good}{good}\n")),
            (
                "lone CR inside",
                format!("{good}\n{}\r{}\n", &good[..10], &good[10..]),
            ),
            ("double CR", format!("{good}\n{good}\r\r\n")),
            ("NUL byte", format!("{good}\n{}\0\n", &good[..31])),
            ("BOM in the middle", format!("{good}\n\u{feff}{good}\n")),
            ("non ASCII", format!("{good}\n{}é\n", &good[..30])),
        ];
        for (name, text) in table {
            match DenyList::parse(text.as_bytes(), T0) {
                Err(ListError::BadLines {
                    rejected,
                    first_line,
                }) => assert_eq!((rejected, first_line), (1, 2), "{name}"),
                other => panic!("{name}: {other:?}"),
            }
        }
        let many = format!("{good}\nxx\nyy\n\nzz\n");
        assert_eq!(
            DenyList::parse(many.as_bytes(), T0).unwrap_err(),
            ListError::BadLines {
                rejected: 3,
                first_line: 2
            }
        );
    }

    #[test]
    fn invalid_utf8_is_a_bad_line() {
        let mut bytes = md5_hex(&host(1)).into_bytes();
        bytes.push(b'\n');
        bytes.extend_from_slice(&[0xff, 0xfe, b'\n']);
        assert!(matches!(
            DenyList::parse(&bytes, T0),
            Err(ListError::BadLines { rejected: 1, .. })
        ));
    }

    #[test]
    fn size_limits_hold_on_both_sides() {
        // Exactly the byte limit, all blank lines: accepted.
        let at_limit = vec![b'\n'; MAX_LIST_BYTES];
        let l = DenyList::parse(&at_limit, T0).unwrap();
        assert_eq!(l.stats().blank, MAX_LIST_BYTES);
        assert_eq!(l.assess(T0).level, Level::Untrusted);
        // One byte over: refused before any parsing.
        let over = vec![b'\n'; MAX_LIST_BYTES + 1];
        assert_eq!(DenyList::parse(&over, T0).unwrap_err(), ListError::TooLarge);

        // A full-size list of valid lines is accepted.
        let line = format!("{}\n", md5_hex(&host(1)));
        let big = line.repeat(MAX_LIST_BYTES / line.len());
        let l = DenyList::parse(big.as_bytes(), T0).unwrap();
        assert_eq!(l.meta().entries, 1);
        assert_eq!(l.stats().duplicates, MAX_LIST_BYTES / line.len() - 1);
    }

    #[test]
    fn entry_limit_counts_duplicates_and_holds_on_both_sides() {
        let line = format!("{}\n", md5_hex(&host(1)));
        let at = line.repeat(10);
        let l = DenyList::parse_limited(at.as_bytes(), T0, MAX_LIST_BYTES, 10, 1).unwrap();
        assert_eq!(l.stats().duplicates, 9);
        let over = line.repeat(11);
        assert_eq!(
            DenyList::parse_limited(over.as_bytes(), T0, MAX_LIST_BYTES, 10, 1).unwrap_err(),
            ListError::TooManyEntries
        );
        // Blank lines are not entries.
        let blanks = format!("{at}{}", "\n".repeat(50));
        assert!(DenyList::parse_limited(blanks.as_bytes(), T0, MAX_LIST_BYTES, 10, 1).is_ok());
    }

    #[test]
    fn hostile_garbage_is_refused() {
        let garbage = vec![b'A'; MAX_LIST_BYTES];
        assert!(matches!(
            DenyList::parse(&garbage, T0),
            Err(ListError::BadLines {
                rejected: 1,
                first_line: 1
            })
        ));
        let lines = "zz\n".repeat(MAX_LIST_BYTES / 3);
        assert!(matches!(
            DenyList::parse(lines.as_bytes(), T0),
            Err(ListError::BadLines { first_line: 1, .. })
        ));
        let binary: Vec<u8> = (0..MAX_LIST_BYTES).map(|i| (i * 7 % 256) as u8).collect();
        assert!(DenyList::parse(&binary, T0).is_err());
    }

    #[test]
    fn empty_bodies_are_untrusted_and_deny_nothing() {
        for body in [&b""[..], b"\n", b"\r\n\r\n", BOM] {
            let l = DenyList::parse(body, T0).unwrap();
            assert_eq!(l.meta().entries, 0);
            let a = l.assess(T0);
            assert_eq!(a.level, Level::Untrusted, "{body:?}");
            // A young empty list is still untrusted, and an old one too.
            assert_eq!(l.assess(T0 + 400 * DAY).level, Level::Untrusted);
            assert_eq!(l.check(&host(1)), Ok(Verdict::Allowed));
        }
    }

    // ----- age

    #[test]
    fn age_levels_hold_on_both_sides() {
        let l = list(&[host(1)]);
        let table = [
            (0, Level::Fresh, 0),
            (13 * DAY, Level::Fresh, 13),
            (14 * DAY - 1, Level::Fresh, 13),
            (14 * DAY, Level::Warn, 14),
            (15 * DAY, Level::Warn, 15),
            (10_000 * DAY, Level::Warn, 10_000),
        ];
        for (secs, level, days) in table {
            let a = l.assess(T0 + secs);
            assert_eq!(
                (a.level, a.age_days, a.clock_skew),
                (level, days, false),
                "{secs}s"
            );
        }
    }

    #[test]
    fn fetched_after_now_is_clock_skew_with_age_zero() {
        let l = list(&[host(1)]);
        let a = l.assess(T0 - 30 * DAY);
        assert_eq!(
            (a.level, a.age_days, a.clock_skew),
            (Level::ClockSkew, 0, true)
        );
        assert_ne!(a.level, Level::Fresh);
        // One second in the future is skew too. "Now" equal to fetched_at is fresh.
        assert_eq!(l.assess(T0 - 1).level, Level::ClockSkew);
        assert_eq!(l.assess(T0).level, Level::Fresh);
        // Too small wins over skew.
        let tiny = DenyList::parse(list_of(&[host(1)]).as_bytes(), T0).unwrap();
        assert_eq!(tiny.assess(T0 - DAY).level, Level::Untrusted);
    }

    #[test]
    fn small_lists_are_untrusted_in_production() {
        assert_eq!(MIN_ENTRIES, 1000);
        let body = |n: u32| -> String {
            (0..n)
                .map(|i| format!("{}\n", md5_hex(&format!("{i}.onion"))))
                .collect()
        };
        let table = [
            (1, Level::Untrusted),
            (999, Level::Untrusted),
            (1000, Level::Fresh),
            (1001, Level::Fresh),
        ];
        for (n, level) in table {
            let l = DenyList::parse(body(n).as_bytes(), T0).unwrap();
            assert_eq!(l.meta().entries, n as usize);
            assert_eq!(l.assess(T0).level, level, "{n} entries");
            // An old list that is big enough warns. A small one stays untrusted.
            let old = if n >= 1000 {
                Level::Warn
            } else {
                Level::Untrusted
            };
            assert_eq!(l.assess(T0 + 20 * DAY).level, old, "{n} entries, old");
        }
        // Duplicates do not count towards the minimum.
        let dup = format!("{}\n", md5_hex(&host(1))).repeat(5000);
        let l = DenyList::parse(dup.as_bytes(), T0).unwrap();
        assert_eq!(l.assess(T0).level, Level::Untrusted);
    }

    #[test]
    fn debug_output_never_shows_hashes() {
        let hosts = [host(1), host(2), host(3)];
        let l = list(&hosts);
        let dump = format!("{l:?} {l:#?}");
        for h in &hosts {
            let hash = md5_hex(h);
            assert!(!dump.contains(&hash), "hex hash in Debug output");
            // Rust prints a byte array as decimal numbers: look for the first 8 bytes.
            let raw: Vec<String> = md5(h.as_bytes())
                .iter()
                .take(8)
                .map(|b| b.to_string())
                .collect();
            assert!(
                !dump.contains(&raw.join(", ")),
                "raw hash bytes in Debug output"
            );
            assert!(!dump.contains(&label(1)));
        }
        assert!(
            dump.contains("DenyList") && dump.contains("entries"),
            "{dump}"
        );
    }

    #[test]
    fn level_names_are_stable() {
        assert_eq!(Level::Fresh.as_str(), "fresh");
        assert_eq!(Level::Warn.as_str(), "warn");
        assert_eq!(Level::Untrusted.as_str(), "untrusted");
        assert_eq!(Level::ClockSkew.as_str(), "clock_skew");
    }

    // ----- matching

    fn denied(l: &DenyList, input: &str) -> bool {
        l.check(input) == Ok(Verdict::Denied)
    }

    #[test]
    fn exact_host_is_denied_in_every_spelling() {
        let bad = host(1);
        let l = list(&[bad.clone(), host(2)]);
        let upper = bad.to_ascii_uppercase();
        let mixed: String = bad
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        let spellings = [
            bad.clone(),
            upper.clone(),
            mixed,
            format!("{bad}."),
            format!("{upper}."),
            format!("{bad}:80"),
            format!("{bad}:8080"),
            format!("http://{bad}"),
            format!("http://{bad}/"),
            format!("HTTP://{upper}/Path?q=1#frag"),
            format!("https://{bad}:443/x"),
            format!("https://{bad}.:8443/x"),
            format!("http://{bad}?a=b"),
            format!("http://{bad}#f"),
        ];
        for s in &spellings {
            assert_eq!(l.check(s), Ok(Verdict::Denied), "{s}");
        }
    }

    #[test]
    fn unlisted_hosts_are_allowed() {
        let l = list(&[host(1)]);
        for seed in 2..20u8 {
            assert_eq!(l.check(&host(seed)), Ok(Verdict::Allowed), "seed {seed}");
            assert_eq!(
                l.check(&format!("http://{}/", host(seed))),
                Ok(Verdict::Allowed)
            );
        }
    }

    #[test]
    fn subdomains_of_a_denied_host_are_denied() {
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        for prefix in ["www", "a.b", "x-y.z0", "WWW", &"a".repeat(63)] {
            for tail in ["", "/", ":80/p", "."] {
                let input = format!("http://{prefix}.{bad}{tail}");
                assert!(denied(&l, &input), "{input}");
            }
        }
        // A punycode subdomain is still a subdomain.
        assert!(denied(&l, &format!("http://xn--80ak6aa92e.{bad}/")));
        // A subdomain of an allowed host stays allowed.
        let other = host(2);
        assert_eq!(l.check(&format!("www.{other}")), Ok(Verdict::Allowed));
    }

    #[test]
    fn a_listed_subdomain_denies_only_itself_and_its_children() {
        let bad = host(1);
        let l = list(&[format!("forum.{bad}")]);
        assert!(denied(&l, &format!("forum.{bad}")));
        assert!(denied(&l, &format!("x.forum.{bad}")));
        assert_eq!(l.check(&bad), Ok(Verdict::Allowed));
        assert_eq!(l.check(&format!("www.{bad}")), Ok(Verdict::Allowed));
    }

    #[test]
    fn bare_onion_label_is_not_a_parent() {
        // The list may hold the hash of "onion". It must not deny every host.
        let l = list(&["onion".to_owned(), ".onion".to_owned()]);
        assert_eq!(l.check(&host(1)), Ok(Verdict::Allowed));
    }

    #[test]
    fn check_address_and_enforce() {
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        let a = OnionAddress::parse(&bad).unwrap();
        let b = OnionAddress::parse(&host(2)).unwrap();
        assert_eq!(l.check_address(&a), Verdict::Denied);
        assert_eq!(l.check_address(&b), Verdict::Allowed);
        assert_eq!(l.enforce(&a), Err(Refusal));
        assert_eq!(l.enforce(&b), Ok(()));
    }

    #[test]
    fn known_false_inputs_are_errors_never_allowed() {
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        let lab = label(1);
        let broken_checksum = {
            let mut c: Vec<char> = lab.chars().collect();
            c[10] = if c[10] == 'a' { 'b' } else { 'a' };
            format!("{}.onion", c.into_iter().collect::<String>())
        };
        let table: Vec<(&str, String)> = vec![
            ("empty", String::new()),
            ("only a dot", ".".to_owned()),
            ("userinfo prefix", format!("http://{bad}@{}/", host(2))),
            ("userinfo suffix", format!("http://{}@{bad}/", host(2))),
            ("userinfo with password", format!("http://u:p@{bad}/")),
            ("userinfo no scheme", format!("a@{bad}")),
            ("clearnet suffix", format!("{lab}.onion.example.com")),
            (
                "clearnet suffix url",
                format!("http://{lab}.onion.example.com/"),
            ),
            ("tld lookalike", format!("{lab}.onions")),
            ("tld lookalike 2", format!("{lab}.onionx")),
            ("no dot", format!("{lab}onion")),
            ("hyphen instead of dot", format!("{lab}-onion")),
            ("label prefix char", format!("a{lab}.onion")),
            ("label missing char", format!("{}.onion", &lab[1..])),
            ("v2 length", format!("{}.onion", &lab[..16])),
            (
                "v2 under a subdomain",
                "www.abcdefghij234567.onion".to_owned(),
            ),
            ("bad checksum", broken_checksum),
            ("two trailing dots", format!("{bad}..")),
            ("leading dot", format!(".{bad}")),
            ("double dot inside", format!("www..{bad}")),
            ("only onion", "onion".to_owned()),
            ("dot onion", ".onion".to_owned()),
            ("no label", "http://.onion/".to_owned()),
            ("ip literal", "http://127.0.0.1/".to_owned()),
            ("ipv6", "http://[::1]/".to_owned()),
            ("bad scheme", format!("ftp://{bad}/")),
            ("scheme only", "http://".to_owned()),
            ("scheme no host", "http:///x".to_owned()),
            ("single slash", format!("http:/{bad}")),
            ("space", format!("http://{bad} /")),
            ("tab", format!("http://{bad}\t/")),
            ("newline", format!("{bad}\n")),
            ("NUL", format!("{bad}\0")),
            ("backslash", format!("http://{bad}\\x")),
            ("percent encoded host", format!("http://{}%2e{bad}/", "a")),
            (
                "percent in label",
                format!("http://{}%41.onion/", &lab[..55]),
            ),
            ("non ascii", format!("http://{bad}é/")),
            ("fullwidth dot", format!("http://www\u{ff0e}{bad}/")),
            ("port empty", format!("{bad}:")),
            ("port zero", format!("{bad}:0")),
            ("port too big", format!("{bad}:65536")),
            ("port leading zero", format!("{bad}:080")),
            ("port letters", format!("{bad}:80a")),
            ("port negative", format!("{bad}:-1")),
            ("port 6 digits", format!("{bad}:000080")),
            ("second colon", format!("{bad}:80:80")),
            ("label too long", format!("{}.{bad}", "a".repeat(64))),
            ("url too long", format!("http://{bad}/{}", "a".repeat(600))),
            ("underscore host", format!("a_b.{bad}")),
        ];
        for (name, input) in table {
            let got = l.check(&input);
            assert!(got.is_err(), "{name}: {got:?}");
        }
    }

    #[test]
    fn userinfo_cannot_hide_or_fake_a_denied_host() {
        // The browser would reach the host after '@'. We refuse both sides.
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        assert_eq!(
            l.check(&format!("http://{bad}@{}/", host(2))),
            Err(InputError::Userinfo)
        );
        // An '@' in the path is not part of the authority.
        assert_eq!(
            l.check(&format!("http://{}/@{bad}", host(2))),
            Ok(Verdict::Allowed)
        );
        assert_eq!(
            l.check(&format!("http://{}/x?u={bad}", host(2))),
            Ok(Verdict::Allowed)
        );
    }

    #[test]
    fn input_errors_name_no_input() {
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        let e = l.check(&format!("http://u@{bad}/")).unwrap_err();
        assert!(!e.to_string().contains(&bad));
        assert!(!format!("{e:?}").contains(&bad));
    }

    #[test]
    fn denied_hits_leave_no_address_in_outputs() {
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        let r = l.enforce(&OnionAddress::parse(&bad).unwrap()).unwrap_err();
        for text in [r.to_string(), format!("{r:?}"), r.code().to_owned()] {
            assert!(!text.contains(&bad) && !text.contains(&label(1)), "{text}");
        }
        assert_eq!(r.code(), "refused_denylist");
        let m = format!("{:?}{:?}", l.meta(), l.stats());
        assert!(!m.contains(&label(1)));
    }

    // ----- filter_hits

    #[test]
    fn filter_hits_removes_denied_and_unreadable_and_counts() {
        let bad = host(1);
        let l = list(std::slice::from_ref(&bad));
        let ok1 = format!("http://{}/a", host(2));
        let ok2 = format!("https://www.{}/", host(3));
        let mut items: Vec<(u32, String)> = vec![
            (0, ok1.clone()),
            (1, format!("http://{bad}/x")),
            (2, format!("http://www.{bad}/")),
            (3, "http://127.0.0.1/".to_owned()),
            (4, format!("http://{bad}@{}/", host(4))),
            (5, ok2.clone()),
            (6, format!("HTTP://{}/", bad.to_ascii_uppercase())),
        ];
        let removed = l.filter_hits(&mut items, |(_, u)| u);
        assert_eq!(
            removed,
            Removed {
                denied: 3,
                unreadable: 2
            }
        );
        assert_eq!(removed.total(), 5);
        assert_eq!(items, vec![(0, ok1), (5, ok2)]);
    }

    #[test]
    fn filter_hits_on_empty_inputs() {
        let l = list(&[host(1)]);
        let mut none: Vec<String> = Vec::new();
        assert_eq!(l.filter_hits(&mut none, |s| s), Removed::default());
        let empty_list = DenyList::parse(b"", T0).unwrap();
        let mut one = vec![format!("http://{}/", host(1))];
        // An empty list removes nothing, so the caller must check `assess`.
        assert_eq!(empty_list.filter_hits(&mut one, |s| s).total(), 0);
        assert_eq!(empty_list.assess(T0).level, Level::Untrusted);
    }

    #[test]
    fn lookup_works_on_a_large_list() {
        let mut body = String::new();
        for i in 0..100_000u32 {
            body.push_str(&md5_hex(&format!("{i}.onion")));
            body.push('\n');
        }
        let bad = host(1);
        body.push_str(&md5_hex(&bad));
        body.push('\n');
        let l = DenyList::parse(body.as_bytes(), T0).unwrap();
        assert_eq!(l.meta().entries, 100_001);
        assert!(denied(&l, &bad));
        assert_eq!(l.check(&host(2)), Ok(Verdict::Allowed));
    }
}
