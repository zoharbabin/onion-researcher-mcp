//! Indicator extraction from sanitized page text (plan 17: `extract` returns validated indicators).
//!
//! Input is text that already went through [`crate::sanitize`]. The module reads bytes, never
//! follows or resolves anything, and reports only shapes it validated. Every value is rebuilt
//! from the matched ASCII bytes and normalized, so no free text leaves it (invariants 14, 15).
//! A token split by a character the sanitizer would have removed is not joined here.
//!
//! | Kind | Shape | Check | Normalized value |
//! |---|---|---|---|
//! | `onion` | 56 base32 characters before `.onion` (`label[.]onion` is not extracted) | v3 checksum ([`crate::address`]) | `<label>.onion`, lower case |
//! | `email` | `local@domain`, also `[at]` and `[.]` forms | syntax | lower case |
//! | `bitcoin` | `1...` and `3...` (base58check), `bc1...` (bech32, bech32m) | checksum | as written, `bc1` lower case |
//! | `monero` | 95 characters starting `4` or `8` | Keccak-256 checksum | as written |
//! | `ethereum` | `0x` and 40 hex | EIP-55 when the case is mixed | `0x` and lower case |
//! | `pgp_fingerprint` | 40 hex, also 10 groups of 4 or 20 pairs with `:` | none | upper case, no separators |
//! | `md5`, `sha1`, `sha256` | 32, 40, 64 hex | none | lower case |
//! | `ipv4` | four octets, no leading zeros | range | dotted |
//! | `cve` | `CVE-YYYY-NNNN` to 7 digits, year 1999 to 2099 | range | `CVE-YYYY-NNNN` |
//! | `domain` | 2 or more labels, letters-only TLD, also `[.]` forms | syntax | lower case |
//!
//! Rules:
//!
//! - A candidate is a whole token. A 41 hex run is not a 40 hex hash, and `x` plus a valid
//!   address is not an address. A word glued to a dotted name (`<hex>.example.com`) or to an
//!   `@` is not a hash or a wallet.
//! - One edge rule for every kind. A token is refused, never trimmed, when it touches a letter
//!   or digit of any script (`jürgen@example.com` gives nothing, not `rgen@example.com`) or a
//!   combining mark. Hashes, fingerprints, wallets and onion names are also refused next to `-`
//!   or `_` on either side. Emails, domains, IPv4 and CVE ids are refused after a leading `-`,
//!   `_` or `+` and before a trailing one (`_dmarc.example.com` gives nothing). So
//!   `sha256-<hash>` and `build_<hash>` are missed, a known cost. Whitespace, `:`, `=`, `/`, `,`
//!   and brackets are separators: `md5:<hash>` is found. Punctuation that is not ASCII (curly
//!   quotes, em dashes) is a separator too. A trailing `.` is dropped.
//! - Candidates that fail a checksum are dropped and counted in [`Indicators::invalid`]. The
//!   count covers onion, bech32 `bc1`, mixed-case Ethereum and Monero. It does not cover base58
//!   `1...` and `3...`: every 26 to 35 character ID has that shape.
//! - A 40 hex run is a PGP fingerprint, unless a `sha1` word sits just before it. With neither
//!   hint, it is a PGP fingerprint with [`Flag::Ambiguous`]. Hashes need a digit and a letter.
//! - Domains have no TLD list. File names such as `readme.txt` are skipped by a short list of
//!   extensions, unless the name was written defanged. `end.Next` (a capital after the dot) is
//!   skipped. `mr.smith` is not. Trade-off: a real domain with such a TLD (`dub.sh`, `nic.md`,
//!   `x.zip`) is missed when it stands alone. The two filters do not apply to the domain of an
//!   email, so `bob@dub.sh` and `bob@example.Com` are reported.
//! - IPv4 cannot tell a version string such as `1.2.3.4` from an address.
//! - Each kind keeps its first [`MAX_PER_KIND`] distinct values and the whole result keeps
//!   [`MAX_TOTAL`], the earliest by offset. [`Indicators::truncated`] says when something
//!   was dropped. Order is by kind, then first offset.
//! - Cost is linear: one pass for words and one for dotted tokens. Lookahead is bounded by
//!   constants (a token stops growing at [`MAX_TOKEN`] bytes, a spaced fingerprint at 10 groups).
//! - The sanitizer replaces runs of 64 or more hex or base64 characters with a placeholder.
//!   Text that went through it holds no SHA-256 and no Monero address.

mod checks;

use std::collections::BTreeMap;

use crate::address::OnionAddress;
use checks::Verdict;

/// Distinct values kept per kind.
pub const MAX_PER_KIND: usize = 200;
/// Distinct values kept in total.
pub const MAX_TOTAL: usize = 1000;
/// Longest dotted token kept for checks. A valid email is 318 bytes at most.
pub const MAX_TOKEN: usize = 320;

/// How far back a hint word is searched for a 40 hex run.
const CONTEXT_BYTES: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Onion,
    Email,
    Bitcoin,
    Monero,
    Ethereum,
    PgpFingerprint,
    Md5,
    Sha1,
    Sha256,
    Ipv4,
    Cve,
    Domain,
}

const KINDS: usize = 12;

impl Kind {
    pub const ALL: [Kind; KINDS] = [
        Kind::Onion,
        Kind::Email,
        Kind::Bitcoin,
        Kind::Monero,
        Kind::Ethereum,
        Kind::PgpFingerprint,
        Kind::Md5,
        Kind::Sha1,
        Kind::Sha256,
        Kind::Ipv4,
        Kind::Cve,
        Kind::Domain,
    ];

    /// Stable name for output and tests.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Onion => "onion",
            Self::Email => "email",
            Self::Bitcoin => "bitcoin",
            Self::Monero => "monero",
            Self::Ethereum => "ethereum",
            Self::PgpFingerprint => "pgp_fingerprint",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Ipv4 => "ipv4",
            Self::Cve => "cve",
            Self::Domain => "domain",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// A note about a value that the caller may want to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// IPv4 in private, loopback, link-local or shared (CGNAT) space.
    Private,
    /// IPv4 in other reserved space: this-network, documentation, benchmarking, multicast, class E.
    Reserved,
    /// 40 hex with no hint. It may be a PGP fingerprint or a SHA-1.
    Ambiguous,
}

impl Flag {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Reserved => "reserved",
            Self::Ambiguous => "ambiguous",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Indicator {
    pub kind: Kind,
    /// Normalized. Only characters that belong to the kind.
    pub value: String,
    /// The value passed its syntax and checksum checks. Candidates that fail are not listed
    /// (see [`Indicators::invalid`]), so this is `true` for every listed indicator.
    pub valid: bool,
    /// A checksum existed and was verified. `false` for kinds with none, and for an Ethereum
    /// address in one case.
    pub checksummed: bool,
    pub flag: Option<Flag>,
    /// Occurrences in the text.
    pub count: usize,
    /// Byte offset of the first occurrence.
    pub first_offset: usize,
}

impl Indicator {
    /// The value with the local part of an email masked (`b***@example.com`). The first character
    /// is shown only when the local part has more than one, and the mask has a fixed length, so
    /// the length is never visible. Other kinds are returned as they are.
    pub fn masked_value(&self) -> String {
        if self.kind != Kind::Email {
            return self.value.clone();
        }
        match self.value.split_once('@') {
            Some((local, domain)) => {
                let first: String = local.chars().take(1).collect();
                let shown = if local.chars().count() > 1 {
                    first
                } else {
                    String::new()
                };
                format!("{shown}***@{domain}")
            }
            None => self.value.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Indicators {
    /// Ordered by kind, then first offset.
    pub items: Vec<Indicator>,
    /// Candidates that had the shape and failed the check, per kind. Only non-zero kinds.
    pub invalid: Vec<(Kind, usize)>,
    /// A cap dropped at least one distinct value.
    pub truncated: bool,
}

impl Indicators {
    pub fn of_kind(&self, kind: Kind) -> impl Iterator<Item = &Indicator> {
        self.items.iter().filter(move |i| i.kind == kind)
    }

    pub fn invalid_count(&self, kind: Kind) -> usize {
        self.invalid
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or(0, |(_, n)| *n)
    }
}

/// Extracts indicators from sanitized text. Pure and deterministic.
pub fn extract_indicators(text: &str) -> Indicators {
    let mut acc = Acc::new();
    scan_words(text, &mut acc);
    scan_tokens(text, &mut acc);
    acc.finish()
}

// ---------------------------------------------------------------------------------------------
// Accumulator
// ---------------------------------------------------------------------------------------------

struct Acc {
    index: [BTreeMap<String, usize>; KINDS],
    items: Vec<Indicator>,
    per_kind: [usize; KINDS],
    invalid: [usize; KINDS],
    truncated: bool,
}

impl Acc {
    fn new() -> Self {
        Self {
            index: std::array::from_fn(|_| BTreeMap::new()),
            items: Vec::new(),
            per_kind: [0; KINDS],
            invalid: [0; KINDS],
            truncated: false,
        }
    }

    fn add(
        &mut self,
        kind: Kind,
        value: String,
        offset: usize,
        checksummed: bool,
        flag: Option<Flag>,
    ) {
        let k = kind.index();
        if let Some(&at) = self.index[k].get(&value) {
            if let Some(item) = self.items.get_mut(at) {
                item.count += 1;
                item.checksummed |= checksummed;
                if item.flag == Some(Flag::Ambiguous) && flag != Some(Flag::Ambiguous) {
                    item.flag = flag;
                }
            }
            return;
        }
        if self.per_kind[k] >= MAX_PER_KIND {
            self.truncated = true;
            return;
        }
        self.per_kind[k] += 1;
        self.index[k].insert(value.clone(), self.items.len());
        self.items.push(Indicator {
            kind,
            value,
            valid: true,
            checksummed,
            flag,
            count: 1,
            first_offset: offset,
        });
    }

    fn reject(&mut self, kind: Kind) {
        self.invalid[kind.index()] += 1;
    }

    fn finish(mut self) -> Indicators {
        if self.items.len() > MAX_TOTAL {
            self.items.sort_by_key(|i| (i.first_offset, i.kind));
            self.items.truncate(MAX_TOTAL);
            self.truncated = true;
        }
        self.items.sort_by_key(|i| (i.kind, i.first_offset));
        let invalid = Kind::ALL
            .iter()
            .map(|&k| (k, self.invalid[k.index()]))
            .filter(|(_, n)| *n > 0)
            .collect();
        Indicators {
            items: self.items,
            invalid,
            truncated: self.truncated,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Pass 1: alphanumeric words
// ---------------------------------------------------------------------------------------------

fn scan_words(text: &str, acc: &mut Acc) {
    let b = text.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let end = i;
        let word = &b[start..end];

        if ends_in_onion(text, end) {
            onion(text, start, end, acc);
            continue;
        }
        let len = word.len();
        // Short hex groups: a spaced or colon-separated fingerprint starts here.
        if ((len == 4 && b.get(end) == Some(&b' ')) || (len == 2 && b.get(end) == Some(&b':')))
            && word.iter().all(u8::is_ascii_hexdigit)
        {
            let (seq_end, fp) = grouped_fingerprint(b, start, len == 2);
            if let Some(v) = fp
                && !touches(text, start, seq_end, WORD_EDGE, WORD_EDGE)
            {
                acc.add(Kind::PgpFingerprint, v, start, false, None);
            }
            i = seq_end.max(end);
            continue;
        }
        if !(14..=95).contains(&len) {
            continue;
        }
        if glued(b, start, end) || touches(text, start, end, WORD_EDGE, WORD_EDGE) {
            continue;
        }
        classify_word(b, start, word, acc);
    }
}

/// ASCII characters that, next to a hash, fingerprint, wallet or onion name, make it part of a
/// longer token.
const WORD_EDGE: &[u8] = b"-_";

/// A letter or digit of any script, or a combining mark. Next to a token it makes a longer word.
fn letter_like(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(
            u32::from(c),
            0x0300..=0x036f | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f
        )
}

/// The span `start..end` touches a letter-like character, or an ASCII byte of `lead` before it
/// or of `trail` after it.
fn touches(text: &str, start: usize, end: usize, lead: &[u8], trail: &[u8]) -> bool {
    let hit = |c: Option<char>, set: &[u8]| {
        c.is_some_and(|c| letter_like(c) || u8::try_from(c).is_ok_and(|b| set.contains(&b)))
    };
    hit(text.get(..start).and_then(|t| t.chars().next_back()), lead)
        || hit(text.get(end..).and_then(|t| t.chars().next()), trail)
}

/// A word joined to an email (`@`) or to a dotted name (`.` and a letter or digit on one side).
fn glued(b: &[u8], start: usize, end: usize) -> bool {
    let alnum = |i: Option<usize>| {
        i.and_then(|i| b.get(i))
            .is_some_and(u8::is_ascii_alphanumeric)
    };
    let prev = start.checked_sub(1).and_then(|p| b.get(p)).copied();
    let next = b.get(end).copied();
    prev == Some(b'@')
        || next == Some(b'@')
        || (prev == Some(b'.') && alnum(start.checked_sub(2)))
        || (next == Some(b'.') && alnum(Some(end + 1)))
}

fn classify_word(b: &[u8], start: usize, word: &[u8], acc: &mut Acc) {
    let len = word.len();
    let hex = word.iter().all(u8::is_ascii_hexdigit);
    let mixed_hex =
        hex && word.iter().any(u8::is_ascii_digit) && word.iter().any(u8::is_ascii_alphabetic);
    let ascii = |w: &[u8]| w.iter().map(|&c| char::from(c)).collect::<String>();

    match len {
        32 if mixed_hex => {
            acc.add(
                Kind::Md5,
                ascii(&word.to_ascii_lowercase()),
                start,
                false,
                None,
            );
        }
        40 if mixed_hex => {
            let lower = ascii(&word.to_ascii_lowercase());
            match context(b, start) {
                Hint::Sha1 => acc.add(Kind::Sha1, lower, start, false, None),
                Hint::Pgp => acc.add(
                    Kind::PgpFingerprint,
                    lower.to_uppercase(),
                    start,
                    false,
                    None,
                ),
                Hint::None => acc.add(
                    Kind::PgpFingerprint,
                    lower.to_uppercase(),
                    start,
                    false,
                    Some(Flag::Ambiguous),
                ),
            }
        }
        64 if mixed_hex => {
            acc.add(
                Kind::Sha256,
                ascii(&word.to_ascii_lowercase()),
                start,
                false,
                None,
            );
        }
        42 => {
            let (verdict, checked) = checks::ethereum(word);
            match verdict {
                Verdict::Valid => {
                    // `0x` and 40 hex is an address, unless a PGP word says it is a key id.
                    let lower = ascii(&word.to_ascii_lowercase());
                    if checked || context(b, start) != Hint::Pgp {
                        let value = format!("0x{}", &lower[2..]);
                        acc.add(Kind::Ethereum, value, start, checked, None);
                    } else if mixed_hex_after_prefix(word) {
                        acc.add(
                            Kind::PgpFingerprint,
                            lower[2..].to_uppercase(),
                            start,
                            false,
                            None,
                        );
                    }
                }
                Verdict::Invalid => acc.reject(Kind::Ethereum),
                Verdict::Skip => {}
            }
        }
        _ => {}
    }
    if (14..=74).contains(&len) {
        match checks::bitcoin_bech32(word) {
            Verdict::Valid => acc.add(
                Kind::Bitcoin,
                ascii(&word.to_ascii_lowercase()),
                start,
                true,
                None,
            ),
            Verdict::Invalid => acc.reject(Kind::Bitcoin),
            Verdict::Skip => {}
        }
    }
    if (26..=35).contains(&len) && checks::bitcoin_legacy(word) == Verdict::Valid {
        acc.add(Kind::Bitcoin, ascii(word), start, true, None);
    }
    if len == 95 {
        match checks::monero(word) {
            Verdict::Valid => acc.add(Kind::Monero, ascii(word), start, true, None),
            Verdict::Invalid => acc.reject(Kind::Monero),
            Verdict::Skip => {}
        }
    }
}

fn mixed_hex_after_prefix(word: &[u8]) -> bool {
    let hex = &word[2..];
    hex.iter().any(u8::is_ascii_digit) && hex.iter().any(u8::is_ascii_alphabetic)
}

/// `.onion` (any case) right after the word, and not followed by more name characters.
fn ends_in_onion(text: &str, end: usize) -> bool {
    let Some(suffix) = text.as_bytes().get(end..end + 6) else {
        return false;
    };
    suffix.eq_ignore_ascii_case(b".onion")
        && !text
            .get(end + 6..)
            .and_then(|t| t.chars().next())
            .is_some_and(|c| letter_like(c) || c == '-')
}

fn onion(text: &str, start: usize, end: usize, acc: &mut Acc) {
    if end - start != 56 || touches(text, start, end, WORD_EDGE, b"") {
        return;
    }
    let Some(label) = text.get(start..end) else {
        return;
    };
    match OnionAddress::parse(&format!("{label}.onion")) {
        Ok(a) => acc.add(Kind::Onion, a.host().to_owned(), start, true, None),
        Err(_) => acc.reject(Kind::Onion),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hint {
    Pgp,
    Sha1,
    None,
}

/// Looks at the 48 bytes before `start` for a hint word. Letters and digits only, lower case, so
/// `SHA-1:` and `sha1sum` both give `sha1`.
fn context(b: &[u8], start: usize) -> Hint {
    let from = start.saturating_sub(CONTEXT_BYTES);
    let window: Vec<u8> = b[from..start]
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(u8::to_ascii_lowercase)
        .collect();
    let has = |needle: &[u8]| window.windows(needle.len()).any(|w| w == needle);
    if ["pgp", "gpg", "gnupg", "fingerprint", "fpr"]
        .iter()
        .any(|w| has(w.as_bytes()))
    {
        Hint::Pgp
    } else if has(b"sha1") {
        Hint::Sha1
    } else {
        Hint::None
    }
}

/// Reads a maximal sequence of hex groups from `start`. Returns where it ended and the
/// fingerprint when the sequence is exactly one: 10 groups of 4 hex separated by one space
/// (two after the fifth, as `gpg` prints), or 20 pairs separated by `:`.
fn grouped_fingerprint(b: &[u8], start: usize, colon: bool) -> (usize, Option<String>) {
    let (size, sep, wanted) = if colon { (2, b':', 20) } else { (4, b' ', 10) };
    let mut pos = start;
    let mut end = start;
    let mut groups = 0usize;
    let mut hex = String::new();
    loop {
        let mut e = pos;
        while b.get(e).is_some_and(u8::is_ascii_alphanumeric) {
            e += 1;
        }
        let run = &b[pos..e];
        if run.len() != size || !run.iter().all(u8::is_ascii_hexdigit) {
            break;
        }
        groups += 1;
        end = e;
        if groups <= wanted {
            hex.extend(run.iter().map(|&c| char::from(c.to_ascii_uppercase())));
        }
        if b.get(e) != Some(&sep) {
            break;
        }
        let mut next = e + 1;
        // gpg prints two spaces between the halves.
        if sep == b' ' && groups == 5 && b.get(next) == Some(&b' ') {
            next += 1;
        }
        pos = next;
    }
    let ok = groups == wanted
        && hex.bytes().any(|c| c.is_ascii_digit())
        && hex.bytes().any(|c| c.is_ascii_alphabetic());
    (end, ok.then_some(hex))
}

// ---------------------------------------------------------------------------------------------
// Pass 2: dotted tokens (email, IPv4, CVE, domain)
// ---------------------------------------------------------------------------------------------

/// Extensions that look like a TLD and are far more often file names. Skipped unless the name
/// was written defanged.
const FILE_EXTENSIONS: &[&str] = &[
    "txt", "html", "htm", "php", "js", "css", "png", "jpg", "jpeg", "gif", "svg", "pdf", "zip",
    "gz", "tar", "bz2", "xz", "exe", "dll", "so", "json", "xml", "yml", "yaml", "toml", "ini",
    "cfg", "conf", "log", "bin", "iso", "doc", "docx", "xls", "xlsx", "ppt", "mp3", "mp4", "avi",
    "mkv", "jar", "java", "py", "rs", "rb", "sh", "md", "cpp", "go",
];

/// A token that starts right after one of these is a piece of a longer token.
const TOKEN_LEAD: &[u8] = b"-_+";

fn scan_tokens(text: &str, acc: &mut Acc) {
    let b = text.as_bytes();
    let mut buf: Vec<u8> = Vec::with_capacity(MAX_TOKEN);
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        buf.clear();
        let (end, defanged, overflow) = read_token(b, start, &mut buf);
        i = end;
        if overflow || touches(text, start, end, TOKEN_LEAD, b"") {
            continue;
        }
        // A sentence dot is dropped. A trailing `-`, `_` or `+` stays, so the checks below refuse
        // the token instead of reporting a trimmed one.
        while buf.last() == Some(&b'.') {
            buf.pop();
        }
        classify_token(&buf, start, defanged, acc);
    }
}

/// Reads token characters from `start` (an ASCII letter or digit): letters, digits, `. - _ + @`,
/// and the defanged forms `[.]`, `(.)`, `{.}`, `[dot]`, `[at]`, `[@]` (any of the three bracket
/// pairs). Defanged forms are written into `buf` as `.` and `@`. Stops growing `buf` at
/// [`MAX_TOKEN`] and reports it.
fn read_token(b: &[u8], start: usize, buf: &mut Vec<u8>) -> (usize, bool, bool) {
    let mut j = start;
    let mut defanged = false;
    let mut overflow = false;
    while let Some(&c) = b.get(j) {
        let (out, adv) =
            if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+' | b'@') {
                (c, 1)
            } else if let Some(found) = defang(b.get(j..).unwrap_or_default()) {
                defanged = true;
                found
            } else {
                break;
            };
        if buf.len() < MAX_TOKEN {
            buf.push(out);
        } else {
            overflow = true;
        }
        j += adv;
    }
    (j, defanged, overflow)
}

/// A defanged separator at the start of `rest`: the byte it stands for and its length.
fn defang(rest: &[u8]) -> Option<(u8, usize)> {
    let close = match rest.first()? {
        b'[' => b']',
        b'(' => b')',
        b'{' => b'}',
        _ => return None,
    };
    let forms: [(&[u8], u8); 4] = [(b".", b'.'), (b"dot", b'.'), (b"at", b'@'), (b"@", b'@')];
    for (word, out) in forms {
        let n = word.len() + 2;
        if let Some(seg) = rest.get(..n)
            && seg[n - 1] == close
            && seg[1..n - 1].eq_ignore_ascii_case(word)
        {
            return Some((out, n));
        }
    }
    None
}

fn classify_token(tok: &[u8], start: usize, defanged: bool, acc: &mut Acc) {
    if tok.len() < 3 {
        return;
    }
    match tok.iter().filter(|&&c| c == b'@').count() {
        0 => {}
        1 => {
            if let Some(v) = email(tok, defanged) {
                acc.add(Kind::Email, v, start, false, None);
            }
            return;
        }
        _ => return,
    }
    if tok[..4.min(tok.len())].eq_ignore_ascii_case(b"cve-") {
        if let Some(v) = cve(tok) {
            acc.add(Kind::Cve, v, start, false, None);
        }
        return;
    }
    if let Some((v, flag)) = ipv4(tok) {
        acc.add(Kind::Ipv4, v, start, false, flag);
        return;
    }
    if let Some(v) = domain(tok, defanged, false) {
        acc.add(Kind::Domain, v, start, false, None);
    }
}

fn cve(tok: &[u8]) -> Option<String> {
    let rest = tok.get(4..)?;
    let (year, seq) = {
        let dash = rest.iter().position(|&c| c == b'-')?;
        (&rest[..dash], &rest[dash + 1..])
    };
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    if year.len() != 4 || !digits(year) || !(4..=7).contains(&seq.len()) || !digits(seq) {
        return None;
    }
    let y: u32 = std::str::from_utf8(year).ok()?.parse().ok()?;
    if !(1999..=2099).contains(&y) {
        return None;
    }
    Some(format!(
        "CVE-{}-{}",
        std::str::from_utf8(year).ok()?,
        std::str::from_utf8(seq).ok()?
    ))
}

fn ipv4(tok: &[u8]) -> Option<(String, Option<Flag>)> {
    let mut octets = [0u8; 4];
    let mut parts = tok.split(|&c| c == b'.');
    for slot in &mut octets {
        let p = parts.next()?;
        if p.is_empty()
            || p.len() > 3
            || !p.iter().all(u8::is_ascii_digit)
            || (p.len() > 1 && p[0] == b'0')
        {
            return None;
        }
        *slot = std::str::from_utf8(p).ok()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let [a, b, c, d] = octets;
    Some((format!("{a}.{b}.{c}.{d}"), ipv4_flag(octets)))
}

fn ipv4_flag([a, b, c, _]: [u8; 4]) -> Option<Flag> {
    let private = a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 100 && (64..=127).contains(&b));
    let reserved = a == 0
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    if private {
        Some(Flag::Private)
    } else if reserved {
        Some(Flag::Reserved)
    } else {
        None
    }
}

fn email(tok: &[u8], defanged: bool) -> Option<String> {
    let at = tok.iter().position(|&c| c == b'@')?;
    let (local, domain_part) = (&tok[..at], &tok[at + 1..]);
    let local_ok = (1..=64).contains(&local.len())
        && local
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
        && !local.windows(2).any(|w| w == b"..")
        && local.last() != Some(&b'.');
    if !local_ok {
        return None;
    }
    let host = domain(domain_part, defanged, true)?;
    Some(format!(
        "{}@{host}",
        String::from_utf8_lossy(local).to_lowercase()
    ))
}

/// A clearnet name: 2 or more labels of letters, digits and `-`, a TLD of 2 to 24 letters (or
/// `xn--`). Returns it in lower case. `.onion` names belong to the onion kind, except as the
/// host of an email.
fn domain(d: &[u8], defanged: bool, in_email: bool) -> Option<String> {
    if !(4..=253).contains(&d.len()) {
        return None;
    }
    let mut labels = 0usize;
    let mut tld: &[u8] = &[];
    for label in d.split(|&c| c == b'.') {
        let ok = (1..=63).contains(&label.len())
            && label
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'-')
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-');
        if !ok {
            return None;
        }
        labels += 1;
        tld = label;
    }
    if labels < 2 {
        return None;
    }
    let punycode = tld.len() > 4 && tld[..4].eq_ignore_ascii_case(b"xn--");
    if !punycode && !((2..=24).contains(&tld.len()) && tld.iter().all(u8::is_ascii_alphabetic)) {
        return None;
    }
    let lower = d.to_ascii_lowercase();
    let tld_lower = lower.get(lower.len() - tld.len()..)?;
    if !in_email && tld_lower == b"onion" {
        return None;
    }
    if !defanged && !in_email {
        // A capital after the dot and lower case after it: a sentence that lost its space.
        if tld.len() > 1 && tld[0].is_ascii_uppercase() && tld[1].is_ascii_lowercase() {
            return None;
        }
        if FILE_EXTENSIONS.iter().any(|e| e.as_bytes() == tld_lower) {
            return None;
        }
    }
    String::from_utf8(lower).ok()
}

#[cfg(test)]
mod tests;
