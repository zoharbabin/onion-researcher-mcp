//! Redaction of personal data and secrets in page text (plan 15, control DAT-02).
//!
//! The input is text that already passed the output sanitizer (plan 9.4). The function is pure:
//! no I/O and no clock. It is deterministic. Every scan reads a capped run and moves past what it
//! read, so time grows in proportion to the input, also on hostile text (5 MB tests in
//! `crates/core/tests/redact.rs`, each under 10 s in a debug build). Memory grows with the number
//! of findings (one small record each) and with the output copy. `docs/measurements.md` has the
//! measured cost and peak memory.
//!
//! | Class | Detects | `Strict` | `Standard` |
//! |---|---|---|---|
//! | `secret` | Value after a label such as `password:`, `pwd=`, `api_key=`, `token:`, `PGPASSWORD=`, `rootpw`, `sessionid`, `PHPSESSID`, `credential`. `Authorization: Basic`, `Bearer`, `Token`, `Digest` and `Negotiate` credentials. `scheme://user:password@host` (any password characters). `email:password` and `user:hash` lines. AWS, GitHub, GitLab, npm, SendGrid, Slack, Stripe, Google and `sk-` keys, JWTs, bearer tokens, private key blocks. bcrypt, sha-crypt, md5-crypt, argon2 and yescrypt hashes. Labeled NTLM hashes and `pwdump` lines. | whole span removed. After `password`, `passwd`, `passphrase` or `passcode` the rest of the line goes too, up to a sentence end or 100 bytes | value replaced by `[redacted:secret]`, label kept. In a URL the password only. After `password:` the first word only |
//! | `card` | 13 to 19 digits in groups joined by one space, dash, comma, semicolon or slash. Luhn check, known IIN range and length. Found next to other numbers (an expiry date, a CSV field, a second card). A run of groups of four that is not a whole number of cards (5, 6 or 7 groups) is a tracking number, not a card | removed | first 6 and last 4 digits kept |
//! | `gov_id` | US SSN (area, group and serial rules, dashed form or with a label), UK NINO, IBAN (mod 97 and country length), a number after the label `passport` | removed | all but the last 4 letters and digits masked with `*` |
//! | `phone` | E.164 with `+`, NANP with separators, UK style numbers that start with `0` (a first group of 3 to 5 digits, then groups of 3 to 7, 10 or 11 digits in all). Dates and groups of two digits (`01.02.2024 10:30`, `01 02 03 04 05`) are not phone numbers | removed | all but the last 4 digits masked |
//! | `address` | Number, up to 3 name words, street suffix (`Street`, `Ave`, `Road` and similar). `P.O. Box` and a number. | removed | the house or box number becomes `***` |
//! | `email` | `local@domain.tld`. Letters of any script count, so `josé@example.com` is one email. Domains in `engagement_domains` (and their subdomains) are left alone. | removed | first letter or digit and `***`, then the domain: `j***@example.com` |
//! | `special` | A sentence with a health, religion, sexual orientation, political, union or ethnicity cue near a name | the lines of the cue and the name are withheld | the lines of the cue and the name are withheld |
//!
//! Text is matched as ASCII where that is safe: Unicode white space (no-break space, `U+2003`,
//! `U+3000`) counts as a space and wide forms (`U+FF01` to `U+FF5E`, for example wide digits) as
//! their ASCII twins. The original span is what gets replaced.
//!
//! `Special` is a coarse rule. It differs by level only in how wide the net is. `Standard` needs
//! two capitalized words in a row (a first and a last name) within 6 words of the cue. `Strict`
//! takes any capitalized word that is not a stop word, within 12 words. A sentence ends at a
//! blank line, at `.`, `!` or `?` followed by white space or by a capital after a lower case
//! letter (`end.She`), or at `U+2026`. One line break does not end it. When the name and the cue
//! are on two lines, the name must have two words and its line must have no digit. Only the
//! lines that hold the cue and the name are withheld.
//!
//! `Level::Off` changes nothing. It can only be built from an [`OffPermit`], which only
//! [`OffPermit::from_policy`] makes, from the policy flag.
//!
//! The report holds counts per class and never any matched text.
//!
//! Limits, by design:
//!
//! - Patterns miss what they do not know: obfuscated forms (`name [at] example [dot] com`), digits split by words, passwords written in prose ("the password is ..."), phone numbers with no separator, street addresses outside the `number name suffix` shape, names in lower case, non-Latin scripts and non-English cue words.
//! - Cards: a card inside a run of groups of 4 that is not a whole number of cards (5, 6 or 7 groups) is skipped. Cards with other separators (a dot, two spaces) are missed.
//! - Phones: numbers of the form `01 23 45 67 89` (France) are not read, to keep dates out.
//! - Secrets glued to letters: a prefix that nothing else in text looks like (AWS key ids, `ghp_` and its kin, `xoxb-` and its kin, `glpat-`, `SG.`, `eyJ`, and `AIza` with a digit in its body) is read after letters, digits and `_`. A prefix that is a plain word or ends one keeps the word boundary and is not read when glued (`github_pat_`, `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `npm_`, `sk-`, `Bearer`), because code and prose hold it (`use_github_pat_for_login`, `network_test_...`, `risk-assessment-plan`, `pallbearer`). An AWS key id with a prefix that is not a word (`AKIA`, `AROA`, `ABIA`, `AIPA`, `ANPA`, `ANVA`) is masked whatever stands before and after it. `ASIA`, `ACCA`, `AGPA` and `AIDA` are words too, so they follow the table of `aws_id_at`: a digest of 32 or more hex digits, a word and a report name that holds one stay. `AIza` glued to letters needs a digit in its body, so a real Google key with none (about 1 in 400) is missed. Cards, IDs and phones are plain digit runs with no prefix, so they are not read inside a longer token (`ref4111111111111111`).
//! - Secrets: a password inside a URL ends at the last `@` that has a host after it, so a URL that has an email in its query can lose more than the password. A bare `123-45-6789` is redacted as an SSN even in a part number (`build 123-45-6789`).
//! - Special categories: cue words are a short English list. A single capitalized name is only a name at `Strict`.
//! - A false positive is possible for every class. `docs/measurements.md` publishes the rates measured on the labeled test set.
//!
//! The replacement tokens are fixed ASCII. Redacting redacted text changes nothing.

use std::cmp::Reverse;

/// Longest sentence the special-category scan looks at as one unit, in bytes. A longer run is cut
/// at a space. It bounds the work per sentence and the amount of text one cue can withhold.
pub const MAX_SENTENCE_BYTES: usize = 600;

/// Words between a cue and a name at `Standard` and at `Strict`.
const WINDOW_STANDARD: usize = 6;
const WINDOW_STRICT: usize = 12;

/// Longest local part and domain accepted as an email.
const LOCAL_MAX: usize = 64;
const DOMAIN_MAX: usize = 253;

/// Longest value read after a secret label.
const QUOTED_MAX: usize = 160;

/// Longest private key block (header to end marker) that is read as one span.
const KEY_BLOCK_MAX: usize = 16 * 1024;

/// Look-back for the SSN context words.
const CONTEXT_BACK: usize = 40;

/// What a redaction found. Counts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Secret,
    Card,
    GovId,
    Phone,
    Address,
    Email,
    Special,
}

impl Class {
    pub const ALL: [Class; 7] = [
        Class::Secret,
        Class::Card,
        Class::GovId,
        Class::Phone,
        Class::Address,
        Class::Email,
        Class::Special,
    ];

    /// Fixed name for the report, the audit trail and tool results.
    pub fn code(self) -> &'static str {
        match self {
            Class::Secret => "secret",
            Class::Card => "card",
            Class::GovId => "gov_id",
            Class::Phone => "phone",
            Class::Address => "address",
            Class::Email => "email",
            Class::Special => "special",
        }
    }

    /// The text that stands in for a removed span.
    pub fn token(self) -> &'static str {
        match self {
            Class::Secret => "[redacted:secret]",
            Class::Card => "[redacted:card]",
            Class::GovId => "[redacted:id]",
            Class::Phone => "[redacted:phone]",
            Class::Address => "[redacted:address]",
            Class::Email => "[redacted:email]",
            Class::Special => "[withheld:special]",
        }
    }

    fn bit(self) -> u8 {
        1 << self.index()
    }

    fn index(self) -> usize {
        match self {
            Class::Secret => 0,
            Class::Card => 1,
            Class::GovId => 2,
            Class::Phone => 3,
            Class::Address => 4,
            Class::Email => 5,
            Class::Special => 6,
        }
    }
}

/// Proof that the policy allows `Level::Off`. Only [`OffPermit::from_policy`] makes one.
///
/// The next example must fail because the field is private (E0423). Stable rustdoc does not check
/// the code, so the example after it builds with the same `use` line. A wrong path would break
/// that one.
///
/// ```compile_fail,E0423
/// use onion_researcher_core::redact::OffPermit;
/// let _ = OffPermit(());
/// ```
///
/// ```
/// use onion_researcher_core::redact::OffPermit;
/// assert!(OffPermit::from_policy(true).is_some());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffPermit(());

impl OffPermit {
    /// `allow_off` is the policy flag. `None` when it is not set.
    pub fn from_policy(allow_off: bool) -> Option<Self> {
        allow_off.then_some(OffPermit(()))
    }
}

/// How much to redact. `Off` carries its permit, so it cannot be built without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Strict,
    Standard,
    Off(OffPermit),
}

impl Level {
    /// Fixed name for the audit trail and tool results.
    pub fn code(self) -> &'static str {
        match self {
            Level::Strict => "strict",
            Level::Standard => "standard",
            Level::Off(_) => "off",
        }
    }
}

/// Counts per class. Never holds matched text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedactReport {
    counts: [usize; 7],
    /// The call ran at `Level::Off`. Callers log this.
    pub off: bool,
}

impl RedactReport {
    pub fn count(&self, class: Class) -> usize {
        self.counts.get(class.index()).copied().unwrap_or(0)
    }

    pub fn total(&self) -> usize {
        self.counts.iter().sum()
    }

    /// Adds the counts of `other`. `off` is set when either side ran at `Level::Off`.
    pub fn merge(&mut self, other: &RedactReport) {
        for (c, o) in self.counts.iter_mut().zip(other.counts) {
            *c = c.saturating_add(o);
        }
        self.off |= other.off;
    }

    fn add(&mut self, class: Class) {
        if let Some(c) = self.counts.get_mut(class.index()) {
            *c = c.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    pub text: String,
    pub report: RedactReport,
}

/// Redacts `text` (already sanitized). `engagement_domains` lists domains whose emails stay as
/// they are, for example `corp.example`. Subdomains count.
pub fn redact<S: AsRef<str>>(text: &str, level: Level, engagement_domains: &[S]) -> Redacted {
    let strict = match level {
        Level::Off(_) => {
            return Redacted {
                text: text.to_owned(),
                report: RedactReport {
                    off: true,
                    ..RedactReport::default()
                },
            };
        }
        Level::Strict => true,
        Level::Standard => false,
    };
    let domains: Vec<String> = engagement_domains
        .iter()
        .map(|d| {
            d.as_ref()
                .trim()
                .trim_start_matches('@')
                .trim_matches('.')
                .to_lowercase()
        })
        .filter(|d| !d.is_empty())
        .collect();

    // The detectors read `norm`. Hits are cut out of `text`.
    let (norm, map) = normalize(text);
    let norm: &str = &norm;
    let mut dets = Vec::new();
    detect_labeled(norm, &mut dets);
    detect_tokens(norm, &mut dets);
    detect_hash_lines(norm, &mut dets);
    let userinfo_at = detect_url_userinfo(norm, &mut dets);
    detect_emails(norm, &domains, &userinfo_at, &mut dets);
    detect_cards(norm, &mut dets);
    detect_ssn(norm, &mut dets);
    detect_nino(norm, &mut dets);
    detect_iban(norm, &mut dets);
    detect_passport(norm, &mut dets);
    detect_phones(norm, &mut dets);
    detect_addresses(norm, &mut dets);
    detect_special(
        norm,
        if strict {
            WINDOW_STRICT
        } else {
            WINDOW_STANDARD
        },
        strict,
        &mut dets,
    );

    let hits = resolve(norm, text, map.as_deref(), dets, strict);
    let mut report = RedactReport::default();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for h in &hits {
        report.add(h.class);
        for c in Class::ALL {
            if h.also & c.bit() != 0 {
                report.add(c);
            }
        }
        out.push_str(text.get(at..h.start).unwrap_or_default());
        out.push_str(&h.repl);
        at = h.end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    Redacted { text: out, report }
}

// ---------------------------------------------------------------- unicode

/// Characters the detectors read as ASCII: Unicode white space becomes a space and the wide
/// forms U+FF01 to U+FF5E (wide digits, letters, `:` and `@`) become their ASCII twins.
fn ascii_twin(c: char) -> Option<char> {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xFEE0),
        c if !c.is_ascii() && c.is_whitespace() => Some(' '),
        _ => None,
    }
}

/// The text the detectors read, and for each of its bytes the byte it came from in `text`
/// (one more entry at the end). The map is `None` when the text is not changed. Text of 4 GiB
/// or more is not changed either, so the map can use `u32`.
fn normalize(text: &str) -> (std::borrow::Cow<'_, str>, Option<Vec<u32>>) {
    if text.is_ascii()
        || text.len() >= u32::MAX as usize
        || !text.chars().any(|c| ascii_twin(c).is_some())
    {
        return (std::borrow::Cow::Borrowed(text), None);
    }
    let mut out = String::with_capacity(text.len());
    let mut map: Vec<u32> = Vec::with_capacity(text.len() + 1);
    for (i, c) in text.char_indices() {
        let twin = ascii_twin(c);
        let c2 = twin.unwrap_or(c);
        out.push(c2);
        for k in 0..c2.len_utf8() {
            let from = i + if twin.is_some() { 0 } else { k };
            map.push(u32::try_from(from).unwrap_or(u32::MAX));
        }
    }
    map.push(u32::try_from(text.len()).unwrap_or(u32::MAX));
    (std::borrow::Cow::Owned(out), Some(map))
}

// ---------------------------------------------------------------- spans

/// A finding. `start..end` is the whole sensitive span. `mask_start..mask_end` is the part
/// that `Standard` replaces. `strict_end` is where `Strict` stops, at or after `end`.
/// All offsets are in the normalized text.
struct Det {
    class: Class,
    start: usize,
    end: usize,
    mask_start: usize,
    mask_end: usize,
    strict_end: usize,
}

impl Det {
    fn whole(class: Class, start: usize, end: usize) -> Det {
        Det::masked(class, start, end, start, end)
    }

    fn masked(class: Class, start: usize, end: usize, mask_start: usize, mask_end: usize) -> Det {
        Det {
            class,
            start,
            end,
            mask_start,
            mask_end,
            strict_end: end,
        }
    }

    /// `Strict` takes the text up to `end` too.
    fn strict_to(mut self, end: usize) -> Det {
        self.strict_end = self.strict_end.max(end);
        self
    }
}

/// A replacement to apply. Hits do not overlap. Offsets are in the original text.
struct Hit {
    class: Class,
    start: usize,
    end: usize,
    repl: std::borrow::Cow<'static, str>,
    /// Classes of findings that were joined into this one, one bit each.
    also: u8,
}

/// Turns findings into non-overlapping replacements for the level.
///
/// The range that is replaced is the whole span at `Strict` and the mask range at `Standard`.
/// A finding inside another one is dropped. Two that overlap in part are joined and the
/// result is the fixed token of the first, so no part of either stays.
fn resolve(norm: &str, text: &str, map: Option<&[u32]>, dets: Vec<Det>, strict: bool) -> Vec<Hit> {
    let orig = |i: usize| -> usize {
        match map {
            None => i,
            Some(m) => m.get(i).map_or(text.len(), |&v| v as usize),
        }
    };
    let mut hits: Vec<Hit> = dets
        .into_iter()
        .filter_map(|d| {
            let (s, e, repl) = replacement(norm, &d, strict);
            let mut s = orig(s).min(text.len());
            // Keep every cut on a character boundary.
            while s > 0 && !text.is_char_boundary(s) {
                s -= 1;
            }
            let mut e = orig(e).min(text.len());
            while e < text.len() && !text.is_char_boundary(e) {
                e += 1;
            }
            (s < e).then_some(Hit {
                class: d.class,
                start: s,
                end: e,
                repl,
                also: 0,
            })
        })
        .collect();
    hits.sort_by_key(|h| (h.start, Reverse(h.end)));

    let mut out: Vec<Hit> = Vec::with_capacity(hits.len());
    for h in hits {
        match out.last_mut() {
            Some(cur) if h.start < cur.end => {
                if h.end > cur.end {
                    cur.end = h.end;
                    cur.repl = cur.class.token().into();
                    cur.also |= h.class.bit();
                }
            }
            _ => out.push(h),
        }
    }
    out
}

fn replacement(
    text: &str,
    d: &Det,
    strict: bool,
) -> (usize, usize, std::borrow::Cow<'static, str>) {
    if strict {
        return (d.start, d.strict_end, d.class.token().into());
    }
    if d.class == Class::Special {
        return (d.start, d.end, d.class.token().into());
    }
    let part = |s: usize, e: usize| text.get(s..e).unwrap_or_default();
    match d.class {
        Class::Secret => (d.mask_start, d.mask_end, d.class.token().into()),
        Class::Card => (
            d.start,
            d.end,
            mask_card(part(d.start, d.end)).map_or_else(|| d.class.token().into(), Into::into),
        ),
        Class::GovId => (
            d.mask_start,
            d.mask_end,
            keep_last(part(d.mask_start, d.mask_end), 4).into(),
        ),
        Class::Phone => (d.start, d.end, keep_last(part(d.start, d.end), 4).into()),
        Class::Address => (d.mask_start, d.mask_end, "***".into()),
        Class::Email => {
            let first = part(d.mask_start, d.mask_end)
                .chars()
                .next()
                .filter(|c| c.is_alphanumeric())
                .map(String::from)
                .unwrap_or_default();
            (d.mask_start, d.mask_end, format!("{first}***").into())
        }
        Class::Special => (d.start, d.end, d.class.token().into()),
    }
}

/// First 6 and last 4 digits, stars between. `None` when there are fewer than 11 digits.
fn mask_card(span: &str) -> Option<String> {
    let digits: Vec<char> = span.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 11 {
        return None;
    }
    let mut s = String::with_capacity(digits.len());
    for (i, c) in digits.iter().enumerate() {
        s.push(if i < 6 || i + 4 >= digits.len() {
            *c
        } else {
            '*'
        });
    }
    Some(s)
}

/// Every letter and digit becomes `*`, except the last `n`. Other characters stay.
fn keep_last(span: &str, n: usize) -> String {
    let total = span.chars().filter(char::is_ascii_alphanumeric).count();
    let mut seen = 0;
    span.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                seen += 1;
                if seen + n > total { c } else { '*' }
            } else {
                c
            }
        })
        .collect()
}

// ---------------------------------------------------------------- byte helpers

fn at(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

fn before(b: &[u8], i: usize) -> u8 {
    if i == 0 { 0 } else { at(b, i - 1) }
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn count_while(b: &[u8], from: usize, f: impl Fn(u8) -> bool) -> usize {
    b.get(from..)
        .map_or(0, |r| r.iter().take_while(|&&c| f(c)).count())
}

fn eq_ci(b: &[u8], i: usize, word: &str) -> bool {
    b.get(i..i + word.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(word.as_bytes()))
}

/// A number starts here and is not the tail of a longer token or number: the byte before is
/// not a letter or digit, and not `-`, `.` or `+` after a digit. A comma, a semicolon or a slash
/// counts as a separator between numbers, as in a CSV row or a date.
fn number_start_ok(b: &[u8], i: usize) -> bool {
    let p = before(b, i);
    if is_alnum(p) || p == b'_' {
        return false;
    }
    !(matches!(p, b'-' | b'.' | b'+') && before(b, i.saturating_sub(1)).is_ascii_digit() && i >= 2)
}

/// A number ends here and does not go on as a longer number or token.
fn number_end_ok(b: &[u8], end: usize) -> bool {
    let n = at(b, end);
    if is_alnum(n) || n == b'_' {
        return false;
    }
    !(matches!(n, b'-' | b'.') && at(b, end + 1).is_ascii_digit())
}

fn word_start_ok(b: &[u8], i: usize) -> bool {
    let p = before(b, i);
    !(is_alnum(p) || p == b'_')
}

fn find_sub(b: &[u8], from: usize, limit: usize, needle: &[u8]) -> Option<usize> {
    let end = from.saturating_add(limit).min(b.len());
    let hay = b.get(from..end)?;
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn is_hex(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(u8::is_ascii_hexdigit)
}

// ---------------------------------------------------------------- secrets: labels

/// Names that label a secret. Matched on the whole identifier before the separator, or on its
/// tail after `_`, `-` or a camelCase step, so `db_password` and `userPassword` match. An
/// identifier in capitals also matches on a plain tail, so `PGPASSWORD` does.
const LABELS: &[&str] = &[
    "api_key",
    "apikey",
    "authorization",
    "credential",
    "credentials",
    "jsessionid",
    "lmhash",
    "nt_hash",
    "nthash",
    "ntlm",
    "pass",
    "passcode",
    "passphrase",
    "passwd",
    "password",
    "password_hash",
    "passwordhash",
    "phpsessid",
    "private_key",
    "privatekey",
    "pw",
    "pw_hash",
    "pwd",
    "pwhash",
    "rootpw",
    "secret",
    "secret_access_key",
    "secret_key",
    "secretkey",
    "session_id",
    "sessionid",
    "token",
];

/// Values that are words, not secrets.
const NOT_VALUES: &[&str] = &[
    "changed", "empty", "hidden", "none", "null", "optional", "required", "reset", "unknown",
];

/// Schemes after `Authorization:`. Anything else is not read as a credential.
const AUTH_SCHEMES: &[&str] = &["basic", "bearer", "digest", "negotiate", "token"];

const IDENT_MAX: usize = 40;

/// Longest value read after a label. A longer run is cut. The sanitizer has already turned
/// runs of 64 or more base64 or hex characters into blob markers.
const VALUE_MAX: usize = 512;

/// Labels after which `Strict` takes the rest of the line, because a passphrase has words.
const PHRASE_MAX: usize = 100;

fn is_ident(c: u8) -> bool {
    is_alnum(c) || c == b'_' || c == b'-'
}

/// Labels that are common words. Their value has to look like a secret.
const WEAK_LABELS: &[&str] = &["credential", "credentials", "pass", "pw", "secret", "token"];

/// Labels that take a passphrase.
const PHRASE_LABELS: &[&str] = &["passcode", "passphrase", "passwd", "password"];

#[derive(Clone, Copy)]
struct LabelInfo {
    weak: bool,
    phrase: bool,
    auth: bool,
}

/// What the identifier is, when it is a secret label.
fn label_matches(orig: &[u8]) -> Option<LabelInfo> {
    let n = orig.len();
    if n == 0 || n > IDENT_MAX {
        return None;
    }
    let mut norm = [0u8; IDENT_MAX];
    for (d, &c) in norm.iter_mut().zip(orig) {
        *d = if c == b'-' {
            b'_'
        } else {
            c.to_ascii_lowercase()
        };
    }
    let norm = norm.get(..n).unwrap_or_default();
    let upper = !orig.iter().any(u8::is_ascii_lowercase);
    LABELS.iter().find_map(|label| {
        let l = label.as_bytes();
        let p = n.checked_sub(l.len())?;
        if norm.get(p..) != Some(l) {
            return None;
        }
        let weak = WEAK_LABELS.contains(label);
        let boundary = p == 0
            || at(norm, p - 1) == b'_'
            || (at(orig, p).is_ascii_uppercase() && at(orig, p - 1).is_ascii_lowercase())
            || (upper && !weak);
        boundary.then_some(LabelInfo {
            weak,
            phrase: PHRASE_LABELS.contains(label),
            auth: *label == "authorization",
        })
    })
}

/// A value that has a digit, a symbol or a capital after its first letter.
fn looks_like_secret(v: &[u8]) -> bool {
    v.iter()
        .enumerate()
        .any(|(i, c)| !c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_uppercase()))
}

/// Length of the run of bytes from `from` that match `f`, at most `cap`.
fn run_len(b: &[u8], from: usize, cap: usize, f: impl Fn(u8) -> bool) -> usize {
    b.get(from..)
        .map_or(0, |r| r.iter().take(cap).take_while(|&&c| f(c)).count())
}

/// The value after a separator at `j`: `(start, end, next, quoted)`. A quoted value may hold
/// spaces. `next` is after the closing quote. The scan reads at most [`VALUE_MAX`] bytes.
fn value_span(b: &[u8], j: usize) -> Option<(usize, usize, usize, bool)> {
    let mut p = j;
    while matches!(at(b, p), b' ' | b'\t') {
        p += 1;
    }
    let q = at(b, p);
    if q == b'"' || q == b'\'' {
        let s = p + 1;
        let mut e = s;
        while e < b.len() && e - s < QUOTED_MAX && at(b, e) != q && at(b, e) != b'\n' {
            e += 1;
        }
        if at(b, e) == q && e > s {
            return Some((s, e, e + 1, true));
        }
        p = s;
    }
    let s = p;
    let mut e = s + run_len(b, s, VALUE_MAX, |c| !is_ws(c));
    while e > s && matches!(at(b, e - 1), b',' | b';' | b'"' | b'\'') {
        e -= 1;
    }
    (e > s).then_some((s, e, e, false))
}

fn secret_value_ok(v: &[u8], min_len: usize) -> bool {
    if v.len() < min_len || at(v, 0) == b'[' {
        return false;
    }
    if v.iter()
        .all(|c| matches!(c, b'*' | b'x' | b'X' | b'.' | b'-' | b'_' | b'#'))
    {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    !NOT_VALUES.iter().any(|w| w.as_bytes() == lower.as_slice())
}

fn detect_labeled(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = at(b, i);
        if c != b':' && c != b'=' {
            i += 1;
            continue;
        }
        let (d, next) = labeled_at(b, i);
        dets.extend(d);
        i = next.max(i + 1);
    }
}

/// A secret label before the separator at `i`, and its value after it. Returns the finding and
/// where to go on. A value that is read and refused is skipped, so a run of refused values
/// costs one read each, not one read per separator.
fn labeled_at(b: &[u8], i: usize) -> (Option<Det>, usize) {
    let none = (None, i + 1);
    let mut j = i + 1;
    if (at(b, i) == b':' && at(b, j) == b'=') || (at(b, i) == b'=' && at(b, j) == b'>') {
        j += 1;
    }
    let mut k = i;
    while matches!(before(b, k), b' ' | b'\t') && i - k < 3 {
        k -= 1;
    }
    if matches!(before(b, k), b'"' | b'\'') {
        k -= 1;
    }
    let mut s = k;
    while s > 0 && is_ident(before(b, s)) && k - s <= IDENT_MAX {
        s -= 1;
    }
    let Some(info) = b.get(s..k).and_then(label_matches) else {
        return none;
    };
    // A placeholder is not read at all: `pass:[` repeated must not cost a run each.
    let mut p = j;
    while matches!(at(b, p), b' ' | b'\t') {
        p += 1;
    }
    if at(b, p) == b'[' {
        return none;
    }
    let Some((mut vs, mut ve, mut next, quoted)) = value_span(b, j) else {
        return none;
    };
    if info.auth {
        // `Authorization: Basic <credential>`: the scheme stays, the credential goes.
        let w = run_len(b, vs, 16, |c| c.is_ascii_alphabetic());
        let word = b.get(vs..vs + w).unwrap_or_default().to_ascii_lowercase();
        let known = AUTH_SCHEMES.iter().any(|s| s.as_bytes() == word.as_slice());
        if quoted || !known || at(b, vs + w) != b' ' {
            return (None, next.max(i + 1));
        }
        let mut q = vs + w;
        while at(b, q) == b' ' {
            q += 1;
        }
        let len = run_len(b, q, VALUE_MAX, |c| !is_ws(c));
        (vs, ve, next) = (q, q + len, q + len);
    }
    let Some(value) = b.get(vs..ve) else {
        return none;
    };
    let phrase_to = if info.phrase && !quoted {
        phrase_end(b, vs, ve)
    } else {
        ve
    };
    // A short first word is fine when a phrase follows: `passphrase: my long words`.
    let min_len = if phrase_to > ve { 1 } else { 3 };
    if !secret_value_ok(value, min_len) || (info.weak && !looks_like_secret(value)) {
        return (None, next.max(i + 1));
    }
    let mut det = Det::masked(Class::Secret, s, ve, vs, ve);
    if quoted {
        det = det.strict_to(next);
    } else {
        det = det.strict_to(phrase_to);
    }
    (Some(det), next)
}

/// Where a passphrase ends: the end of the line or of the sentence, at most [`PHRASE_MAX`]
/// bytes after the start of the value. `ve` when the value is one word.
fn phrase_end(b: &[u8], vs: usize, ve: usize) -> usize {
    if at(b, ve) != b' ' || matches!(before(b, ve), b'.' | b'!' | b'?') {
        return ve;
    }
    let mut q = ve;
    while q < b.len() && q - vs < PHRASE_MAX {
        let c = at(b, q);
        if c == b'\n'
            || (matches!(c, b'.' | b'!' | b'?') && (q + 1 >= b.len() || is_ws(at(b, q + 1))))
        {
            break;
        }
        q += 1;
    }
    while q > ve && at(b, q - 1) == b' ' {
        q -= 1;
    }
    q
}

// ---------------------------------------------------------------- secrets: token formats

const AWS_PREFIXES: &[&[u8]] = &[
    b"ABIA", b"ACCA", b"AGPA", b"AIDA", b"AIPA", b"AKIA", b"ANPA", b"ANVA", b"AROA", b"ASIA",
];

fn is_b64url(c: u8) -> bool {
    is_alnum(c) || c == b'-' || c == b'_'
}

/// An AWS key id at `i`: a prefix and 16 capitals or digits. The end of the 20 bytes is returned.
///
/// | Case | Read |
/// |---|---|
/// | At a word start and followed by no letter or digit | always |
/// | Any other case, prefix `AKIA`, `AROA`, `ABIA`, `AIPA`, `ANPA` or `ANVA` | always: a key glued to letters or followed by a secret key is still a key |
/// | Prefix `ASIA`, `ACCA`, `AGPA` or `AIDA` (ordinary words), glued before and followed by no letter or digit | when the 16 bytes hold a digit |
/// | Prefix `ASIA`, at a word start and followed by a letter or digit | when the 16 bytes hold a digit |
/// | Any other case of these four prefixes | never (`TOTALACCA2024REVENUE...`, `AGPAREPORT2024...`) |
///
/// A run of 32 or more hex digits (a digest) is never read in the cases that are not the first
/// one: `ACCA` is a hex word. The run is read to 70 bytes each way.
fn aws_id_at(b: &[u8], i: usize, glued: bool) -> Option<usize> {
    let rest = b.get(i..)?;
    let prefix: &[u8] = AWS_PREFIXES.iter().find(|p| rest.starts_with(p))?;
    let id = rest.get(..20)?;
    let body = id.get(4..)?;
    if !body
        .iter()
        .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return None;
    }
    let follows = is_alnum(at(b, i + 20));
    if !glued && !follows {
        return Some(i + 20);
    }
    if !matches!(prefix, b"ASIA" | b"ACCA" | b"AGPA" | b"AIDA") {
        return Some(i + 20);
    }
    let digit = body.iter().any(u8::is_ascii_digit);
    let read = match (glued, follows) {
        (true, false) => digit,
        (false, true) => prefix == b"ASIA" && digit,
        _ => false,
    };
    (read && !hex_run_around(b, i, id)).then_some(i + 20)
}

/// The 20 bytes `id` at `i` and the letters and digits around them are all hex digits, 32 or
/// more of them. Reads at most 70 bytes on each side.
fn hex_run_around(b: &[u8], i: usize, id: &[u8]) -> bool {
    if !id.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let side = |it: &mut dyn Iterator<Item = &u8>| {
        let run: Vec<u8> = it.take(70).take_while(|c| is_alnum(**c)).copied().collect();
        (run.len(), run.iter().all(u8::is_ascii_hexdigit))
    };
    let (left, left_hex) = side(&mut b.get(..i).unwrap_or_default().iter().rev());
    let (right, right_hex) = side(&mut b.get(i + 20..).unwrap_or_default().iter());
    left_hex && right_hex && left + 20 + right >= 32
}

/// Where a failed scan has shown that no later start can succeed, so a run is read once.
#[derive(Default)]
struct Dead {
    /// The end of a run in which a JWT scan failed: no later `eyJ` in it can start one.
    jwt: usize,
    /// The end of a run in which a glued `AIza` had no digit in its body: a later glued `AIza` in
    /// it has a suffix of that body, so it has no digit either.
    aiza: usize,
}

/// A secret that starts at `i`: `(finding, resume position)`. A failed scan resumes after the
/// run it read, or at the next byte with a [`Dead`] marker, so the cost stays linear.
///
/// Boundary rule. A distinctive prefix counts when letters, digits or `_` stand before it, because
/// a page that shows `abcAKIA...` leaks the key all the same: the AWS key id prefixes, `gh?_`,
/// `xox?-`, `glpat-`, `eyJ` (a JWT), `SG.` and `AIza` (glued, its body must also hold a digit,
/// which all but 1 in 400 real keys do, so a long CamelCase identifier is not a key). The AWS
/// prefixes that are also words follow the table of [`aws_id_at`]. A prefix
/// that is a plain word or the end of one keeps the boundary, because code and prose hold it:
/// `github_pat_` (`use_github_pat_for_login`), `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`
/// (`network_test_...`, `task_live_...`), `npm_` (`pnpm_...`), `sk-` (`risk-assessment-plan`) and
/// `Bearer` (`pallbearer`). Private key headers and password hashes start with `-` and `$`, which
/// no word holds, and have no boundary.
fn token_at(b: &[u8], i: usize, dead: &mut Dead) -> (Option<Det>, usize) {
    let skip = (None, i + 1);
    let c = at(b, i);
    let found = |s: usize, e: usize| (Some(Det::whole(Class::Secret, s, e)), e);
    if c == b'$' {
        // A failed scan resumes at the next byte: a key can follow a prefix that is not a hash.
        return match crypt_len(b, i) {
            Some(len) => found(i, i + len),
            None => skip,
        };
    }
    if c == b'-' {
        return match key_block(b, i) {
            Some(e) => found(i, e),
            None => skip,
        };
    }
    let glued = !word_start_ok(b, i);
    let rest = b.get(i..).unwrap_or_default();
    match c {
        b'A' => {
            if let Some(e) = aws_id_at(b, i, glued) {
                return found(i, e);
            }
            if rest.starts_with(b"AIza") {
                if glued && i < dead.aiza {
                    return skip;
                }
                let r = count_while(b, i + 4, is_b64url);
                let body = b.get(i + 4..i + 4 + r).unwrap_or_default();
                if r >= 35 {
                    if !glued || body.iter().any(u8::is_ascii_digit) {
                        return found(i, i + 4 + r);
                    }
                    dead.aiza = i + 4 + r;
                }
            }
            skip
        }
        b'e' if rest.starts_with(b"eyJ") => {
            if i < dead.jwt {
                return skip;
            }
            let r1 = count_while(b, i, is_b64url);
            let p = i + r1;
            if r1 >= 10 && at(b, p) == b'.' {
                let r2 = count_while(b, p + 1, is_b64url);
                let p2 = p + 1 + r2;
                if r2 >= 4 && at(b, p2) == b'.' {
                    let r3 = count_while(b, p2 + 1, is_b64url);
                    return found(i, p2 + 1 + r3);
                }
            }
            // An `eyJ` further on in this run ends at the same place and fails the same way. The
            // run itself is read again from its other prefixes, for a key glued inside it.
            dead.jwt = p;
            skip
        }
        b'g' => {
            if rest.starts_with(b"github_pat_") && !glued {
                let r = count_while(b, i + 11, |c| is_alnum(c) || c == b'_');
                if r >= 22 {
                    return found(i, i + 11 + r);
                }
            } else if rest.starts_with(b"glpat-") {
                let r = count_while(b, i + 6, is_b64url);
                if r >= 20 {
                    return found(i, i + 6 + r);
                }
            } else if rest.starts_with(b"gh")
                && matches!(at(b, i + 2), b'p' | b'o' | b'u' | b's' | b'r')
                && at(b, i + 3) == b'_'
            {
                let r = count_while(b, i + 4, is_alnum);
                if r >= 36 {
                    return found(i, i + 4 + r);
                }
            }
            skip
        }
        b'x' if rest.starts_with(b"xox")
            && matches!(at(b, i + 3), b'a' | b'b' | b'p' | b'r' | b's')
            && at(b, i + 4) == b'-' =>
        {
            let r = count_while(b, i + 5, |c| is_alnum(c) || c == b'-');
            if r >= 10 {
                return found(i, i + 5 + r);
            }
            skip
        }
        b'n' if rest.starts_with(b"npm_") && !glued => {
            let r = count_while(b, i + 4, is_alnum);
            if r >= 36 {
                return found(i, i + 4 + r);
            }
            skip
        }
        b'S' if rest.starts_with(b"SG.") => {
            let r1 = count_while(b, i + 3, is_b64url);
            let p = i + 3 + r1;
            if r1 >= 22 && at(b, p) == b'.' {
                let r2 = count_while(b, p + 1, is_b64url);
                if r2 >= 43 {
                    return found(i, p + 1 + r2);
                }
            }
            // The run holds no `SG.`, so reading on from the next byte stays linear and lets a key
            // glued inside the run be found.
            skip
        }
        b's' | b'r' => {
            for p in [&b"sk_live_"[..], b"sk_test_", b"rk_live_", b"rk_test_"] {
                if rest.starts_with(p) && !glued {
                    let r = count_while(b, i + p.len(), is_alnum);
                    if r >= 16 {
                        return found(i, i + p.len() + r);
                    }
                }
            }
            if rest.starts_with(b"sk-") && !glued {
                let r = count_while(b, i + 3, is_b64url);
                if r >= 20 {
                    return found(i, i + 3 + r);
                }
            }
            skip
        }
        b'B' | b'b' if eq_ci(b, i, "bearer") && at(b, i + 6) == b' ' && !glued => {
            let r = count_while(b, i + 7, |c| {
                is_alnum(c) || matches!(c, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
            });
            if r >= 16 {
                let e = i + 7 + r;
                return (Some(Det::masked(Class::Secret, i, e, i + 7, e)), e);
            }
            skip
        }
        _ => skip,
    }
}

/// A private key block from its header to its end marker. Without an end marker the block
/// ends at a blank line or after [`KEY_BLOCK_MAX`] bytes.
fn key_block(b: &[u8], i: usize) -> Option<usize> {
    if !b.get(i..)?.starts_with(b"-----BEGIN ") {
        return None;
    }
    let close = find_sub(b, i + 11, 48, b"-----")?;
    let label = b.get(i + 11..close)?;
    if !label.windows(11).any(|w| w == b"PRIVATE KEY") {
        return None;
    }
    let header_end = close + 5;
    if let Some(q) = find_sub(b, header_end, KEY_BLOCK_MAX, b"-----END ") {
        let tail = find_sub(b, q + 9, 48, b"-----").map_or(q + 9, |t| t + 5);
        return Some(tail);
    }
    let blank = find_sub(b, header_end, KEY_BLOCK_MAX, b"\n\n");
    Some(blank.unwrap_or_else(|| (header_end + KEY_BLOCK_MAX).min(b.len())))
}

/// Length of a password hash that starts with `$` at `i`: bcrypt, md5-crypt, apr1, sha-crypt,
/// yescrypt and argon2. It reads at most 200 bytes, and stops at the seventh `$` (the longest
/// hash has five), so the work of one start is bounded by a few `$` further on and a flood of `$`
/// costs a small multiple of its length. A `None` makes the caller read on from the next byte,
/// because a key can follow a prefix that is no hash.
fn crypt_len(b: &[u8], i: usize) -> Option<usize> {
    let id_len = run_len(b, i + 1, 9, is_alnum);
    if id_len == 0 || id_len > 8 || at(b, i + 1 + id_len) != b'$' {
        return None;
    }
    let is_crypt =
        |c: u8| is_alnum(c) || matches!(c, b'.' | b'/' | b'$' | b'=' | b',' | b'+' | b'-' | b'_');
    let mut dollars = 0;
    let run = b.get(i..).map_or(0, |r| {
        r.iter()
            .take(200)
            .take_while(|&&c| {
                dollars += usize::from(c == b'$');
                dollars <= 6 && is_crypt(c)
            })
            .count()
    });
    let r = b.get(i..i + run)?;
    let segs: Vec<&[u8]> = r.split(|&c| c == b'$').collect();
    let n = segs.len();
    let (Some(&id), Some(&last)) = (segs.get(1), segs.last()) else {
        return None;
    };
    let b64 = |s: &[u8], n: usize| {
        s.len() >= n
            && s.iter()
                .take(n)
                .all(|&c| is_alnum(c) || c == b'.' || c == b'/')
    };
    let want = match id {
        [b'2', b'a' | b'b' | b'x' | b'y'] => {
            let cost = segs.get(2).copied().unwrap_or_default();
            (n == 4 && cost.len() == 2 && cost.iter().all(u8::is_ascii_digit) && b64(last, 53))
                .then_some(53)
        }
        b"1" | b"apr1" => {
            let salt = segs.get(2).map_or(usize::MAX, |s| s.len());
            (n == 4 && salt <= 8 && b64(last, 22)).then_some(22)
        }
        b"5" => ((n == 4 || n == 5) && b64(last, 43)).then_some(43),
        b"6" => ((n == 4 || n == 5) && b64(last, 86)).then_some(86),
        b"y" => (n == 5 && b64(last, 43)).then_some(43),
        _ if id.starts_with(b"argon2") => (n >= 5 && last.len() >= 16).then_some(last.len()),
        _ => None,
    };
    let want = want?;
    let head: usize = segs.iter().take(n - 1).map(|s| s.len() + 1).sum();
    Some(head + want)
}

fn detect_tokens(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    let mut dead = Dead::default();
    while i < b.len() {
        if matches!(
            at(b, i),
            b'A' | b'e' | b'-' | b'$' | b'g' | b'x' | b's' | b'r' | b'B' | b'b' | b'n' | b'S'
        ) {
            let (d, next) = token_at(b, i, &mut dead);
            dets.extend(d);
            i = next.max(i + 1);
        } else {
            i += 1;
        }
    }
}

// ---------------------------------------------------------------- secrets: hash lines

/// Names in `name:hex` lines that are not account names.
const NOT_ACCOUNTS: &[&str] = &[
    "build", "checksum", "commit", "digest", "etag", "hash", "hex", "id", "image", "object",
    "parent", "ref", "rev", "revision", "tag", "tree", "uuid",
];

fn is_account_name(name: &[u8]) -> bool {
    if name.is_empty()
        || name.len() > 64
        || !name
            .iter()
            .all(|&c| is_alnum(c) || matches!(c, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    !(lower.starts_with(b"sha")
        || lower.starts_with(b"md5")
        || lower.starts_with(b"blake")
        || NOT_ACCOUNTS
            .iter()
            .any(|w| w.as_bytes() == lower.as_slice()))
}

/// Lines that hold a bare `user:hash` or a `pwdump` record. The whole line is the finding.
fn detect_hash_lines(text: &str, dets: &mut Vec<Det>) {
    let mut off = 0;
    for line in text.split('\n') {
        let start = off;
        off += line.len() + 1;
        let t = line.trim_matches(|c| matches!(c, ' ' | '\t' | '\r'));
        if t.len() < 8 || t.len() > 300 || t.bytes().any(is_ws) {
            continue;
        }
        let lead = line.len() - line.trim_start_matches([' ', '\t']).len();
        let tb = t.as_bytes();
        let parts: Vec<&[u8]> = tb.split(|&c| c == b':').collect();
        let pwdump = parts.len() >= 4
            && parts
                .get(1)
                .is_some_and(|p| (1..=10).contains(&p.len()) && p.iter().all(u8::is_ascii_digit))
            && parts.get(2).is_some_and(|p| p.len() == 32 && is_hex(p))
            && parts.get(3).is_some_and(|p| p.len() == 32 && is_hex(p))
            && parts
                .first()
                .is_some_and(|p| !p.is_empty() && p.len() <= 64);
        let user_hash = parts.len() == 2
            && parts.first().is_some_and(|p| is_account_name(p))
            && parts.get(1).is_some_and(|h| {
                (matches!(h.len(), 32 | 40 | 56 | 64 | 96 | 128) && is_hex(h))
                    || (at(h, 0) == b'$' && crypt_len(h, 0) == Some(h.len()))
            });
        if pwdump || user_hash {
            dets.push(Det::whole(
                Class::Secret,
                start + lead,
                start + lead + t.len(),
            ));
        }
    }
}

// ---------------------------------------------------------------- credentials in URLs

/// Longest `user:password@host` part read after `://`.
const USERINFO_MAX: usize = 256;
const USER_MAX: usize = 64;

fn is_host_char(c: u8) -> bool {
    is_alnum(c) || matches!(c, b'.' | b'-' | b'[' | b']' | b':' | b'_')
}

/// Finds `scheme://user:password@host`. The password may hold any character but white space.
/// With several `@` the last one that has a host after it ends the password. The finding covers
/// `user:password`, and `Standard` masks the password only. Returns the position of every `@`
/// inside the credentials, so the email scan skips them. A part that was read is not read
/// again, so the cost is linear.
fn detect_url_userinfo(text: &str, dets: &mut Vec<Det>) -> Vec<usize> {
    let b = text.as_bytes();
    let mut ats = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if at(b, i) != b':' || at(b, i + 1) != b'/' || at(b, i + 2) != b'/' {
            i += 1;
            continue;
        }
        let p = i + 3;
        // The part ends at white space, at the next `://` or after the cap.
        let mut tl = 0;
        while tl < USERINFO_MAX && p + tl < b.len() {
            let c = at(b, p + tl);
            if is_ws(c) || (c == b':' && at(b, p + tl + 1) == b'/' && at(b, p + tl + 2) == b'/') {
                break;
            }
            tl += 1;
        }
        i = p + tl.max(1);
        if !is_alnum(before(b, p - 3)) {
            continue;
        }
        let Some(tok) = b.get(p..p + tl) else {
            continue;
        };
        if let Some((d, found)) = userinfo_in(tok, p) {
            dets.push(d);
            ats.extend(found);
        }
    }
    ats
}

/// The credentials in the part that follows `://`. `base` is where the part starts in the text.
fn userinfo_in(tok: &[u8], base: usize) -> Option<(Det, Vec<usize>)> {
    if tok.starts_with(b"[redacted:") {
        return None;
    }
    let c = tok
        .iter()
        .position(|&c| matches!(c, b':' | b'/' | b'@' | b'?' | b'#'))?;
    if c == 0 || c > USER_MAX || at(tok, c) != b':' {
        return None;
    }
    let pw = tok.get(c + 1..)?;
    if pw.starts_with(b"[redacted:") {
        return None;
    }
    // `host:8080/path` is a port, not a password.
    let digits = pw.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 && (digits == pw.len() || matches!(at(pw, digits), b'/' | b'?' | b'#')) {
        return None;
    }
    let a = tok.iter().enumerate().rev().find_map(|(k, &ch)| {
        if ch != b'@' || k < c + 2 {
            return None;
        }
        let host = tok.get(k + 1..)?;
        let n = host
            .iter()
            .take_while(|&&h| !matches!(h, b'/' | b'?' | b'#'))
            .count();
        let seg = host.get(..n)?;
        (!seg.is_empty() && seg.iter().all(|&h| is_host_char(h))).then_some(k)
    })?;
    let found = tok
        .iter()
        .enumerate()
        .skip(c + 1)
        .take(a - c)
        .filter(|&(_, &ch)| ch == b'@')
        .map(|(k, _)| base + k)
        .collect();
    Some((
        Det::masked(Class::Secret, base, base + a, base + c + 1, base + a),
        found,
    ))
}

// ---------------------------------------------------------------- emails

fn is_local_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

fn is_domain_char(c: char) -> bool {
    c.is_alphanumeric() || c == '.' || c == '-'
}

/// An email around the `@` at byte `a`: `(local start, domain end)`. Letters and digits of any
/// script count, so `josé@example.com` is one email.
fn email_at(text: &str, a: usize) -> Option<(usize, usize)> {
    let mut ls = a;
    for (n, (k, c)) in text.get(..a)?.char_indices().rev().enumerate() {
        if !is_local_char(c) || n >= 2 * LOCAL_MAX {
            break;
        }
        ls = k;
    }
    while let Some(c) = text.get(ls..a)?.chars().next() {
        if c.is_alphanumeric() {
            break;
        }
        ls += c.len_utf8();
    }
    if ls == a || text.get(ls..a)?.chars().count() > LOCAL_MAX {
        return None;
    }
    let tail = text.get(a + 1..)?;
    let mut de = a + 1;
    for (k, c) in tail.char_indices() {
        if !is_domain_char(c) || k > DOMAIN_MAX + 1 {
            break;
        }
        de = a + 1 + k + c.len_utf8();
    }
    while de > a + 1 && matches!(text.as_bytes().get(de - 1), Some(b'.' | b'-')) {
        de -= 1;
    }
    let domain = text.get(a + 1..de)?;
    if domain.len() < 3 || domain.len() > DOMAIN_MAX {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let tld = labels.last()?;
    let ok = labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
        && tld.chars().count() >= 2
        && tld.chars().all(char::is_alphabetic);
    ok.then_some((ls, de))
}

fn looks_like_email(v: &[u8]) -> bool {
    v.iter()
        .position(|&c| c == b'@')
        .is_some_and(|p| p > 0 && v.get(p..).is_some_and(|r| r.contains(&b'.')))
}

/// Longest password read after an email.
const DUMP_VALUE_MAX: usize = 128;

/// A password right after an email, as in `name@host.example:secret`. `;` and `|` count
/// only when the email starts the line. Reads at most [`DUMP_VALUE_MAX`] + 1 bytes.
fn dump_value(b: &[u8], ls: usize, de: usize) -> Option<(usize, usize)> {
    let sep = at(b, de);
    match sep {
        b':' => {}
        b';' | b'|' if ls == 0 || is_ws(before(b, ls)) => {}
        _ => return None,
    }
    let vs = de + 1;
    let run = run_len(b, vs, DUMP_VALUE_MAX + 1, |c| {
        !is_ws(c) && c != b'"' && c != b'\'' && c != b'<'
    });
    if run > DUMP_VALUE_MAX {
        return None;
    }
    let mut ve = vs + run;
    while ve > vs && matches!(at(b, ve - 1), b',' | b';' | b')' | b']' | b'.') {
        ve -= 1;
    }
    let v = b.get(vs..ve)?;
    let port = v.len() <= 5 && v.iter().all(u8::is_ascii_digit);
    (v.len() >= 3 && !port && !v.starts_with(b"//") && at(v, 0) != b'[' && !looks_like_email(v))
        .then_some((vs, ve))
}

fn detect_emails(text: &str, domains: &[String], userinfo_at: &[usize], dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if at(b, i) != b'@' || userinfo_at.binary_search(&i).is_ok() {
            i += 1;
            continue;
        }
        let Some((ls, de)) = email_at(text, i) else {
            i += 1;
            continue;
        };
        let domain = text.get(i + 1..de).unwrap_or_default().to_lowercase();
        let ours = domains.iter().any(|d| {
            domain == *d
                || domain
                    .strip_suffix(d.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        });
        let mut next = de;
        match (dump_value(b, ls, de), ours) {
            (Some((vs, ve)), true) => {
                dets.push(Det::whole(Class::Secret, vs, ve));
                next = ve;
            }
            (Some((_, ve)), false) => {
                dets.push(Det::whole(Class::Secret, ls, ve));
                next = ve;
            }
            (None, true) => {}
            (None, false) => dets.push(Det::masked(Class::Email, ls, de, ls, i)),
        }
        i = next.max(i + 1);
    }
}

// ---------------------------------------------------------------- payment cards

/// The Luhn check over ASCII digits. `d` must hold digits only.
pub(crate) fn luhn_ok(d: &[u8]) -> bool {
    let mut sum = 0u32;
    for (k, &c) in d.iter().rev().enumerate() {
        let mut v = u32::from(c - b'0');
        if !k.is_multiple_of(2) {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// The number is in a known issuer range and has a length that issuer uses.
fn brand_ok(d: &[u8]) -> bool {
    let n = d.len();
    let num = |k: usize| -> u32 {
        d.iter()
            .take(k)
            .fold(0u32, |a, &c| a * 10 + u32::from(c - b'0'))
    };
    let (p1, p2, p3, p4, p6) = (num(1), num(2), num(3), num(4), num(6));
    let visa = p1 == 4 && matches!(n, 13 | 16 | 19);
    let mastercard = n == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4));
    let amex = n == 15 && matches!(p2, 34 | 37);
    let discover = (16..=19).contains(&n)
        && (p4 == 6011
            || (644..=649).contains(&p3)
            || p2 == 65
            || (622_126..=622_925).contains(&p6));
    let unionpay = (16..=19).contains(&n) && p2 == 62;
    let diners =
        (14..=19).contains(&n) && ((300..=305).contains(&p3) || matches!(p2, 36 | 38 | 39));
    let jcb = (16..=19).contains(&n) && (3528..=3589).contains(&p4);
    let maestro = (13..=19).contains(&n)
        && matches!(p4, 5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761..=6763);
    visa || mastercard || amex || discover || unionpay || diners || jcb || maestro
}

fn card_shape(lens: &[usize]) -> bool {
    match lens {
        [_] => true,
        [4, 6, 5] | [4, 6, 4] => true,
        [head @ .., last] => {
            head.len() >= 2 && head.iter().all(|&l| l == 4) && (1..=4).contains(last)
        }
        [] => false,
    }
}

fn card_sep(c: u8) -> bool {
    matches!(c, b' ' | b'-' | b',' | b';' | b'/')
}

/// A card starts here: not the tail of a longer token, not the decimals of a number.
fn card_start_ok(b: &[u8], i: usize) -> bool {
    let p = before(b, i);
    !(is_alnum(p) || p == b'_' || (p == b'.' && i >= 2 && before(b, i - 1).is_ascii_digit()))
}

/// A card ends here: not followed by a letter or by decimals.
fn card_end_ok(b: &[u8], end: usize) -> bool {
    let n = at(b, end);
    !(is_alnum(n) || n == b'_' || (n == b'.' && at(b, end + 1).is_ascii_digit()))
}

/// The card that starts with the digit group at `start` (`first` digits long): the shortest
/// run of whole groups, joined by one separator each, that has a card length and shape and
/// passes the issuer range and the Luhn check. Returns where it ends. Reads at most 19 digits.
fn card_window(b: &[u8], start: usize, first: usize) -> Option<usize> {
    let mut lens = [0usize; 19];
    *lens.first_mut()? = first;
    let mut n = 1;
    let mut digits = first;
    let mut p = start + first;
    let mut from = [start; 19];
    loop {
        if (13..=19).contains(&digits)
            && card_end_ok(b, p)
            && card_shape(lens.get(..n)?)
            && card_digits_ok(b, from.get(..n)?, lens.get(..n)?)
            && !(n == 4
                && first == 4
                && lens.iter().take(4).all(|&l| l == 4)
                && !whole_cards(b, start, p))
        {
            return Some(p);
        }
        if !(card_sep(at(b, p)) && at(b, p + 1).is_ascii_digit()) {
            return None;
        }
        let l = count_while(b, p + 1, |c| c.is_ascii_digit());
        if digits + l > 19 {
            return None;
        }
        *lens.get_mut(n)? = l;
        *from.get_mut(n)? = p + 1;
        n += 1;
        digits += l;
        p += 1 + l;
    }
}

/// The window `start..end` is 4 groups of 4 digits. It counts as a card unless it is part of a
/// run of groups of 4, joined by the same separator, that is not a whole number of cards: 20
/// digits are a tracking number, not a card and a quarter.
fn whole_cards(b: &[u8], start: usize, end: usize) -> bool {
    // Only the nearest groups are counted, so a long run costs a fixed amount.
    const LOOK: usize = 8;
    let sep = at(b, start + 4);
    let mut extra = 0;
    let mut p = start;
    while extra < LOOK
        && p >= 5
        && before(b, p) == sep
        && b.get(p - 5..p - 1)
            .is_some_and(|g| g.iter().all(u8::is_ascii_digit))
        && !before(b, p - 5).is_ascii_digit()
    {
        extra += 1;
        p -= 5;
    }
    let mut q = end;
    let mut after = 0;
    while after < LOOK && at(b, q) == sep && count_while(b, q + 1, |c| c.is_ascii_digit()) == 4 {
        after += 1;
        q += 5;
    }
    let extra = extra + after;
    extra % 4 == 0
}

fn card_digits_ok(b: &[u8], from: &[usize], lens: &[usize]) -> bool {
    let mut d = [0u8; 19];
    let mut k = 0;
    for (&s, &l) in from.iter().zip(lens) {
        for j in 0..l {
            if let Some(slot) = d.get_mut(k) {
                *slot = at(b, s + j);
            }
            k += 1;
        }
    }
    d.get(..k).is_some_and(|d| brand_ok(d) && luhn_ok(d))
}

/// Finds a card at every digit group, so a card next to other numbers (an expiry date, a
/// code, a CSV field, another card) is found too. A window that starts inside a card found
/// before is tried as well. If it passes, the two findings are joined.
fn detect_cards(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !at(b, i).is_ascii_digit() {
            i += 1;
            continue;
        }
        let l0 = count_while(b, i, |c| c.is_ascii_digit());
        // Issuer ranges start with 2 to 6. A card is one group or starts with a group of 4.
        if (b'2'..=b'6').contains(&at(b, i))
            && (l0 == 4 || (13..=19).contains(&l0))
            && card_start_ok(b, i)
            && let Some(end) = card_window(b, i, l0)
        {
            dets.push(Det::whole(Class::Card, i, end));
        }
        i += l0;
    }
}

// ---------------------------------------------------------------- government ids

fn digits_at(b: &[u8], i: usize, n: usize) -> bool {
    (0..n).all(|k| at(b, i + k).is_ascii_digit())
}

fn num_at(b: &[u8], i: usize, n: usize) -> u32 {
    (0..n).fold(0, |a, k| a * 10 + u32::from(at(b, i + k) - b'0'))
}

/// Words near an SSN that make a bare number an SSN.
fn ssn_context(b: &[u8], start: usize) -> bool {
    let from = start.saturating_sub(CONTEXT_BACK);
    let Some(w) = b.get(from..start) else {
        return false;
    };
    // Context counts only on the same line.
    let w = w
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(w, |p| w.get(p + 1..).unwrap_or_default());
    ["ssn", "social sec", "soc sec", "ss#", "ss #", "ss no"]
        .iter()
        .any(|n| {
            w.windows(n.len())
                .any(|x| x.eq_ignore_ascii_case(n.as_bytes()))
        })
}

fn detect_ssn(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !at(b, i).is_ascii_digit() {
            i += 1;
            continue;
        }
        let g = count_while(b, i, |c| c.is_ascii_digit());
        if number_start_ok(b, i) {
            let sep = at(b, i + 3);
            let (end, dashed) = if g == 3
                && matches!(sep, b'-' | b' ')
                && digits_at(b, i + 4, 2)
                && at(b, i + 6) == sep
                && digits_at(b, i + 7, 4)
                && !at(b, i + 11).is_ascii_digit()
            {
                (i + 11, sep == b'-')
            } else if g == 9 {
                (i + 9, false)
            } else {
                (0, false)
            };
            if end > 0 && number_end_ok(b, end) {
                let area = num_at(b, i, 3);
                let (group, serial) = if end - i == 9 {
                    (num_at(b, i + 3, 2), num_at(b, i + 5, 4))
                } else {
                    (num_at(b, i + 4, 2), num_at(b, i + 7, 4))
                };
                let valid = area != 0 && area != 666 && area < 900 && group != 0 && serial != 0;
                if valid && (dashed || ssn_context(b, i)) {
                    dets.push(Det::whole(Class::GovId, i, end));
                }
            }
        }
        i += g;
    }
}

fn nino_at(b: &[u8], i: usize) -> Option<usize> {
    let (l1, l2) = (at(b, i), at(b, i + 1));
    let first_ok =
        l1.is_ascii_uppercase() && !matches!(l1, b'D' | b'F' | b'I' | b'Q' | b'U' | b'V');
    let second_ok =
        l2.is_ascii_uppercase() && !matches!(l2, b'D' | b'F' | b'I' | b'O' | b'Q' | b'U' | b'V');
    if !first_ok || !second_ok {
        return None;
    }
    if matches!(
        [l1, l2],
        [b'B', b'G']
            | [b'G', b'B']
            | [b'N', b'K']
            | [b'K', b'N']
            | [b'T', b'N']
            | [b'N', b'T']
            | [b'Z', b'Z']
    ) {
        return None;
    }
    let mut p = i + 2;
    if at(b, p) == b' ' {
        p += 1;
    }
    for pair in 0..3 {
        if !digits_at(b, p, 2) {
            return None;
        }
        p += 2;
        if pair < 2 && at(b, p) == b' ' {
            p += 1;
        }
    }
    if at(b, p) == b' ' {
        p += 1;
    }
    (matches!(at(b, p), b'A'..=b'D') && !is_alnum(at(b, p + 1))).then_some(p + 1)
}

fn detect_nino(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if at(b, i).is_ascii_uppercase()
            && word_start_ok(b, i)
            && let Some(end) = nino_at(b, i)
        {
            dets.push(Det::whole(Class::GovId, i, end));
            i = end;
            continue;
        }
        i += 1;
    }
}

/// IBAN length by country.
fn iban_len(cc: [u8; 2]) -> Option<usize> {
    let s = std::str::from_utf8(&cc).ok()?;
    Some(match s {
        "NO" => 15,
        "BE" => 16,
        "DK" | "FI" | "FO" | "GL" | "NL" => 18,
        "MK" | "SI" => 19,
        "AT" | "BA" | "EE" | "KZ" | "LT" | "LU" | "XK" => 20,
        "CH" | "HR" | "LI" | "LV" => 21,
        "BG" | "BH" | "DE" | "GB" | "GE" | "IE" | "ME" | "RS" | "VA" => 22,
        "AE" | "GI" | "IL" | "IQ" | "TL" => 23,
        "AD" | "CZ" | "ES" | "MD" | "PK" | "RO" | "SA" | "SE" | "SK" | "TN" | "VG" => 24,
        "PT" | "ST" => 25,
        "IS" | "TR" => 26,
        "FR" | "GR" | "IT" | "MC" | "MR" | "SM" => 27,
        "AL" | "AZ" | "BY" | "CY" | "DO" | "GT" | "HU" | "LB" | "PL" | "SV" => 28,
        "BR" | "EG" | "PS" | "QA" | "UA" => 29,
        "JO" | "KW" | "MU" => 30,
        "MT" | "SC" => 31,
        "LC" => 32,
        _ => return None,
    })
}

fn iban_at(b: &[u8], i: usize) -> Option<usize> {
    let len = iban_len([at(b, i), at(b, i + 1)])?;
    if !(at(b, i + 2).is_ascii_digit() && at(b, i + 3).is_ascii_digit()) {
        return None;
    }
    let mut chars: Vec<u8> = Vec::with_capacity(len);
    let mut p = i;
    while chars.len() < len {
        let c = at(b, p);
        if c.is_ascii_uppercase() || c.is_ascii_digit() {
            chars.push(c);
            p += 1;
        } else if c == b' ' && !chars.is_empty() && p > i {
            p += 1;
        } else {
            return None;
        }
    }
    if is_alnum(at(b, p)) {
        return None;
    }
    let mut rem = 0u32;
    for &c in chars.iter().skip(4).chain(chars.iter().take(4)) {
        rem = if c.is_ascii_digit() {
            (rem * 10 + u32::from(c - b'0')) % 97
        } else {
            (rem * 100 + u32::from(c - b'A') + 10) % 97
        };
    }
    (rem == 1).then_some(p)
}

fn detect_iban(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if at(b, i).is_ascii_uppercase()
            && word_start_ok(b, i)
            && let Some(end) = iban_at(b, i)
        {
            dets.push(Det::whole(Class::GovId, i, end));
            i = end;
            continue;
        }
        i += 1;
    }
}

/// A number after the word `passport`, with an optional `no.`, `number` or `#` and a colon.
fn passport_at(b: &[u8], i: usize) -> Option<(usize, usize)> {
    if !eq_ci(b, i, "passport") || is_alnum(at(b, i + 8)) {
        return None;
    }
    let mut p = i + 8;
    for _ in 0..3 {
        while at(b, p) == b' ' {
            p += 1;
        }
        let mut hit = false;
        for w in ["number", "num", "no", "nr", "id"] {
            if eq_ci(b, p, w) && !is_alnum(at(b, p + w.len())) {
                p += w.len();
                hit = true;
                break;
            }
        }
        if at(b, p) == b'.' {
            p += 1;
            hit = true;
        }
        if matches!(at(b, p), b':' | b'=' | b'#') {
            p += 1;
            hit = true;
        }
        if !hit {
            break;
        }
    }
    while at(b, p) == b' ' {
        p += 1;
    }
    let r = count_while(b, p, |c| c.is_ascii_uppercase() || c.is_ascii_digit());
    let v = b.get(p..p + r)?;
    ((6..=9).contains(&r) && v.iter().any(u8::is_ascii_digit) && !is_alnum(at(b, p + r)))
        .then_some((p, p + r))
}

fn detect_passport(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if matches!(at(b, i), b'p' | b'P')
            && word_start_ok(b, i)
            && let Some((vs, ve)) = passport_at(b, i)
        {
            dets.push(Det::masked(Class::GovId, i, ve, vs, ve));
            i = ve;
            continue;
        }
        i += 1;
    }
}

// ---------------------------------------------------------------- phone numbers

fn is_phone_sep(c: u8) -> bool {
    matches!(c, b' ' | b'-' | b'.')
}

/// North American: `(415) 555-0132`, `415-555-0132`, `+1 415 555 0132`, `1-415-555-0132`.
/// Area code and exchange start with 2 to 9.
fn nanp_at(b: &[u8], i: usize) -> Option<usize> {
    let mut p = i;
    if at(b, p) == b'+' {
        if at(b, p + 1) != b'1' {
            return None;
        }
        p += 2;
        if is_phone_sep(at(b, p)) {
            p += 1;
        }
    } else if at(b, p) == b'1' && is_phone_sep(at(b, p + 1)) {
        p += 2;
    }
    let paren = at(b, p) == b'(';
    if paren {
        p += 1;
    }
    if !digits_at(b, p, 3) || !(b'2'..=b'9').contains(&at(b, p)) {
        return None;
    }
    p += 3;
    if paren {
        if at(b, p) != b')' {
            return None;
        }
        p += 1;
        if is_phone_sep(at(b, p)) {
            p += 1;
        }
    } else {
        if !is_phone_sep(at(b, p)) {
            return None;
        }
        p += 1;
    }
    if !digits_at(b, p, 3) || !(b'2'..=b'9').contains(&at(b, p)) {
        return None;
    }
    p += 3;
    if !is_phone_sep(at(b, p)) || !digits_at(b, p + 1, 4) {
        return None;
    }
    Some(p + 5)
}

/// Digit groups from `i`, which is at a digit, joined by a separator. Parentheses may sit
/// next to the separator when `parens` is set. Stops before a group that would go over
/// `max_digits`. Returns the end, the digit count and the number of separators and
/// parentheses. `None` when the first group alone is too long.
fn digit_groups(
    b: &[u8],
    i: usize,
    max_digits: usize,
    parens: bool,
) -> Option<(usize, usize, usize)> {
    let mut p = i;
    let mut digits = 0;
    let mut end = i;
    let mut seps = 0;
    let mut pending = 0;
    loop {
        let g = count_while(b, p, |c| c.is_ascii_digit());
        if g == 0 {
            break;
        }
        if digits + g > max_digits {
            if digits == 0 {
                return None;
            }
            break;
        }
        digits += g;
        p += g;
        end = p;
        seps += pending;
        let mut q = p;
        let mut k = 0;
        if parens && at(b, q) == b')' {
            q += 1;
            k += 1;
        }
        if is_phone_sep(at(b, q)) {
            q += 1;
            k += 1;
        }
        if parens && at(b, q) == b'(' {
            q += 1;
            k += 1;
        }
        if k == 0 || !at(b, q).is_ascii_digit() {
            break;
        }
        pending = k;
        p = q;
    }
    Some((end, digits, seps))
}

/// `+` then 8 to 15 digits, in groups or not.
fn international_at(b: &[u8], i: usize) -> Option<usize> {
    if at(b, i) != b'+' || !(b'1'..=b'9').contains(&at(b, i + 1)) {
        return None;
    }
    let (end, digits, _) = digit_groups(b, i + 1, 15, true)?;
    (8..=15).contains(&digits).then_some(end)
}

/// National numbers that start with a single `0`: a first group of 3 to 5 digits, then groups
/// of 3 to 7, 10 or 11 digits in all (`020 7946 0958`, `07911 123456`). Groups of two digits
/// are not read, so `01.02.2024 10:30` and `01 02 03 04 05` are not phone numbers. Digits
/// after the 11th are left out.
fn national_at(b: &[u8], i: usize) -> Option<usize> {
    let paren = at(b, i) == b'(';
    let z = if paren { i + 1 } else { i };
    if at(b, z) != b'0' || !(b'1'..=b'9').contains(&at(b, z + 1)) {
        return None;
    }
    let g0 = count_while(b, z, |c| c.is_ascii_digit());
    if !(3..=5).contains(&g0) {
        return None;
    }
    let mut p = z + g0;
    let mut sep_required = true;
    if paren {
        if at(b, p) != b')' {
            return None;
        }
        p += 1;
        sep_required = false;
    }
    let mut digits = g0;
    let mut best = None;
    loop {
        let mut q = p;
        if is_phone_sep(at(b, q)) {
            q += 1;
        } else if sep_required {
            break;
        }
        sep_required = true;
        let g = count_while(b, q, |c| c.is_ascii_digit());
        if !(3..=7).contains(&g) || digits + g > 11 {
            break;
        }
        digits += g;
        p = q + g;
        if digits >= 10 {
            best = Some(p);
        }
    }
    best
}

/// A `*` comes right before the number. It is what is left of a masked number, so reading the
/// rest again would change the text a second time.
fn mask_before(b: &[u8], start: usize) -> bool {
    let p = before(b, start);
    p == b'*' || (is_phone_sep(p) && start >= 2 && before(b, start - 1) == b'*')
}

fn detect_phones(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = at(b, i);
        if c.is_ascii_digit() || c == b'+' || c == b'(' {
            if number_start_ok(b, i) {
                let end = nanp_at(b, i)
                    .or_else(|| international_at(b, i))
                    .or_else(|| national_at(b, i));
                if let Some(end) = end.filter(|&e| number_end_ok(b, e) && !mask_before(b, i)) {
                    dets.push(Det::whole(Class::Phone, i, end));
                    i = end;
                    continue;
                }
            }
            if c.is_ascii_digit() {
                i += count_while(b, i, |c| c.is_ascii_digit());
                continue;
            }
        }
        i += 1;
    }
}

// ---------------------------------------------------------------- street addresses

const SUFFIXES: &[&str] = &[
    "alley",
    "ave",
    "avenue",
    "blvd",
    "boulevard",
    "circle",
    "cir",
    "close",
    "court",
    "ct",
    "crescent",
    "dr",
    "drive",
    "highway",
    "hwy",
    "lane",
    "ln",
    "parkway",
    "pkwy",
    "pl",
    "place",
    "rd",
    "road",
    "sq",
    "square",
    "st",
    "street",
    "ter",
    "terrace",
    "way",
];

const DIRECTIONS: &[&str] = &[
    "e", "east", "n", "ne", "north", "nw", "s", "se", "south", "sw", "w", "west",
];

fn lower_in<'a>(s: &[u8], buf: &'a mut [u8; 24]) -> Option<&'a str> {
    if s.len() > buf.len() || !s.is_ascii() {
        return None;
    }
    for (d, c) in buf.iter_mut().zip(s) {
        *d = c.to_ascii_lowercase();
    }
    std::str::from_utf8(buf.get(..s.len())?).ok()
}

fn is_stop_word(w: &[u8]) -> bool {
    let mut buf = [0u8; 24];
    lower_in(w, &mut buf).is_some_and(|l| STOPWORDS.binary_search(&l).is_ok())
}

/// A street name word: `Main`, `ELM`, `5th`.
fn is_street_word(w: &[u8]) -> bool {
    if w.len() < 2 || is_stop_word(w) {
        return false;
    }
    let ordinal = {
        let d = w.iter().take_while(|c| c.is_ascii_digit()).count();
        d > 0
            && w.get(d..).is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_slice(),
                    b"st" | b"nd" | b"rd" | b"th"
                )
            })
    };
    let letters = w
        .iter()
        .all(|&c| c.is_ascii_alphabetic() || c == b'\'' || c == b'-');
    let titled = letters && w.first().is_some_and(u8::is_ascii_uppercase);
    ordinal || titled
}

/// A word with its inner apostrophes and hyphens. A quote or a dash after it is not part of it.
fn word_run(b: &[u8], p: usize) -> usize {
    let mut n = count_while(b, p, |c| is_alnum(c) || c == b'\'' || c == b'-');
    while n > 0 && matches!(at(b, p + n - 1), b'\'' | b'-') {
        n -= 1;
    }
    n
}

/// `221B Baker Street`, `12 N. Elm Ave`. Returns the end of the number and of the address.
fn address_at(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let d = count_while(b, i, |c| c.is_ascii_digit());
    if !(1..=5).contains(&d) {
        return None;
    }
    let mut p = i + d;
    if at(b, p).is_ascii_uppercase() && at(b, p + 1) == b' ' {
        p += 1;
    }
    let num_end = p;
    if at(b, p) != b' ' {
        return None;
    }
    p += 1;
    let mut names = 0;
    for k in 0..5 {
        let w = word_run(b, p);
        let word = b.get(p..p + w)?;
        if w == 0 {
            return None;
        }
        let mut buf = [0u8; 24];
        let lower = lower_in(word, &mut buf);
        let mut end = p + w;
        if at(b, end) == b'.' {
            end += 1;
        }
        let word_end = p + w;
        if k == 0 && lower.is_some_and(|l| DIRECTIONS.contains(&l)) {
            p = end;
        } else if names >= 1 && lower.is_some_and(|l| SUFFIXES.contains(&l)) {
            return (!is_alnum(at(b, word_end))).then(|| {
                (
                    num_end,
                    if at(b, word_end) == b'.' {
                        end
                    } else {
                        word_end
                    },
                )
            });
        } else if is_street_word(word) {
            names += 1;
            if names > 3 {
                return None;
            }
            p = word_end;
        } else {
            return None;
        }
        if at(b, p) != b' ' {
            return None;
        }
        p += 1;
    }
    None
}

/// `PO Box 1234`, `P.O. Box 77`. Returns where the number starts and ends.
fn po_box_at(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut p = i;
    if !eq_ci(b, p, "p") {
        return None;
    }
    p += 1;
    if at(b, p) == b'.' {
        p += 1;
    }
    if at(b, p) == b' ' {
        p += 1;
    }
    if !eq_ci(b, p, "o") {
        return None;
    }
    p += 1;
    if at(b, p) == b'.' {
        p += 1;
    }
    if at(b, p) != b' ' || !eq_ci(b, p + 1, "box") {
        return None;
    }
    p += 4;
    if at(b, p) == b'.' {
        p += 1;
    }
    while at(b, p) == b' ' {
        p += 1;
    }
    let d = count_while(b, p, |c| c.is_ascii_digit());
    ((1..=6).contains(&d) && !is_alnum(at(b, p + d))).then_some((p, p + d))
}

fn detect_addresses(text: &str, dets: &mut Vec<Det>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = at(b, i);
        if c.is_ascii_digit() {
            let run = count_while(b, i, |c| c.is_ascii_digit());
            if number_start_ok(b, i)
                && let Some((num_end, end)) = address_at(b, i)
            {
                dets.push(Det::masked(Class::Address, i, end, i, num_end));
                i = end;
                continue;
            }
            i += run;
        } else if matches!(c, b'P' | b'p') && word_start_ok(b, i) {
            if let Some((ns, ne)) = po_box_at(b, i) {
                dets.push(Det::masked(Class::Address, i, ne, ns, ne));
                i = ne;
                continue;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
}

// ---------------------------------------------------------------- special categories

/// Cue words, lower case, sorted. Health, religion, sexual orientation, political views,
/// union membership and ethnicity.
const KEYWORDS: &[&str] = &[
    "african-american",
    "alzheimer",
    "alzheimers",
    "anarchist",
    "anorexia",
    "anxiety",
    "asexual",
    "asthma",
    "atheist",
    "atheists",
    "autism",
    "autistic",
    "baptist",
    "bipolar",
    "bisexual",
    "buddhist",
    "buddhists",
    "bulimia",
    "cancer",
    "catholic",
    "catholics",
    "caucasian",
    "chemotherapy",
    "christian",
    "christians",
    "communist",
    "congregation",
    "conservative",
    "dementia",
    "democrat",
    "democrats",
    "depressed",
    "depression",
    "diabetes",
    "diabetic",
    "diagnosed",
    "diagnosis",
    "disability",
    "disabled",
    "disease",
    "dissident",
    "dyslexia",
    "epilepsy",
    "epileptic",
    "ethnic",
    "ethnicity",
    "evangelical",
    "fascist",
    "gay",
    "hepatitis",
    "heterosexual",
    "hindu",
    "hinduism",
    "hindus",
    "hispanic",
    "hiv",
    "homosexual",
    "illness",
    "indigenous",
    "islam",
    "islamic",
    "jehovah",
    "jew",
    "jewish",
    "jews",
    "judaism",
    "labour",
    "latina",
    "latino",
    "lesbian",
    "leukemia",
    "liberal",
    "libertarian",
    "lymphoma",
    "marxist",
    "medication",
    "methodist",
    "miscarriage",
    "mormon",
    "mosque",
    "muslim",
    "muslims",
    "nationalist",
    "oncology",
    "orthodox",
    "pansexual",
    "political",
    "politically",
    "pregnancy",
    "pregnant",
    "protestant",
    "psychiatric",
    "psychiatrist",
    "psychosis",
    "queer",
    "rabbi",
    "racial",
    "rehab",
    "religion",
    "religious",
    "republican",
    "republicans",
    "roma",
    "schizophrenia",
    "schizophrenic",
    "seropositive",
    "sikh",
    "socialist",
    "suicidal",
    "synagogue",
    "transgender",
    "transsexual",
    "tumor",
    "tumour",
    "unionised",
    "unionist",
    "unionists",
    "unionized",
    "zionist",
    "zionists",
];

/// Capitalized words that are not names, lower case, sorted.
const STOPWORDS: &[&str] = &[
    "a",
    "about",
    "after",
    "all",
    "also",
    "an",
    "and",
    "any",
    "april",
    "as",
    "at",
    "august",
    "because",
    "before",
    "but",
    "by",
    "december",
    "during",
    "each",
    "february",
    "for",
    "friday",
    "from",
    "had",
    "has",
    "have",
    "he",
    "her",
    "here",
    "his",
    "how",
    "however",
    "i",
    "if",
    "in",
    "into",
    "is",
    "it",
    "its",
    "january",
    "july",
    "june",
    "last",
    "many",
    "march",
    "may",
    "monday",
    "most",
    "my",
    "new",
    "next",
    "no",
    "not",
    "november",
    "october",
    "of",
    "on",
    "one",
    "or",
    "other",
    "our",
    "per",
    "saturday",
    "september",
    "she",
    "so",
    "some",
    "sunday",
    "that",
    "the",
    "their",
    "then",
    "there",
    "these",
    "they",
    "this",
    "those",
    "thursday",
    "to",
    "today",
    "tomorrow",
    "tuesday",
    "two",
    "was",
    "we",
    "wednesday",
    "were",
    "what",
    "when",
    "where",
    "which",
    "while",
    "who",
    "why",
    "with",
    "yes",
    "yesterday",
    "you",
    "your",
];

/// Cue words that count only in capitals, because the lower case word means something else.
const UPPER_KEYWORDS: &[&str] = &["ADHD", "AIDS", "LGBT", "LGBTQ", "PTSD"];

fn is_keyword(w: &str) -> bool {
    if UPPER_KEYWORDS.contains(&w) {
        return true;
    }
    let mut buf = [0u8; 24];
    lower_in(w.as_bytes(), &mut buf).is_some_and(|l| KEYWORDS.binary_search(&l).is_ok())
}

/// A cue word, alone or as a part of a hyphen compound (`HIV-positive`, `Jewish-American`),
/// with a possessive `'s` removed.
fn is_cue_word(w: &str) -> bool {
    let w = w
        .strip_suffix("'s")
        .or_else(|| w.strip_suffix("\u{2019}s"))
        .unwrap_or(w);
    is_keyword(w) || (w.contains('-') && w.split('-').any(is_keyword))
}

/// Capitalized, at least two letters, some lower case, letters and `'` or `-` only.
fn is_capitalized(w: &str) -> bool {
    let mut chars = w.chars();
    let first_upper = chars.next().is_some_and(char::is_uppercase);
    first_upper
        && w.chars().count() >= 2
        && w.chars().count() <= 30
        && w.chars().any(char::is_lowercase)
        && w.chars()
            .all(|c| c.is_alphabetic() || c == '\'' || c == '-')
}

fn is_abbreviation(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !c.is_alphanumeric());
    let mut buf = [0u8; 24];
    (w.chars().count() == 1 && w.chars().all(char::is_uppercase))
        || lower_in(w.as_bytes(), &mut buf).is_some_and(|l| {
            matches!(
                l,
                "mr" | "mrs" | "ms" | "mx" | "dr" | "prof" | "jr" | "sr" | "st" | "vs" | "etc"
            )
        })
}

/// Splits `text` into sentences and calls `f(start, end)` on each. A sentence ends at a blank
/// line, at the ellipsis character (U+2026), or at `.`, `!` or `?` followed by white space or by a capital after a
/// lower case letter (`end.She`), unless the word before the dot is an abbreviation or an
/// initial. One line break does not end a sentence. A sentence over [`MAX_SENTENCE_BYTES`] is cut at a space.
fn for_each_sentence(text: &str, mut f: impl FnMut(usize, usize)) {
    let b = text.as_bytes();
    let mut s = 0;
    let mut i = 0;
    while i < b.len() {
        let c = at(b, i);
        let mut cut = None;
        if c == b'\n' {
            // One line break is not the end of a sentence. A blank line is.
            let skip = count_while(b, i + 1, |c| matches!(c, b' ' | b'\t' | b'\r'));
            if at(b, i + 1 + skip) == b'\n' {
                cut = Some((i, i + 1));
            }
        } else if b.get(i..i + 3) == Some(&[0xe2, 0x80, 0xa6]) {
            cut = Some((i + 3, i + 3));
        } else if matches!(c, b'.' | b'!' | b'?')
            && (i + 1 >= b.len()
                || is_ws(at(b, i + 1))
                || (before(b, i).is_ascii_lowercase() && at(b, i + 1).is_ascii_uppercase()))
        {
            let ws = b.get(s..i).unwrap_or_default();
            let wstart = ws.iter().rposition(|&c| is_ws(c)).map_or(s, |p| s + p + 1);
            let word = text.get(wstart..i).unwrap_or_default();
            if c != b'.' || !is_abbreviation(word) {
                cut = Some((i + 1, i + 1));
            }
        } else if i - s >= MAX_SENTENCE_BYTES && c == b' ' {
            cut = Some((i, i + 1));
        }
        if let Some((end, next)) = cut {
            f(s, end);
            s = next;
            i = next.max(i + 1);
        } else {
            i += 1;
        }
    }
    if s < b.len() {
        f(s, b.len());
    }
}

/// Finds the cue words within `window` words of a name. Calls `hit(first, last)` with the index
/// of the first and of the last word of each pair that matched. After a pair the search starts
/// again, so a long sentence over several lines can hold more than one.
fn sentence_hits(
    sentence: &str,
    window: usize,
    strict: bool,
    words: &mut Vec<(usize, usize)>,
    mut hit: impl FnMut(usize, usize),
) {
    words.clear();
    let b = sentence.as_bytes();
    let mut p = 0;
    while p < b.len() {
        while p < b.len() && is_ws(at(b, p)) {
            p += 1;
        }
        let s = p;
        while p < b.len() && !is_ws(at(b, p)) {
            p += 1;
        }
        if p > s {
            words.push((s, p));
        }
    }
    // A name and a cue on two lines count only if the name has two words and its lines have no
    // digit. A line with a number is data (an address, a code), not a sentence. A `*` is what a
    // masked number leaves, so the result is the same when the text is redacted again.
    let line_has_digit = |w: usize| {
        let at_w = words.get(w).map_or(0, |x| x.0);
        let ls = b
            .get(..at_w)
            .and_then(|t| t.iter().rposition(|&c| c == b'\n'))
            .map_or(0, |p| p + 1);
        let le = b
            .get(at_w..)
            .and_then(|t| t.iter().position(|&c| c == b'\n'))
            .map_or(b.len(), |p| at_w + p);
        b.get(ls..le)
            .is_some_and(|l| l.iter().any(|&c| c.is_ascii_digit() || c == b'*'))
    };
    let blocked = |ns: usize, ne: usize, other: usize| {
        let from = words.get(ns.min(other)).map_or(0, |w| w.0);
        let to = words.get(ne.max(other)).map_or(0, |w| w.1);
        b.get(from..to).is_some_and(|t| t.contains(&b'\n'))
            && (ns == ne || line_has_digit(ns) || line_has_digit(ne))
    };
    let mut last_cue: Option<usize> = None;
    let mut name_start: Option<usize> = None;
    let mut name_end: Option<usize> = None;
    let mut prev_capital = false;
    for (idx, &(ws, we)) in words.iter().enumerate() {
        let raw = sentence.get(ws..we).unwrap_or_default();
        let w = raw.trim_matches(|c: char| {
            c.is_ascii_punctuation()
                || matches!(c, '\u{2018}' | '\u{201c}' | '\u{201d}' | '\u{2026}')
        });
        // A name does not run over a line break.
        let new_line = idx > 0
            && words
                .get(idx - 1)
                .and_then(|p| b.get(p.1..ws))
                .is_some_and(|gap| gap.contains(&b'\n'));
        if new_line {
            prev_capital = false;
        }
        let cue = is_cue_word(w) || union_cue(sentence, words, idx, w);
        let capital = !cue && is_capitalized(w) && !is_stop_word(w.as_bytes());
        if cue {
            if let (Some(ns), Some(ne)) = (name_start, name_end)
                && idx - ne <= window
                && !blocked(ns, ne, idx)
            {
                hit(ns, idx);
                (last_cue, name_start, name_end, prev_capital) = (None, None, None, false);
                continue;
            }
            last_cue = Some(idx);
        }
        // A name is two capitalized words in a row. At strict level one is enough.
        let name_here = capital && (strict || prev_capital);
        if name_here {
            let first = if prev_capital && !strict {
                idx - 1
            } else {
                idx
            };
            if new_line || name_end.is_none_or(|e| idx != e + 1) {
                name_start = Some(first);
            }
            name_end = Some(idx);
            if let Some(c) = last_cue
                && let Some(ns) = name_start
                && ns > c
                && ns - c <= window
                && !blocked(ns, idx, c)
            {
                hit(c, idx);
                (last_cue, name_start, name_end, prev_capital) = (None, None, None, false);
                continue;
            }
        }
        let broken = raw.ends_with([',', ';', ':', '!', '?', ')']);
        prev_capital = capital && !broken;
    }
}

/// `union` is a cue after `trade`, `labor` or `labour`, or before `member`, `rep` and similar.
fn union_cue(sentence: &str, words: &[(usize, usize)], idx: usize, w: &str) -> bool {
    if !w.eq_ignore_ascii_case("union") {
        return false;
    }
    let word_at = |k: usize| -> String {
        words
            .get(k)
            .and_then(|&(s, e)| sentence.get(s..e))
            .unwrap_or_default()
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_ascii_lowercase()
    };
    let prev = idx.checked_sub(1).map(word_at).unwrap_or_default();
    let next = word_at(idx + 1);
    matches!(prev.as_str(), "trade" | "labor" | "labour")
        || ["member", "official", "rep", "steward", "organiz", "organis"]
            .iter()
            .any(|p| next.starts_with(p))
}

fn detect_special(text: &str, window: usize, strict: bool, dets: &mut Vec<Det>) {
    let mut words = Vec::new();
    for_each_sentence(text, |s, e| {
        let Some(sentence) = text.get(s..e) else {
            return;
        };
        let lead = sentence.len() - sentence.trim_start().len();
        let mut pairs = Vec::new();
        sentence_hits(sentence, window, strict, &mut words, |a, z| {
            pairs.push((a, z))
        });
        // A sentence can run over line breaks. A finding covers the lines its cue and its
        // name are on, so a loose line before or after them stays.
        for (first, last) in pairs {
            let from = words.get(first).map_or(s, |w| s + w.0);
            let to = words.get(last).map_or(e, |w| s + w.1);
            let line_start = text
                .get(s..from)
                .and_then(|t| t.rfind('\n'))
                .map_or(s, |p| s + p + 1);
            let line_end = text
                .get(to..e)
                .and_then(|t| t.find('\n'))
                .map_or(e, |p| to + p);
            dets.push(Det::whole(
                Class::Special,
                line_start.max(s + lead),
                line_end,
            ));
        }
    });
}

#[cfg(test)]
mod audit_tests;

#[cfg(test)]
mod glued_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const NO_DOMAINS: &[&str] = &[];

    fn strict(s: &str) -> String {
        redact(s, Level::Strict, NO_DOMAINS).text
    }

    fn standard(s: &str) -> String {
        redact(s, Level::Standard, NO_DOMAINS).text
    }

    #[test]
    fn word_lists_are_sorted_and_unique() {
        for list in [KEYWORDS, STOPWORDS] {
            assert!(list.windows(2).all(|w| w[0] < w[1]));
            assert!(list.iter().all(|w| w.len() <= 24 && w.is_ascii()));
        }
        assert!(
            LABELS
                .iter()
                .all(|l| l.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'))
        );
    }

    #[test]
    fn tokens_are_fixed_ascii_and_off_changes_nothing() {
        for c in Class::ALL {
            assert!(c.token().is_ascii());
            assert!(!c.code().is_empty());
        }
        assert!(OffPermit::from_policy(false).is_none());
        let permit = OffPermit::from_policy(true).unwrap();
        let text = "password: hunter22 mail a@example.com 4111 1111 1111 1111";
        let r = redact(text, Level::Off(permit), NO_DOMAINS);
        assert_eq!(r.text, text);
        assert!(r.report.off);
        assert_eq!(r.report.total(), 0);
    }

    #[test]
    fn secrets_by_label() {
        let cases = [
            ("password: hunter22", "hunter22"),
            (
                "Password = \"correct horse battery\"",
                "correct horse battery",
            ),
            ("db_pass=Tr0ub4dor&3", "Tr0ub4dor&3"),
            ("userPassword: abc12345", "abc12345"),
            ("api-key: abcd1234efgh5678", "abcd1234efgh5678"),
            (
                "NTLM: 8846f7eaee8fb117ad06bdd830b7586c",
                "8846f7eaee8fb117ad06bdd830b7586c",
            ),
            ("pwd := longvalue99", "longvalue99"),
            ("?token=abc123def456", "abc123def456"),
        ];
        for (input, secret) in cases {
            assert!(!strict(input).contains(secret), "{input}");
            assert!(!standard(input).contains(secret), "{input}");
            assert!(standard(input).contains("[redacted:secret]"), "{input}");
        }
        // JSON form, built from parts so no source line looks like a stored credential.
        let key = ["pass", "word"].concat();
        let value: String = "eulaVt3rc3s".chars().rev().collect();
        let json = format!("{{\"{key}\":\"{value}\"}}");
        assert!(!strict(&json).contains(&value), "{json}");
        assert_eq!(
            standard(&json),
            format!("{{\"{key}\":\"[redacted:secret]\"}}")
        );
        // Standard keeps the label, Strict does not.
        assert_eq!(
            standard("password: hunter22"),
            "password: [redacted:secret]"
        );
        assert_eq!(strict("password: hunter22"), "[redacted:secret]");
    }

    #[test]
    fn secrets_by_format() {
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let gh = format!("{}{}", "ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "c2lnbmF0dXJl"
        );
        let slack = format!("{}{}", "xoxb-", "123456789012-abcdefghijkl");
        let sk = format!("{}{}", "sk-", "abcdefghijklmnopqrstuvwx");
        let stripe = format!("{}{}", "sk_test_", "abcdefghijklmnop1234");
        let google = format!("{}{}", "AIza", "SyA1234567890abcdefghijklmnopqrstuv");
        let bearer = "Authorization: Bearer abcdefghijklmnop1234567890";
        for s in [&aws, &gh, &jwt, &slack, &sk, &stripe, &google] {
            let input = format!("see {s} here");
            let out = strict(&input);
            assert_eq!(out, "see [redacted:secret] here", "{s}");
            assert_eq!(standard(&input), out, "{s}");
        }
        assert_eq!(standard(bearer), "Authorization: Bearer [redacted:secret]");
        assert!(!strict(bearer).contains("abcdefghijklmnop1234567890"));
    }

    #[test]
    fn private_key_block_is_removed_whole() {
        let begin = format!("-----BEGIN {}-----", "RSA PRIVATE KEY");
        let end = format!("-----END {}-----", "RSA PRIVATE KEY");
        let input = format!("before\n{begin}\nQUJDREVGRw==\nSElKS0xNTg==\n{end}\nafter");
        for out in [strict(&input), standard(&input)] {
            assert_eq!(out, "before\n[redacted:secret]\nafter");
        }
        // No end marker: the block ends at a blank line.
        let input = format!("{begin}\nQUJD\n\nnext paragraph");
        assert_eq!(strict(&input), "[redacted:secret]\n\nnext paragraph");
        // A public key header is not a secret.
        let public = format!(
            "-----BEGIN {}-----\nQUJD\n-----END {}-----",
            "PUBLIC KEY", "PUBLIC KEY"
        );
        assert_eq!(strict(&public), public);
    }

    #[test]
    fn password_hashes() {
        let b = |n: usize| "aB3./".repeat(n);
        let bcrypt = format!("$2b$12${}", &b(11)[..53]);
        let sha512 = format!("$6$saltsalt${}", &b(18)[..86]);
        let sha256 = format!("$5$saltsalt${}", &b(9)[..43]);
        let md5crypt = format!("$1$saltsalt${}", &b(5)[..22]);
        let argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
            .to_owned();
        for h in [&bcrypt, &sha512, &sha256, &md5crypt, &argon] {
            let input = format!("root:{h}:19000:0:99999:7:::");
            let out = strict(&input);
            assert!(!out.contains(h.as_str()), "{h}: {out}");
            assert!(out.contains("[redacted:secret]"));
        }
        let line = format!("jdoe:{}", "0123456789abcdef0123456789abcdef");
        assert_eq!(strict(&line), "[redacted:secret]");
        let pwdump =
            "alice:1001:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::";
        assert_eq!(strict(pwdump), "[redacted:secret]");
    }

    #[test]
    fn credential_dump_lines() {
        let input = "jane.doe@example.org:Sup3rS3cret!\nplain line";
        assert_eq!(strict(input), "[redacted:secret]\nplain line");
        assert_eq!(standard(input), "[redacted:secret]\nplain line");
        // An engagement address stays, its password goes.
        let r = redact(
            "jane@corp.example:Sup3rS3cret!",
            Level::Strict,
            &["corp.example"],
        );
        assert_eq!(r.text, "jane@corp.example:[redacted:secret]");
        assert_eq!(r.report.count(Class::Secret), 1);
        assert_eq!(r.report.count(Class::Email), 0);
    }

    #[test]
    fn cards() {
        let numbers = [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "5555555555554444",
            "2223000048400011",
            "378282246310005",
            "3782 822463 10005",
            "6011111111111117",
            "3530111333300000",
            "30569309025904",
            "4222222222222",
            "6200000000000005",
        ];
        for n in numbers {
            let input = format!("card {n}.");
            assert_eq!(strict(&input), "card [redacted:card].", "{n}");
            let std = standard(&input);
            let digits = n.replace([' ', '-'], "");
            assert!(std.starts_with(&format!("card {}", &digits[..6])), "{std}");
            assert!(std.contains('*'), "{std}");
            assert!(!std.contains(n), "{std}");
        }
        assert_eq!(standard("4111 1111 1111 1111"), "411111******1111");
    }

    #[test]
    fn known_false_cases_stay() {
        let cases = [
            // Luhn fails.
            "order 4111111111111112 shipped",
            "order 1234567890123456 shipped",
            "4111 1111 1111 1112",
            // Valid Luhn, no issuer range.
            "ref 1000000000000008",
            // Versions, dates, times, hashes, IPs, ISBN.
            "version 10.0.19045.2965 and 1.2.3",
            "date 2026-12-08 and 08/12/2026 at 14:30:55",
            "stamp 2026-12-08 143055 or 1699999999 or 1699999999999",
            "built 2026-12-08T14:30:55.123456Z",
            "md5 checksum of the iso is 9e107d9d372bb6826bd81d3542a419d6",
            "commit:3f2a9c1d5e7b4a6c8d0e1f2a3b4c5d6e7f8a9b0c",
            "sha1:3f2a9c1d5e7b4a6c8d0e1f2a3b4c5d6e7f8a9b0c",
            "host 192.168.100.123 and 10.200.1.5",
            "ISBN 978-3-16-148410-0",
            // Words, not secrets.
            "To reset your password use the form. Token ring networks are old.",
            "password: required",
            "password: ********",
            "password: [redacted:secret]",
            // Invalid IDs.
            "ssn 000-12-3456 and 666-12-3456 and 900-12-3456 and 123-00-6789 and 123-45-0000",
            "nino BG123456A and QQ123456C and AB123456E",
            "iban DE89370400440532013001",
            "passport control opens at 6",
            // Email-like but not email.
            "install left-pad@1.2.3 and @alice said",
            "a@b and user@localhost",
            // Special words without a name, names without special words.
            "The church was built in 1850. The mosque is near the river.",
            "Maria Gonzalez bought bread on Monday.",
            "Dr. Smith will see you at 9.",
            // Phones that are not.
            "id 4155550132 and 123-456-7890",
            // Not addresses.
            "In 2020 The Road ahead was long. 5 apples a day.",
        ];
        for c in cases {
            assert_eq!(strict(c), c, "strict changed {c:?}");
            assert_eq!(standard(c), c, "standard changed {c:?}");
        }
    }

    #[test]
    fn government_ids() {
        let cases = [
            ("ssn 123-45-6789", "123-45-6789", "ssn ***-**-6789"),
            ("SSN: 123456789", "123456789", "SSN: *****6789"),
            ("123-45-6789", "123-45-6789", "***-**-6789"),
            (
                "NI number AB 12 34 56 C.",
                "AB 12 34 56 C",
                "NI number ** ** *4 56 C.",
            ),
            (
                "iban GB82WEST12345698765432",
                "GB82WEST12345698765432",
                "iban ******************5432",
            ),
            (
                "pay DE89 3704 0044 0532 0130 00 now",
                "DE89 3704 0044 0532 0130 00",
                "pay **** **** **** **** **30 00 now",
            ),
            (
                "iban FR1420041010050500013M02606",
                "FR1420041010050500013M02606",
                "iban ***********************2606",
            ),
            ("Passport No: X1234567", "X1234567", "Passport No: ****4567"),
            (
                "passport number P7654321",
                "P7654321",
                "passport number ****4321",
            ),
        ];
        for (input, secret, std) in cases {
            let out = strict(input);
            assert!(!out.contains(secret), "{input}: {out}");
            assert!(out.contains("[redacted:id]"), "{input}: {out}");
            assert_eq!(standard(input), std, "{input}");
        }
    }

    #[test]
    fn phones() {
        let cases = [
            "(415) 555-0132",
            "415-555-0132",
            "415.555.0132",
            "415 555 0132",
            "+1 415 555 0132",
            "+14155550132",
            "1-415-555-0132",
            "+44 20 7946 0958",
            "+442079460958",
            "020 7946 0958",
            "07911 123456",
            "(020) 7946 0958",
            "+49 30 901820",
        ];
        for n in cases {
            let input = format!("call {n} now");
            assert_eq!(strict(&input), "call [redacted:phone] now", "{n}");
            let std = standard(&input);
            assert!(!std.contains(n), "{std}");
            assert!(std.contains('*'), "{std}");
        }
        assert_eq!(standard("415-555-0132"), "***-***-0132");
    }

    #[test]
    fn addresses() {
        let cases = [
            (
                "lives at 221B Baker Street today",
                "lives at *** Baker Street today",
            ),
            ("12 N. Elm Ave.", "*** N. Elm Ave."),
            ("350 Fifth Avenue, New York", "*** Fifth Avenue, New York"),
            ("1600 Pennsylvania Avenue", "*** Pennsylvania Avenue"),
            ("42 Wallaby Way", "*** Wallaby Way"),
            ("5 Court Street", "*** Court Street"),
            ("77 5th Ave", "*** 5th Ave"),
            ("P.O. Box 1234", "P.O. Box ***"),
            ("PO Box 77", "PO Box ***"),
        ];
        for (input, std) in cases {
            let out = strict(input);
            assert!(out.contains("[redacted:address]"), "{input}: {out}");
            assert_eq!(standard(input), std, "{input}");
        }
    }

    #[test]
    fn emails() {
        assert_eq!(
            strict("write to jane.doe@example.com now"),
            "write to [redacted:email] now"
        );
        assert_eq!(
            standard("write to jane.doe@example.com now"),
            "write to j***@example.com now"
        );
        assert_eq!(
            standard("a+tag@mail.example.co.uk."),
            "a***@mail.example.co.uk."
        );
        let doms = ["Corp.Example", "@other.test"];
        for text in ["bob@corp.example", "bob@mail.corp.example", "x@other.test"] {
            let r = redact(text, Level::Strict, &doms);
            assert_eq!(r.text, text);
            assert_eq!(r.report.total(), 0);
        }
        // A lookalike domain is not on the list.
        let r = redact("bob@evilcorp.example", Level::Strict, &doms);
        assert_eq!(r.text, "[redacted:email]");
        // A list of emails is not a dump line.
        let r = redact("a@example.com;b@example.com", Level::Strict, NO_DOMAINS);
        assert_eq!(r.text, "[redacted:email];[redacted:email]");
    }

    #[test]
    fn special_categories() {
        let hit = [
            "Maria Gonzalez was diagnosed with diabetes last year.",
            "Everyone knows that John Smith is a practising Muslim.",
            "Dr. Anna Kowalski treats patients with cancer.",
            "The article says Peter Jones is a registered Republican.",
            "Reports say Amir Hassan is a trade union member.",
        ];
        for s in hit {
            let input = format!("Intro line. {s} Outro line.");
            for out in [strict(&input), standard(&input)] {
                assert_eq!(out, "Intro line. [withheld:special] Outro line.", "{s}");
            }
        }
        // A cue far from the name does not count at Standard.
        let far = "Maria Gonzalez went to the market with her two friends on a sunny day, and later they said that cancer research is important.";
        assert_eq!(standard(far), far);
        // A single capitalized word is a name only at Strict.
        let single = "Maria was diagnosed with diabetes.";
        assert_eq!(standard(single), single);
        assert_eq!(strict(single), "[withheld:special]");
        // Upper case cues.
        assert_eq!(strict("Tom Baker has HIV."), "[withheld:special]");
        assert_eq!(
            strict("Tom Baker has aids for walking."),
            "Tom Baker has aids for walking."
        );
        let r = redact(
            "Intro. Maria Gonzalez was diagnosed with diabetes.",
            Level::Standard,
            NO_DOMAINS,
        );
        assert_eq!(r.report.count(Class::Special), 1);
    }

    #[test]
    fn overlapping_findings_leave_nothing_behind() {
        // A sentence with a name, a cue and an email: the email goes with the sentence.
        let r = redact(
            "Maria Gonzalez has cancer, write maria@example.com.",
            Level::Standard,
            NO_DOMAINS,
        );
        assert_eq!(r.text, "[withheld:special]");
        assert_eq!(r.report.total(), 1);
        // A secret label with a card as the value.
        let r = redact("pwd: 4111111111111111", Level::Strict, NO_DOMAINS);
        assert_eq!(r.text, "[redacted:secret]");
    }

    #[test]
    fn counts_per_class_and_no_text() {
        let text = "password: hunter22 and jane@example.com and 4111 1111 1111 1111 and 415-555-0132 and 12 Elm Street and ssn 123-45-6789";
        let r = redact(text, Level::Standard, NO_DOMAINS);
        for c in [
            Class::Secret,
            Class::Email,
            Class::Card,
            Class::Phone,
            Class::Address,
            Class::GovId,
        ] {
            assert_eq!(r.report.count(c), 1, "{}", c.code());
        }
        assert_eq!(r.report.count(Class::Special), 0);
        assert_eq!(r.report.total(), 6);
        assert!(!format!("{:?}", r.report).contains("hunter22"));
    }

    #[test]
    fn redacting_twice_changes_nothing() {
        let key = format!(
            "-----BEGIN {0}-----\nQUJD\n-----END {0}-----",
            "PRIVATE KEY"
        );
        let text = format!(
            "password: hunter22\njane@example.com 4111 1111 1111 1111 (415) 555-0132 12 Elm Street ssn 123-45-6789 DE89370400440532013000\nMaria Gonzalez has cancer. {key}"
        );
        for level in [Level::Strict, Level::Standard] {
            let once = redact(&text, level, NO_DOMAINS).text;
            let twice = redact(&once, level, NO_DOMAINS);
            assert_eq!(twice.text, once);
            assert_eq!(twice.report.total(), 0, "{once}");
        }
    }

    #[test]
    fn non_ascii_text_is_cut_on_boundaries() {
        let text = "Zoë Müller: password: pässwörd9 \u{2014} 4111 1111 1111 1111 \u{2014} José García ist diabetisch. 東京 12 Elm Street 日本";
        for level in [Level::Strict, Level::Standard] {
            let out = redact(text, level, NO_DOMAINS).text;
            assert!(out.contains("東京") && out.contains("日本"), "{out}");
            assert!(!out.contains("pässwörd9"), "{out}");
        }
    }
}
