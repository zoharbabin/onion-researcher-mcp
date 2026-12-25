//! Page checks of `source_health` (plan 11): seizure banners, stale canaries and keys that are not
//! the ones the engagement lists. Pure and deterministic. No model, no clock: the caller passes
//! the time.
//!
//! | Check | A hit when | Code | Confidence |
//! |---|---|---|---|
//! | seizure banner | the page holds a phrase of [`BANNER_STRONG`] | `seizure_banner` | high |
//! | seizure banner | the page holds a phrase of [`BANNER_WEAK`] | `seizure_banner` | low |
//! | canary | the page names a warrant canary and its newest date is more than [`CANARY_MAX_AGE_DAYS`] days old | `canary_stale` | medium |
//! | canary | the page names a warrant canary and no usable date stands near the name | `canary_undated` | low |
//! | key | the engagement lists at least one PGP fingerprint, the page shows one or more, and none of them is listed | `key_not_listed` | medium |
//!
//! Every phrase and limit is compiled in. A page that holds none of these gives no hit, and that
//! says only that these checks found nothing: a page with no canary and no key gives no signal.
//!
//! # Dates
//!
//! A canary date is `YYYY-MM-DD` or `YYYY/MM/DD`, or a day, an English month name (also the
//! three letter form and `Sept`) and a year in either order (`3 March 2027`, `Mar 3, 2027`, `3rd of March
//! 2027`). Years 2000 to 2100. A date counts when it stands within [`CANARY_REACH`] bytes of the
//! canary name. A date more than one day after `now` is ignored: a canary that promises the
//! future is not a fresh one. Without `now` (no clock) the age is not judged.
//!
//! # Limits
//!
//! - ASCII English only. Another language, another date form or a look-alike letter (a Cyrillic
//!   `а` for a Latin `a`) is not read.
//! - Between the words of a phrase, a run of white space, `-` and `_` counts as one space. A
//!   canary name is read the same way (`warrant-canary`). Every name of the page counts, up to the
//!   cap of [`signals::MAX_HITS`] phrase hits.
//! - A page that mentions a canary in other words (`we have not received any request`) is not
//!   found. The canary phrase list is short on purpose.
//! - A banner phrase on a news page about a seizure is a hit too. The low confidence list is the
//!   most likely to do that.
//! - The key check compares with the fingerprints listed on the subject of the call, for every
//!   source of the run. List the keys of every source, or read `key_not_listed` as "not listed".
//!   A fingerprint that stands alone as 40 hex characters with no PGP word near it is not read
//!   as a key (it may be a hash).

use std::ops::Range;

use crate::indicators::{self, extract_indicators};
use crate::matcher::Confidence;

use super::signals;

/// A canary older than this is stale.
pub const CANARY_MAX_AGE_DAYS: i64 = 90;
/// How far from the canary name a date may stand, in bytes.
pub const CANARY_REACH: usize = 400;
/// Most unlisted fingerprints reported for one page.
const MAX_KEY_HITS: usize = 3;

pub const SEIZURE_BANNER: &str = "seizure_banner";
pub const CANARY_STALE: &str = "canary_stale";
pub const CANARY_UNDATED: &str = "canary_undated";
pub const KEY_NOT_LISTED: &str = "key_not_listed";

/// The four codes, in the order that a hit carries in the matcher term id.
pub const CODES: [&str; 4] = [SEIZURE_BANNER, CANARY_STALE, CANARY_UNDATED, KEY_NOT_LISTED];

/// The place of `code` in [`CODES`].
pub fn code_index(code: &str) -> u32 {
    CODES
        .iter()
        .position(|c| *c == code)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(0)
}

/// The code at `index` in [`CODES`].
pub fn code_of(index: u32) -> Option<&'static str> {
    CODES.get(usize::try_from(index).ok()?).copied()
}

/// Phrases that a seizure notice uses. Lower case.
pub const BANNER_STRONG: [&str; 6] = [
    "this hidden service has been seized",
    "this site has been seized",
    "this website has been seized",
    "this domain has been seized",
    "seizure notice",
    "domain seizure",
];
/// Phrases that also show on a news page about a seizure. Lower case.
pub const BANNER_WEAK: [&str; 3] = [
    "has been seized by",
    "seized by law enforcement",
    "taken down by law enforcement",
];
/// Names of a warrant canary. Lower case.
pub const CANARY_NAMES: [&str; 3] = ["warrant canary", "canary statement", "canary message"];

/// One hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub span: Range<usize>,
    pub code: &'static str,
    pub confidence: Confidence,
}

/// `text` is sanitized. `now` is Unix seconds, or `None` when the caller has no clock. `pins` are
/// normalized fingerprints (see [`normalize_fingerprint`]).
pub fn check(text: &str, now: Option<u64>, pins: &[String]) -> Vec<Hit> {
    let mut hits = Vec::new();
    for (span, i) in find_loose(
        text,
        &BANNER_STRONG
            .iter()
            .chain(BANNER_WEAK.iter())
            .copied()
            .collect::<Vec<_>>(),
    ) {
        hits.push(Hit {
            span,
            code: SEIZURE_BANNER,
            confidence: if i < BANNER_STRONG.len() {
                Confidence::High
            } else {
                Confidence::Low
            },
        });
    }
    hits.extend(canary(text, now));
    hits.extend(keys(text, pins));
    hits.sort_by_key(|h| h.span.start);
    hits
}

/// [`signals::find`] on `text` with every run of white space, `-` and `_` read as one space, so
/// `seized`, line breaks and `warrant-canary` match their phrase. The spans are in `text`.
fn find_loose(text: &str, phrases: &[&str]) -> Vec<(Range<usize>, usize)> {
    let mut folded = String::with_capacity(text.len());
    // For each byte of `folded`, the byte of `text` it came from.
    let mut origin: Vec<usize> = Vec::with_capacity(text.len());
    let mut gap = false;
    for (at, c) in text.char_indices() {
        if c.is_whitespace() || c == '-' || c == '_' {
            if !gap {
                folded.push(' ');
                origin.push(at);
            }
            gap = true;
        } else {
            gap = false;
            folded.push(c);
            origin.extend((0..c.len_utf8()).map(|k| at + k));
        }
    }
    signals::find(&folded, phrases)
        .into_iter()
        .filter_map(|(span, i)| {
            // A phrase starts and ends with a letter, so its last byte is one byte of `text`.
            let start = *origin.get(span.start)?;
            let end = origin.get(span.end.checked_sub(1)?)? + 1;
            Some((start..end, i))
        })
        .collect()
}

fn canary(text: &str, now: Option<u64>) -> Option<Hit> {
    let names: Vec<Range<usize>> = find_loose(text, &CANARY_NAMES)
        .into_iter()
        .map(|(s, _)| s)
        .collect();
    let first = names.first()?.clone();
    let today = now.and_then(|n| i64::try_from(n / 86_400).ok());
    let mut newest: Option<i64> = None;
    for name in &names {
        let mut from = name.start.saturating_sub(CANARY_REACH);
        let mut to = (name.end + CANARY_REACH).min(text.len());
        while !text.is_char_boundary(from) {
            from += 1;
        }
        while !text.is_char_boundary(to) {
            to -= 1;
        }
        for day in dates(text.get(from..to).unwrap_or("")) {
            // One day of slack for a time zone.
            if today.is_none_or(|t| day <= t + 1) {
                newest = Some(newest.map_or(day, |n| n.max(day)));
            }
        }
    }
    match (newest, today) {
        (None, _) => Some(Hit {
            span: first,
            code: CANARY_UNDATED,
            confidence: Confidence::Low,
        }),
        (Some(day), Some(t)) if t - day > CANARY_MAX_AGE_DAYS => Some(Hit {
            span: first,
            code: CANARY_STALE,
            confidence: Confidence::Medium,
        }),
        _ => None,
    }
}

fn keys(text: &str, pins: &[String]) -> Vec<Hit> {
    if pins.is_empty() {
        return Vec::new();
    }
    let found = extract_indicators(text);
    let shown: Vec<&indicators::Indicator> = found
        .items
        .iter()
        .filter(|i| i.kind == indicators::Kind::PgpFingerprint && i.flag.is_none())
        .collect();
    if shown.iter().any(|i| pins.contains(&i.value)) {
        return Vec::new();
    }
    shown
        .into_iter()
        .take(MAX_KEY_HITS)
        .map(|i| {
            let start = i.first_offset;
            let mut end = (start + 40).min(text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            Hit {
                span: start..end.max(start),
                code: KEY_NOT_LISTED,
                confidence: Confidence::Medium,
            }
        })
        .collect()
}

/// A listed fingerprint as the extractor writes it: 40 hex characters, upper case, with spaces,
/// colons and a leading `0x` removed. `None` for anything else.
pub fn normalize_fingerprint(listed: &str) -> Option<String> {
    let s: String = listed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(&s);
    (s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_uppercase())
}

// ---------------------------------------------------------------------------------------- dates

const MONTHS: [(&str, u32); 24] = [
    ("january", 1),
    ("february", 2),
    ("march", 3),
    ("april", 4),
    ("june", 6),
    ("july", 7),
    ("august", 8),
    ("september", 9),
    ("october", 10),
    ("november", 11),
    ("december", 12),
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("may", 5),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("sept", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];

/// Days since 1970-01-01 of a valid calendar date in 2000 to 2100.
fn day_number(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(2000..=2100).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let longest = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > longest {
        return None;
    }
    // Days from civil, after Howard Hinnant.
    let (y, m) = if m <= 2 {
        (y - 1, i64::from(m) + 9)
    } else {
        (y, i64::from(m) - 3)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

enum Word {
    /// A number, with its digit count. A day may carry `st`, `nd`, `rd` or `th`.
    Num(i64, usize),
    Month(u32),
    Other,
}

fn words(text: &str) -> Vec<Word> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty() && !w.eq_ignore_ascii_case("of"))
        .map(|w| {
            let lower = w.to_ascii_lowercase();
            let digits = lower.bytes().take_while(u8::is_ascii_digit).count();
            let rest = lower.get(digits..).unwrap_or("");
            if digits > 0 && (rest.is_empty() || matches!(rest, "st" | "nd" | "rd" | "th")) {
                let n = lower
                    .get(..digits)
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0);
                return Word::Num(n, digits);
            }
            MONTHS
                .iter()
                .find(|(name, _)| *name == lower)
                .map_or(Word::Other, |(_, m)| Word::Month(*m))
        })
        .collect()
}

/// Every date in `text`, as day numbers.
fn dates(text: &str) -> Vec<i64> {
    let mut out = Vec::new();
    // `YYYY-MM-DD` and `YYYY/MM/DD`.
    let b = text.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let mut i = 0;
    while i + 10 <= b.len() {
        let sep = b.get(i + 4).copied();
        let shape = (0..4).all(|k| digit(i + k))
            && matches!(sep, Some(b'-' | b'/'))
            && b.get(i + 7).copied() == sep
            && digit(i + 5)
            && digit(i + 6)
            && digit(i + 8)
            && digit(i + 9)
            && !(i > 0 && digit(i - 1))
            && !digit(i + 10);
        if shape {
            let num = |from: usize, len: usize| {
                text.get(from..from + len)
                    .and_then(|t| t.parse::<i64>().ok())
            };
            if let (Some(y), Some(m), Some(d)) = (num(i, 4), num(i + 5, 2), num(i + 8, 2))
                && let Some(day) = day_number(
                    y,
                    u32::try_from(m).unwrap_or(0),
                    u32::try_from(d).unwrap_or(0),
                )
            {
                out.push(day);
            }
            i += 10;
        } else {
            i += 1;
        }
    }
    // A day, a month name and a year, in either order.
    let w = words(text);
    for k in 0..w.len() {
        let triple = (w.get(k), w.get(k + 1), w.get(k + 2));
        let (d, m, y) = match triple {
            (Some(Word::Num(d, dl)), Some(Word::Month(m)), Some(Word::Num(y, 4))) if *dl <= 2 => {
                (*d, *m, *y)
            }
            (Some(Word::Month(m)), Some(Word::Num(d, dl)), Some(Word::Num(y, 4))) if *dl <= 2 => {
                (*d, *m, *y)
            }
            _ => continue,
        };
        if let Some(day) = day_number(y, m, u32::try_from(d).unwrap_or(0)) {
            out.push(day);
        }
    }
    out
}

#[cfg(test)]
mod tests;
