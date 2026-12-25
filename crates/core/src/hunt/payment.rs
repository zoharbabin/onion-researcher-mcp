//! Card prefixes on one page (mode `payment_fraud`, plan 11, 15).
//!
//! The engagement lists 6 to 8 digit prefixes (BINs) that the subject owns. The page is searched
//! for them. A full card number never leaves this module, and the Luhn check only decides whether
//! a number counts as a finding. Neither the check nor its result is output.
//!
//! # One text
//!
//! The mode reads one folded text for everything: the scan, the injection scan and the excerpts
//! ([`fold`]). Folding decodes numeric and a few named HTML entities (`&#52;`, `&#x34;`,
//! `&nbsp;`), turns full-width, Arabic-Indic, extended Arabic-Indic and Devanagari digits into
//! ASCII digits, turns every other Unicode white space into a space and drops zero-width and
//! direction marks. The excerpt shows this folded text, so an entity in an excerpt shows as the
//! character it stands for.
//!
//! # What counts
//!
//! | Page text | Result |
//! |---|---|
//! | 13 to 19 digits that start with an owned prefix and pass the Luhn check, standing alone | a finding, confidence high, signal `full_length_number` |
//! | the same digits but the Luhn check fails | nothing: an order or ticket number that happens to start with the prefix |
//! | an owned prefix alone after the word `bin` (`BIN: 411111`) | a finding, confidence low, signal `prefix_only` |
//! | anything else | nothing |
//!
//! A number is a run of digit groups. One to three characters of white space (a space, a tab, a
//! line break), `-`, `.`, `_`, `/`, `,` or `;` between two groups of digits join them
//! (`4111 1111 1111 1111`, `4111/1111/1111/1111`, a number split over two lines). A number is a
//! stretch of whole groups, so `4111 1111 1111 1111 2029` is found with its trailing year. A run
//! counts as standing alone when no letter or digit touches it on either side.
//!
//! # What leaves
//!
//! [`excerpt`] is the only way text of a page leaves this module, and it works in three steps.
//!
//! 1. [`whole_regions`] grows the window until no run of digits is cut by its edge.
//! 2. [`mask`] rewrites the window. Every run of digits that starts with an owned prefix and is
//!    longer than the prefix becomes the prefix and `[card masked]`, whatever its length and
//!    whether it passes the Luhn check. Every other stretch of whole groups of 13 to 19 digits
//!    that passes the check becomes `[card masked]`. The redactor runs over the result.
//! 3. [`seal`] is the pass that fails closed. It does not look for numbers: it removes digits.
//!    Every character that has a numeric value (`char::is_numeric`: ASCII digits, full-width,
//!    Indic, Thai, Bengali, mathematical, circled and other digits, fractions, roman numerals,
//!    and the numerals that Unicode files under letters: [`NUMERAL_LETTERS`], and the
//!    characters that NFKC turns into a number: [`NFKC_NUMERALS`]) becomes `#`, and so does every
//!    numeric entity that is left (`&#52;`, `&#x34;`). The only
//!    digits that stay are an owned prefix that [`mask`] put in front of `[card masked]`, and a
//!    bare prefix after the word `bin`. So the excerpt holds no digit of any card-like number,
//!    whatever the separators, the length (20 digits and more), the grouping, the Luhn result or
//!    the script. Every other digit of the page text in the window (a date, a price) shows as
//!    `#` too.
//!
//! What can still leak: digits written as words or letters (`four one one one`), a numeral
//! ideograph that Unicode added after version 15.1, a prefix that
//! the page splits from the rest of its number by letters, and anything that is not a digit
//! (the words around a number). The steps before [`seal`] give the readable `[card masked]` for
//! the cases they know. [`seal`] is the defence for every case they do not know.
//!
//! # Cost
//!
//! A page is read in one pass. The check of a stretch is made digit by digit, and a stretch is
//! never longer than 19 digits, so a page of single digits costs a fixed amount per digit. A page
//! gives at most [`MAX_HITS_PER_PAGE`] hits and the scan then stops, so the page counts as not
//! read in full. A hunt reads at most 20 pages, so a call gives at most 4000 hits.
//!
//! # Limits
//!
//! - A number is only a finding when [`scan_capped`] reads it: digits of other scripts than the
//!   four of [`fold`], digits written as words, digits split by letters, a number with more than
//!   three characters between two groups, and a number in an image or an encoding (base64, a
//!   different entity form with no `;`) are not read as a finding. They are not shown either,
//!   when they are digits: [`seal`] turns them into `#`.
//! - A page that shows a number of 20 or more digits is never a finding. Its digits show as `#`.
//! - A window that ends inside a run of digits or separators of more than [`MAX_GROW_BYTES`]
//!   bytes is withheld.
//! - A prefix match says the page holds a number from a range the subject owns. It does not say
//!   the number is a live card, or stolen.

use std::borrow::Cow;
use std::ops::Range;

#[cfg(test)]
use crate::redact::luhn_ok;
use crate::redact::{self, Level};

/// Digits in a card number that can be a finding.
const CARD_DIGITS: Range<usize> = 13..20;
/// Longest run read. A longer run is cut: the rest cannot start with a prefix.
const MAX_RUN_DIGITS: usize = 40;
/// How far back from a prefix the word `bin` may stand, in bytes.
const BIN_REACH: usize = 12;
/// Characters that join two groups of digits, at most.
const MAX_JOIN_BYTES: usize = 3;
/// Most hits one page gives. The scan stops there.
pub const MAX_HITS_PER_PAGE: usize = 200;
/// Most bytes [`whole_regions`] grows a window by, in total.
pub const MAX_GROW_BYTES: usize = 600;
/// Shown in place of the digits after an owned prefix, or of a whole number that is not owned.
pub const MASK: &str = "[card masked]";

/// The prefixes of one subject: 6 to 8 ASCII digits each, longest first, no repeats.
#[derive(Debug, Clone)]
pub struct Prefixes(Vec<String>);

impl Prefixes {
    /// `None` when the list holds no valid prefix. A value that is not 6 to 8 digits is dropped.
    pub fn new<'a>(values: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut list: Vec<String> = values
            .filter(|v| (6..=8).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned)
            .collect();
        list.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        list.dedup();
        (!list.is_empty()).then_some(Prefixes(list))
    }

    /// The longest owned prefix that `digits` starts with.
    fn owned(&self, digits: &str) -> Option<&str> {
        self.owned_bytes(digits.as_bytes())
    }

    fn owned_bytes(&self, digits: &[u8]) -> Option<&str> {
        self.0
            .iter()
            .find(|p| digits.starts_with(p.as_bytes()))
            .map(String::as_str)
    }
}

// ------------------------------------------------------------------------------------- fold

/// Named entities that matter for a number: spaces, separators and the three that hide others.
const NAMED: [(&str, char); 18] = [
    ("nbsp", ' '),
    ("ensp", ' '),
    ("emsp", ' '),
    ("thinsp", ' '),
    ("hyphen", '-'),
    ("dash", '-'),
    ("minus", '-'),
    ("sol", '/'),
    ("comma", ','),
    ("period", '.'),
    ("lowbar", '_'),
    ("colon", ':'),
    ("semi", ';'),
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
];

/// The character a well-formed entity at the start of `s` stands for, and the bytes it takes.
fn entity(s: &str) -> Option<(char, usize)> {
    let rest = s.strip_prefix('&')?;
    let end = rest.bytes().take(10).position(|b| b == b';')?;
    let body = rest.get(..end)?;
    let c = if let Some(num) = body.strip_prefix('#') {
        let n = match num.strip_prefix(['x', 'X']) {
            Some(hex) if !hex.is_empty() => u32::from_str_radix(hex, 16).ok()?,
            Some(_) => return None,
            None if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) => {
                num.parse().ok()?
            }
            None => return None,
        };
        char::from_u32(n).filter(|c| !c.is_control() || c.is_ascii_whitespace())?
    } else {
        NAMED.iter().find(|(name, _)| *name == body)?.1
    };
    Some((c, end + 2))
}

fn decode_entities(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    while let Some(off) = s.get(at..).and_then(|t| t.find('&')) {
        let pos = at + off;
        out.push_str(s.get(at..pos).unwrap_or(""));
        match s.get(pos..).and_then(entity) {
            Some((c, used)) => {
                out.push(c);
                at = pos + used;
            }
            None => {
                out.push('&');
                at = pos + 1;
            }
        }
    }
    out.push_str(s.get(at..).unwrap_or(""));
    Cow::Owned(out)
}

/// The ASCII digit that a digit of another script stands for.
fn ascii_digit(c: char) -> Option<char> {
    let zero = match u32::from(c) {
        0x0660..=0x0669 => 0x0660,
        0x06F0..=0x06F9 => 0x06F0,
        0x0966..=0x096F => 0x0966,
        0xFF10..=0xFF19 => 0xFF10,
        _ => return None,
    };
    char::from_digit(u32::from(c) - zero, 10)
}

/// `text` as the mode reads it. See the module docs.
pub fn fold(text: &str) -> String {
    // Two passes, so `&amp;#52;` is read as a digit too, and no more.
    let once = decode_entities(text);
    let twice = decode_entities(&once);
    twice
        .chars()
        .filter_map(|c| match c {
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
            | '\u{ad}' => None,
            c if c.is_ascii() => Some(c),
            c if c.is_whitespace() => Some(' '),
            c => Some(ascii_digit(c).unwrap_or(c)),
        })
        .collect()
}

// ------------------------------------------------------------------------------------- runs

/// A run on the page: groups of digits, each pair joined by one to three joiners.
struct Run {
    /// Byte range of each group. A group is digits only.
    groups: Vec<Range<usize>>,
    /// No letter, digit or underscore touches the run at its start.
    left_ok: bool,
    /// The same at its end. A run that reached [`MAX_RUN_DIGITS`] ends at a joiner, and counts
    /// as `right_ok`: its last group stands apart from the digits of the next run.
    right_ok: bool,
}

impl Run {
    /// The byte range that the groups `from..to` cover.
    fn span(&self, from: usize, to: usize) -> Option<Range<usize>> {
        let first = self.groups.get(from)?;
        let last = self.groups.get(to.checked_sub(1)?)?;
        Some(first.start..last.end)
    }

    /// The digits of the groups `from..` on, at most `limit`, and how many digits stand from
    /// group `from` to the end of the run.
    fn lead(&self, text: &[u8], from: usize, limit: usize, into: &mut Vec<u8>) -> usize {
        into.clear();
        let mut total = 0;
        for g in self.groups.iter().skip(from) {
            let ds = text.get(g.clone()).unwrap_or(&[]);
            total += ds.len();
            for &d in ds {
                if into.len() < limit {
                    into.push(d);
                }
            }
        }
        total
    }
}

fn is_join(c: u8) -> bool {
    matches!(
        c,
        b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | b'-' | b'.' | b'_' | b'/' | b',' | b';'
    )
}

fn glues(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// How many joiner bytes stand at `end` when a digit follows them.
fn join_at(b: &[u8], end: usize) -> Option<usize> {
    let n = b
        .get(end..)?
        .iter()
        .take(MAX_JOIN_BYTES)
        .take_while(|c| is_join(**c))
        .count();
    (n > 0 && b.get(end + n).is_some_and(u8::is_ascii_digit)).then_some(n)
}

/// Every run of digit groups in `text`, in page order. A run stops at [`MAX_RUN_DIGITS`] digits,
/// and the next group starts a new run.
fn runs(text: &str) -> Vec<Run> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
            continue;
        }
        let start = i;
        let mut groups: Vec<Range<usize>> = Vec::new();
        let mut total = 0;
        let mut end = i;
        let mut capped = false;
        let next;
        loop {
            let g = end;
            while b.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            groups.push(g..end);
            total += end - g;
            let Some(n) = join_at(b, end) else {
                next = end;
                break;
            };
            if total >= MAX_RUN_DIGITS {
                capped = true;
                next = end + n;
                break;
            }
            end += n;
        }
        let before = text.get(..start).and_then(|t| t.chars().next_back());
        let after = text.get(end..).and_then(|t| t.chars().next());
        out.push(Run {
            groups,
            left_ok: !before.is_some_and(glues),
            right_ok: capped || !after.is_some_and(glues),
        });
        // A capped run is followed by its joiners, so the next run starts after them.
        i = next;
    }
    out
}

// --------------------------------------------------------------------------------- the check

/// The Luhn sum of a growing digit string, with both parities kept, so that the check of every
/// prefix of the string costs one step.
struct Luhn {
    /// `sum[p]`: the sum when the digits at index parity `p` are the doubled ones.
    sum: [u32; 2],
    len: usize,
}

impl Luhn {
    fn new() -> Self {
        Luhn {
            sum: [0, 0],
            len: 0,
        }
    }

    fn push(&mut self, digit: u8) {
        let v = u32::from(digit.saturating_sub(b'0'));
        let doubled = if v * 2 > 9 { v * 2 - 9 } else { v * 2 };
        let (even, odd) = if self.len.is_multiple_of(2) {
            (doubled, v)
        } else {
            (v, doubled)
        };
        if let Some(s) = self.sum.first_mut() {
            *s += even;
        }
        if let Some(s) = self.sum.get_mut(1) {
            *s += odd;
        }
        self.len += 1;
    }

    /// The digits so far pass the check. The doubled ones are the second from the right, the
    /// fourth and so on, which are the ones whose index has the parity of the length.
    fn ok(&self) -> bool {
        self.sum
            .get(self.len % 2)
            .is_some_and(|s| s.is_multiple_of(10))
    }
}

/// The shortest stretch of whole groups from group `from` that has a card length and passes the
/// Luhn check and `accept(digits, end_group)`. Returns the end group (exclusive). Reads at most
/// 19 digits.
fn stretch(
    text: &[u8],
    run: &Run,
    from: usize,
    scratch: &mut Vec<u8>,
    accept: impl Fn(&[u8], usize) -> bool,
) -> Option<usize> {
    scratch.clear();
    let mut luhn = Luhn::new();
    for (m, g) in run.groups.iter().enumerate().skip(from) {
        let ds = text.get(g.clone())?;
        if scratch.len() + ds.len() > CARD_DIGITS.end - 1 {
            return None;
        }
        for &d in ds {
            scratch.push(d);
            luhn.push(d);
        }
        if CARD_DIGITS.contains(&scratch.len()) && luhn.ok() && accept(scratch, m + 1) {
            return Some(m + 1);
        }
    }
    None
}

/// A match on the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub span: Range<usize>,
    /// True for a number of full length. False for a bare prefix after `bin`.
    pub full_length: bool,
}

/// The matches on one page, in page order.
#[cfg(test)]
fn scan(text: &str, prefixes: &Prefixes) -> Vec<Hit> {
    scan_capped(text, prefixes).0
}

/// [`scan`], and whether the page was read in full: false when [`MAX_HITS_PER_PAGE`] stopped it.
pub fn scan_capped(text: &str, prefixes: &Prefixes) -> (Vec<Hit>, bool) {
    let b = text.as_bytes();
    let mut hits: Vec<Hit> = Vec::new();
    let mut scratch: Vec<u8> = Vec::with_capacity(CARD_DIGITS.end);
    for run in runs(text) {
        let n = run.groups.len();
        let mut k = 0;
        while k < n {
            // The shortest stretch of whole groups from group `k` that is a card number.
            let found = stretch(b, &run, k, &mut scratch, |digits, end| {
                let alone = (k > 0 || run.left_ok) && (end < n || run.right_ok);
                alone && prefixes.owned_bytes(digits).is_some()
            });
            match found {
                Some(end) => {
                    if hits.len() >= MAX_HITS_PER_PAGE {
                        return (hits, false);
                    }
                    if let Some(span) = run.span(k, end) {
                        hits.push(Hit {
                            span,
                            full_length: true,
                        });
                    }
                    k = end;
                }
                None => k += 1,
            }
        }
    }
    let mut complete = true;
    for (span, _) in super::signals::find(text, &["bin", "bins"]) {
        let rest = text.get(span.end..).unwrap_or("");
        let skipped = rest
            .bytes()
            .take(BIN_REACH)
            .take_while(|b| matches!(b, b' ' | b':' | b'#' | b'=' | b'-' | b'\t'))
            .count();
        let tail = rest.get(skipped..).unwrap_or("");
        let len = tail.bytes().take_while(u8::is_ascii_digit).count();
        let (start, end) = (span.end + skipped, span.end + skipped + len);
        let next = tail.get(len..).and_then(|t| t.chars().next());
        let group = tail.get(..len).unwrap_or("");
        if prefixes.owned(group) == Some(group)
            && !next.is_some_and(glues)
            && !hits
                .iter()
                .any(|h| h.span.start < end && start < h.span.end)
        {
            if hits.len() >= MAX_HITS_PER_PAGE {
                complete = false;
                break;
            }
            hits.push(Hit {
                span: start..end,
                full_length: false,
            });
        }
    }
    hits.sort_by_key(|h| h.span.start);
    (hits, complete)
}

// ---------------------------------------------------------------------------------- the cut

/// `shown` with every number masked as the module docs say. `None` only when a span of a run
/// cannot be read back, which the scan never gives.
fn mask(shown: &str, prefixes: &Prefixes) -> Option<String> {
    let b = shown.as_bytes();
    let mut out = String::with_capacity(shown.len());
    let mut at = 0;
    let mut scratch: Vec<u8> = Vec::with_capacity(CARD_DIGITS.end);
    let mut lead: Vec<u8> = Vec::with_capacity(8);
    for run in runs(shown) {
        let n = run.groups.len();
        let mut k = 0;
        while k < n {
            let rest = run.lead(b, k, 8, &mut lead);
            // An owned prefix with more digits behind it: the rest of the run is cut to the
            // prefix.
            if let Some(p) = prefixes.owned_bytes(&lead)
                && rest > p.len()
            {
                let span = run.span(k, n)?;
                out.push_str(shown.get(at..span.start)?);
                out.push_str(p);
                out.push_str(MASK);
                at = span.end;
                break;
            }
            // Any other stretch that passes the check is a card of someone else.
            match stretch(b, &run, k, &mut scratch, |_, _| true) {
                Some(end) => {
                    let span = run.span(k, end)?;
                    out.push_str(shown.get(at..span.start)?);
                    out.push_str(MASK);
                    at = span.end;
                    k = end;
                }
                None => k += 1,
            }
        }
    }
    out.push_str(shown.get(at..)?);
    Some(out)
}

/// `window` grown so that no run of digits is cut by its edge. `None` when that takes more than
/// [`MAX_GROW_BYTES`]: the caller withholds the excerpt.
fn whole_regions(text: &str, window: Range<usize>) -> Option<Range<usize>> {
    let b = text.as_bytes();
    let mut start = window.start;
    let mut end = window.end;
    // The edge cuts a run when digits or joiners stand on both sides of it.
    if b.get(start)
        .is_some_and(|&c| c.is_ascii_digit() || is_join(c))
    {
        loop {
            let mut p = start;
            let mut joined = 0;
            while joined < MAX_JOIN_BYTES && p > 0 && b.get(p - 1).is_some_and(|&c| is_join(c)) {
                p -= 1;
                joined += 1;
            }
            if p == 0 || !b.get(p - 1).is_some_and(u8::is_ascii_digit) {
                break;
            }
            start = p - 1;
            while start > 0 && b.get(start - 1).is_some_and(u8::is_ascii_digit) {
                start -= 1;
            }
            if window.start - start > MAX_GROW_BYTES {
                return None;
            }
        }
    }
    if end > 0
        && b.get(end - 1)
            .is_some_and(|&c| c.is_ascii_digit() || is_join(c))
    {
        loop {
            while b.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            match join_at(b, end) {
                Some(n) => end += n,
                None => break,
            }
            if end - window.end > MAX_GROW_BYTES {
                return None;
            }
        }
        if end - window.end > MAX_GROW_BYTES {
            return None;
        }
    }
    (text.is_char_boundary(start) && text.is_char_boundary(end)).then_some(start..end)
}

// ------------------------------------------------------------------------- the one way out

/// The excerpt of a payment hit, or `None` when it cannot be shown. The window is grown, cut with
/// [`mask`], redacted at `level`, and sealed with [`seal`]. This is the only function of
/// the mode that returns page text: the module keeps [`mask`] and [`whole_regions`] private, and
/// a test reads the source of the caller to see that nothing else leaves.
pub fn excerpt(
    text: &str,
    window: Range<usize>,
    prefixes: &Prefixes,
    level: Level,
) -> Option<String> {
    let whole = whole_regions(text, window)?;
    let masked = mask(text.get(whole)?, prefixes)?;
    let red = redact::redact(&masked, level, &[] as &[&str]);
    Some(seal(&red.text, prefixes))
}

/// The length in bytes of the numeric entity (`&#52;`, `&#x34;`) at the start of `rest`.
fn numeric_entity(rest: &str) -> Option<usize> {
    let b = rest.as_bytes();
    if b.first() != Some(&b'&') || b.get(1) != Some(&b'#') {
        return None;
    }
    let mut i = 2;
    if matches!(b.get(i), Some(b'x' | b'X')) {
        i += 1;
    }
    let from = i;
    while b.get(i).is_some_and(u8::is_ascii_alphanumeric) {
        i += 1;
    }
    (i > from && i - from <= 8 && b.get(i) == Some(&b';')).then_some(i + 1)
}

/// Characters that have a number as their value (Unicode `Numeric_Type` Digit, Decimal or
/// Numeric) and that `char::is_numeric` does not accept, because their category is a letter
/// (`Lo`): the Chinese numerals and their financial forms (`一二三`, `壹貳參`, `零`, `萬`), and the
/// turned digits two and three. Sorted. Built from Unicode 15.1. A numeral of this kind that a
/// later Unicode version adds is not in the table, and no test in the repository can see it: the
/// standard library has no data for it. The docs list that gap.
pub(super) const NUMERAL_LETTERS: [char; 93] = [
    '\u{218A}',
    '\u{218B}',
    '\u{3405}',
    '\u{3483}',
    '\u{382A}',
    '\u{3B4D}',
    '\u{4E00}',
    '\u{4E03}',
    '\u{4E07}',
    '\u{4E09}',
    '\u{4E24}',
    '\u{4E5D}',
    '\u{4E8C}',
    '\u{4E94}',
    '\u{4E96}',
    '\u{4EAC}',
    '\u{4EBF}',
    '\u{4EC0}',
    '\u{4EDF}',
    '\u{4EE8}',
    '\u{4F0D}',
    '\u{4F70}',
    '\u{4FE9}',
    '\u{5006}',
    '\u{5104}',
    '\u{5146}',
    '\u{5169}',
    '\u{516B}',
    '\u{516D}',
    '\u{5341}',
    '\u{5343}',
    '\u{5344}',
    '\u{5345}',
    '\u{534C}',
    '\u{53C1}',
    '\u{53C2}',
    '\u{53C3}',
    '\u{53C4}',
    '\u{56DB}',
    '\u{58F1}',
    '\u{58F9}',
    '\u{5E7A}',
    '\u{5EFE}',
    '\u{5EFF}',
    '\u{5F0C}',
    '\u{5F0D}',
    '\u{5F0E}',
    '\u{5F10}',
    '\u{62D0}',
    '\u{62FE}',
    '\u{634C}',
    '\u{67D2}',
    '\u{6D1E}',
    '\u{6F06}',
    '\u{7396}',
    '\u{767E}',
    '\u{7695}',
    '\u{79ED}',
    '\u{8086}',
    '\u{842C}',
    '\u{8CAE}',
    '\u{8CB3}',
    '\u{8D30}',
    '\u{920E}',
    '\u{94A9}',
    '\u{9621}',
    '\u{9646}',
    '\u{964C}',
    '\u{9678}',
    '\u{96F6}',
    '\u{F96B}',
    '\u{F973}',
    '\u{F978}',
    '\u{F9B2}',
    '\u{F9D1}',
    '\u{F9D3}',
    '\u{F9FD}',
    '\u{20001}',
    '\u{20064}',
    '\u{200E2}',
    '\u{20121}',
    '\u{2092A}',
    '\u{20983}',
    '\u{2098C}',
    '\u{2099C}',
    '\u{20AEA}',
    '\u{20AFD}',
    '\u{20B19}',
    '\u{22390}',
    '\u{22998}',
    '\u{23B1B}',
    '\u{2626D}',
    '\u{2F890}',
];

/// Characters that are not numeric themselves but that Unicode NFKC turns into text with a number
/// in it: six Kangxi radicals (`⼀`, `⼆`), the circled month, hour and day signs (`㋀`, `㍘`,
/// `㏠`), a few unit squares with an exponent (`㎡`, `㎥`), a compatibility ideograph and some
/// enclosed ideographs. A client that normalizes the text would read a digit there. Sorted. Built
/// from Unicode 15.1 with `unicodedata.normalize("NFKC", c)`: every character that is not in
/// category `N` and not in [`NUMERAL_LETTERS`], and whose NFKC form holds an ASCII digit or a
/// character with a numeric value. The same gap as above holds for a later Unicode version.
pub(super) const NFKC_NUMERALS: [char; 92] = [
    '\u{2F00}',
    '\u{2F06}',
    '\u{2F0B}',
    '\u{2F17}',
    '\u{2F33}',
    '\u{2F36}',
    '\u{32C0}',
    '\u{32C1}',
    '\u{32C2}',
    '\u{32C3}',
    '\u{32C4}',
    '\u{32C5}',
    '\u{32C6}',
    '\u{32C7}',
    '\u{32C8}',
    '\u{32C9}',
    '\u{32CA}',
    '\u{32CB}',
    '\u{3358}',
    '\u{3359}',
    '\u{335A}',
    '\u{335B}',
    '\u{335C}',
    '\u{335D}',
    '\u{335E}',
    '\u{335F}',
    '\u{3360}',
    '\u{3361}',
    '\u{3362}',
    '\u{3363}',
    '\u{3364}',
    '\u{3365}',
    '\u{3366}',
    '\u{3367}',
    '\u{3368}',
    '\u{3369}',
    '\u{336A}',
    '\u{336B}',
    '\u{336C}',
    '\u{336D}',
    '\u{336E}',
    '\u{336F}',
    '\u{3370}',
    '\u{3378}',
    '\u{3379}',
    '\u{339F}',
    '\u{33A0}',
    '\u{33A1}',
    '\u{33A2}',
    '\u{33A3}',
    '\u{33A4}',
    '\u{33A5}',
    '\u{33A6}',
    '\u{33A8}',
    '\u{33AF}',
    '\u{33E0}',
    '\u{33E1}',
    '\u{33E2}',
    '\u{33E3}',
    '\u{33E4}',
    '\u{33E5}',
    '\u{33E6}',
    '\u{33E7}',
    '\u{33E8}',
    '\u{33E9}',
    '\u{33EA}',
    '\u{33EB}',
    '\u{33EC}',
    '\u{33ED}',
    '\u{33EE}',
    '\u{33EF}',
    '\u{33F0}',
    '\u{33F1}',
    '\u{33F2}',
    '\u{33F3}',
    '\u{33F4}',
    '\u{33F5}',
    '\u{33F6}',
    '\u{33F7}',
    '\u{33F8}',
    '\u{33F9}',
    '\u{33FA}',
    '\u{33FB}',
    '\u{33FC}',
    '\u{33FD}',
    '\u{33FE}',
    '\u{FA05}',
    '\u{1F214}',
    '\u{1F229}',
    '\u{1F22A}',
    '\u{1F241}',
    '\u{1F242}',
];

/// A character that [`seal`] replaces: a numeric character of any script, or a numeral in
/// [`NUMERAL_LETTERS`] or [`NFKC_NUMERALS`].
fn is_digit_like(c: char) -> bool {
    c.is_numeric()
        || NUMERAL_LETTERS.binary_search(&c).is_ok()
        || NFKC_NUMERALS.binary_search(&c).is_ok()
}

/// `text` with every digit replaced by `#`, except the digits of an owned prefix that [`mask`]
/// put in front of [`MASK`] and of a bare prefix after the word `bin`. A digit is any character
/// for which `char::is_numeric` holds, or that is in [`NUMERAL_LETTERS`] or [`NFKC_NUMERALS`]. A numeric entity that is left in the text becomes one `#`.
/// It does not look for numbers, so it holds whatever separators, length, grouping, check result
/// or script a number has.
fn seal(text: &str, prefixes: &Prefixes) -> String {
    let b = text.as_bytes();
    let mut keep: Vec<Range<usize>> = Vec::new();
    for (at, _) in text.match_indices(MASK) {
        let mut start = at;
        while start > 0 && b.get(start - 1).is_some_and(u8::is_ascii_digit) {
            start -= 1;
        }
        let touched = text
            .get(..start)
            .and_then(|t| t.chars().next_back())
            .is_some_and(is_digit_like);
        let run = text.get(start..at).unwrap_or("");
        if !touched && !run.is_empty() && prefixes.owned(run) == Some(run) {
            keep.push(start..at);
        }
    }
    for hit in scan_capped(text, prefixes).0 {
        if !hit.full_length {
            keep.push(hit.span);
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut skip_to = 0;
    for (i, c) in text.char_indices() {
        if i < skip_to {
            continue;
        }
        if keep.iter().any(|r| r.contains(&i)) {
            out.push(c);
        } else if let Some(n) = text.get(i..).and_then(numeric_entity) {
            out.push('#');
            skip_to = i + n;
        } else if is_digit_like(c) {
            out.push('#');
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests;
