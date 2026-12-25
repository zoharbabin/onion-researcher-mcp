//! Deterministic term matching on one sanitized page (plan 11, 11.2).
//!
//! Input is page text that already went through [`crate::sanitize`] and a list of terms. Output
//! is a list of matches. A match holds the term id and never the term text (invariant 20), a
//! byte span in the page, the matcher that found it, a confidence with machine-readable
//! reasons, and an excerpt window as offsets. The caller builds the excerpt text and redacts it
//! (invariants 14, 19). No page is read with state from another page: [`TermSet::scan`] takes
//! `&self` and keeps nothing between calls.
//!
//! # Matchers
//!
//! The label is the weakest step that was needed to make the page text equal the term.
//!
//! | Matcher | The page span is | Where it applies |
//! |---|---|---|
//! | `exact` | byte for byte the term | all kinds |
//! | `word_boundary` | the term up to letter case, inside the kind's boundary rule | all kinds but handle and honeytoken |
//! | `normalized` | the term after folding: Latin marks, fullwidth and other compatibility forms, a short Cyrillic and Greek homoglyph table, white space runs (see `fold`) | name kinds, domain kinds, CVE, and only the folds the kind allows |
//! | `fuzzy` | a whole word within the edit bound of a single-word term: 1 edit for terms of 6 to 9 characters, 2 for 10 to 40, none for fewer than 6. An edit is an insertion, a deletion or a substitution. A swap of two letters is 2 edits. | organization, brand, product |
//!
//! # Kinds
//!
//! | Kind | Rule |
//! |---|---|
//! | `organization`, `brand`, `product` | Name boundary: letters, digits and `_` next to the span make it a no-match. So does a hyphen or an apostrophe joined to a letter on either side (`Orca-based`, `O'Orca`), but not a possessive `'s`. Terms of 3 or more characters. Exact, case, normalized and fuzzy. |
//! | `person_name` | Needs a given part and a family part of 2 or more letters each. A single name or only initials is refused. Matches `First Last`, `Last First`, `Last, First`, the name without middle names, a middle name as an initial, and initials (`J. Last`, `Last, J.`). No fuzzy. Same name boundary as above. |
//! | `handle` | Exact bytes only, with the token boundary (letters, digits, `_`, `-`, and `.` before a letter or digit are glued). No case fold. The local part of an address (`handle@host`) is not a handle. |
//! | `domain` | Matches the domain and its subdomains. Case and compatibility folds only: a Cyrillic or accented look-alike is another domain. |
//! | `email_domain` | The domain must follow `@`, or `@` and one or more subdomain labels (`user@mail.example.com`). Same folds as `domain`. |
//! | `honeytoken` | Exact bytes, case sensitive, no boundary, no fold. At least 8 bytes. |
//! | `cve` | `CVE-YYYY-NNNN` to 7 digits. Case and compatibility folds (non-ASCII dashes). A longer number is another CVE. |
//! | `ioc` | Exact or case only, token boundary. At least 6 bytes. No other fold. A mixed case value in other case is a different value (a wallet): medium, `case_differs`. |
//!
//! # Domain rule
//!
//! The span is the term inside a host name. To the left it needs the start of text, a character
//! that cannot be part of a host name, `@`, or `.` (a subdomain). To the right it must not be
//! followed by `-`, `_`, a letter or digit, by `@`, or by `.` and a letter or digit. It must not
//! be followed by `:` and a run with no white space, `/`, `?` or `#` that ends in `@`: that run
//! is user information and the host comes after it. Letters of scripts written without spaces
//! (Chinese, Japanese, Thai) do not glue, and neither does a fullwidth stop. A `%2F` or `%3A`
//! before the term (`%40` for an email domain) counts as a separator, with the reason
//! `percent_encoded`. So `example.com` matches `mail.example.com`, `user@example.com`,
//! `https://example.com/x` and `請訪問example.com網站`. It does not match `notexample.com`,
//! `my-example.com`, `example.community`, `example.com.evil.net`, `example.com@evil.net` or
//! `http://example.com:<password>@evil.net/`: in these the registrable owner is someone else. There is no public suffix list, so a term that is a suffix (`co.uk`) matches every
//! domain under it. List registrable domains. A match says the page names the domain. It does
//! not say who runs the page.
//!
//! # Confidence
//!
//! | Step | Effect |
//! |---|---|
//! | Start | `exact` high. `word_boundary` and `normalized` medium. `fuzzy` low. Honeytoken high. |
//! | `word_boundary` on `domain`, `email_domain`, `cve`, `ioc` | high: these are case-insensitive by nature |
//! | `short_term`: a name or handle term under 5 characters | one level down |
//! | `initials` | low |
//! | `single_script_homoglyph`: every letter of the span came from the homoglyph table | low |
//! | `adjacent_name_part`: a person name next to a capitalised name word (`Mary Jane Smith`) | low |
//! | `case_differs`: a mixed case `ioc` in other case | medium |
//! | `inside_url`, on a name or handle kind | one level down |
//! | `inside_url`, on `domain`, `cve` and `ioc`, in a query string or fragment | one level down |
//! | `in_code_block`, `inside_url` on other kinds or in a host or path, all other reasons | none, they are information |
//!
//! # Caps and cost
//!
//! | Cap | Value | When over |
//! |---|---|---|
//! | Terms | [`MAX_TERMS`] | [`Error::TooManyTerms`] |
//! | Term text | [`MAX_TERM_BYTES`] | [`Error::InvalidTerm`] |
//! | Page | [`MAX_PAGE_BYTES`] | [`Error::PageTooLarge`], no partial read |
//! | Matches per page | [`MAX_MATCHES`] | honeytokens, then the higher confidence, then the stronger matcher stay, in page order. [`Found::truncated`] is set |
//! | Accepted hits per pass | 2000, before overlaps are removed | the pass stops, [`Found::truncated`] is set |
//! | Combining marks after a span | 8 | the rest stay outside the span |
//! | Candidate hits examined per page | 4 million | scan stops, [`Found::truncated`] is set |
//! | Fuzzy work per page | about 20 million steps | fuzzy stops, [`Found::fuzzy_incomplete`] is set |
//!
//! The page is folded once. One Aho-Corasick pass finds every exact and normalized candidate.
//! Fuzzy runs only on words with a length in range that share 3-grams with a term, with a
//! cache for repeated words. Time is linear in the page size plus the capped work above.
//!
//! # Known gaps
//!
//! - Text in scripts written without spaces matches without a boundary check on those scripts.
//! - A person name at the start of a sentence with a name word in front (`. Mary Jane Smith`) is
//!   not told from a longer name. The word in front does not count there.
//! - Leet speak (`4cme`, `acm3`), digit and letter look-alikes and `rn` for `m` are not folded.
//!   Fuzzy catches some of them for terms of 6 or more characters.
//! - Defanged domains (`example[.]com`) are not read. A domain term with a mark or a homoglyph
//!   letter (`bücher.de`, `пример.рф`) is refused, because its look-alikes are other domains.
//! - A word that is a brand and a common word matches at the case-insensitive level with low or
//!   medium confidence. The module cannot tell them apart.

mod aho;
mod fold;
mod fuzzy;
mod name;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::ops::Range;

use aho::Automaton;
use fold::{COMPAT, DIACRITIC, Folded, HOMOGLYPH, SPACE, fold};
use name::Variant;

/// Terms in one set.
pub const MAX_TERMS: usize = 1000;
/// Bytes in one term.
pub const MAX_TERM_BYTES: usize = 128;
/// Bytes in one page. A bigger page is refused.
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// Matches returned for one page.
pub const MAX_MATCHES: usize = 500;
/// Bytes in an excerpt window.
pub const EXCERPT_BYTES: usize = 280;
/// Automaton hits examined per page.
const MAX_CANDIDATES: u64 = 4_000_000;
/// Accepted hits kept per pass before overlaps are removed. A pass that reaches it stops.
const RAW_CAP: usize = 4 * MAX_MATCHES;

/// The id of a term. The caller keeps the text and maps the id back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TermId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Organization,
    Brand,
    Product,
    Domain,
    EmailDomain,
    Honeytoken,
    PersonName,
    Handle,
    Cve,
    Ioc,
}

impl Kind {
    pub const ALL: [Kind; 10] = [
        Kind::Organization,
        Kind::Brand,
        Kind::Product,
        Kind::Domain,
        Kind::EmailDomain,
        Kind::Honeytoken,
        Kind::PersonName,
        Kind::Handle,
        Kind::Cve,
        Kind::Ioc,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Kind::Organization => "organization",
            Kind::Brand => "brand",
            Kind::Product => "product",
            Kind::Domain => "domain",
            Kind::EmailDomain => "email_domain",
            Kind::Honeytoken => "honeytoken",
            Kind::PersonName => "person_name",
            Kind::Handle => "handle",
            Kind::Cve => "cve",
            Kind::Ioc => "ioc",
        }
    }

    /// Kinds whose text is a name that a page can mention in passing.
    fn is_name(self) -> bool {
        matches!(
            self,
            Kind::Organization | Kind::Brand | Kind::Product | Kind::PersonName | Kind::Handle
        )
    }

    /// Kinds where a different letter case is still the same value.
    fn case_insensitive(self) -> bool {
        matches!(
            self,
            Kind::Domain | Kind::EmailDomain | Kind::Cve | Kind::Ioc
        )
    }

    fn rules(self) -> Rules {
        match self {
            Kind::Organization | Kind::Brand | Kind::Product => Rules {
                boundary: Boundary::Name,
                allowed: DIACRITIC | COMPAT | HOMOGLYPH | SPACE,
                max: Matcher::Normalized,
            },
            Kind::PersonName => Rules {
                boundary: Boundary::Name,
                allowed: DIACRITIC | COMPAT | HOMOGLYPH | SPACE,
                max: Matcher::Normalized,
            },
            Kind::Handle => Rules {
                boundary: Boundary::Handle,
                allowed: 0,
                max: Matcher::Exact,
            },
            Kind::Domain | Kind::EmailDomain => Rules {
                boundary: Boundary::Host,
                allowed: COMPAT,
                max: Matcher::Normalized,
            },
            Kind::Cve => Rules {
                boundary: Boundary::Word,
                allowed: COMPAT,
                max: Matcher::Normalized,
            },
            Kind::Ioc => Rules {
                boundary: Boundary::Token,
                allowed: 0,
                max: Matcher::WordBoundary,
            },
            Kind::Honeytoken => Rules {
                boundary: Boundary::None,
                allowed: 0,
                max: Matcher::Exact,
            },
        }
    }
}

struct Rules {
    boundary: Boundary,
    /// Folds a `normalized` match may use.
    allowed: u8,
    /// The weakest matcher the kind accepts, apart from fuzzy.
    max: Matcher,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Boundary {
    None,
    /// A name: letters and digits glue, and so do a hyphen or an apostrophe joined to a letter.
    Name,
    /// A plain word: letters and digits glue.
    Word,
    Token,
    /// A handle: a token that is not the local part of an address.
    Handle,
    Host,
}

/// A term from the engagement. `Debug` hides the text.
#[derive(Clone)]
pub struct Term {
    pub id: TermId,
    pub kind: Kind,
    pub text: String,
}

impl fmt::Debug for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Term")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("text", &format_args!("<{} bytes>", self.text.len()))
            .finish()
    }
}

/// How a match was found. Ordered from the strongest to the weakest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Matcher {
    Exact,
    WordBoundary,
    Normalized,
    Fuzzy,
}

impl Matcher {
    pub const ALL: [Matcher; 4] = [
        Matcher::Exact,
        Matcher::WordBoundary,
        Matcher::Normalized,
        Matcher::Fuzzy,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Matcher::Exact => "exact",
            Matcher::WordBoundary => "word_boundary",
            Matcher::Normalized => "normalized",
            Matcher::Fuzzy => "fuzzy",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn code(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }

    fn from_score(s: i8) -> Confidence {
        match s {
            i8::MIN..=1 => Confidence::Low,
            2 => Confidence::Medium,
            _ => Confidence::High,
        }
    }
}

/// Why a match has its confidence, or what it looked like. See the table in the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    ExactCase,
    CaseInsensitive,
    WordBoundary,
    DiacriticFold,
    CompatFold,
    HomoglyphFold,
    WhitespaceFold,
    TermFormDiffers,
    SingleScriptHomoglyph,
    EditDistance1,
    EditDistance2,
    DomainSuffixMatch,
    EmailAddress,
    EmailAtDomain,
    NameOrderSwapped,
    Initials,
    MiddleInitial,
    MiddleNameOmitted,
    ShortTerm,
    HoneytokenExact,
    InsideUrl,
    InCodeBlock,
    AdjacentNamePart,
    PercentEncoded,
    CaseDiffers,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::ExactCase => "exact_case",
            Reason::CaseInsensitive => "case_insensitive",
            Reason::WordBoundary => "word_boundary",
            Reason::DiacriticFold => "diacritic_fold",
            Reason::CompatFold => "compat_fold",
            Reason::HomoglyphFold => "homoglyph_fold",
            Reason::WhitespaceFold => "whitespace_fold",
            Reason::TermFormDiffers => "term_form_differs",
            Reason::SingleScriptHomoglyph => "single_script_homoglyph",
            Reason::EditDistance1 => "edit_distance_1",
            Reason::EditDistance2 => "edit_distance_2",
            Reason::DomainSuffixMatch => "domain_suffix_match",
            Reason::EmailAddress => "email_address",
            Reason::EmailAtDomain => "email_at_domain",
            Reason::NameOrderSwapped => "name_order_swapped",
            Reason::Initials => "initials",
            Reason::MiddleInitial => "middle_initial",
            Reason::MiddleNameOmitted => "middle_name_omitted",
            Reason::ShortTerm => "short_term",
            Reason::HoneytokenExact => "honeytoken_exact",
            Reason::InsideUrl => "inside_url",
            Reason::InCodeBlock => "in_code_block",
            Reason::AdjacentNamePart => "adjacent_name_part",
            Reason::PercentEncoded => "percent_encoded",
            Reason::CaseDiffers => "case_differs",
        }
    }
}

/// One match. No term text, no page text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub term: TermId,
    pub kind: Kind,
    /// Byte offsets in the page.
    pub span: Range<usize>,
    pub matcher: Matcher,
    pub confidence: Confidence,
    pub reasons: Vec<Reason>,
    /// Byte offsets of a window around the span, at most [`EXCERPT_BYTES`] long.
    pub excerpt: Range<usize>,
}

/// The matches on one page. Check [`Found::is_complete`] before you say "nothing found".
#[must_use = "check `is_complete()`: a capped scan is not a complete answer"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Sorted by span start, then term id (the caller's id, not the position in the term list).
    pub matches: Vec<Match>,
    /// A cap stopped the scan or dropped matches. The list is not complete. When more than
    /// [`MAX_MATCHES`] were found, honeytokens and high-confidence matches stay and fuzzy and
    /// low-confidence ones go first.
    pub truncated: bool,
    /// The fuzzy work cap stopped the fuzzy pass. Exact and normalized results are complete
    /// unless `truncated` is also set.
    pub fuzzy_incomplete: bool,
}

impl Found {
    /// True if no cap cut the scan short. Only then does an empty list mean "not on this page".
    pub fn is_complete(&self) -> bool {
        !self.truncated && !self.fuzzy_incomplete
    }
}

/// Why a term is refused. Never holds the term text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    Empty,
    TooShort,
    TooLong,
    /// Has white space where none is allowed.
    Whitespace,
    NotADomain,
    NotACve,
    /// A person name needs a given part and a family part of 2 or more letters each.
    NotAFullName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooManyTerms { given: usize },
    DuplicateId(TermId),
    InvalidTerm { id: TermId, why: Invalid },
    PageTooLarge { bytes: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooManyTerms { given } => {
                write!(f, "{given} terms given, at most {MAX_TERMS} are allowed")
            }
            Error::DuplicateId(id) => write!(f, "term id {} is used twice", id.0),
            Error::InvalidTerm { id, why } => write!(f, "term {} is not usable: {why:?}", id.0),
            Error::PageTooLarge { bytes } => {
                write!(
                    f,
                    "page of {bytes} bytes is over the {MAX_PAGE_BYTES} byte limit"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

struct Entry {
    /// Ids of every term with this kind and text.
    ids: Vec<TermId>,
    kind: Kind,
    /// The text as the matcher compares it: trimmed, and lower case for domains.
    text: String,
    /// A name or handle term of fewer than 5 characters.
    short: bool,
}

struct Pattern {
    term: usize,
    variant: Variant,
    /// Length of the folded pattern in bytes.
    len: usize,
}

/// A compiled list of terms. Build once, scan many pages.
pub struct TermSet {
    entries: Vec<Entry>,
    patterns: Vec<Pattern>,
    folded: Automaton,
    /// Honeytokens, matched on the raw page text. Pattern id is the position in `honey_terms`.
    honey: Automaton,
    honey_terms: Vec<usize>,
    fuzzy: fuzzy::Index,
}

impl fmt::Debug for TermSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TermSet")
            .field("terms", &self.entries.len())
            .finish()
    }
}

fn normalize_domain(text: &str, allow_at: bool) -> Result<String, Invalid> {
    let t = text.strip_prefix('@').filter(|_| allow_at).unwrap_or(text);
    let t = t.strip_suffix('.').unwrap_or(t);
    let lower = fold(t);
    if lower.flags_in(0, lower.text.len()) & !COMPAT != 0 {
        // Marks, homoglyphs and odd white space do not belong in a domain term.
        return Err(Invalid::NotADomain);
    }
    // The stored form is the lower case of the text as written, so a page that writes it the
    // same way is `exact`.
    let stored = t.to_lowercase();
    let labels: Vec<&str> = stored.split('.').collect();
    let ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_alphanumeric() || c == '-')
        });
    if !ok || stored.len() < 4 {
        return Err(Invalid::NotADomain);
    }
    Ok(stored)
}

fn normalize_cve(text: &str) -> Result<String, Invalid> {
    let up = text.to_ascii_uppercase();
    let mut parts = up.split('-');
    let ok = parts.next() == Some("CVE")
        && parts
            .next()
            .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|n| (4..=7).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none();
    if ok { Ok(up) } else { Err(Invalid::NotACve) }
}

impl TermSet {
    /// Compiles the terms. Refuses the whole set if one term is not usable.
    pub fn compile(terms: &[Term]) -> Result<TermSet, Error> {
        if terms.len() > MAX_TERMS {
            return Err(Error::TooManyTerms { given: terms.len() });
        }
        let mut ids = HashSet::new();
        let mut seen: HashMap<(Kind, String), usize> = HashMap::new();
        let mut entries: Vec<Entry> = Vec::new();
        let mut patterns = Vec::new();
        let mut pattern_text: Vec<String> = Vec::new();
        let mut honey_text: Vec<String> = Vec::new();
        let mut honey_terms = Vec::new();
        for t in terms {
            if !ids.insert(t.id) {
                return Err(Error::DuplicateId(t.id));
            }
            let bad = |why| Error::InvalidTerm { id: t.id, why };
            let text = t.text.trim();
            if text.is_empty() {
                return Err(bad(Invalid::Empty));
            }
            if text.len() > MAX_TERM_BYTES {
                return Err(bad(Invalid::TooLong));
            }
            let idx = entries.len();
            let mut stored = text.to_owned();
            let mut short = false;
            let mut forms: Vec<(String, Variant)> = Vec::new();
            let mut is_honey = false;
            match t.kind {
                Kind::Honeytoken => {
                    if text.chars().any(char::is_whitespace) {
                        return Err(bad(Invalid::Whitespace));
                    }
                    if text.len() < 8 {
                        return Err(bad(Invalid::TooShort));
                    }
                    is_honey = true;
                }
                Kind::Ioc => {
                    if text.chars().any(char::is_whitespace) {
                        return Err(bad(Invalid::Whitespace));
                    }
                    if text.len() < 6 {
                        return Err(bad(Invalid::TooShort));
                    }
                    forms.push((fold(text).text, Variant::Plain));
                }
                Kind::Cve => {
                    stored = normalize_cve(text).map_err(bad)?;
                    forms.push((fold(&stored).text, Variant::Plain));
                }
                Kind::Domain | Kind::EmailDomain => {
                    stored = normalize_domain(text, t.kind == Kind::EmailDomain).map_err(bad)?;
                    forms.push((fold(&stored).text, Variant::Plain));
                }
                Kind::PersonName => {
                    forms = name::variants(text).ok_or_else(|| bad(Invalid::NotAFullName))?;
                }
                Kind::Organization | Kind::Brand | Kind::Product | Kind::Handle => {
                    let f = fold(text).text;
                    let f = f.trim();
                    let n = f.chars().count();
                    if n < 3 {
                        return Err(bad(Invalid::TooShort));
                    }
                    short = n < 5;
                    forms.push((f.to_owned(), Variant::Plain));
                }
            }
            // Terms with the same kind and text share one entry and one set of patterns.
            if let Some(&k) = seen.get(&(t.kind, stored.clone())) {
                entries[k].ids.push(t.id);
                continue;
            }
            seen.insert((t.kind, stored.clone()), idx);
            if is_honey {
                honey_text.push(text.to_owned());
                honey_terms.push(idx);
            }
            for (s, variant) in forms {
                patterns.push(Pattern {
                    term: idx,
                    variant,
                    len: s.len(),
                });
                pattern_text.push(s);
            }
            entries.push(Entry {
                ids: vec![t.id],
                kind: t.kind,
                text: stored,
                short,
            });
        }
        let fuzzy_terms: Vec<(usize, &str)> = patterns
            .iter()
            .zip(&pattern_text)
            .filter(|(p, s)| {
                matches!(
                    entries[p.term].kind,
                    Kind::Organization | Kind::Brand | Kind::Product
                ) && s.chars().all(char::is_alphanumeric)
            })
            .map(|(p, s)| (p.term, s.as_str()))
            .collect();
        Ok(TermSet {
            fuzzy: fuzzy::Index::new(fuzzy_terms),
            folded: Automaton::new(pattern_text.iter().map(|s| s.as_bytes())),
            honey: Automaton::new(honey_text.iter().map(|s| s.as_bytes())),
            honey_terms,
            entries,
            patterns,
        })
    }

    /// Number of terms.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Finds the terms in one page. The page must already be sanitized.
    #[must_use = "check `is_complete()` on the result"]
    pub fn scan(&self, text: &str) -> Result<Found, Error> {
        if text.len() > MAX_PAGE_BYTES {
            return Err(Error::PageTooLarge { bytes: text.len() });
        }
        let f = fold(text);
        let mut raw: Vec<Raw> = Vec::new();
        let mut truncated = false;
        let mut candidates = 0u64;

        let mut accepted = 0usize;
        self.folded.scan(f.text.as_bytes(), |end, pid| {
            candidates += 1;
            if candidates > MAX_CANDIDATES {
                truncated = true;
                return false;
            }
            let p = &self.patterns[pid as usize];
            if let Some(m) = self.verify(text, &f, p, end - p.len, end) {
                raw.push(m);
                accepted += 1;
                if accepted > RAW_CAP {
                    truncated = true;
                    return false;
                }
            }
            true
        });

        let mut accepted = 0usize;
        self.honey.scan(text.as_bytes(), |end, pid| {
            candidates += 1;
            if candidates > MAX_CANDIDATES {
                truncated = true;
                return false;
            }
            let term = self.honey_terms[pid as usize];
            let len = self.entries[term].text.len();
            raw.push(Raw {
                term,
                start: end - len,
                end,
                matcher: Matcher::Exact,
                reasons: vec![Reason::ExactCase, Reason::HoneytokenExact],
                score: 3,
            });
            accepted += 1;
            if accepted > RAW_CAP {
                truncated = true;
                return false;
            }
            true
        });

        let fz = self.fuzzy.scan(&f.text, RAW_CAP + 1);
        for h in &fz.hits {
            let (start, end) = original_span(text, &f, h.start, h.end);
            raw.push(Raw {
                term: h.owner,
                start,
                end,
                matcher: Matcher::Fuzzy,
                reasons: vec![
                    if h.dist == 1 {
                        Reason::EditDistance1
                    } else {
                        Reason::EditDistance2
                    },
                    Reason::WordBoundary,
                ],
                score: 1,
            });
        }

        let mut matches = self.finish(text, dedupe(raw));
        if matches.len() > MAX_MATCHES {
            // Honeytokens first, then the higher confidence, then the stronger matcher, then the
            // earlier span. The ones that stay are put back in page order.
            matches.sort_by_key(|m| {
                (
                    std::cmp::Reverse(m.kind == Kind::Honeytoken),
                    std::cmp::Reverse(m.confidence),
                    m.matcher,
                    m.span.start,
                    m.term,
                )
            });
            matches.truncate(MAX_MATCHES);
            truncated = true;
        }
        matches.sort_by_key(|m| (m.span.start, m.term, m.span.end));
        Ok(Found {
            matches,
            truncated,
            fuzzy_incomplete: fz.incomplete,
        })
    }

    /// Checks one automaton hit on the folded text. `None` means the hit is not a match.
    fn verify(&self, text: &str, f: &Folded, p: &Pattern, fs: usize, fe: usize) -> Option<Raw> {
        let e = &self.entries[p.term];
        let rules = e.kind.rules();
        let mut reasons: Vec<Reason> = Vec::new();
        match rules.boundary {
            Boundary::None => {}
            Boundary::Name => {
                if !name_edges(&f.text, fs, fe) {
                    return None;
                }
                reasons.push(Reason::WordBoundary);
            }
            Boundary::Word => {
                if !edges(&f.text, fs, fe, inside_word, false) {
                    return None;
                }
                reasons.push(Reason::WordBoundary);
            }
            Boundary::Token => {
                if !edges(&f.text, fs, fe, inside_token, true) {
                    return None;
                }
                reasons.push(Reason::WordBoundary);
            }
            Boundary::Handle => {
                if !edges(&f.text, fs, fe, inside_token, true) || in_local_part(&f.text, fe) {
                    return None;
                }
                reasons.push(Reason::WordBoundary);
            }
            Boundary::Host => {
                let h = host_edges(&f.text, fs, fe, e.kind == Kind::EmailDomain)?;
                reasons.push(Reason::WordBoundary);
                if h.percent {
                    reasons.push(Reason::PercentEncoded);
                }
                if h.suffix {
                    reasons.push(Reason::DomainSuffixMatch);
                } else if h.at {
                    reasons.push(if e.kind == Kind::EmailDomain {
                        Reason::EmailAtDomain
                    } else {
                        Reason::EmailAddress
                    });
                }
            }
        }
        let (start, end) = original_span(text, f, fs, fe);
        let span = &text[start..end];
        let (matcher, flags) = if span == e.text {
            (Matcher::Exact, 0)
        } else if eq_lower(span, &e.text) {
            (Matcher::WordBoundary, 0)
        } else {
            (Matcher::Normalized, f.flags_in(fs, fe))
        };
        if matcher > rules.max || flags & !rules.allowed != 0 {
            return None;
        }
        let mut score: i8 = match matcher {
            Matcher::Exact => 3,
            Matcher::WordBoundary if e.kind.case_insensitive() => 3,
            _ => 2,
        };
        match matcher {
            Matcher::Exact => reasons.insert(0, Reason::ExactCase),
            Matcher::WordBoundary => {
                reasons.insert(0, Reason::CaseInsensitive);
                if e.kind == Kind::Ioc && mixed_case(&e.text) {
                    // A wallet in other letter case is another value.
                    reasons.push(Reason::CaseDiffers);
                    score = 2;
                }
            }
            _ => {
                let before = reasons.len();
                for (flag, reason) in [
                    (DIACRITIC, Reason::DiacriticFold),
                    (COMPAT, Reason::CompatFold),
                    (HOMOGLYPH, Reason::HomoglyphFold),
                    (SPACE, Reason::WhitespaceFold),
                ] {
                    if flags & flag != 0 {
                        reasons.push(reason);
                    }
                }
                if reasons.len() == before {
                    reasons.push(Reason::TermFormDiffers);
                }
                if flags & HOMOGLYPH != 0 && all_letters_homoglyph(f, fs, fe) {
                    reasons.push(Reason::SingleScriptHomoglyph);
                    score = 1;
                }
            }
        }
        if matcher != Matcher::Exact {
            match p.variant {
                Variant::Plain => {}
                Variant::Swapped => reasons.push(Reason::NameOrderSwapped),
                Variant::NoMiddle => reasons.push(Reason::MiddleNameOmitted),
                Variant::MiddleInitial => reasons.push(Reason::MiddleInitial),
                Variant::Initials => {
                    reasons.push(Reason::Initials);
                    score = 1;
                }
            }
        }
        if e.short {
            reasons.push(Reason::ShortTerm);
            score -= 1;
        }
        Some(Raw {
            term: p.term,
            start,
            end,
            matcher,
            reasons,
            score,
        })
    }

    /// Adds the context reasons, the confidence and the excerpt window. A term entry that holds
    /// several ids gives one match per id.
    fn finish(&self, text: &str, raws: Vec<Raw>) -> Vec<Match> {
        let fences = if text.contains("```") || text.contains("~~~") {
            fence_ranges(text)
        } else {
            Vec::new()
        };
        let mut out = Vec::new();
        for r in raws {
            if out.len() >= RAW_CAP {
                // At least RAW_CAP matches: the caller's cap on the list sets `truncated`.
                return out;
            }
            let e = &self.entries[r.term];
            let mut reasons = r.reasons;
            let mut score = r.score;
            if let Some(query) = url_context(text, r.start) {
                reasons.push(Reason::InsideUrl);
                // A name in any part of a URL is weaker. A domain, CVE or IOC is weaker only in
                // a query string or fragment, where another host's link carries it as data.
                let demote = e.kind.is_name()
                    || (query && matches!(e.kind, Kind::Domain | Kind::Cve | Kind::Ioc));
                if demote {
                    score -= 1;
                }
            }
            if e.kind == Kind::PersonName && adjacent_name_part(text, r.start, r.end) {
                reasons.push(Reason::AdjacentNamePart);
                score = score.min(1);
            }
            if in_code(text, &fences, r.start, r.end) {
                reasons.push(Reason::InCodeBlock);
            }
            let excerpt = excerpt(text, r.start, r.end);
            for id in &e.ids {
                out.push(Match {
                    term: *id,
                    kind: e.kind,
                    span: r.start..r.end,
                    matcher: r.matcher,
                    confidence: Confidence::from_score(score),
                    reasons: reasons.clone(),
                    excerpt: excerpt.clone(),
                });
            }
        }
        out
    }
}

struct Raw {
    term: usize,
    start: usize,
    end: usize,
    matcher: Matcher,
    reasons: Vec<Reason>,
    score: i8,
}

/// Keeps, for each term, the best match of any group that overlaps: the strongest matcher first,
/// then the longer span. Result sorted by start and term.
fn dedupe(mut raw: Vec<Raw>) -> Vec<Raw> {
    raw.sort_by(|a, b| {
        (
            a.matcher,
            std::cmp::Reverse(a.end - a.start),
            a.start,
            a.term,
        )
            .cmp(&(
                b.matcher,
                std::cmp::Reverse(b.end - b.start),
                b.start,
                b.term,
            ))
    });
    let mut taken: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    let mut kept = Vec::new();
    for r in raw {
        let spans = taken.entry(r.term).or_default();
        if spans.iter().any(|&(s, e)| r.start < e && s < r.end) {
            continue;
        }
        spans.push((r.start, r.end));
        kept.push(r);
    }
    kept.sort_by_key(|r| (r.start, r.term, r.end));
    kept
}

/// Combining marks after the last letter that belong to a span. More are left outside, so a
/// page of marks cannot make a huge span.
const MAX_TRAILING_MARKS: usize = 8;

/// Byte span in the page for a byte range of the folded text. Up to [`MAX_TRAILING_MARKS`]
/// combining marks after the last character belong to the span.
fn original_span(text: &str, f: &Folded, fs: usize, fe: usize) -> (usize, usize) {
    let start = f.orig[fs] as usize;
    let last = f.orig[fe - 1] as usize;
    let mut end = last;
    let mut it = text[last..].chars();
    if let Some(c) = it.next() {
        end += c.len_utf8();
    }
    for c in it.take(MAX_TRAILING_MARKS) {
        if !fold::is_combining(c) {
            break;
        }
        end += c.len_utf8();
    }
    (start, end.max(start))
}

/// Case-insensitive equality without allocating.
fn eq_lower(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

fn all_letters_homoglyph(f: &Folded, fs: usize, fe: usize) -> bool {
    let mut any = false;
    for (b, flag) in f.text.as_bytes()[fs..fe].iter().zip(&f.flags[fs..fe]) {
        if b.is_ascii_alphabetic() {
            if flag & HOMOGLYPH == 0 {
                return false;
            }
            any = true;
        }
    }
    any
}

// ------------------------------------------------------------------------------ boundaries

/// Scripts that are written without spaces. A letter of these never glues to a term.
fn unsegmented(c: char) -> bool {
    matches!(c as u32,
        0x0E00..=0x0EFF | 0x1000..=0x109F | 0x1780..=0x17FF | 0x2E80..=0x9FFF | 0xF900..=0xFAFF
        | 0xFF66..=0xFF9F | 0x20000..=0x2FFFF)
}

fn inside_word(c: char) -> bool {
    c == '_' || (c.is_alphanumeric() && !unsegmented(c))
}

fn inside_token(c: char) -> bool {
    inside_word(c) || c == '-'
}

fn before(text: &str, i: usize) -> Option<char> {
    text[..i].chars().next_back()
}

fn after(text: &str, i: usize) -> Option<char> {
    text[i..].chars().next()
}

/// True if the span `fs..fe` is not glued to a neighbour. With `dots`, a `.` that has a word
/// character behind it also glues (`1.2.3.4` is not inside `1.2.3.45`).
fn edges(text: &str, fs: usize, fe: usize, inside: fn(char) -> bool, dots: bool) -> bool {
    let (Some(first), Some(last)) = (after(text, fs), before(text, fe)) else {
        return false;
    };
    if inside(first)
        && let Some(c) = before(text, fs)
        && (inside(c) || (dots && c == '.' && before(text, fs - 1).is_some_and(inside_word)))
    {
        return false;
    }
    if inside(last)
        && let Some(c) = after(text, fe)
        && (inside(c) || (dots && c == '.' && after(text, fe + 1).is_some_and(inside_word)))
    {
        return false;
    }
    true
}

struct HostCtx {
    /// One or more subdomain labels stand in front of the term.
    suffix: bool,
    /// The term follows `@`, possibly after subdomain labels.
    at: bool,
    /// The term follows `%2F`, `%3A` or `%40`.
    percent: bool,
}

const MAX_HOST_WALK: usize = 253;
/// Characters read after `host:` to see whether an `@` follows (user information).
const MAX_USERINFO: usize = 256;

fn host_char(c: char) -> bool {
    (c.is_alphanumeric() && !unsegmented(c)) || c == '-' || c == '_'
}

/// True if the text before `i` ends in `%2F`, `%3A` or `%40`. Returns which.
fn percent_before(text: &str, i: usize) -> Option<char> {
    let b = &text.as_bytes()[..i];
    let n = b.len();
    if n < 3 || b[n - 3] != b'%' {
        return None;
    }
    // The text is folded to lower case already.
    match (b[n - 2], b[n - 1]) {
        (b'2', b'f') => Some('/'),
        (b'3', b'a') => Some(':'),
        (b'4', b'0') => Some('@'),
        _ => None,
    }
}

/// True if `host:` is followed by user information, that is a run without white space, `/`, `?`
/// or `#` that ends in `@`. Then the real host comes after the `@`.
fn userinfo_follows(text: &str, i: usize) -> bool {
    text[i..]
        .chars()
        .take(MAX_USERINFO)
        .take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '?' | '#'))
        .any(|c| c == '@')
}

/// The domain rule from the module docs.
fn host_edges(text: &str, fs: usize, fe: usize, email: bool) -> Option<HostCtx> {
    match after(text, fe) {
        None => {}
        Some('@') => return None,
        Some(c) if host_char(c) => return None,
        Some('.')
            if after(text, fe + 1).is_some_and(|c| c.is_alphanumeric() && !unsegmented(c)) =>
        {
            return None;
        }
        Some(':') if userinfo_follows(text, fe + 1) => return None,
        Some(_) => {}
    }
    let mut ctx = HostCtx {
        suffix: false,
        at: false,
        percent: false,
    };
    let mut i = fs;
    let mut walked = 0usize;
    loop {
        match before(text, i) {
            Some('@') => {
                ctx.at = true;
                return Some(ctx);
            }
            Some('.') => {
                // A dot with no label behind it is an ellipsis or a stray dot, not a subdomain.
                let mut j = i - 1;
                if !email {
                    ctx.suffix = before(text, j).is_some_and(host_char);
                    return Some(ctx);
                }
                while let Some(c) = before(text, j) {
                    if !host_char(c) {
                        break;
                    }
                    j -= c.len_utf8();
                    walked += 1;
                    if walked > MAX_HOST_WALK {
                        return None;
                    }
                }
                if j == i - 1 {
                    return None;
                }
                ctx.suffix = true;
                i = j;
            }
            Some(c) if host_char(c) => {
                // `%2F` and `%3A` before a host are a separator, `%40` is an `@`.
                match percent_before(text, i) {
                    Some('@') => {
                        ctx.at = true;
                        ctx.percent = true;
                        return Some(ctx);
                    }
                    Some(_) if !email => {
                        ctx.percent = true;
                        return Some(ctx);
                    }
                    _ => return None,
                }
            }
            _ => return if email { None } else { Some(ctx) },
        }
    }
}

/// True if the span is not glued to a name part. Letters and digits glue. So does a hyphen
/// between two letters (`Smith-Jones`) and an apostrophe between two letters (`O'Brien`), except
/// a possessive `'s` after the span.
fn name_edges(text: &str, fs: usize, fe: usize) -> bool {
    if !edges(text, fs, fe, inside_word, false) {
        return false;
    }
    let (Some(first), Some(last)) = (after(text, fs), before(text, fe)) else {
        return false;
    };
    if inside_word(first)
        && let Some(c) = before(text, fs)
        && matches!(c, '-' | '\'')
        && before(text, fs - 1).is_some_and(inside_word)
    {
        return false;
    }
    if inside_word(last)
        && let Some(c) = after(text, fe)
    {
        let next = after(text, fe + c.len_utf8());
        match c {
            '-' if next.is_some_and(inside_word) => return false,
            '\'' if next.is_some_and(inside_word) => {
                let possessive = next == Some('s') && !after(text, fe + 2).is_some_and(inside_word);
                if !possessive {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// True if a handle at `..fe` is the local part of an address (`name@host`).
fn in_local_part(text: &str, fe: usize) -> bool {
    after(text, fe) == Some('@') && after(text, fe + 1).is_some_and(host_char)
}

/// True if the text has both upper and lower case letters. A value like that is case sensitive.
fn mixed_case(s: &str) -> bool {
    s.chars().any(char::is_uppercase) && s.chars().any(char::is_lowercase)
}

// ------------------------------------------------------------------------------ context

const URL_WINDOW: usize = 2048;

/// Words that start a sentence or introduce a name and do not extend it.
const NOT_NAME_PARTS: &[&str] = &[
    "mr", "mrs", "ms", "miss", "mx", "dr", "prof", "sir", "the", "and", "for", "from", "with",
    "see", "per", "by", "of", "to", "in", "at", "on", "an",
];

/// A capitalised word of letters: `Jane`, `O'Brien`. Not `JANE`, not `Jane.`.
fn name_word(w: &str) -> bool {
    let mut c = w.chars();
    let (Some(a), Some(b)) = (c.next(), c.next()) else {
        return false;
    };
    a.is_uppercase()
        && b.is_lowercase()
        && w.chars().all(|c| c.is_alphabetic() || c == '\'')
        && w.chars().count() >= 3
        && !NOT_NAME_PARTS.contains(&w.to_lowercase().as_str())
}

/// True if a capitalised word sits next to a person name, as in `Mary Jane Smith` for the term
/// `Jane Smith`. The word in front of the span does not count at the start of a sentence, where a
/// capital means nothing.
fn adjacent_name_part(text: &str, start: usize, end: usize) -> bool {
    let is_gap = |c: char| c == ' ' || c == '\u{A0}';
    let head = &text[..start];
    let trimmed = head.trim_end_matches(is_gap);
    if trimmed.len() < head.len() {
        let word_start = trimmed
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_alphabetic() || *c == '\'')
            .last()
            .map_or(trimmed.len(), |(i, _)| i);
        let word = &trimmed[word_start..];
        let before_word = trimmed[..word_start].trim_end_matches(is_gap);
        let sentence_start = match before_word.chars().next_back() {
            None => true,
            Some(c) => matches!(c, '\n' | '.' | '!' | '?' | ':' | '"' | '(' | '\u{2022}'),
        };
        if name_word(word) && !sentence_start {
            return true;
        }
    }
    let tail = &text[end..];
    let rest = tail.trim_start_matches(is_gap);
    if rest.len() < tail.len() {
        let word: String = rest
            .chars()
            .take_while(|c| c.is_alphabetic() || *c == '\'')
            .collect();
        if name_word(&word) {
            return true;
        }
    }
    false
}

/// Where a span sits in a URL: `None` if not in one, `Some(false)` in the host or path,
/// `Some(true)` in a query string or fragment. Looks back at most [`URL_WINDOW`] bytes within the
/// white space separated token.
fn url_context(text: &str, start: usize) -> Option<bool> {
    let bytes = text.as_bytes();
    let mut s = start;
    while s > 0 && start - s < URL_WINDOW && !bytes[s - 1].is_ascii_whitespace() {
        s -= 1;
    }
    while !text.is_char_boundary(s) {
        s += 1;
    }
    let head = &text[s..start];
    let in_url = head.contains("://")
        || head
            .get(..4)
            .is_some_and(|h| h.eq_ignore_ascii_case("www."))
        || head.to_ascii_lowercase().contains("%3a%2f%2f");
    in_url.then(|| head.contains('?') || head.contains('#'))
}

/// Byte ranges of fenced code blocks, with the fence lines inside.
fn fence_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut open: Option<usize> = None;
    let mut pos = 0;
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            match open.take() {
                Some(s) => out.push((s, pos + line.len())),
                None => open = Some(pos),
            }
        }
        pos += line.len();
    }
    if let Some(s) = open {
        out.push((s, text.len()));
    }
    out
}

fn in_code(text: &str, fences: &[(usize, usize)], start: usize, end: usize) -> bool {
    let i = fences.partition_point(|&(_, e)| e <= start);
    if fences.get(i).is_some_and(|&(s, _)| s <= start) {
        return true;
    }
    let b = text.as_bytes();
    start > 0 && b[start - 1] == b'`' && b.get(end) == Some(&b'`')
}

/// `s` folded for a scan that must find a word in every form a page may write it: case, width,
/// diacritics and look-alike letters are folded and runs of white space are one space. The second
/// value gives, for each folded byte, the byte offset of the character it came from in `s`.
pub(crate) fn fold_with_origins(s: &str) -> (String, Vec<u32>) {
    let f = fold(s);
    (f.text, f.orig)
}

/// The Latin letter (lower case) that a Cyrillic or Greek letter of either case looks like.
pub(crate) fn homoglyph(c: char) -> Option<char> {
    fold::homoglyph(c)
}

/// True for a combining mark that [`fold_with_origins`] drops, so a caller can keep the marks
/// that trail a character together with it.
pub(crate) fn is_combining_mark(c: char) -> bool {
    fold::is_combining(c)
}

/// [`excerpt`] for matches that another module finds.
pub(crate) fn excerpt_window(text: &str, start: usize, end: usize) -> Range<usize> {
    excerpt(text, start, end)
}

/// A window of at most [`EXCERPT_BYTES`] around the span, on character boundaries.
fn excerpt(text: &str, start: usize, end: usize) -> Range<usize> {
    let len = end - start;
    let (mut s, mut e) = if len >= EXCERPT_BYTES {
        (start, start + EXCERPT_BYTES)
    } else {
        let pad = (EXCERPT_BYTES - len) / 2;
        (start.saturating_sub(pad), (end + pad).min(text.len()))
    };
    e = e.min(text.len());
    while !text.is_char_boundary(s) {
        s += 1;
    }
    while !text.is_char_boundary(e) {
        e -= 1;
    }
    s..e
}
