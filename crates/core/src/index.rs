//! Local keyword index (plan 10.4, task P5-7). Decision and the crate that was rejected:
//! `plans/DECISIONS.md`.
//!
//! Pure code: no file, no clock, no thread, no dependency. The caller passes sanitized text,
//! the host and a day number. The index keeps words, not text.
//!
//! | Part | Rule |
//! |---|---|
//! | Words | Runs of letters and digits, lower-cased, 2 to [`MAX_TERM_BYTES`] bytes. A longer run is dropped, not cut. No stemming, no accent folding. Text with no spaces (CJK) is one run. |
//! | Query | Every term must match (AND). Filters `site:<host>`, `since:YYYY-MM-DD`, `until:YYYY-MM-DD`, both dates inclusive. No phrases, no OR. |
//! | Order | Integer score, then the newer day, then the lower key. Only the set of documents decides the order, not the order they were added in. |
//! | Result | [`Hit`]: key, host, day, score. No page text and no term, so a result holds no network text. |
//! | Caps | [`Limits`] and the `MAX_*` constants. A full index refuses the add and stays as it was. [`Index::add_evicting`] makes room by removing the oldest documents first, in at most [`MAX_EVICT_ROUNDS`] rounds per document. |
//!
//! Debug output of an [`Index`] and a [`Query`] shows counts only, so a stray `{:?}` cannot put
//! words in a log (invariant 20).

use std::collections::{HashMap, HashSet};

use crate::address::OnionAddress;
use crate::sanitize::Sanitized;

mod codec;
pub use codec::LoadError;

/// Hard caps. [`Limits::lowered`] can go below them and never above.
pub const MAX_DOCS: usize = 200_000;
/// Distinct words in the whole index.
pub const MAX_TERMS: usize = 500_000;
/// Word and document pairs in the whole index.
pub const MAX_POSTINGS: usize = 8_000_000;
/// Distinct hosts.
pub const MAX_SITES: usize = 10_000;
/// Text read per document. The rest is not indexed.
pub const MAX_DOC_BYTES: usize = 1 << 20;
/// Distinct words kept per document, in order of first use.
pub const MAX_DOC_TERMS: usize = 2048;
pub const MIN_TERM_BYTES: usize = 2;
pub const MAX_TERM_BYTES: usize = 64;
pub const MAX_QUERY_BYTES: usize = 1024;
pub const MAX_QUERY_TERMS: usize = 16;
pub const MAX_HITS: usize = 100;
/// [`Index::add_evicting`] removes this share of the documents per round: one sixteenth, at
/// least one. A batch keeps the rebuild of the word lists rare.
pub const EVICT_DIVISOR: usize = 16;
/// Rounds of eviction one document may cause before it is refused: at most about 23 % of the
/// documents (1 - (15/16)^4). Words shared by many documents free up only when all of them go,
/// so without a bound one small page could empty the index.
pub const MAX_EVICT_ROUNDS: usize = 4;

/// Size caps of one index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub docs: usize,
    pub terms: usize,
    pub postings: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits::MAX
    }
}

impl Limits {
    pub const MAX: Limits = Limits {
        docs: MAX_DOCS,
        terms: MAX_TERMS,
        postings: MAX_POSTINGS,
    };

    /// Each cap cut down to the hard cap. For tests and small volumes.
    #[must_use]
    pub fn lowered(self) -> Limits {
        Limits {
            docs: self.docs.min(MAX_DOCS),
            terms: self.terms.min(MAX_TERMS),
            postings: self.postings.min(MAX_POSTINGS),
        }
    }
}

/// Which cap stopped an add.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    Docs,
    Terms,
    Postings,
    Sites,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    /// The host is not a valid v3 onion address.
    BadHost,
    /// The key is already in the index.
    DuplicateKey,
    Full(Full),
}

impl AddError {
    pub const fn code(self) -> &'static str {
        match self {
            AddError::BadHost => "index_bad_host",
            AddError::DuplicateKey => "index_duplicate_key",
            AddError::Full(Full::Docs) => "index_full_docs",
            AddError::Full(Full::Terms) => "index_full_terms",
            AddError::Full(Full::Postings) => "index_full_postings",
            AddError::Full(Full::Sites) => "index_full_sites",
        }
    }
}

/// One document to index. The key is the caller's: it maps a hit back to a stored page or
/// catalog entry. The index never sees a URL or a path.
#[derive(Clone, Copy, Debug)]
pub struct Doc<'a> {
    pub key: u64,
    pub host: &'a str,
    /// Days since 1970-01-01. The caller reads the clock, never this module.
    pub day: u32,
    pub text: &'a Sanitized,
}

/// What an add did to the text. A cut is not an error: the index is a finding aid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Added {
    pub terms: usize,
    pub text_cut: bool,
    pub terms_cut: bool,
    /// Runs over [`MAX_TERM_BYTES`] that were dropped.
    pub long_runs: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DocRow {
    key: u64,
    site: u32,
    day: u32,
}

/// Documents of one word, ascending. `tf` stops counting at 255.
#[derive(Default)]
struct Postings {
    docs: Vec<u32>,
    tf: Vec<u8>,
}

#[derive(Default)]
pub struct Index {
    limits: Limits,
    docs: Vec<DocRow>,
    keys: HashSet<u64>,
    sites: Vec<String>,
    site_ids: HashMap<String, u32>,
    terms: HashMap<Box<str>, Postings>,
    postings: usize,
}

impl std::fmt::Debug for Index {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Index({} docs, {} terms, {} postings)",
            self.docs.len(),
            self.terms.len(),
            self.postings
        )
    }
}

impl Index {
    pub fn new() -> Self {
        Self::with_limits(Limits::MAX)
    }

    pub fn with_limits(limits: Limits) -> Self {
        Index {
            limits: limits.lowered(),
            ..Index::default()
        }
    }

    pub fn len(&self) -> usize {
        self.docs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    pub fn term_count(&self) -> usize {
        self.terms.len()
    }

    pub fn posting_count(&self) -> usize {
        self.postings
    }

    /// Adds one document. On an error the index is unchanged.
    pub fn add(&mut self, doc: Doc<'_>) -> Result<Added, AddError> {
        let host = OnionAddress::parse(doc.host).map_err(|_| AddError::BadHost)?;
        let limits = self.limits;
        // A known document is known also in a full index.
        if self.keys.contains(&doc.key) {
            return Err(AddError::DuplicateKey);
        }
        if self.docs.len() >= limits.docs {
            return Err(AddError::Full(Full::Docs));
        }
        let known_site = self.site_ids.get(host.host()).copied();
        if known_site.is_none() && self.sites.len() >= MAX_SITES {
            return Err(AddError::Full(Full::Sites));
        }
        let text = &doc.text.text;
        // Returns the length when the text is shorter than the cap.
        let end = text.floor_char_boundary(MAX_DOC_BYTES);
        let mut added = Added {
            text_cut: end < text.len(),
            ..Added::default()
        };
        // First-use order keeps the cut at MAX_DOC_TERMS the same on every run.
        let mut order: Vec<(String, u8)> = Vec::new();
        let mut seen: HashMap<String, usize> = HashMap::new();
        tokenize(&text[..end], |tok| {
            match tok {
                Tok::Term(t) => {
                    if let Some(&i) = seen.get(t) {
                        order[i].1 = order[i].1.saturating_add(1);
                    } else if order.len() < MAX_DOC_TERMS {
                        seen.insert(t.to_owned(), order.len());
                        order.push((t.to_owned(), 1));
                    } else {
                        added.terms_cut = true;
                    }
                }
                Tok::TooLong => added.long_runs = added.long_runs.saturating_add(1),
            }
            true
        });
        added.terms = order.len();
        let new_terms = order
            .iter()
            .filter(|(t, _)| !self.terms.contains_key(t.as_str()))
            .count();
        if self.terms.len() + new_terms > limits.terms {
            return Err(AddError::Full(Full::Terms));
        }
        if self.postings + order.len() > limits.postings {
            return Err(AddError::Full(Full::Postings));
        }
        // Past the checks nothing fails, so the index never holds half a document.
        let site = known_site.unwrap_or_else(|| {
            let id = self.sites.len() as u32;
            self.sites.push(host.host().to_owned());
            self.site_ids.insert(host.host().to_owned(), id);
            id
        });
        let at = self.docs.len() as u32;
        self.docs.push(DocRow {
            key: doc.key,
            site,
            day: doc.day,
        });
        self.keys.insert(doc.key);
        self.postings += order.len();
        for (term, tf) in order {
            match self.terms.get_mut(term.as_str()) {
                Some(p) => {
                    p.docs.push(at);
                    p.tf.push(tf);
                }
                None => {
                    let p = Postings {
                        docs: vec![at],
                        tf: vec![tf],
                    };
                    self.terms.insert(term.into_boxed_str(), p);
                }
            }
        }
        Ok(added)
    }

    /// As [`Index::add`], and when a cap stops the document, the oldest documents are removed in
    /// rounds of [`EVICT_DIVISOR`] until it fits, at most [`MAX_EVICT_ROUNDS`] rounds. A document
    /// that an empty index with the same caps would refuse is refused first, and then the index
    /// is unchanged. A document that still does not fit after the last round is refused, and the
    /// documents removed for it stay removed. Returns what the add did and how many documents
    /// were removed, also when it was refused.
    pub fn add_evicting(&mut self, doc: Doc<'_>) -> (Result<Added, AddError>, usize) {
        match self.add(doc) {
            Err(AddError::Full(_)) => {}
            other => return (other, 0),
        }
        if let Err(e) = Index::with_limits(self.limits).add(doc) {
            return (Err(e), 0);
        }
        let (mut evicted, mut rounds) = (0, 0);
        loop {
            rounds += 1;
            // A round on an empty index removes nothing, and an empty index takes this document
            // (checked above), so `n == 0` cannot meet a full index. The guard keeps it bounded.
            let n = self.evict_oldest((self.len() / EVICT_DIVISOR).max(1));
            evicted += n;
            match self.add(doc) {
                Err(AddError::Full(_)) if n > 0 && rounds < MAX_EVICT_ROUNDS => {}
                other => return (other, evicted),
            }
        }
    }

    /// Removes the `n` oldest documents: the lowest day first and, on one day, the first added.
    /// Words and hosts that no document uses any more go too, so every cap gets room. The rest
    /// keep their order. Returns how many were removed.
    pub fn evict_oldest(&mut self, n: usize) -> usize {
        let n = n.min(self.docs.len());
        if n == 0 {
            return 0;
        }
        let mut order: Vec<u32> = (0..self.docs.len() as u32).collect();
        // Positions are unique, so the order is total and the choice is the same on every run.
        order.select_nth_unstable_by_key(n - 1, |&at| (self.docs[at as usize].day, at));
        let mut gone = vec![false; self.docs.len()];
        for &at in &order[..n] {
            gone[at as usize] = true;
        }
        let mut used = vec![false; self.sites.len()];
        for (row, _) in self.docs.iter().zip(&gone).filter(|(_, g)| !**g) {
            used[row.site as usize] = true;
        }
        let mut new_site = vec![u32::MAX; self.sites.len()];
        let mut sites = Vec::new();
        for (i, host) in self.sites.iter().enumerate() {
            if used[i] {
                new_site[i] = sites.len() as u32;
                sites.push(host.clone());
            }
        }
        let mut new_at = vec![u32::MAX; self.docs.len()];
        let mut docs = Vec::with_capacity(self.docs.len() - n);
        for (at, row) in self.docs.iter().enumerate() {
            if gone[at] {
                self.keys.remove(&row.key);
            } else {
                new_at[at] = docs.len() as u32;
                docs.push(DocRow {
                    site: new_site[row.site as usize],
                    ..*row
                });
            }
        }
        let mut postings = 0;
        self.terms.retain(|_, p| {
            let mut w = 0;
            for r in 0..p.docs.len() {
                let to = new_at[p.docs[r] as usize];
                if to != u32::MAX {
                    // A map that keeps order keeps every list ascending.
                    p.docs[w] = to;
                    p.tf[w] = p.tf[r];
                    w += 1;
                }
            }
            p.docs.truncate(w);
            p.tf.truncate(w);
            postings += w;
            w > 0
        });
        self.site_ids = sites
            .iter()
            .enumerate()
            .map(|(i, h)| (h.clone(), i as u32))
            .collect();
        self.sites = sites;
        self.docs = docs;
        self.postings = postings;
        n
    }

    /// Removes every document of a day before `day`. Returns how many were removed.
    pub fn evict_before(&mut self, day: u32) -> usize {
        let old = self.docs.iter().filter(|d| d.day < day).count();
        // The oldest day goes first, so these are exactly the documents counted.
        self.evict_oldest(old)
    }

    /// At most `limit` hits (and never more than [`MAX_HITS`]), best first. `matched` counts all
    /// documents that match, also those past the limit. A word that is not in the index gives
    /// an empty answer, not an error.
    pub fn search(&self, query: &Query, limit: usize) -> Found<'_> {
        let none = Found {
            hits: Vec::new(),
            matched: 0,
        };
        let mut lists: Vec<&Postings> = Vec::with_capacity(query.terms.len());
        for term in &query.terms {
            match self.terms.get(term.as_str()) {
                Some(p) => lists.push(p),
                None => return none,
            }
        }
        let site = match &query.site {
            None => None,
            Some(host) => match self.site_ids.get(host.as_str()) {
                Some(&id) => Some(id),
                None => return none,
            },
        };
        // Rarest first: the walk is over its list, the others are probed.
        lists.sort_by_key(|p| p.docs.len());
        let n = self.docs.len() as u64;
        let idf: Vec<u32> = lists
            .iter()
            .map(|p| {
                (n * 1024 / p.docs.len().max(1) as u64)
                    .checked_ilog2()
                    .unwrap_or(0)
            })
            .collect();
        let mut rows: Vec<(u32, u32, u64, u32)> = Vec::new();
        'docs: for (i, &at) in lists[0].docs.iter().enumerate() {
            let row = self.docs[at as usize];
            if site.is_some_and(|s| s != row.site)
                || query.since.is_some_and(|d| row.day < d)
                || query.until.is_some_and(|d| row.day > d)
            {
                continue;
            }
            let mut score = idf[0] * weight(lists[0].tf[i]);
            for (list, idf) in lists.iter().zip(&idf).skip(1) {
                match list.docs.binary_search(&at) {
                    Ok(j) => score += idf * weight(list.tf[j]),
                    Err(_) => continue 'docs,
                }
            }
            rows.push((score, row.day, row.key, at));
        }
        let matched = rows.len();
        // Keys are unique, so this order is total.
        let order =
            |r: &(u32, u32, u64, u32)| (std::cmp::Reverse(r.0), std::cmp::Reverse(r.1), r.2);
        let limit = limit.min(MAX_HITS);
        if limit < rows.len() {
            // The first `limit` rows are the best ones, in any order. The sort below fixes it.
            rows.select_nth_unstable_by_key(limit, order);
            rows.truncate(limit);
        }
        rows.sort_unstable_by_key(order);
        let hits = rows
            .into_iter()
            .map(|(score, day, key, at)| Hit {
                key,
                host: self.host_of(at),
                day,
                score,
            })
            .collect();
        Found { hits, matched }
    }

    fn host_of(&self, at: u32) -> &str {
        self.docs
            .get(at as usize)
            .and_then(|r| self.sites.get(r.site as usize))
            .map_or("", String::as_str)
    }
}

/// `1 + log2(tf)`: a word used 8 times counts 4 times, not 8 times.
fn weight(tf: u8) -> u32 {
    1 + u32::from(tf).checked_ilog2().unwrap_or(0)
}

/// One result. It holds no page text and no word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit<'a> {
    pub key: u64,
    pub host: &'a str,
    pub day: u32,
    pub score: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found<'a> {
    pub hits: Vec<Hit<'a>>,
    pub matched: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    TooLong,
    /// A word has no run of 2 or more letters or digits.
    NoTerms,
    TooManyTerms,
    /// A run over [`MAX_TERM_BYTES`]. Dropping it would widen the answer without a word.
    TermTooLong,
    BadSite,
    BadDate,
    /// `site:`, `since:` or `until:` twice.
    Repeated,
}

impl QueryError {
    pub const fn code(self) -> &'static str {
        match self {
            QueryError::TooLong => "index_query_too_long",
            QueryError::NoTerms => "index_query_no_terms",
            QueryError::TooManyTerms => "index_query_too_many_terms",
            QueryError::TermTooLong => "index_query_term_too_long",
            QueryError::BadSite => "index_query_bad_site",
            QueryError::BadDate => "index_query_bad_date",
            QueryError::Repeated => "index_query_repeated_filter",
        }
    }
}

/// A parsed query. Terms are sorted and unique.
#[derive(Clone, PartialEq, Eq)]
pub struct Query {
    terms: Vec<String>,
    site: Option<String>,
    since: Option<u32>,
    until: Option<u32>,
}

impl std::fmt::Debug for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Query({} terms)", self.terms.len())
    }
}

impl Query {
    pub fn parse(text: &str) -> Result<Query, QueryError> {
        if text.len() > MAX_QUERY_BYTES {
            return Err(QueryError::TooLong);
        }
        let mut q = Query {
            terms: Vec::new(),
            site: None,
            since: None,
            until: None,
        };
        let mut failed = None;
        for word in text.split_whitespace() {
            if let Some(v) = operator(word, "site:") {
                let host = OnionAddress::parse(v).map_err(|_| QueryError::BadSite)?;
                set_once(&mut q.site, host.host().to_owned())?;
            } else if let Some(v) = operator(word, "since:") {
                set_once(&mut q.since, parse_day(v).ok_or(QueryError::BadDate)?)?;
            } else if let Some(v) = operator(word, "until:") {
                set_once(&mut q.until, parse_day(v).ok_or(QueryError::BadDate)?)?;
            } else {
                tokenize(word, |tok| match tok {
                    Tok::Term(t) => {
                        q.terms.push(t.to_owned());
                        true
                    }
                    Tok::TooLong => {
                        failed = Some(QueryError::TermTooLong);
                        false
                    }
                });
                if let Some(e) = failed {
                    return Err(e);
                }
            }
        }
        q.terms.sort_unstable();
        q.terms.dedup();
        match q.terms.len() {
            0 => Err(QueryError::NoTerms),
            n if n > MAX_QUERY_TERMS => Err(QueryError::TooManyTerms),
            _ => Ok(q),
        }
    }
}

fn set_once<T>(slot: &mut Option<T>, v: T) -> Result<(), QueryError> {
    if slot.is_some() {
        return Err(QueryError::Repeated);
    }
    *slot = Some(v);
    Ok(())
}

/// The value after `name`, matched in any case. `get` returns `None` inside a multibyte
/// character, so no slice can panic.
fn operator<'a>(word: &'a str, name: &str) -> Option<&'a str> {
    word.get(..name.len())
        .filter(|p| p.eq_ignore_ascii_case(name))
        .and_then(|_| word.get(name.len()..))
}

/// `YYYY-MM-DD` as days since 1970-01-01. Years 1970 to 9999. `None` for any other text,
/// a month or day that does not exist, and Feb 29 in a year that is not a leap year.
pub fn parse_day(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = b.get(r)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0i64, |a, d| a * 10 + i64::from(d - b'0')))
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let in_month = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1970..=9999).contains(&y) || !(1..=in_month).contains(&d) {
        return None;
    }
    // Days from civil, after Howard Hinnant. March is month 0 so the leap day is last.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u32::try_from(era * 146_097 + doe - 719_468).ok()
}

enum Tok<'a> {
    Term(&'a str),
    TooLong,
}

/// Splits text into words. `emit` returns `false` to stop. One pass, one reused buffer: the
/// work is linear in the text and the buffer never passes [`MAX_TERM_BYTES`].
fn tokenize(text: &str, mut emit: impl FnMut(Tok<'_>) -> bool) {
    let mut buf = String::with_capacity(MAX_TERM_BYTES);
    let mut long = false;
    let mut in_run = false;
    let mut flush = |buf: &mut String, long: &mut bool| -> bool {
        let go = if *long {
            emit(Tok::TooLong)
        } else if buf.len() >= MIN_TERM_BYTES {
            emit(Tok::Term(buf))
        } else {
            true
        };
        buf.clear();
        *long = false;
        go
    };
    for c in text.chars() {
        if c.is_alphanumeric() {
            in_run = true;
            if !long {
                // A lower-case form can carry a mark that is not a letter (`İ` gives `i` and U+0307).
                // Dropping it keeps every word made of letters and digits only.
                for l in c.to_lowercase().filter(|l| l.is_alphanumeric()) {
                    if buf.len() + l.len_utf8() > MAX_TERM_BYTES {
                        long = true;
                        break;
                    }
                    buf.push(l);
                }
            }
        } else if in_run {
            in_run = false;
            if !flush(&mut buf, &mut long) {
                return;
            }
        }
    }
    if in_run {
        flush(&mut buf, &mut long);
    }
}

#[cfg(test)]
#[path = "index_tests.rs"]
mod tests;
