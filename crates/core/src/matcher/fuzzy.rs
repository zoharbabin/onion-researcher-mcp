//! Bounded edit distance matching on whole words.
//!
//! Only single-token terms of [`MIN_LEN`] to [`MAX_LEN`] characters are indexed. The bound is 1
//! edit for 6 to 9 characters and 2 edits for 10 or more. An edit is an insertion, a deletion or a
//! substitution. Swapping two neighbouring letters counts as two edits.
//!
//! Cost control, in the order the text meets it:
//!
//! 1. Words are cut from the folded text in one pass. A word whose length is outside the range of
//!    every term, plus or minus the bound, is skipped without a look.
//! 2. A word shares a 3-gram prefilter with a term, or the term is not tried. A term with `L`
//!    characters and bound `d` and a word with `n` characters must share at least
//!    `max(L, n) - 2 - 3d` 3-grams if their distance is within `d`.
//! 3. Only then the distance is computed, with an early exit once the row minimum passes `d`.
//! 4. A word seen before gives its stored answer, up to [`CACHE_CAP`] words.
//! 5. One work counter caps the whole page at [`WORK_CAP`]. When it runs out the scan stops and
//!    says so.

use std::collections::HashMap;

pub(super) const MIN_LEN: usize = 6;
pub(super) const MAX_LEN: usize = 40;
const CACHE_CAP: usize = 100_000;
/// Posting entries visited plus a fixed charge per distance computation.
pub(super) const WORK_CAP: u64 = 20_000_000;
const DP_COST: u64 = 40;

/// The bound for a term of `len` characters, or `None` if it gets no fuzzy match.
pub(super) fn bound(len: usize) -> Option<usize> {
    match len {
        0..MIN_LEN => None,
        MIN_LEN..10 => Some(1),
        10..=MAX_LEN => Some(2),
        _ => None,
    }
}

struct FuzzyTerm {
    chars: Vec<char>,
    bound: usize,
    /// Index of the term in the caller's list.
    owner: usize,
}

pub(super) struct Index {
    terms: Vec<FuzzyTerm>,
    postings: HashMap<u64, Vec<u32>>,
    min_len: usize,
    max_len: usize,
}

/// One accepted word.
pub(super) struct Hit {
    pub start: usize,
    pub end: usize,
    pub owner: usize,
    pub dist: usize,
}

pub(super) struct Scan {
    pub hits: Vec<Hit>,
    /// The work cap or the hit cap stopped the scan.
    pub incomplete: bool,
}

fn gram(a: char, b: char, c: char) -> u64 {
    (u64::from(a) << 42) | (u64::from(b) << 21) | u64::from(c)
}

impl Index {
    /// `terms` are `(owner, folded text)`. Text outside the length range is ignored.
    pub(super) fn new<'a>(terms: impl IntoIterator<Item = (usize, &'a str)>) -> Index {
        let mut index = Index {
            terms: Vec::new(),
            postings: HashMap::new(),
            min_len: usize::MAX,
            max_len: 0,
        };
        for (owner, text) in terms {
            let chars: Vec<char> = text.chars().collect();
            let Some(bound) = bound(chars.len()) else {
                continue;
            };
            let id = index.terms.len() as u32;
            let mut seen = std::collections::HashSet::new();
            for w in chars.windows(3) {
                let g = gram(w[0], w[1], w[2]);
                if seen.insert(g) {
                    index.postings.entry(g).or_default().push(id);
                }
            }
            index.min_len = index.min_len.min(chars.len().saturating_sub(bound));
            index.max_len = index.max_len.max(chars.len() + bound);
            index.terms.push(FuzzyTerm {
                chars,
                bound,
                owner,
            });
        }
        index
    }

    pub(super) fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Finds words in folded `text` that are 1 or more edits from a term, within the bound.
    /// Stops after `max_hits` hits.
    pub(super) fn scan(&self, text: &str, max_hits: usize) -> Scan {
        let mut out = Scan {
            hits: Vec::new(),
            incomplete: false,
        };
        if self.is_empty() {
            return out;
        }
        let mut work = 0u64;
        let mut cache: HashMap<&str, Vec<(u32, usize)>> = HashMap::new();
        let mut counts: Vec<u16> = vec![0; self.terms.len()];
        let mut touched: Vec<u32> = Vec::new();
        let mut word_start: Option<usize> = None;
        let mut n_chars = 0usize;
        let mut word_chars: Vec<char> = Vec::new();
        let mut it = text.char_indices().peekable();
        loop {
            let next = it.next();
            let is_word = next.is_some_and(|(_, c)| c.is_alphanumeric());
            if is_word {
                if let Some((i, c)) = next {
                    if word_start.is_none() {
                        word_start = Some(i);
                        n_chars = 0;
                        word_chars.clear();
                    }
                    n_chars += 1;
                    // A word longer than every term is not kept char by char.
                    if n_chars <= self.max_len {
                        word_chars.push(c);
                    }
                }
            } else if let Some(start) = word_start.take() {
                let end = next.map_or(text.len(), |(i, _)| i);
                if n_chars >= self.min_len && n_chars <= self.max_len {
                    let word = &text[start..end];
                    let found = match cache.get(word) {
                        Some(v) => v.clone(),
                        None => {
                            let v = self.check(&word_chars, &mut counts, &mut touched, &mut work);
                            if cache.len() < CACHE_CAP {
                                cache.insert(word, v.clone());
                            }
                            v
                        }
                    };
                    for (t, dist) in found {
                        if out.hits.len() >= max_hits {
                            out.incomplete = true;
                            return out;
                        }
                        out.hits.push(Hit {
                            start,
                            end,
                            owner: self.terms[t as usize].owner,
                            dist,
                        });
                    }
                    if work > WORK_CAP {
                        out.incomplete = true;
                        return out;
                    }
                }
            }
            if next.is_none() {
                break;
            }
        }
        out
    }

    fn check(
        &self,
        word: &[char],
        counts: &mut [u16],
        touched: &mut Vec<u32>,
        work: &mut u64,
    ) -> Vec<(u32, usize)> {
        let n = word.len();
        for w in word.windows(3) {
            if let Some(list) = self.postings.get(&gram(w[0], w[1], w[2])) {
                *work += list.len() as u64;
                for &t in list {
                    let c = &mut counts[t as usize];
                    if *c == 0 {
                        touched.push(t);
                    }
                    *c = c.saturating_add(1);
                }
            }
        }
        let mut found = Vec::new();
        for t in touched.drain(..) {
            let c = usize::from(std::mem::take(&mut counts[t as usize]));
            let term = &self.terms[t as usize];
            let l = term.chars.len();
            if n.abs_diff(l) > term.bound {
                continue;
            }
            let need = l.max(n).saturating_sub(2 + 3 * term.bound);
            if c < need {
                continue;
            }
            *work += DP_COST;
            if let Some(d) = distance(&term.chars, word, term.bound)
                && d >= 1
            {
                found.push((t, d));
            }
        }
        found.sort_unstable();
        found
    }
}

/// Levenshtein distance if it is at most `max`, else `None`.
pub(super) fn distance(a: &[char], b: &[char], max: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        let mut row_min = cur[0];
        for (j, &cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
            row_min = row_min.min(cur[j + 1]);
        }
        if row_min > max {
            return None;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let d = prev[b.len()];
    (d <= max).then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    fn lev(a: &str, b: &str) -> usize {
        distance(&chars(a), &chars(b), 100).unwrap()
    }

    #[test]
    fn distance_table() {
        let cases = [
            ("kitten", "sitting", 3),
            ("acme", "acme", 0),
            ("acme", "acne", 1),
            ("acme", "acm", 1),
            ("acme", "acmee", 1),
            ("acme", "acem", 2),
            ("", "abc", 3),
            ("flaw", "lawn", 2),
        ];
        for (a, b, d) in cases {
            assert_eq!(lev(a, b), d, "{a} {b}");
            assert_eq!(lev(b, a), d, "{b} {a}");
        }
    }

    #[test]
    fn distance_respects_the_bound() {
        assert_eq!(distance(&chars("kitten"), &chars("sitting"), 2), None);
        assert_eq!(distance(&chars("kitten"), &chars("sitting"), 3), Some(3));
        assert_eq!(distance(&chars("abc"), &chars("abcdef"), 2), None);
    }

    #[test]
    fn bound_table() {
        let cases = [
            (0, None),
            (5, None),
            (6, Some(1)),
            (9, Some(1)),
            (10, Some(2)),
            (40, Some(2)),
            (41, None),
        ];
        for (len, want) in cases {
            assert_eq!(bound(len), want, "{len}");
        }
    }

    fn scan(terms: &[&str], text: &str) -> Vec<(String, usize, usize)> {
        let idx = Index::new(terms.iter().enumerate().map(|(i, t)| (i, *t)));
        idx.scan(text, 100)
            .hits
            .into_iter()
            .map(|h| (text[h.start..h.end].to_owned(), h.owner, h.dist))
            .collect()
    }

    #[test]
    fn finds_words_within_the_bound() {
        let terms = ["harborview", "marketly"];
        let r = scan(
            &terms,
            "harborvew harbourview harborveiw marketlx marketly xmarketly harborview",
        );
        let words: Vec<&str> = r.iter().map(|x| x.0.as_str()).collect();
        // One deletion, one insertion and a substitution are found. A swap is two edits, which
        // fits the bound of 2 for the 10 letter term. The exact word and a glued word are not hits.
        assert!(words.contains(&"harborvew"));
        assert!(words.contains(&"harbourview"));
        assert!(words.contains(&"harborveiw"));
        assert!(words.contains(&"marketlx"));
        assert!(!words.contains(&"marketly"));
        assert!(!words.contains(&"harborview"));
        assert!(words.contains(&"xmarketly"));
    }

    #[test]
    fn short_terms_get_no_fuzzy_and_the_distance_bound_is_a_wall() {
        // 5 letters: no index at all.
        assert!(scan(&["acmes"], "acmex acmes").is_empty());
        // 8 letters, bound 1: two edits is out.
        assert!(scan(&["marketly"], "markxtlx").is_empty());
        // 10 letters, bound 2: three edits is out.
        assert!(scan(&["harborview"], "harborxxxw").is_empty());
        assert!(!scan(&["harborview"], "harborxxew").is_empty());
    }

    #[test]
    fn work_cap_stops_the_scan() {
        let terms: Vec<String> = (0..50).map(|i| format!("aaaaaab{i:02}")).collect();
        let idx = Index::new(terms.iter().enumerate().map(|(i, t)| (i, t.as_str())));
        let text = "aaaaaab99 ".repeat(1000);
        let s = idx.scan(&text, 10);
        assert!(s.incomplete);
        assert_eq!(s.hits.len(), 10);
    }

    #[test]
    fn work_cap_stops_a_scan_that_finds_nothing() {
        let terms: Vec<String> = (0..100).map(|i| format!("aaaaaaaaab{i:02}")).collect();
        let idx = Index::new(terms.iter().enumerate().map(|(i, t)| (i, t.as_str())));
        // Distinct words that share 3-grams with every term and are too far from all of them.
        let mut text = String::new();
        for i in 0..80_000u32 {
            let l: String = (0..4)
                .map(|k| (b'b' + ((i / 26u32.pow(k)) % 25) as u8) as char)
                .collect();
            text.push_str(&format!("aaaaaaaz{l} "));
        }
        let s = idx.scan(&text, 10);
        assert!(s.hits.is_empty());
        assert!(s.incomplete);
    }

    #[test]
    fn prefilter_never_loses_a_true_match() {
        // Every word at distance 1 or 2 from the term (by construction) must be found.
        let mut seed = 99u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as usize
        };
        let term = "northwindtrading";
        let tc = chars(term);
        for _ in 0..500 {
            let mut w = tc.clone();
            let edits = 1 + next() % 2;
            for _ in 0..edits {
                let p = next() % w.len();
                match next() % 3 {
                    0 => w[p] = (b'a' + (next() % 26) as u8) as char,
                    1 => {
                        w.remove(p);
                    }
                    _ => w.insert(p, (b'a' + (next() % 26) as u8) as char),
                }
            }
            let word: String = w.iter().collect();
            let d = distance(&tc, &w, 2);
            let found = scan(&[term], &word);
            match d {
                Some(0) | None => assert!(found.is_empty(), "{word}"),
                Some(_) => assert_eq!(found.len(), 1, "{word}"),
            }
        }
    }
}
