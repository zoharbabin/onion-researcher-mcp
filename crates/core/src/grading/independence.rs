//! Independence of sources (plan 13.4, task P4-5, control VER-02).
//!
//! One post copied across ten forums, or one site served on ten mirrors, must not look like ten
//! confirmations. [`independent_sources`] puts sources into groups and counts the groups. Two
//! sources are in one group when any rule below links them. Links chain: if A is linked to B and B
//! to C, all three are one source.
//!
//! | Rule | Linked when |
//! |---|---|
//! | [`Why::SameHost`] | the host hash is equal |
//! | [`Why::MirrorGroup`] | signed mirrors: the group ids are equal (`mirror_group`, else the host itself) |
//! | [`Why::SameContent`] | the content hash is equal, whatever the host and the length of the text |
//! | [`Why::PgpKey`] | they share a PGP key hash |
//! | [`Why::Wallet`] | they share a wallet hash |
//! | [`Why::Template`] | they share a page template hash |
//! | [`Why::SimilarText`] | their texts are at least [`SIMILARITY_PERCENT`] percent alike (below) |
//!
//! Signed mirrors (plan 13.4): the caller sets `mirror_group` only for a host that the mirror check
//! proved to be a mirror of other hosts ([`crate::mirrors::groups`]: a `consistent` verdict over a
//! verified signed list, and a clear divergence). All members of one group share one group id,
//! so a group of three hosts counts once and a fourth host outside it makes two. A host that only
//! says it is a mirror, or whose list is unsigned, expired, changed, different on the mirror or
//! one sided, has no group and counts on its own. This module only reads the id. It cannot tell a
//! proven group from a made-up one, so a caller must never take a group from page text.
//!
//! Not implemented: a shared "contact" rule (there is no contact input). A shared contact counts
//! only if the caller hashes it into the wallet or the PGP key list.
//!
//! The caller hashes keys, wallets and templates (SHA-256 of the normalized value, with a
//! different prefix for each kind). This module never sees the value. A hash of one kind never
//! links to a hash of another kind.
//!
//! # Text similarity
//!
//! [`Fingerprint::of`] reads at most [`MAX_TEXT_BYTES`] bytes and folds each character:
//! fullwidth Latin letters and digits (U+FF01 to U+FF5E) become ASCII, letters are lower-cased,
//! and the look-alike letters in the table below become the Latin letter. Then it cuts the text
//! into two kinds of unit.
//!
//! | Unit | Made from | Shingle |
//! |---|---|---|
//! | Word | a run of letters and digits in a script that uses word breaks | [`SHINGLE_WORDS`] words in a row |
//! | Character run | the Han, Hiragana, Katakana, Thai, Lao, Myanmar and Khmer characters between two words. Spaces and punctuation inside the run are skipped. | [`GRAM_CHARS`] characters in a row |
//!
//! Every shingle is hashed with SHA-256 (a different prefix for each kind), and the
//! [`SKETCH_SIZE`] smallest hashes are kept (a bottom-k sketch). Only the first [`MAX_WORDS`] words
//! and [`MAX_WORDS`] run characters are read. A text with fewer than [`MIN_WORDS`] units (words plus
//! run characters) or with no shingle has no fingerprint.
//!
//! Look-alike table, applied after lower-casing. Cyrillic: `а е о р с х у і ј ѕ к` become
//! `a e o p c x y i j s k`. Greek: `α ο ρ ν ι κ υ` become `a o p v i k u`. Nothing else is folded.
//!
//! The similarity of two fingerprints is the larger of two numbers:
//!
//! | Number | Meaning |
//! |---|---|
//! | Jaccard | share of the [`SKETCH_SIZE`] smallest hashes of the union that both hold. It estimates the Jaccard index of the two shingle sets, and is exact for short texts. |
//! | Containment | share of the smaller text's shingles that the larger text holds. Used only when the smaller text has at least [`MIN_CONTAINMENT_SHINGLES`] shingles and at least [`MIN_CONTAINMENT_SAMPLE`] of its sketch hashes lie inside the range the larger sketch covers. It links a post that sits inside a long page. |
//!
//! Everything is integer math and fixed hashing, so the result never varies.
//!
//! # Limits, by design
//!
//! - The hashes are not keyed. An attacker who knows the method can grind a copy: append text
//!   whose shingles hash below the original's, so they fill the sketch and push the original's
//!   hashes out. Neither number then reaches the threshold. This is not fixed.
//! - A paraphrase, a translation, a transliteration and a copy with every fifth word changed are
//!   not found.
//! - A text under [`MIN_WORDS`] units has no fingerprint, so two copies of a short post are linked
//!   only by an equal content hash or another rule. A short post inside a long page is not found
//!   (the smaller text needs [`MIN_CONTAINMENT_SHINGLES`] shingles).
//! - Posts that share a long boilerplate block (a forum footer of 20 or more shingles that is the
//!   whole smaller text) link.
//! - Scripts with no word breaks other than the ones above (for example Tibetan) are read as words.
//! - Only the first [`MAX_TEXT_BYTES`] bytes of a text are read.
//! - Only the first [`MAX_SOURCES`] sources are considered. The rest are counted in
//!   [`Independence::ignored`] and add nothing to the count, so a flood of sources can never raise
//!   it. The result depends on input order only through that cut. A claim assessment reports the
//!   count and the reason `sources_ignored`.
//! - Rules can only link. A hostile site can avoid every rule and look independent.

use std::collections::HashMap;
use std::hash::Hash;

use sha2::{Digest as _, Sha256};

use crate::audit::{Digest, HostHash};

/// Most sources considered in one call. Bounds the pairwise text comparison.
pub const MAX_SOURCES: usize = 1000;
/// Words in one shingle.
pub const SHINGLE_WORDS: usize = 5;
/// Characters in one shingle of a character run.
pub const GRAM_CHARS: usize = 3;
/// Hashes kept per text.
pub const SKETCH_SIZE: usize = 128;
/// Fewest units (words plus run characters) that make a fingerprint.
pub const MIN_WORDS: usize = 12;
/// Most words, and most run characters, read from one text.
pub const MAX_WORDS: usize = 20_000;
/// Most bytes read from one text.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Similarity from which two texts are one source.
pub const SIMILARITY_PERCENT: u32 = 80;
/// Fewest shingles the smaller text needs for the containment number.
pub const MIN_CONTAINMENT_SHINGLES: usize = 20;
/// Fewest sketch hashes of the smaller text that must lie in the range both sketches cover.
pub const MIN_CONTAINMENT_SAMPLE: usize = 6;

/// Look-alike letters and the Latin letter they become. See the module docs.
const LOOKALIKES: [(char, char); 18] = [
    ('\u{430}', 'a'),
    ('\u{435}', 'e'),
    ('\u{43e}', 'o'),
    ('\u{440}', 'p'),
    ('\u{441}', 'c'),
    ('\u{445}', 'x'),
    ('\u{443}', 'y'),
    ('\u{456}', 'i'),
    ('\u{458}', 'j'),
    ('\u{455}', 's'),
    ('\u{43a}', 'k'),
    ('\u{3b1}', 'a'),
    ('\u{3bf}', 'o'),
    ('\u{3c1}', 'p'),
    ('\u{3bd}', 'v'),
    ('\u{3b9}', 'i'),
    ('\u{3ba}', 'k'),
    ('\u{3c5}', 'u'),
];

/// Scripts that write without spaces between words.
fn unsegmented(c: char) -> bool {
    matches!(u32::from(c),
        0x0E00..=0x0EFF   // Thai, Lao
        | 0x1000..=0x109F // Myanmar
        | 0x1780..=0x17FF // Khmer
        | 0x3040..=0x30FF // Hiragana, Katakana
        | 0x31F0..=0x31FF // Katakana extensions
        | 0x3400..=0x4DBF // Han extension A
        | 0x4E00..=0x9FFF // Han
        | 0xF900..=0xFAFF // Han compatibility
        | 0xFF66..=0xFF9F // halfwidth Katakana
        | 0x20000..=0x2FA1F // Han extensions B to F, compatibility supplement
    )
}

/// Folds one character: fullwidth to ASCII, lower case, look-alikes to Latin.
fn fold(c: char) -> impl Iterator<Item = char> {
    let c = match u32::from(c) {
        n @ 0xFF01..=0xFF5E => char::from_u32(n - 0xFEE0).unwrap_or(c),
        _ => c,
    };
    c.to_lowercase().map(|l| {
        LOOKALIKES
            .iter()
            .find(|(from, _)| *from == l)
            .map_or(l, |&(_, to)| to)
    })
}

fn hash64(kind: u8, text: &str) -> u64 {
    let mut h = Sha256::new();
    h.update([kind]);
    h.update(text.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_be_bytes(b)
}

/// The units of a text: words, and runs of characters of scripts without word breaks.
struct Units {
    words: Vec<String>,
    runs: Vec<Vec<char>>,
    run_chars: usize,
}

impl Units {
    fn of(text: &str) -> Self {
        let mut end = text.len().min(MAX_TEXT_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let mut u = Units {
            words: Vec::new(),
            runs: Vec::new(),
            run_chars: 0,
        };
        let (mut word, mut run) = (String::new(), Vec::<char>::new());
        for c in text[..end].chars().flat_map(fold) {
            if unsegmented(c) {
                u.end_word(&mut word);
                if u.run_chars < MAX_WORDS {
                    run.push(c);
                    u.run_chars += 1;
                }
            } else if c.is_alphanumeric() {
                u.end_run(&mut run);
                word.push(c);
            } else {
                // Spaces and marks inside a run are skipped, so they cannot hide a copy.
                u.end_word(&mut word);
            }
            if u.words.len() >= MAX_WORDS {
                break;
            }
        }
        u.end_word(&mut word);
        u.end_run(&mut run);
        u.words.truncate(MAX_WORDS);
        u
    }

    fn end_word(&mut self, word: &mut String) {
        if !word.is_empty() {
            self.words.push(std::mem::take(word));
        }
    }

    fn end_run(&mut self, run: &mut Vec<char>) {
        if !run.is_empty() {
            self.runs.push(std::mem::take(run));
        }
    }
}

/// A fixed-size sketch of a text. It holds hashes of shingles, never text.
#[derive(Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// The smallest shingle hashes, sorted, without repeats.
    sketch: Vec<u64>,
    /// How many different shingles the text has. The sketch holds all of them when this is at
    /// most [`SKETCH_SIZE`].
    shingles: usize,
}

impl core::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Fingerprint({} hashes)", self.sketch.len())
    }
}

impl Fingerprint {
    /// `None` when the text has fewer than [`MIN_WORDS`] units or no shingle.
    pub fn of(text: &str) -> Option<Self> {
        let u = Units::of(text);
        if u.words.len() + u.run_chars < MIN_WORDS {
            return None;
        }
        let mut hashes: Vec<u64> = u
            .words
            .windows(SHINGLE_WORDS)
            .map(|w| hash64(b'w', &w.join(" ")))
            .collect();
        for r in &u.runs {
            hashes.extend(
                r.windows(GRAM_CHARS)
                    .map(|g| hash64(b'c', &g.iter().collect::<String>())),
            );
        }
        hashes.sort_unstable();
        hashes.dedup();
        if hashes.is_empty() {
            return None;
        }
        let shingles = hashes.len();
        hashes.truncate(SKETCH_SIZE);
        Some(Self {
            sketch: hashes,
            shingles,
        })
    }

    /// Whole percent, 0 to 100: the larger of the Jaccard and the containment number. See the
    /// module docs.
    pub fn similarity_percent(&self, other: &Fingerprint) -> u32 {
        self.jaccard_percent(other)
            .max(self.containment_percent(other))
    }

    fn jaccard_percent(&self, other: &Fingerprint) -> u32 {
        let (a, b) = (&self.sketch, &other.sketch);
        let (mut i, mut j) = (0usize, 0usize);
        let (mut taken, mut shared) = (0usize, 0usize);
        while taken < SKETCH_SIZE {
            match (a.get(i), b.get(j)) {
                (Some(x), Some(y)) if x == y => {
                    shared += 1;
                    i += 1;
                    j += 1;
                }
                (Some(x), Some(y)) if x < y => i += 1,
                (Some(_), Some(_)) | (None, Some(_)) => j += 1,
                (Some(_), None) => i += 1,
                (None, None) => break,
            }
            taken += 1;
        }
        u32::try_from(shared * 100 / taken.max(1)).unwrap_or(100)
    }

    /// Share of the smaller text that the larger text holds, from the part of the hash range
    /// both sketches cover. A cut sketch covers only hashes up to its largest value.
    fn containment_percent(&self, other: &Fingerprint) -> u32 {
        let (small, large) = if self.shingles <= other.shingles {
            (self, other)
        } else {
            (other, self)
        };
        if small.shingles < MIN_CONTAINMENT_SHINGLES {
            return 0;
        }
        let covered = |f: &Fingerprint| {
            if f.shingles > f.sketch.len() {
                f.sketch.last().copied().unwrap_or(0)
            } else {
                u64::MAX
            }
        };
        let limit = covered(small).min(covered(large));
        let inside: Vec<&u64> = small.sketch.iter().take_while(|h| **h <= limit).collect();
        if inside.len() < MIN_CONTAINMENT_SAMPLE {
            return 0;
        }
        let held = inside
            .iter()
            .filter(|h| large.sketch.binary_search(h).is_ok())
            .count();
        u32::try_from(held * 100 / inside.len()).unwrap_or(100)
    }
}

/// What the rules read about one source. Only hashes and fixed-size values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub host: HostHash,
    /// The id of the signed mirror group that the host belongs to, when the mirror check proved
    /// one (`HostHash::of_group`, see [`crate::mirrors::groups`]). Sources with the same id are
    /// one source. `None`: the host counts on its own. Never set it from page text.
    pub mirror_group: Option<HostHash>,
    /// Hash of what this source said. A claim cites it as evidence.
    pub content_hash: Digest,
    pub pgp_keys: Vec<Digest>,
    pub wallets: Vec<Digest>,
    pub template: Option<Digest>,
    pub text: Option<Fingerprint>,
}

impl Source {
    pub fn new(host: HostHash, content_hash: Digest) -> Self {
        Self {
            host,
            mirror_group: None,
            content_hash,
            pgp_keys: Vec::new(),
            wallets: Vec::new(),
            template: None,
            text: None,
        }
    }
}

/// Why two sources are one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    SameHost,
    MirrorGroup,
    SameContent,
    PgpKey,
    Wallet,
    Template,
    SimilarText,
}

impl Why {
    pub const fn code(self) -> &'static str {
        match self {
            Self::SameHost => "same_host",
            Self::MirrorGroup => "mirror_group",
            Self::SameContent => "same_content",
            Self::PgpKey => "pgp_key",
            Self::Wallet => "wallet",
            Self::Template => "template",
            Self::SimilarText => "similar_text",
        }
    }
}

/// Source `b` was put into the group of source `a` (positions in the input, `a < b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub a: usize,
    pub b: usize,
    pub why: Why,
}

/// The result of [`independent_sources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Independence {
    /// Groups among the considered sources.
    pub count: usize,
    /// Sources beyond [`MAX_SOURCES`]. They are not in `count`.
    pub ignored: usize,
    /// One link per merge, so at most one less than the sources considered.
    pub links: Vec<Link>,
}

struct Groups {
    parent: Vec<usize>,
    links: Vec<Link>,
}

impl Groups {
    fn find(&mut self, mut x: usize) -> usize {
        while let Some(&p) = self.parent.get(x) {
            if p == x {
                break;
            }
            let gp = self.parent.get(p).copied().unwrap_or(p);
            if let Some(slot) = self.parent.get_mut(x) {
                *slot = gp;
            }
            x = gp;
        }
        x
    }

    /// Puts `b` into the group of `a`. Records a link only when they were apart.
    fn join(&mut self, a: usize, b: usize, why: Why) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            if let Some(slot) = self.parent.get_mut(rb) {
                *slot = ra;
            }
            self.links.push(Link { a, b, why });
        }
    }
}

/// Links source `i` to the first earlier source that had `key`.
fn by_key<K: Hash + Eq>(
    seen: &mut HashMap<K, usize>,
    groups: &mut Groups,
    key: K,
    i: usize,
    why: Why,
) {
    match seen.get(&key) {
        Some(&first) => groups.join(first, i, why),
        None => {
            seen.insert(key, i);
        }
    }
}

/// How many independent sources `sources` hold. See the module docs for the rules.
pub fn independent_sources(sources: &[Source]) -> Independence {
    independent_among(sources)
}

/// Like [`independent_sources`] over any run of sources. Link positions count from 0 in the run.
pub fn independent_among<'a, I>(sources: I) -> Independence
where
    I: IntoIterator<Item = &'a Source>,
{
    let mut iter = sources.into_iter();
    let considered: Vec<&Source> = iter.by_ref().take(MAX_SOURCES).collect();
    let ignored = iter.count();
    let n = considered.len();
    let mut g = Groups {
        parent: (0..n).collect(),
        links: Vec::new(),
    };
    let mut hosts: HashMap<[u8; 8], usize> = HashMap::new();
    let mut mirrors: HashMap<[u8; 8], usize> = HashMap::new();
    let mut contents: HashMap<[u8; 32], usize> = HashMap::new();
    let mut keys: HashMap<[u8; 32], usize> = HashMap::new();
    let mut wallets: HashMap<[u8; 32], usize> = HashMap::new();
    let mut templates: HashMap<[u8; 32], usize> = HashMap::new();
    let mut texts: Vec<usize> = Vec::new();
    for (i, s) in considered.iter().enumerate() {
        by_key(&mut hosts, &mut g, *s.host.as_bytes(), i, Why::SameHost);
        let group = s.mirror_group.as_ref().unwrap_or(&s.host);
        by_key(&mut mirrors, &mut g, *group.as_bytes(), i, Why::MirrorGroup);
        by_key(
            &mut contents,
            &mut g,
            *s.content_hash.as_bytes(),
            i,
            Why::SameContent,
        );
        for k in &s.pgp_keys {
            by_key(&mut keys, &mut g, *k.as_bytes(), i, Why::PgpKey);
        }
        for w in &s.wallets {
            by_key(&mut wallets, &mut g, *w.as_bytes(), i, Why::Wallet);
        }
        if let Some(t) = &s.template {
            by_key(&mut templates, &mut g, *t.as_bytes(), i, Why::Template);
        }
        if let Some(fp) = &s.text {
            for &j in &texts {
                let other = considered.get(j).and_then(|o| o.text.as_ref());
                if g.find(i) != g.find(j)
                    && other.is_some_and(|o| fp.similarity_percent(o) >= SIMILARITY_PERCENT)
                {
                    g.join(j, i, Why::SimilarText);
                }
            }
            texts.push(i);
        }
    }
    let count = (0..n).filter(|&i| g.find(i) == i).count();
    Independence {
        count,
        ignored,
        links: g.links,
    }
}

#[cfg(test)]
mod tests;
