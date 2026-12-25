//! Hiding a listed person from an excerpt (plan 11, control ENG-02).
//!
//! The matcher finds the spans it was asked for. A page writes a name in more forms than a
//! matcher is built to find (`Jane D.`, `Jane`, `Jane-Doe`, `JaneDoe`, `jane_doe`, full-width
//! letters), and the matcher keeps at most a fixed number of spans per page. A person excerpt
//! therefore gets a second, broader pass that does not depend on the matcher: it knows the parts of
//! the listed terms and finds them in the excerpt on its own.
//!
//! | Form | How it is found |
//! |---|---|
//! | case, width, accents, look-alike letters | the text is folded first (`matcher::fold_with_origins`), and the hit is mapped back to the bytes of the original |
//! | a part of 3 or more characters (`Jane`, `Doe`) | as a substring of the folded text with every separator removed, so `Jane-Doe`, `JaneDoe`, `jane_doe` and `J a n e` all hit, and so does `Janet` |
//! | a part of 2 characters, and the initials of the parts (`jd`) | as a whole word only, so `li` does not hit `list` |
//! | a word that is two or more parts written together (`LiWu`, `liwuli`) | as a whole word, in any case and order, when parts of 2 or more characters make it up with nothing left over |
//! | one letter that stands for a part (`D.` in `Jane D.`) | when it stands next to a hit, or next to another such letter, with only spaces, dots, hyphens or underscores between |
//! | an email term | the whole address, and the parts of its local part |
//!
//! The pass replaces every hit by [`MARKER`]. Then [`Scrubber::is_clean`] runs the same finder on
//! the result. A text that is not clean after the replacement is not shown at all: the caller
//! withholds the whole excerpt.
//!
//! This is a deliberate over-match. A part found inside another word (`does` holds `doe`) is
//! replaced too. A name that the page spells in a way this pass does not read (a nickname, a
//! transliteration) is not found. The docs say so.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use crate::matcher::{fold_with_origins, homoglyph, is_combining_mark};

/// Shown in place of a hit.
pub const MARKER: &str = "[term]";

/// Characters that may stand between two initials, or between an initial and a name part.
const INITIAL_GAP: [char; 4] = [' ', '.', '-', '_'];

/// The parts of the terms of one person.
#[derive(Debug, Clone, Default)]
pub struct Scrubber {
    /// Parts of 3 or more characters, found inside the folded text with separators removed.
    long: Vec<String>,
    /// Parts of 2 characters and the joined initials, found as whole words only.
    short: Vec<String>,
    /// The parts of exactly 2 characters. A word made only of these and of the long parts is a
    /// name written together.
    pairs: Vec<String>,
    /// Whole terms with a separator inside (an email address), found as they stand.
    whole: Vec<String>,
    /// The first letter of every part.
    initials: Vec<char>,
}

fn push_unique(list: &mut Vec<String>, s: String) {
    if !list.contains(&s) {
        list.push(s);
    }
}

fn tokens(folded: &str) -> Vec<&str> {
    folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect()
}

impl Scrubber {
    /// `terms` are the names and emails of the person, as the engagement file has them.
    pub fn new<'a>(terms: impl IntoIterator<Item = &'a str>) -> Self {
        let mut s = Scrubber::default();
        for term in terms {
            let (folded, _) = fold_with_origins(term);
            let name = match folded.split_once('@') {
                Some((local, _)) => {
                    push_unique(&mut s.whole, folded.clone());
                    local.to_owned()
                }
                None => folded.clone(),
            };
            let parts = tokens(&name);
            for p in &parts {
                match p.chars().count() {
                    0 => {}
                    1 => {}
                    2 => {
                        push_unique(&mut s.short, (*p).to_owned());
                        push_unique(&mut s.pairs, (*p).to_owned());
                    }
                    _ => push_unique(&mut s.long, (*p).to_owned()),
                }
                if let Some(first) = p.chars().next()
                    && !s.initials.contains(&first)
                {
                    s.initials.push(first);
                }
            }
            if parts.len() >= 2 {
                let joined: String = parts.iter().filter_map(|p| p.chars().next()).collect();
                push_unique(&mut s.short, joined);
            }
        }
        s
    }

    /// True when there is nothing to look for.
    pub fn is_empty(&self) -> bool {
        self.long.is_empty() && self.short.is_empty() && self.whole.is_empty()
    }

    /// Byte ranges of `text` that hold a part of the person's terms, sorted and not overlapping.
    pub fn find(&self, text: &str) -> Vec<Range<usize>> {
        let (f, orig) = fold_with_origins(text);
        let marks = self.folded_marks(&f);
        let mut out: Vec<Range<usize>> = marks
            .into_iter()
            .filter_map(|r| original_range(text, &orig, &r))
            .collect();
        out.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<usize>> = Vec::new();
        for r in out {
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        merged
    }

    /// True when no part of the terms is in `shown`. The markers are not text: each piece
    /// between two markers is checked alone.
    pub fn is_clean(&self, shown: &str) -> bool {
        shown.split(MARKER).all(|piece| self.find(piece).is_empty())
    }

    fn folded_marks(&self, f: &str) -> Vec<Range<usize>> {
        let mut marks: Vec<Range<usize>> = Vec::new();
        for w in &self.whole {
            marks.extend(f.match_indices(w.as_str()).map(|(i, m)| i..i + m.len()));
        }

        // The folded text with every separator removed, and where each kept character stood.
        let mut sq = String::with_capacity(f.len());
        let mut chars: Vec<Range<usize>> = Vec::new();
        let mut sq_char: Vec<usize> = Vec::with_capacity(f.len());
        for (i, c) in f.char_indices() {
            if c.is_alphanumeric() {
                sq.push(c);
                for _ in 0..c.len_utf8() {
                    sq_char.push(chars.len());
                }
                chars.push(i..i + c.len_utf8());
            }
        }
        for part in &self.long {
            for (at, hit) in sq.match_indices(part.as_str()) {
                let first = sq_char.get(at).copied();
                let last = sq_char.get(at + hit.len() - 1).copied();
                if let (Some(a), Some(b)) = (
                    first.and_then(|i| chars.get(i)),
                    last.and_then(|i| chars.get(i)),
                ) {
                    marks.push(a.start..b.end);
                }
            }
        }

        // Words, for the short parts and the lone initials.
        let mut words: Vec<Range<usize>> = Vec::new();
        let mut start: Option<usize> = None;
        for (i, c) in f.char_indices() {
            match (c.is_alphanumeric(), start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    words.push(s..i);
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            words.push(s..f.len());
        }
        for w in &words {
            if let Some(word) = f.get(w.clone())
                && self.short.iter().any(|p| p == word)
            {
                marks.push(w.clone());
            }
        }

        // A word that is the parts written together: `LiWu` for `Li Wu`. The parts of 3 or more
        // characters are found inside any word already, so this adds the 2 character parts.
        let pieces: Vec<&str> = self
            .long
            .iter()
            .chain(self.pairs.iter())
            .map(String::as_str)
            .collect();
        for w in &words {
            if f.get(w.clone()).is_some_and(|word| glued(word, &pieces)) {
                marks.push(w.clone());
            }
        }

        // One letter that stands for a part, next to a hit or next to another such letter.
        let lone: Vec<bool> = words
            .iter()
            .map(|w| {
                f.get(w.clone()).is_some_and(|word| {
                    let mut it = word.chars();
                    matches!((it.next(), it.next()), (Some(c), None) if self.initials.contains(&c))
                })
            })
            .collect();
        loop {
            let marked =
                |w: &Range<usize>| marks.iter().any(|m| m.start < w.end && w.start < m.end);
            let near = |a: &Range<usize>, b: &Range<usize>| {
                f.get(a.end..b.start)
                    .is_some_and(|gap| gap.chars().all(|c| INITIAL_GAP.contains(&c)))
            };
            let mut added = None;
            for (k, w) in words.iter().enumerate() {
                if !lone[k] || marked(w) {
                    continue;
                }
                let left = k
                    .checked_sub(1)
                    .and_then(|j| words.get(j).map(|o| (j, o)))
                    .is_some_and(|(j, o)| (lone[j] || marked(o)) && near(o, w));
                let right = words
                    .get(k + 1)
                    .is_some_and(|o| (lone[k + 1] || marked(o)) && near(w, o));
                if left || right {
                    added = Some(w.clone());
                    break;
                }
            }
            match added {
                Some(w) => marks.push(w),
                None => break,
            }
        }
        marks
    }
}

/// True when `word` is made of `pieces` written one after the other, with nothing left over.
/// The same piece may stand twice. A word that is one piece counts too: the other rules read it
/// already, so it changes nothing.
fn glued(word: &str, pieces: &[&str]) -> bool {
    // Whether the first `i` bytes are made of pieces.
    let mut reach = vec![false; word.len() + 1];
    if let Some(first) = reach.first_mut() {
        *first = true;
    }
    for i in 0..word.len() {
        if !reach.get(i).copied().unwrap_or(false) {
            continue;
        }
        let Some(rest) = word.get(i..) else { continue };
        for p in pieces {
            if rest.starts_with(p)
                && let Some(slot) = reach.get_mut(i + p.len())
            {
                *slot = true;
            }
        }
    }
    reach.last().copied().unwrap_or(false)
}

/// The range of `text` that holds the folded range `r`: from the character the first folded
/// byte came from to the end of the character the last one came from, with the combining marks
/// that trail it.
fn original_range(text: &str, orig: &[u32], r: &Range<usize>) -> Option<Range<usize>> {
    let start = usize::try_from(*orig.get(r.start)?).ok()?;
    let last = usize::try_from(*orig.get(r.end.checked_sub(1)?)?).ok()?;
    let mut end = last + text.get(last..)?.chars().next()?.len_utf8();
    while let Some(c) = text.get(end..).and_then(|t| t.chars().next()) {
        if !is_combining_mark(c) {
            break;
        }
        end += c.len_utf8();
    }
    (start < end).then_some(start..end)
}

// ------------------------------------------------------------------------------ planted tokens

/// The code point of the digit zero of each script that has decimal digits, in blocks of ten.
pub(super) const DIGIT_ZEROS: [u32; 76] = [
    0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66,
    0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
    0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0,
    0x11650, 0x116C0, 0x116D0, 0x116DA, 0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50, 0x11D50,
    0x11DA0, 0x11DE0, 0x11F50, 0x16130, 0x16A60, 0x16AC0, 0x16B50, 0x16D70, 0x1CCF0, 0x1D7CE,
    0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E5F1, 0x1E950, 0x1FBF0,
];

/// The ASCII digit that a decimal digit of another script stands for.
fn ascii_digit(c: char) -> Option<char> {
    let u = u32::from(c);
    if u < 0x660 {
        return None;
    }
    DIGIT_ZEROS
        .iter()
        .find(|&&z| (z..z + 10).contains(&u))
        .and_then(|&z| char::from_digit(u - z, 10))
}

/// The lower case form of `c` as the comparison reads it, one character at a time: the character
/// is made upper case and then lower case, so a Greek final sigma `ς` and `Σ` are both `σ`, `ŉ`
/// is `ʼn` and `ß` is `ss`.
fn case_folded(c: char) -> impl Iterator<Item = char> {
    c.to_uppercase().flat_map(char::to_lowercase)
}

/// The classes of look-alike letters, as a map from each member to the smallest member of its
/// class. The matcher keeps a table of Cyrillic and Greek letters of either case that look like a
/// Latin letter. Here each entry joins the lower case form of its letter and its Latin letter.
/// Two entries can join one letter to two Latin letters (`Ν` looks like `N`, `ν` looks like
/// `v`), and then `n`, `v` and `ν` are one class: the comparison cannot tell which one a page
/// meant, so it takes them for one letter. The map is built from the table, so a new entry of the
/// table is a new class here.
fn lookalike_classes() -> &'static HashMap<char, char> {
    static CLASSES: OnceLock<HashMap<char, char>> = OnceLock::new();
    CLASSES.get_or_init(|| {
        fn find(parent: &mut HashMap<char, char>, c: char) -> char {
            let mut root = c;
            while let Some(&p) = parent.get(&root) {
                if p == root {
                    break;
                }
                root = p;
            }
            parent.insert(c, root);
            root
        }
        let mut parent: HashMap<char, char> = HashMap::new();
        for code in 0x80u32..=0x2200 {
            let Some(c) = char::from_u32(code) else {
                continue;
            };
            let Some(latin) = homoglyph(c) else {
                continue;
            };
            for lower in case_folded(c) {
                let (a, b) = (find(&mut parent, lower), find(&mut parent, latin));
                // The smaller letter is the root, so the class is named by a Latin letter.
                let (root, child) = if a <= b { (a, b) } else { (b, a) };
                parent.insert(child, root);
            }
        }
        let members: Vec<char> = parent.keys().copied().collect();
        members
            .into_iter()
            .map(|c| (c, find(&mut parent, c)))
            .collect()
    })
}

/// `s` as a token comparison reads it, in three steps. First the digits of every script are ASCII
/// digits and every letter is case folded in full ([`case_folded`]). Then [`fold_with_origins`]
/// folds width, accents and look-alike letters and collapses white space. Last, every letter is
/// replaced by the name of its class of look-alikes ([`lookalike_classes`]). The case is folded
/// before any look-alike is read, so the two cases of a letter are one letter, and a letter that
/// the table knows in one case only (`Β` but not `β`) is the same letter in both. The second
/// value gives, for each byte of the result, the byte offset in `s`.
pub(super) fn fold_full(s: &str) -> (String, Vec<u32>) {
    let mut pre = String::with_capacity(s.len());
    let mut pre_orig: Vec<u32> = Vec::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        let at = u32::try_from(i).unwrap_or(u32::MAX);
        let mut put = |c: char| {
            pre.push(c);
            for _ in 0..c.len_utf8() {
                pre_orig.push(at);
            }
        };
        if c.is_ascii() {
            put(c.to_ascii_lowercase());
        } else if let Some(d) = ascii_digit(c) {
            put(d);
        } else {
            case_folded(c).for_each(put);
        }
    }
    let (f, orig) = fold_with_origins(&pre);
    let classes = lookalike_classes();
    let mut out = String::with_capacity(f.len());
    let mut out_orig: Vec<u32> = Vec::with_capacity(f.len());
    for (i, c) in f.char_indices() {
        let at = orig
            .get(i)
            .and_then(|&o| usize::try_from(o).ok())
            .and_then(|o| pre_orig.get(o))
            .copied()
            .unwrap_or(0);
        let c = classes.get(&c).copied().unwrap_or(c);
        out.push(c);
        for _ in 0..c.len_utf8() {
            out_orig.push(at);
        }
    }
    (out, out_orig)
}

/// Fewest characters of a token that count as a piece of it at the edge of a window.
pub const MIN_FRAGMENT: usize = 4;

/// Hiding the planted tokens of a `secret_leak` subject from an excerpt (plan 11).
///
/// The matcher finds the token as exact bytes. A page may also hold the same token in another
/// form, and the window of the excerpt may cut a copy in two. This pass finds, in the window
/// alone and without the matcher:
///
/// | Form | How it is found |
/// |---|---|
/// | letter case (in full: a final sigma, `ŉ`, `ß`), width, accents, look-alike letters (`ａｋｉａ…`, `AKIA…` with Cyrillic letters, an NFD copy), digits of any script (`٤` for `4`) | the text and the token are folded the same way first (`fold_full`: full case folding, digits to ASCII, `matcher::fold_with_origins`, then one name for each class of look-alikes, so a Greek or Cyrillic letter in either case is its Latin letter) |
/// | separators inside the token (`AKIA-QWER-TYUI`, `AKIA QWER`, line breaks, dots) | the folded text with every non-letter and non-digit removed holds the token with its separators removed |
/// | a piece of the token at the start of the window (the end of a copy that the window cut) | the folded text starts with the last 4 or more characters of the token |
/// | a piece of the token at the end of the window | the folded text ends with the first 4 or more characters of the token |
///
/// The hit is mapped back to the bytes of the original, and the caller replaces it by
/// [`MARKER`]. [`TokenScrub::is_clean`] runs the same finder on the result. A text that is not
/// clean is not shown at all.
///
/// Limits: `n`, `v` and the Greek `ν` count as one letter, and so do `u`, `y` and `υ` (the table of
/// look-alikes has `ν` for `v` and `Ν` for `n`). A copy that swaps within a class is hidden too,
/// which only hides more. A copy that a page writes with the characters out of order or reversed, with letters
/// swapped for digits or symbols (leet: `4K14`), split by letters, encoded (base64, hex, URL
/// escapes, HTML entities that were not decoded) or translated is not found, and is shown. A
/// piece of the token in the middle of the window that is not at an edge is not hidden unless it is a whole token. A token piece of
/// 4 or more characters at an edge is hidden even when it is ordinary text.
#[derive(Debug, Clone, Default)]
pub struct TokenScrub {
    /// Each token, folded, with every character that is not a letter or a digit removed.
    tokens: Vec<String>,
}

impl TokenScrub {
    pub fn new<'a>(terms: impl IntoIterator<Item = &'a str>) -> Self {
        let mut s = TokenScrub::default();
        for term in terms {
            let (folded, _) = fold_full(term);
            let squeezed: String = folded.chars().filter(|c| c.is_alphanumeric()).collect();
            if !squeezed.is_empty() {
                push_unique(&mut s.tokens, squeezed);
            }
        }
        s
    }

    /// Byte ranges of `text` that hold a token, or a piece of one at an edge of `text`, sorted
    /// and not overlapping.
    pub fn find(&self, text: &str) -> Vec<Range<usize>> {
        self.find_at(text, true, true)
    }

    fn find_at(&self, text: &str, start_edge: bool, end_edge: bool) -> Vec<Range<usize>> {
        if self.tokens.is_empty() {
            return Vec::new();
        }
        let (f, orig) = fold_full(text);
        // The folded text with every separator removed, and where each kept character stood.
        let mut sq = String::with_capacity(f.len());
        let mut chars: Vec<Range<usize>> = Vec::new();
        let mut sq_char: Vec<usize> = Vec::with_capacity(f.len());
        for (i, c) in f.char_indices() {
            if c.is_alphanumeric() {
                sq.push(c);
                for _ in 0..c.len_utf8() {
                    sq_char.push(chars.len());
                }
                chars.push(i..i + c.len_utf8());
            }
        }
        // A range of `sq`, as a range of `f`.
        let in_folded = |a: usize, b: usize| -> Option<Range<usize>> {
            let first = chars.get(*sq_char.get(a)?)?;
            let last = chars.get(*sq_char.get(b.checked_sub(1)?)?)?;
            Some(first.start..last.end)
        };
        let mut marks: Vec<Range<usize>> = Vec::new();
        for token in &self.tokens {
            for (at, hit) in sq.match_indices(token.as_str()) {
                marks.extend(in_folded(at, at + hit.len()));
            }
            // The cut points of the token, in bytes, from the shortest piece to the longest.
            let cuts: Vec<usize> = token.char_indices().map(|(i, _)| i).collect();
            let n = cuts.len();
            if start_edge {
                // The longest end of the token that the text starts with.
                for from in 1..n.saturating_sub(MIN_FRAGMENT - 1) {
                    let piece = cuts.get(from).and_then(|&c| token.get(c..));
                    if let Some(piece) = piece
                        && sq.starts_with(piece)
                    {
                        marks.extend(in_folded(0, piece.len()));
                        break;
                    }
                }
            }
            if end_edge {
                // The longest start of the token that the text ends with.
                for upto in (MIN_FRAGMENT..n).rev() {
                    let piece = cuts.get(upto).and_then(|&c| token.get(..c));
                    if let Some(piece) = piece
                        && sq.ends_with(piece)
                    {
                        marks.extend(in_folded(sq.len() - piece.len(), sq.len()));
                        break;
                    }
                }
            }
        }
        let mut out: Vec<Range<usize>> = marks
            .into_iter()
            .filter_map(|r| original_range(text, &orig, &r))
            .collect();
        out.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<usize>> = Vec::new();
        for r in out {
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        merged
    }

    /// True when no token is in `shown`. The markers are not text: each piece between two
    /// markers is checked alone, and only the first piece is checked at its start and the last
    /// at its end, because those are the edges of the window.
    pub fn is_clean(&self, shown: &str) -> bool {
        let pieces: Vec<&str> = shown.split(MARKER).collect();
        let last = pieces.len().saturating_sub(1);
        pieces
            .iter()
            .enumerate()
            .all(|(i, piece)| self.find_at(piece, i == 0, i == last).is_empty())
    }
}

#[cfg(test)]
mod tests;
