//! Fixed phrase search on one sanitized page (modes `vuln_chatter` and `source_health`).
//!
//! The phrase lists are compiled in. They hold plain English words, no term of an engagement and
//! no text from the network. A phrase matches ASCII case-insensitively and only as whole words:
//! the character before and after must not be a letter or a digit, so `exploit` does not match
//! `exploitation`. The search reads ASCII letters only, so a look-alike letter (a Cyrillic `о`)
//! hides a phrase. That is a known gap.

use std::ops::Range;

/// Most hits one call returns. A page of one repeated word cannot grow the list without bound.
pub const MAX_HITS: usize = 5_000;

/// Where `phrases` stand in `text`, as `(span, index of the phrase)`, in page order. A phrase is
/// lower case ASCII.
pub fn find(text: &str, phrases: &[&str]) -> Vec<(Range<usize>, usize)> {
    // `to_ascii_lowercase` keeps every byte offset.
    let lower = text.to_ascii_lowercase();
    let mut hits: Vec<(Range<usize>, usize)> = Vec::new();
    for (i, phrase) in phrases.iter().enumerate() {
        if phrase.is_empty() {
            continue;
        }
        for (start, _) in lower.match_indices(phrase) {
            let end = start + phrase.len();
            if whole_words(&lower, start, end) {
                hits.push((start..end, i));
                if hits.len() >= MAX_HITS {
                    break;
                }
            }
        }
    }
    hits.sort_by_key(|(span, i)| (span.start, span.end, *i));
    hits.truncate(MAX_HITS);
    hits
}

fn whole_words(text: &str, start: usize, end: usize) -> bool {
    let before = text.get(..start).and_then(|t| t.chars().next_back());
    let after = text.get(end..).and_then(|t| t.chars().next());
    !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrases_match_whole_words_in_any_case() {
        let hits = find("An Exploit, a PoC and exploitation.", &["exploit", "poc"]);
        let got: Vec<(usize, usize)> = hits.iter().map(|(s, i)| (s.start, *i)).collect();
        assert_eq!(got, vec![(3, 0), (14, 1)]);
    }

    // Known-false: a phrase inside another word, or glued to a letter or digit, is no hit.
    #[test]
    fn a_phrase_inside_a_longer_word_is_no_hit() {
        for text in [
            "exploitation",
            "unexploited",
            "exploit1",
            "xexploit",
            "poctors",
            "nonpoc",
        ] {
            assert!(find(text, &["exploit", "poc"]).is_empty(), "{text}");
        }
        // A phrase of several words needs the same single space.
        assert!(find("for  sale", &["for sale"]).is_empty());
        assert_eq!(find("it is for sale.", &["for sale"]).len(), 1);
    }

    #[test]
    fn an_empty_phrase_and_a_huge_page_are_bounded() {
        assert!(find("abc", &[""]).is_empty());
        let big = "poc ".repeat(MAX_HITS * 2);
        assert_eq!(find(&big, &["poc"]).len(), MAX_HITS);
    }
}
