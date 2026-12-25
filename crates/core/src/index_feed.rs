//! Feeds the pages that a monitor run read into the local index (plan 10.4, task P5-7).
//!
//! Pure code: no file, no clock. The caller passes the keys, the pages and the day. The `watch`
//! service reads the saved index, calls [`feed`], and saves the index again.
//!
//! # What goes in
//!
//! One document per page version. The document key is a keyed hash of the source and the
//! SHA-256 of the page text, so a page that did not change since the last run is already in the
//! index and is skipped ([`Fed::known`]). A page that changed is a new document, and old versions
//! stay. When a cap is reached the oldest documents are removed to make room
//! ([`Index::add_evicting`], [`Fed::evicted`]), so a page that changes every run cannot fill the
//! index for good. A page too big for an empty index, or still too big after the bounded rounds,
//! is refused ([`Fed::full`]).
//!
//! The text is [`Sanitized`], and the caller redacted it before. The index keeps the set of words,
//! not the text.
//!
//! # What does not go in
//!
//! The key is a hash. The index never sees a URL or a path, and a result holds a host and a day
//! only (see [`crate::index`]).

use crate::audit::Digest;
use crate::diff::Hash;
use crate::index::{AddError, Doc, Index};
use crate::sanitize::Sanitized;
use crate::state::EngagementKeys;

const SECS_PER_DAY: u64 = 86_400;

/// One page a run read.
#[derive(Clone, Copy, Debug)]
pub struct Page<'a> {
    /// The v3 onion host that served the page.
    pub host: &'a str,
    /// `monitor::source_hash` of the source the page came from.
    pub source: &'a Hash,
    /// SHA-256 of the sanitized, redacted text.
    pub content: &'a Digest,
    pub text: &'a Sanitized,
}

/// What a feed did. Counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fed {
    /// Pages added as new documents.
    pub added: usize,
    /// Pages already in the index (same source, same text).
    pub known: usize,
    /// Pages with a host that is not a valid v3 address. Not added.
    pub refused: usize,
    /// Pages that do not fit: too big for an empty index with the same caps, or still too big
    /// after [`crate::index::MAX_EVICT_ROUNDS`] rounds of eviction. Not added.
    pub full: usize,
    /// Documents removed, oldest first, to make room for new pages, also for a page that was
    /// then refused.
    pub evicted: usize,
    /// Added pages whose text or word list was cut by a cap of the index.
    pub cut: usize,
}

/// The unix day of a time in seconds, for `Doc::day`.
pub fn day_of(unix_secs: u64) -> u32 {
    u32::try_from(unix_secs / SECS_PER_DAY).unwrap_or(u32::MAX)
}

/// The document key of a page version. The same source and the same text give the same key.
pub fn doc_key(keys: &EngagementKeys, source: &Hash, content: &Digest) -> u64 {
    let mut data = Vec::with_capacity(source.len() + 32);
    data.extend_from_slice(source);
    data.extend_from_slice(content.as_bytes());
    let h = keys.keyed_hash("index-doc", &data);
    u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// Adds every page to `index`. A page that cannot be added is counted and never stops the rest.
pub fn feed(index: &mut Index, keys: &EngagementKeys, pages: &[Page<'_>], day: u32) -> Fed {
    let mut fed = Fed::default();
    for p in pages {
        let doc = Doc {
            key: doc_key(keys, p.source, p.content),
            host: p.host,
            day,
            text: p.text,
        };
        let (result, evicted) = index.add_evicting(doc);
        fed.evicted += evicted;
        match result {
            Ok(added) => {
                fed.added += 1;
                if added.text_cut || added.terms_cut {
                    fed.cut += 1;
                }
            }
            Err(AddError::DuplicateKey) => fed.known += 1,
            Err(AddError::BadHost) => fed.refused += 1,
            Err(AddError::Full(_)) => fed.full += 1,
        }
    }
    fed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grading::Id;
    use crate::index::{Limits, MAX_DOC_BYTES, Query};
    use crate::sanitize::SanitizeReport;
    use crate::state::{RootKey, Salt};

    /// The Tor Project's own addresses (valid v3, public).
    const H1: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    const H2: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";

    fn keys(seed: u8) -> EngagementKeys {
        let root = RootKey::from_bytes([seed; 32]);
        let id = Id::new("eng-feed").unwrap();
        EngagementKeys::derive(&root, &Salt::from_bytes([7; 32]), &id).unwrap()
    }

    fn text(t: &str) -> Sanitized {
        Sanitized {
            text: t.to_owned(),
            report: SanitizeReport::default(),
        }
    }

    fn content(t: &str) -> Digest {
        Digest::sha256(t.as_bytes())
    }

    fn found(ix: &Index, q: &str) -> Vec<(String, u32)> {
        let q = Query::parse(q).unwrap();
        ix.search(&q, 10)
            .hits
            .iter()
            .map(|h| (h.host.to_owned(), h.day))
            .collect()
    }

    #[test]
    fn a_page_is_added_once_and_a_changed_page_is_a_new_document() {
        let k = keys(1);
        let src: Hash = [3; 16];
        let (a, b) = (text("alpha beta"), text("alpha gamma"));
        let (ca, cb) = (content("alpha beta"), content("alpha gamma"));
        let mut ix = Index::new();
        let run = |ix: &mut Index, t: &Sanitized, c: &Digest, day| {
            feed(
                ix,
                &k,
                &[Page {
                    host: H1,
                    source: &src,
                    content: c,
                    text: t,
                }],
                day,
            )
        };
        assert_eq!(
            run(&mut ix, &a, &ca, 100),
            Fed {
                added: 1,
                ..Fed::default()
            }
        );
        // The same page on the next run: nothing new.
        assert_eq!(
            run(&mut ix, &a, &ca, 101),
            Fed {
                known: 1,
                ..Fed::default()
            }
        );
        assert_eq!(ix.len(), 1);
        // A changed page is another document. The old one stays.
        assert_eq!(
            run(&mut ix, &b, &cb, 102),
            Fed {
                added: 1,
                ..Fed::default()
            }
        );
        assert_eq!(ix.len(), 2);
        assert_eq!(found(&ix, "alpha").len(), 2);
        assert_eq!(found(&ix, "gamma"), [(H1.to_owned(), 102)]);
        assert_eq!(found(&ix, "beta"), [(H1.to_owned(), 100)]);
    }

    #[test]
    fn the_key_depends_on_the_source_the_text_and_the_engagement_key() {
        let k = keys(1);
        let (s1, s2): (Hash, Hash) = ([1; 16], [2; 16]);
        let (c1, c2) = (content("one"), content("two"));
        let base = doc_key(&k, &s1, &c1);
        assert_eq!(base, doc_key(&k, &s1, &c1));
        assert_ne!(base, doc_key(&k, &s2, &c1), "another source");
        assert_ne!(base, doc_key(&k, &s1, &c2), "another text");
        assert_ne!(base, doc_key(&keys(2), &s1, &c1), "another engagement key");
    }

    #[test]
    fn one_page_on_two_sources_is_two_documents() {
        let k = keys(1);
        let t = text("same words");
        let c = content("same words");
        let (s1, s2): (Hash, Hash) = ([1; 16], [2; 16]);
        let mut ix = Index::new();
        let pages = [
            Page {
                host: H1,
                source: &s1,
                content: &c,
                text: &t,
            },
            Page {
                host: H2,
                source: &s2,
                content: &c,
                text: &t,
            },
        ];
        assert_eq!(
            feed(&mut ix, &k, &pages, 5),
            Fed {
                added: 2,
                ..Fed::default()
            }
        );
        assert_eq!(found(&ix, "words").len(), 2);
    }

    #[test]
    fn a_full_index_drops_its_oldest_page_and_a_page_that_cannot_fit_is_counted() {
        let k = keys(1);
        let src: Hash = [9; 16];
        let (bad, ok1, ok2) = (text("one"), text("two"), text("three"));
        let (cb, c1, c2) = (content("one"), content("two"), content("three"));
        let mut ix = Index::with_limits(Limits {
            docs: 2,
            ..Limits::MAX
        });
        let pages = [
            Page {
                host: "not-an-address.onion",
                source: &src,
                content: &cb,
                text: &bad,
            },
            Page {
                host: H1,
                source: &src,
                content: &c1,
                text: &ok1,
            },
            Page {
                host: H1,
                source: &src,
                content: &c2,
                text: &ok2,
            },
            // Over the document cap of 2, which the first good page and this one fill.
            Page {
                host: H2,
                source: &src,
                content: &cb,
                text: &bad,
            },
        ];
        // The bad host is refused. Two pages fill the index. The fourth page has a good host and
        // finds the index full: the oldest page (`two`, the first added on day 5) goes.
        let fed = feed(&mut ix, &k, &pages, 5);
        assert_eq!(
            fed,
            Fed {
                added: 3,
                known: 0,
                refused: 1,
                full: 0,
                evicted: 1,
                cut: 0
            },
        );
        assert_eq!(ix.len(), 2);
        assert!(found(&ix, "two").is_empty());
        assert_eq!(found(&ix, "three"), [(H1.to_owned(), 5)]);
        assert_eq!(found(&ix, "one"), [(H2.to_owned(), 5)]);
        // A known page in a full index is known, and nothing goes.
        let before = ix.to_bytes();
        let again = feed(&mut ix, &k, &pages[3..], 6);
        assert_eq!(
            again,
            Fed {
                known: 1,
                ..Fed::default()
            }
        );
        assert_eq!(ix.to_bytes(), before);
        // A page that an empty index could not take either is refused, and nothing goes.
        let mut small = Index::with_limits(Limits {
            terms: 1,
            ..Limits::MAX
        });
        let one = feed(&mut small, &k, &pages[1..2], 5);
        assert_eq!(one.added, 1);
        let before = small.to_bytes();
        let two_words = text("alpha beta");
        let c = content("alpha beta");
        let big = [Page {
            host: H1,
            source: &src,
            content: &c,
            text: &two_words,
        }];
        assert_eq!(
            feed(&mut small, &k, &big, 6),
            Fed {
                full: 1,
                ..Fed::default()
            }
        );
        assert_eq!(small.to_bytes(), before);
    }

    /// The documents removed for a page that is then refused are counted too, so the run line
    /// matches the file when another page of the run is added and saved.
    #[test]
    fn the_evictions_of_a_refused_page_are_counted() {
        let words: Vec<String> = (0..100).map(|i| format!("w{i:02}")).collect();
        let all = text(&words.join(" "));
        let mut ix = Index::with_limits(Limits {
            docs: 1000,
            terms: 100,
            postings: 100_000,
        });
        // Every document holds every word: no round frees a word (the uniform worst case).
        for k in 0..64u64 {
            ix.add(Doc {
                key: k,
                host: H1,
                day: 1 + k as u32,
                text: &all,
            })
            .unwrap();
        }
        let src: Hash = [9; 16];
        let (new, known) = (text("xa xb"), text("w00 w01"));
        let (cn, ck) = (content("xa xb"), content("w00 w01"));
        let pages = [
            Page {
                host: H1,
                source: &src,
                content: &cn,
                text: &new,
            },
            Page {
                host: H1,
                source: &src,
                content: &ck,
                text: &known,
            },
        ];
        let fed = feed(&mut ix, &keys(1), &pages, 500);
        assert_eq!((fed.added, fed.full, fed.evicted), (1, 1, 13));
        assert_eq!(ix.len(), 64 - 13 + 1);
    }

    #[test]
    fn a_cut_page_is_counted() {
        let k = keys(1);
        let src: Hash = [4; 16];
        // One word per 4 bytes, past the cap of the text read per document.
        let big = text(&"abc ".repeat(MAX_DOC_BYTES / 4 + 10));
        let c = content("big");
        let mut ix = Index::new();
        let pages = [Page {
            host: H1,
            source: &src,
            content: &c,
            text: &big,
        }];
        assert_eq!(
            feed(&mut ix, &k, &pages, 1),
            Fed {
                added: 1,
                cut: 1,
                ..Fed::default()
            }
        );
    }

    #[test]
    fn the_day_is_the_unix_day_and_never_wraps() {
        let cases = [
            ("epoch", 0, 0),
            ("last second of day 0", 86_399, 0),
            ("first second of day 1", 86_400, 1),
            ("2000-01-01 00:00:00 UTC", 946_684_800, 10_957),
            ("far future", u64::MAX, u32::MAX),
        ];
        for (name, secs, want) in cases {
            assert_eq!(day_of(secs), want, "{name}");
        }
    }

    #[test]
    fn a_result_holds_no_text_and_no_url() {
        let k = keys(1);
        let src: Hash = [4; 16];
        let t = text("needle haystack");
        let c = content("needle haystack");
        let mut ix = Index::new();
        feed(
            &mut ix,
            &k,
            &[Page {
                host: H1,
                source: &src,
                content: &c,
                text: &t,
            }],
            1,
        );
        let q = Query::parse("needle").unwrap();
        let shown = format!("{:?}", ix.search(&q, 5));
        assert!(
            !shown.contains("haystack") && !shown.contains("needle"),
            "{shown}"
        );
    }
}
