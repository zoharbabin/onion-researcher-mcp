use super::*;
use crate::sanitize::SanitizeReport;
use sha3::{Digest, Sha3_256};

/// A valid generated v3 host. No real service has this address.
fn host(seed: u32) -> String {
    // The hash of the seed gives a different key for every seed.
    let key: [u8; 32] = Sha3_256::digest(seed.to_be_bytes()).into();
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([3u8]);
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&h.finalize()[..2]);
    bytes.push(3);
    let (mut acc, mut bits, mut out) = (0u32, 0u32, String::new());
    for &b in &bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                b"abcdefghijklmnopqrstuvwxyz234567"[((acc >> bits) & 31) as usize],
            ));
        }
        acc &= (1 << bits) - 1;
    }
    format!("{out}.onion")
}

fn san(text: &str) -> Sanitized {
    Sanitized {
        text: text.to_owned(),
        report: SanitizeReport::default(),
    }
}

fn add(ix: &mut Index, key: u64, site: u32, day: u32, text: &str) -> Result<Added, AddError> {
    ix.add(Doc {
        key,
        host: &host(site),
        day,
        text: &san(text),
    })
}

fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    tokenize(text, |t| {
        out.push(match t {
            Tok::Term(s) => s.to_owned(),
            Tok::TooLong => "<long>".to_owned(),
        });
        true
    });
    out
}

fn keys(ix: &Index, q: &str) -> Vec<u64> {
    let q = Query::parse(q).unwrap();
    ix.search(&q, MAX_HITS).hits.iter().map(|h| h.key).collect()
}

/// A small seeded generator, so a failing case can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn words_are_runs_of_letters_and_digits_in_lower_case() {
    let table: &[(&str, &[&str])] = &[
        ("", &[]),
        ("   \n\t", &[]),
        ("Hello, World!", &["hello", "world"]),
        ("a b c", &[]),
        ("ab", &["ab"]),
        ("x1 y2z", &["x1", "y2z"]),
        ("foo-bar_baz.qux", &["foo", "bar", "baz", "qux"]),
        (
            "http://abc.onion/Path?q=1",
            &["http", "abc", "onion", "path"],
        ),
        ("ÄÖÜ straße", &["äöü", "straße"]),
        ("Привет МИР", &["привет", "мир"]),
        ("日本", &["日本"]),
        ("a\u{301}bc", &["bc"]),
        ("😀😀 ok 😀", &["ok"]),
        ("\u{0}\u{1b}[31mred\u{1b}[0m", &["31mred", "0m"]),
    ];
    for (text, want) in table {
        assert_eq!(&words(text), want, "{text:?}");
    }
}

#[test]
fn a_run_over_the_cap_is_dropped_and_never_cut() {
    let ok = "a".repeat(MAX_TERM_BYTES);
    assert_eq!(words(&ok), std::slice::from_ref(&ok));
    assert_eq!(words(&format!("{ok}a")), ["<long>"]);
    // Two-byte characters: 32 fit, 33 do not.
    assert_eq!(words(&"é".repeat(32)).len(), 1);
    assert_eq!(words(&"é".repeat(33)), ["<long>"]);
    // The run ends at the first separator, and the next word is read again.
    assert_eq!(words(&format!("{ok}a zz")), ["<long>", "zz"]);
    // Lower-casing `\u{130}` gives a letter and a mark. The mark is dropped, so the word is
    // made of letters only.
    assert_eq!(words(&"\u{130}".repeat(30)), ["i".repeat(30)]);
}

#[test]
fn query_table() {
    let ok: &[(&str, &[&str])] = &[
        ("foo", &["foo"]),
        ("Foo FOO foo", &["foo"]),
        ("b a", &[]),
        ("zeta alpha", &["alpha", "zeta"]),
        ("foo-bar", &["bar", "foo"]),
        ("  tab\tsep\nnl ", &["nl", "sep", "tab"]),
        ("日本語 text", &["text", "日本語"]),
    ];
    for (text, want) in ok {
        match Query::parse(text) {
            Ok(q) => assert_eq!(&q.terms, want, "{text:?}"),
            Err(e) => assert!(
                want.is_empty() && e == QueryError::NoTerms,
                "{text:?} {e:?}"
            ),
        }
    }
    let h = host(1);
    let bad: Vec<(String, QueryError)> = vec![
        (String::new(), QueryError::NoTerms),
        ("a ! ?".into(), QueryError::NoTerms),
        (format!("site:{h}"), QueryError::NoTerms),
        ("x".repeat(MAX_QUERY_BYTES + 1), QueryError::TooLong),
        ("a".repeat(MAX_TERM_BYTES + 1), QueryError::TermTooLong),
        ("site:nope.onion foo".into(), QueryError::BadSite),
        ("site: foo".into(), QueryError::BadSite),
        ("site:site:x foo".into(), QueryError::BadSite),
        (format!("site:{h} site:{h} foo"), QueryError::Repeated),
        ("since:2024-13-01 foo".into(), QueryError::BadDate),
        ("until:2024-02-30 foo".into(), QueryError::BadDate),
        (
            "since:2024-01-01 since:2024-01-02 foo".into(),
            QueryError::Repeated,
        ),
        ("until:1969-12-31 foo".into(), QueryError::BadDate),
        (
            (0..=MAX_QUERY_TERMS)
                .map(|i| format!("w{i}"))
                .collect::<Vec<_>>()
                .join(" "),
            QueryError::TooManyTerms,
        ),
    ];
    for (text, want) in &bad {
        assert_eq!(Query::parse(text).unwrap_err(), *want, "{text:.60}");
    }
    let q = Query::parse(&format!(
        "SITE:{} Since:2024-01-01 UNTIL:2024-12-31 foo",
        h.to_uppercase()
    ))
    .unwrap();
    assert_eq!(q.site.as_deref(), Some(h.as_str()));
    assert_eq!(
        (q.since, q.until),
        (parse_day("2024-01-01"), parse_day("2024-12-31"))
    );
    // An operator-looking word that is not one is plain text.
    assert_eq!(Query::parse("sites:foo").unwrap().terms, ["foo", "sites"]);
    // The longest legal query still parses.
    let max = (0..MAX_QUERY_TERMS)
        .map(|i| format!("w{i:02}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(Query::parse(&max).unwrap().terms.len(), MAX_QUERY_TERMS);
}

#[test]
fn days_are_read_exactly() {
    let good = [
        ("1970-01-01", 0),
        ("1970-01-02", 1),
        ("1970-03-01", 59),
        ("2000-01-01", 10_957),
        ("2000-02-29", 11_016),
        ("2024-02-28", 19_781),
        ("2024-02-29", 19_782),
        ("2024-04-30", 19_843),
        ("2024-06-30", 19_904),
        ("2023-09-30", 19_630),
        ("2023-11-30", 19_691),
        ("2023-12-31", 19_722),
        ("2026-12-09", 20_796),
    ];
    for (s, n) in good {
        assert_eq!(parse_day(s), Some(n), "{s}");
    }
    assert_eq!(parse_day("9999-12-31"), Some(2_932_896));
    for s in [
        "",
        "2024-1-01",
        "2024/01/01",
        "2024-01/01",
        "2024/01-01",
        "2024-01-011",
        "20240101",
        "1969-12-31",
        "10000-01-01",
        "2023-02-29",
        "1900-02-29",
        "2100-02-29",
        "2024-00-10",
        "2024-04-31",
        "2024-01-00",
        "+024-01-01",
        "２０２４-01-01",
        "2024-01-01\u{0}",
    ] {
        assert_eq!(parse_day(s), None, "{s:?}");
    }
}

#[test]
fn every_term_must_match_and_an_absent_term_is_empty_not_an_error() {
    let mut ix = Index::new();
    add(&mut ix, 1, 1, 100, "alpha beta gamma").unwrap();
    add(&mut ix, 2, 1, 100, "alpha beta").unwrap();
    add(&mut ix, 3, 2, 100, "alpha").unwrap();
    assert_eq!(keys(&ix, "alpha").len(), 3);
    assert_eq!(keys(&ix, "alpha beta").len(), 2);
    assert_eq!(keys(&ix, "alpha beta gamma"), [1]);
    // One term is there and one is not: AND gives nothing (a mutation to OR gives three).
    assert!(keys(&ix, "alpha missing").is_empty());
    assert!(keys(&ix, "missing").is_empty());
    let found = ix.search(&Query::parse("missing").unwrap(), 10);
    assert_eq!((found.hits.len(), found.matched), (0, 0));
    let empty = Index::new();
    assert!(
        empty
            .search(&Query::parse("alpha").unwrap(), 10)
            .hits
            .is_empty()
    );
}

#[test]
fn filters_cut_by_host_and_day() {
    let mut ix = Index::new();
    add(&mut ix, 1, 1, 10, "topic").unwrap();
    add(&mut ix, 2, 1, 20, "topic").unwrap();
    add(&mut ix, 3, 2, 20, "topic").unwrap();
    add(&mut ix, 4, 2, 30, "topic").unwrap();
    let (a, b) = (host(1), host(2));
    let by = |q: &str| {
        let mut k = keys(&ix, q);
        k.sort_unstable();
        k
    };
    assert_eq!(by(&format!("topic site:{a}")), [1, 2]);
    assert_eq!(by(&format!("topic site:{b}")), [3, 4]);
    // `since` and `until` are inclusive. Day 20 is 1970-01-21.
    assert_eq!(by("topic since:1970-01-21"), [2, 3, 4]);
    assert_eq!(by("topic until:1970-01-21"), [1, 2, 3]);
    assert_eq!(by("topic since:1970-01-21 until:1970-01-21"), [2, 3]);
    assert!(by("topic since:1970-02-01 until:1970-01-05").is_empty());
    // A host that is valid and not in the index is an empty answer.
    assert!(by(&format!("topic site:{}", host(9))).is_empty());
}

#[test]
fn rare_words_and_repeats_rank_higher_and_ties_are_fixed() {
    let mut ix = Index::new();
    for k in 0..20u64 {
        add(&mut ix, 100 + k, 1, 50, "common filler").unwrap();
    }
    add(&mut ix, 1, 1, 50, "common rare").unwrap();
    add(&mut ix, 2, 1, 50, "common common common common rare").unwrap();
    add(&mut ix, 3, 1, 60, "common rare").unwrap();
    let q = Query::parse("common rare").unwrap();
    let hits = ix.search(&q, 10).hits;
    // More uses of a word beat fewer. Same score: the newer day first, then the lower key.
    assert_eq!(hits.iter().map(|h| h.key).collect::<Vec<_>>(), [2, 3, 1]);
    assert!(hits[0].score > hits[1].score && hits[1].score == hits[2].score);
    // A rare word weighs more than a common one.
    let one = |w: &str| ix.search(&Query::parse(w).unwrap(), 1).hits[0].score;
    assert!(one("rare") > one("filler"));
    assert!(one("filler") > 0);
    // A use count over 255 stops counting and does not wrap to a low score.
    let mut big = Index::new();
    add(&mut big, 1, 1, 1, &"word ".repeat(1000)).unwrap();
    add(&mut big, 2, 1, 1, "word").unwrap();
    assert_eq!(keys(&big, "word"), [1, 2]);
}

#[test]
fn the_answer_depends_on_the_set_of_documents_and_not_on_the_order_added() {
    let texts = [
        "alpha beta",
        "beta gamma",
        "alpha alpha gamma",
        "alpha beta gamma",
        "delta",
        "alpha delta beta",
    ];
    let build = |order: &[usize]| {
        let mut ix = Index::new();
        for &i in order {
            add(
                &mut ix,
                i as u64,
                (i % 3) as u32,
                (i as u32 % 2) * 10,
                texts[i],
            )
            .unwrap();
        }
        ix
    };
    let a = build(&[0, 1, 2, 3, 4, 5]);
    let b = build(&[5, 3, 1, 4, 2, 0]);
    for q in [
        "alpha",
        "beta",
        "alpha beta",
        "gamma alpha",
        "delta beta",
        "zzz",
    ] {
        let (qa, qb) = (Query::parse(q).unwrap(), Query::parse(q).unwrap());
        let (fa, fb) = (a.search(&qa, 10), b.search(&qb, 10));
        assert_eq!(fa, fb, "{q}");
        assert_eq!(fa, a.search(&qa, 10), "{q}: a second run differs");
    }
}

#[test]
fn limit_and_matched_and_the_hard_hit_cap() {
    let mut ix = Index::new();
    for k in 0..300u64 {
        add(&mut ix, k, 1, 7, "needle").unwrap();
    }
    let q = Query::parse("needle").unwrap();
    let f = ix.search(&q, 5);
    assert_eq!((f.hits.len(), f.matched), (5, 300));
    assert_eq!(
        f.hits.iter().map(|h| h.key).collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(ix.search(&q, 0).hits.len(), 0);
    assert_eq!(ix.search(&q, 0).matched, 300);
    assert_eq!(ix.search(&q, usize::MAX).hits.len(), MAX_HITS);
}

#[test]
fn caps_refuse_the_add_and_leave_the_index_as_it_was() {
    let snapshot = |ix: &Index| (ix.len(), ix.term_count(), ix.posting_count());
    let lim = |docs, terms, postings| {
        Index::with_limits(Limits {
            docs,
            terms,
            postings,
        })
    };

    let mut ix = lim(2, 100, 100);
    add(&mut ix, 1, 1, 1, "one").unwrap();
    add(&mut ix, 2, 1, 1, "two").unwrap();
    assert_eq!(
        add(&mut ix, 3, 1, 1, "three"),
        Err(AddError::Full(Full::Docs))
    );
    assert_eq!(snapshot(&ix), (2, 2, 2));

    let mut ix = lim(10, 3, 100);
    add(&mut ix, 1, 1, 1, "aa bb").unwrap();
    // One new word fits, two do not. The words of the failed add are not kept.
    add(&mut ix, 2, 1, 1, "aa cc").unwrap();
    assert_eq!(
        add(&mut ix, 3, 1, 1, "dd ee"),
        Err(AddError::Full(Full::Terms))
    );
    assert_eq!(snapshot(&ix), (2, 3, 4));
    assert!(keys(&ix, "dd").is_empty());

    let mut ix = lim(10, 100, 3);
    add(&mut ix, 1, 1, 1, "aa bb").unwrap();
    assert_eq!(
        add(&mut ix, 2, 1, 1, "aa bb"),
        Err(AddError::Full(Full::Postings))
    );
    assert_eq!(snapshot(&ix), (1, 2, 2));
    add(&mut ix, 3, 1, 1, "aa").unwrap();

    // A cap above the hard cap is cut to it.
    let big = Index::with_limits(Limits {
        docs: usize::MAX,
        terms: usize::MAX,
        postings: usize::MAX,
    });
    assert_eq!(big.limits, Limits::MAX);

    let mut ix = Index::new();
    add(&mut ix, 1, 1, 1, "x1").unwrap();
    assert_eq!(add(&mut ix, 1, 2, 1, "y2"), Err(AddError::DuplicateKey));
    assert_eq!(snapshot(&ix), (1, 1, 1));
    for bad in [
        "",
        "example.com",
        "abc.onion",
        &host(1).to_uppercase().replace(".ONION", ".com"),
    ] {
        let r = ix.add(Doc {
            key: 9,
            host: bad,
            day: 1,
            text: &san("zz"),
        });
        assert_eq!(r, Err(AddError::BadHost), "{bad}");
    }
    assert_eq!(snapshot(&ix), (1, 1, 1));
}

#[test]
fn the_site_cap_holds() {
    let mut ix = Index::new();
    for s in 0..MAX_SITES as u32 {
        add(&mut ix, u64::from(s), s, 1, "aa").unwrap();
    }
    assert_eq!(
        add(&mut ix, 99_999_999, 77_777, 1, "aa"),
        Err(AddError::Full(Full::Sites))
    );
    // A host that is already there still adds.
    add(&mut ix, 99_999_998, 5, 1, "aa").unwrap();
}

#[test]
fn a_document_over_a_cap_is_cut_and_says_so() {
    let mut ix = Index::new();
    let text = format!("{} tail", "w ".repeat(MAX_DOC_BYTES));
    let r = add(&mut ix, 1, 1, 1, &text).unwrap();
    assert!(r.text_cut && !r.terms_cut && r.terms == 0);
    // A cut inside a multibyte character stays on a boundary.
    let text = format!("{}é{}", "a".repeat(MAX_DOC_BYTES - 1), " tail");
    let r = add(&mut ix, 2, 1, 1, &text).unwrap();
    assert!(r.text_cut);
    assert!(keys(&ix, "tail").is_empty());
    // Distinct words past the cap are dropped in order of first use, the same way every time.
    let many: String = (0..MAX_DOC_TERMS + 50).map(|i| format!("t{i} ")).collect();
    let r = add(&mut ix, 3, 1, 1, &many).unwrap();
    assert!(r.terms_cut && r.terms == MAX_DOC_TERMS);
    assert_eq!(keys(&ix, "t0"), [3]);
    assert_eq!(keys(&ix, &format!("t{}", MAX_DOC_TERMS - 1)), [3]);
    assert!(keys(&ix, &format!("t{}", MAX_DOC_TERMS)).is_empty());
    let r = add(&mut ix, 4, 1, 1, &format!("ok {} ok", "z".repeat(100))).unwrap();
    assert_eq!((r.terms, r.long_runs), (1, 1));
}

#[test]
fn a_result_and_the_debug_text_hold_no_page_text() {
    let mut ix = Index::new();
    let secret = "uniqueprobeword";
    add(&mut ix, 1, 1, 5, &format!("{secret} filler")).unwrap();
    let q = Query::parse(secret).unwrap();
    let found = ix.search(&q, 10);
    let shown = format!("{found:?} {ix:?} {q:?}");
    assert!(!shown.contains(secret), "{shown}");
    assert!(!shown.contains("filler"));
    // The only text in a hit is the host, and it passed the address check.
    assert_eq!(found.hits[0].host, host(1));
    assert!(OnionAddress::parse(found.hits[0].host).is_ok());
}

fn hostile(rng: &mut Rng, max: usize) -> String {
    const PIECES: &[&str] = &[
        "a",
        "Z",
        "é",
        "ß",
        "İ",
        "ǅ",
        "日本語",
        "😀",
        "\u{301}",
        "\u{200d}",
        "\u{0}",
        "\u{1b}[",
        " ",
        "\n",
        "-",
        ".",
        ":",
        "site:",
        "since:",
        "until:",
        "site:site:",
        "\"",
        "(",
        ")",
        "((((",
        "2024-02-29",
        "9999-99-99",
        "\u{fffd}",
        "٣",
        "Ⅷ",
    ];
    let mut s = String::new();
    while s.len() < max {
        s.push_str(PIECES[rng.below(PIECES.len() as u64) as usize]);
        if rng.below(40) == 0 {
            s.push_str(&"x".repeat(rng.below(200) as usize));
        }
    }
    s
}

#[test]
fn hostile_text_and_queries_never_panic_and_words_stay_in_bounds() {
    let iterations = if cfg!(debug_assertions) {
        3_000
    } else {
        200_000
    };
    let mut rng = Rng(0x1d3a_5eed);
    let mut ix = Index::new();
    let h = host(3);
    for i in 0..iterations {
        let len = 1 + rng.below(300) as usize;
        let text = hostile(&mut rng, len);
        for w in words(&text) {
            if w == "<long>" {
                continue;
            }
            assert!(
                (MIN_TERM_BYTES..=MAX_TERM_BYTES).contains(&w.len()),
                "{w:?}"
            );
            assert!(w.chars().all(char::is_alphanumeric), "{w:?}");
        }
        if i % 7 == 0 {
            let _ = ix.add(Doc {
                key: i,
                host: &h,
                day: 1,
                text: &san(&text),
            });
        }
        if let Ok(q) = Query::parse(&text) {
            assert!(!q.terms.is_empty() && q.terms.len() <= MAX_QUERY_TERMS);
            assert!(q.terms.windows(2).all(|w| w[0] < w[1]));
            let f = ix.search(&q, 10);
            assert!(f.hits.len() <= 10 && f.hits.len() <= f.matched);
        }
    }
}

#[test]
fn queries_nested_and_huge_are_refused_or_read_in_one_pass() {
    for text in [
        "(".repeat(100_000),
        "((a) OR (b)) AND NOT (c)".repeat(100),
        "site:".repeat(150),
        format!("{}x", "\"".repeat(5000)),
        "é".repeat(MAX_QUERY_BYTES / 2 + 1),
        "日".repeat(MAX_QUERY_BYTES / 3),
        "a ".repeat(MAX_QUERY_BYTES / 2),
    ] {
        match Query::parse(&text) {
            Ok(q) => assert!(q.terms.len() <= MAX_QUERY_TERMS),
            Err(e) => assert!(!e.code().is_empty()),
        }
    }
    assert_eq!(Query::parse(&"(".repeat(100_000)), Err(QueryError::TooLong));
}

#[test]
fn five_megabyte_hostile_text_is_read_in_linear_time() {
    let n = 5 * 1024 * 1024;
    let shapes: Vec<(&str, String)> = vec![
        ("one long run", "a".repeat(n)),
        ("one char words", "a ".repeat(n / 2)),
        ("two char words", "ab ".repeat(n / 3)),
        ("multibyte run", "é".repeat(n / 2)),
        ("dotted capital I", "\u{130}".repeat(n / 2)),
        ("separators", "-".repeat(n)),
        ("run of 65", format!("{} ", "a".repeat(65)).repeat(n / 66)),
        ("combining marks", "e\u{301}".repeat(n / 3)),
        (
            "distinct words",
            (0..n / 8).map(|i| format!("{i:06x} ")).collect(),
        ),
    ];
    for (name, text) in &shapes {
        let start = std::time::Instant::now();
        let mut count = 0usize;
        tokenize(text, |_| {
            count += 1;
            true
        });
        let mut ix = Index::new();
        let _ = add(&mut ix, 1, 1, 1, text);
        // CI runners are slow and debug builds slower. A quadratic loop takes minutes here.
        assert!(
            start.elapsed().as_secs() < 30,
            "{name}: {:?}",
            start.elapsed()
        );
        assert!(count <= text.len(), "{name}");
    }
}

#[test]
fn the_score_is_the_documented_formula() {
    // 4 documents. A word in 1 of 4: log2(4 * 1024 / 1) = 12. In 2 of 4: 11. In 4 of 4: 10.
    let mut ix = Index::new();
    add(&mut ix, 1, 1, 1, "aa bb cc cc cc cc dd").unwrap();
    add(&mut ix, 2, 1, 1, "bb cc").unwrap();
    add(&mut ix, 3, 1, 1, "cc").unwrap();
    add(&mut ix, 4, 1, 1, "cc").unwrap();
    let score = |q: &str, key: u64| {
        let found = ix.search(&Query::parse(q).unwrap(), 10);
        found.hits.iter().find(|h| h.key == key).unwrap().score
    };
    assert_eq!(score("aa", 1), 12);
    assert_eq!(score("bb", 1), 11);
    assert_eq!(score("cc", 3), 10);
    // Four uses weigh 1 + log2(4) = 3.
    assert_eq!(score("cc", 1), 10 * 3);
    // Words add up.
    assert_eq!(score("aa bb cc", 1), 12 + 11 + 30);
    assert_eq!(score("bb cc", 2), 11 + 10);
}

#[test]
fn the_best_hits_are_kept_when_they_come_late_in_the_list() {
    let mut ix = Index::new();
    for k in 0..50u64 {
        add(&mut ix, k, 1, 1, "needle").unwrap();
    }
    // Added last, and they score highest.
    add(&mut ix, 999, 1, 1, "needle needle needle needle").unwrap();
    add(&mut ix, 998, 1, 1, "needle needle").unwrap();
    let q = Query::parse("needle").unwrap();
    let hits = ix.search(&q, 3).hits;
    assert_eq!(
        hits.iter().map(|h| h.key).collect::<Vec<_>>(),
        [999, 998, 0]
    );
    assert_eq!(ix.search(&q, 52).hits.len(), 52);
    assert_eq!(ix.search(&q, 51).hits.last().map(|h| h.key), Some(48));
}

#[test]
fn a_cap_counts_what_is_there_and_what_is_new_together() {
    let lim = |terms, postings| {
        Index::with_limits(Limits {
            docs: 10,
            terms,
            postings,
        })
    };
    let mut ix = lim(5, 100);
    add(&mut ix, 1, 1, 1, "aa").unwrap();
    // 1 word there and 5 new: 6 words, one over.
    assert_eq!(
        add(&mut ix, 2, 1, 1, "b1 b2 b3 b4 b5"),
        Err(AddError::Full(Full::Terms))
    );
    add(&mut ix, 3, 1, 1, "b1 b2 b3 b4").unwrap();
    let mut ix = lim(100, 5);
    add(&mut ix, 1, 1, 1, "aa").unwrap();
    assert_eq!(
        add(&mut ix, 2, 1, 1, "aa b1 b2 b3 b4"),
        Err(AddError::Full(Full::Postings))
    );
    add(&mut ix, 3, 1, 1, "aa b1 b2 b3").unwrap();
}

#[test]
fn text_of_exactly_the_cap_is_not_cut_and_one_more_byte_is() {
    let mut ix = Index::new();
    let exact = format!("ab {}", "c".repeat(MAX_DOC_BYTES - 3));
    assert_eq!(exact.len(), MAX_DOC_BYTES);
    assert!(!add(&mut ix, 1, 1, 1, &exact).unwrap().text_cut);
    assert!(
        add(&mut ix, 2, 1, 1, &format!("{exact}d"))
            .unwrap()
            .text_cut
    );
}

#[test]
fn a_query_of_exactly_the_cap_is_read_and_one_more_byte_is_not() {
    let ok = format!("{}c", "ab ".repeat(341));
    assert_eq!(ok.len(), MAX_QUERY_BYTES);
    assert_eq!(Query::parse(&ok).unwrap().terms, ["ab"]);
    assert_eq!(Query::parse(&format!("{ok}c")), Err(QueryError::TooLong));
}

#[test]
fn counts_codes_and_debug_text_are_what_they_say() {
    let mut ix = Index::new();
    assert!(ix.is_empty());
    add(&mut ix, 1, 1, 1, "aa bb aa").unwrap();
    assert!(!ix.is_empty());
    assert_eq!(format!("{ix:?}"), "Index(1 docs, 2 terms, 2 postings)");
    assert_eq!(
        format!("{:?}", Query::parse("aa bb").unwrap()),
        "Query(2 terms)"
    );
    let adds = [
        AddError::BadHost,
        AddError::DuplicateKey,
        AddError::Full(Full::Docs),
        AddError::Full(Full::Terms),
        AddError::Full(Full::Postings),
        AddError::Full(Full::Sites),
    ];
    let queries = [
        QueryError::TooLong,
        QueryError::NoTerms,
        QueryError::TooManyTerms,
        QueryError::TermTooLong,
        QueryError::BadSite,
        QueryError::BadDate,
        QueryError::Repeated,
    ];
    let mut codes: Vec<&str> = adds.iter().map(|e| e.code()).collect();
    codes.extend(queries.iter().map(|e| e.code()));
    for c in &codes {
        assert!(
            c.starts_with("index_") && c.len() > 8 && c.is_ascii(),
            "{c}"
        );
    }
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), n);
}

#[test]
fn the_hard_caps_are_pinned() {
    // The operator guide states these numbers. A change shows up here.
    assert_eq!(
        (MAX_DOCS, MAX_TERMS, MAX_POSTINGS, MAX_SITES),
        (200_000, 500_000, 8_000_000, 10_000)
    );
    assert_eq!((MAX_DOC_BYTES, MAX_DOC_TERMS), (1_048_576, 2048));
    assert_eq!((MIN_TERM_BYTES, MAX_TERM_BYTES), (2, 64));
    assert_eq!(
        Limits::MAX,
        Limits {
            docs: MAX_DOCS,
            terms: MAX_TERMS,
            postings: MAX_POSTINGS
        }
    );
}

/// Keys in index order, and the hosts in their order.
fn layout(ix: &Index) -> (Vec<u64>, Vec<String>) {
    (ix.docs.iter().map(|d| d.key).collect(), ix.sites.clone())
}

#[test]
#[rustfmt::skip]
fn eviction_takes_the_oldest_first_and_leaves_a_valid_index() {
    // key, host seed, day, text. Keys 2 and 3 share day 3, and 2 was added first.
    let docs: [(u64, u32, u32, &str); 5] = [
        (1, 1, 5, "aa shared"),
        (2, 2, 3, "bb shared"),
        (3, 1, 3, "cc shared"),
        (4, 3, 9, "dd shared"),
        (5, 2, 7, "ee shared"),
    ];
    // How many to remove, then the keys and the host seeds that stay, in index order.
    let cases: [(usize, &[u64], &[u32]); 6] = [
        (0, &[1, 2, 3, 4, 5], &[1, 2, 3]),
        (1, &[1, 3, 4, 5], &[1, 2, 3]),
        (2, &[1, 4, 5], &[1, 2, 3]),
        (3, &[4, 5], &[2, 3]),
        (4, &[4], &[3]),
        (9, &[], &[]),
    ];
    for (n, keep, hosts) in cases {
        let mut ix = Index::new();
        for (k, h, d, t) in docs {
            add(&mut ix, k, h, d, t).unwrap();
        }
        assert_eq!(ix.evict_oldest(n), n.min(docs.len()), "n={n}");
        let (k, s) = layout(&ix);
        assert_eq!(k, keep, "n={n}");
        // Unused hosts go, and the rest keep the order they had.
        let want_hosts: Vec<String> = hosts.iter().map(|&h| host(h)).collect();
        assert_eq!(s, want_hosts, "n={n}");
        // Words of removed documents are gone, the counts agree, and the answers are those of
        // an index built from the documents that stay.
        let mut fresh = Index::new();
        for (k, h, d, t) in docs.iter().filter(|x| keep.contains(&x.0)) {
            add(&mut fresh, *k, *h, *d, t).unwrap();
        }
        assert_eq!(ix.len(), fresh.len(), "n={n}");
        assert_eq!(ix.term_count(), fresh.term_count(), "n={n}");
        assert_eq!(ix.posting_count(), fresh.posting_count(), "n={n}");
        for q in ["shared", "aa", "bb", "cc", "dd", "ee"] {
            assert_eq!(keys(&ix, q), keys(&fresh, q), "n={n} q={q}");
        }
        // The saved form reads back to the same bytes, and a removed key can be added again.
        let back = Index::from_bytes(&ix.to_bytes(), Limits::MAX).unwrap();
        assert_eq!(back.to_bytes(), ix.to_bytes(), "n={n}");
        if n > 0 {
            add(&mut ix, 2, 2, 3, "bb shared").unwrap();
        }
    }
}

#[test]
#[rustfmt::skip]
fn an_add_that_meets_a_cap_removes_the_oldest_documents_until_it_fits() {
    let lim = |docs, terms, postings| Index::with_limits(Limits { docs, terms, postings });
    // Caps, the documents before, the new one, then the result and the keys that stay.
    type Case = (&'static str, Limits, &'static [(u64, u32, &'static str)], (u64, u32, &'static str), Result<usize, AddError>, &'static [u64]);
    let l = |docs, terms, postings| Limits { docs, terms, postings };
    let cases: [Case; 7] = [
        ("room left", l(4, 100, 100), &[(1, 1, "aa")], (2, 2, "bb"), Ok(0), &[1, 2]),
        ("docs cap", l(2, 100, 100), &[(1, 1, "aa"), (2, 2, "bb")], (3, 3, "cc"), Ok(1), &[2, 3]),
        ("terms cap", l(10, 2, 100), &[(1, 1, "aa"), (2, 2, "bb")], (3, 3, "cc"), Ok(1), &[2, 3]),
        ("pairs cap", l(10, 100, 3), &[(1, 1, "aa bb"), (2, 2, "cc")], (3, 3, "dd ee"), Ok(1), &[2, 3]),
        ("two rounds", l(10, 100, 4), &[(1, 1, "aa"), (2, 2, "bb"), (3, 3, "cc"), (4, 4, "dd")], (5, 5, "ee ff gg"), Ok(3), &[4, 5]),
        ("too big for an empty index", l(10, 2, 100), &[(1, 1, "aa")], (2, 2, "bb cc dd"), Err(AddError::Full(Full::Terms)), &[1]),
        ("known key in a full index", l(1, 100, 100), &[(1, 1, "aa")], (1, 1, "aa"), Err(AddError::DuplicateKey), &[1]),
    ];
    for (what, limits, before, new, want, keep) in cases {
        let mut ix = lim(limits.docs, limits.terms, limits.postings);
        for &(k, d, t) in before {
            add(&mut ix, k, 1, d, t).unwrap();
        }
        let bytes = ix.to_bytes();
        let (got, evicted) = ix
            .add_evicting(Doc { key: new.0, host: &host(1), day: new.1, text: &san(new.2) });
        assert_eq!(got.map(|_| evicted), want, "{what}");
        if want.is_err() {
            assert_eq!(evicted, 0, "{what}");
        }
        assert_eq!(layout(&ix).0, keep, "{what}");
        if want.is_err() {
            assert_eq!(ix.to_bytes(), bytes, "{what}: a refused add changed the index");
        }
    }
}

#[test]
fn the_host_cap_is_freed_by_eviction() {
    let mut ix = Index::new();
    for s in 0..MAX_SITES as u32 {
        add(&mut ix, u64::from(s), s, 1 + s, "aa").unwrap();
    }
    let new = host(77_777);
    let (added, evicted) = ix.add_evicting(Doc {
        key: 99_999_999,
        host: &new,
        day: 20_000,
        text: &san("aa"),
    });
    added.unwrap();
    assert_eq!(evicted, MAX_SITES / EVICT_DIVISOR);
    assert_eq!(ix.sites.len(), MAX_SITES - evicted + 1);
    // The oldest hosts went, the newest stay.
    assert!(!ix.site_ids.contains_key(&host(0)));
    assert!(ix.site_ids.contains_key(&host(MAX_SITES as u32 - 1)));
    assert!(ix.site_ids.contains_key(&new));
}

#[test]
fn the_eviction_share_is_pinned() {
    assert_eq!(EVICT_DIVISOR, 16);
    assert_eq!(MAX_EVICT_ROUNDS, 4);
}

/// The worst case: every document holds every word, so no round frees a word until the last
/// document goes. A page of two new words is refused after four rounds, and only the oldest
/// documents of those rounds went (64 -> 60 -> 57 -> 54 -> 51). Without the bound the page
/// would empty the index.
#[test]
fn a_page_that_frees_no_room_stops_after_the_last_round() {
    let words: Vec<String> = (0..100).map(|i| format!("w{i:02}")).collect();
    let mut ix = Index::with_limits(Limits {
        docs: 1000,
        terms: 100,
        postings: 100_000,
    });
    for k in 0..64u64 {
        add(&mut ix, k, 1, 1 + k as u32, &words.join(" ")).unwrap();
    }
    let (got, evicted) = ix.add_evicting(Doc {
        key: 999,
        host: &host(1),
        day: 500,
        text: &san("xa xb"),
    });
    assert_eq!(got, Err(AddError::Full(Full::Terms)));
    assert_eq!(evicted, 4 + 3 + 3 + 3);
    assert_eq!(layout(&ix).0, (13..64).collect::<Vec<u64>>());
    // The refusal does not stick: a page of known words still goes in.
    let (got, evicted) = ix.add_evicting(Doc {
        key: 1000,
        host: &host(1),
        day: 500,
        text: &san("w00 w01"),
    });
    assert!(got.is_ok());
    assert_eq!(evicted, 0);
}

/// Many documents on one day go in the order they were added. Over 32 documents the selection
/// is not an insertion sort, so a key that ignores the position would pick at random.
#[test]
fn documents_of_one_day_go_in_the_order_they_were_added() {
    for n in [1, 33, 100, 250, 399] {
        let mut ix = Index::new();
        for k in 0..400u64 {
            // Days 7 and 3 interleaved: the day decides first, then the position.
            let day = if k % 2 == 0 { 7 } else { 3 };
            add(&mut ix, 10_000 - k, 1, day, "aa").unwrap();
        }
        assert_eq!(ix.evict_oldest(n), n);
        let odd: Vec<u64> = (0..400u64).filter(|k| k % 2 == 1).collect();
        let even: Vec<u64> = (0..400u64).filter(|k| k % 2 == 0).collect();
        let order: Vec<u64> = odd.iter().chain(&even).map(|k| 10_000 - k).collect();
        let mut want = order[n..].to_vec();
        want.sort_by_key(|key| 10_000 - key);
        assert_eq!(layout(&ix).0, want, "n={n}");
    }
}
