#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The local index on a synthetic corpus: build time, query time, and the answer for words that
//! are not there. The 100 000 document run is `#[ignore]` and prints the numbers that
//! `docs/measurements.md` publishes:
//!
//! `cargo test --release -p onion-researcher-core --test index -- --ignored --nocapture`
//!
//! Peak memory comes from outside: `/usr/bin/time -l` on the test binary (macOS) or `-v` (Linux).

mod common;

use onion_researcher_core::index::{Doc, Index, Limits, MAX_HITS, Query};
use onion_researcher_core::sanitize::{SanitizeReport, Sanitized};
use std::time::{Duration, Instant};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

const VOCAB: u64 = 200_000;

/// Word `n` of the synthetic vocabulary: base 26, at least 3 letters.
fn word(mut n: u64) -> String {
    let mut s = String::from("qzx");
    loop {
        s.push(char::from(b'a' + (n % 26) as u8));
        n /= 26;
        if n == 0 {
            return s;
        }
    }
}

/// A skewed draw: low ids are common, like the words of a real page.
fn draw(rng: &mut Rng) -> u64 {
    let u = (rng.next() % 1_000_000) as f64 / 1_000_000.0;
    (VOCAB as f64 * u * u * u) as u64
}

/// A page of `min` to `min + span - 1` words.
fn page(rng: &mut Rng, min: u64, span: u64) -> Sanitized {
    let len = min + rng.next() % span;
    let text = (0..len)
        .map(|_| word(draw(rng)))
        .collect::<Vec<_>>()
        .join(" ");
    Sanitized {
        text,
        report: SanitizeReport::default(),
    }
}

struct Run {
    build: Duration,
    docs: usize,
    postings: usize,
    terms: usize,
    queries: Vec<Duration>,
    /// The most common words, alone and together: the longest posting lists.
    common: Vec<Duration>,
    empty_ok: bool,
    /// Size of the saved form, and the time to write it and to read it back.
    saved: (usize, Duration, Duration),
}

fn run(docs: usize, min: u64, span: u64, queries: usize) -> Run {
    let hosts: Vec<String> = (0..500).map(common::onion).collect();
    let mut rng = Rng(7);
    let mut ix = Index::new();
    let start = Instant::now();
    for i in 0..docs {
        let text = page(&mut rng, min, span);
        let doc = Doc {
            key: i as u64,
            host: &hosts[i % hosts.len()],
            day: 19_000 + (i % 400) as u32,
            text: &text,
        };
        ix.add(doc).unwrap();
    }
    let build = start.elapsed();
    let mut times = Vec::new();
    for _ in 0..queries {
        let words = 1 + rng.next() % 3;
        let text = (0..words)
            .map(|_| word(draw(&mut rng)))
            .collect::<Vec<_>>()
            .join(" ");
        let q = Query::parse(&text).unwrap();
        let t = Instant::now();
        let found = ix.search(&q, 10);
        times.push(t.elapsed());
        assert!(found.hits.len() <= 10 && found.hits.len() <= found.matched);
        assert!(
            found
                .hits
                .windows(2)
                .all(|w| (w[0].score, w[0].day) >= (w[1].score, w[1].day))
        );
    }
    let mut common = Vec::new();
    for n in 1..=3 {
        let text = (0..n).map(word).collect::<Vec<_>>().join(" ");
        let q = Query::parse(&text).unwrap();
        let t = Instant::now();
        let found = ix.search(&q, 10);
        common.push(t.elapsed());
        assert!(found.matched > 0);
    }
    // A well formed word that no document holds, with and without a filter.
    let none = Query::parse("zzzzzzzzzzzzzzzz").unwrap();
    let with_site = Query::parse(&format!("{} site:{}", word(1), hosts[3])).unwrap();
    let empty_ok =
        ix.search(&none, 10).matched == 0 && ix.search(&with_site, MAX_HITS).matched <= ix.len();
    let t = Instant::now();
    let bytes = ix.to_bytes();
    let write = t.elapsed();
    let t = Instant::now();
    let back = Index::from_bytes(&bytes, Limits::MAX).unwrap();
    let read = t.elapsed();
    assert_eq!(back.posting_count(), ix.posting_count());
    assert_eq!(back.to_bytes(), bytes);
    Run {
        saved: (bytes.len(), write, read),
        build,
        docs: ix.len(),
        postings: ix.posting_count(),
        terms: ix.term_count(),
        queries: times,
        common,
        empty_ok,
    }
}

fn percentile(times: &mut [Duration], p: usize) -> Duration {
    times.sort_unstable();
    times[(times.len() * p / 100).min(times.len() - 1)]
}

fn report(label: &str, mut r: Run) -> Run {
    eprintln!(
        "{label}: {} docs, {} terms, {} postings, build {:?}, query p50 {:?} p95 {:?} max {:?}, 1 to 3 of the most common words {:?}, saved {} bytes, write {:?}, read {:?}",
        r.docs,
        r.terms,
        r.postings,
        r.build,
        percentile(&mut r.queries, 50),
        percentile(&mut r.queries, 95),
        r.queries.last().copied().unwrap_or_default(),
        r.common,
        r.saved.0,
        r.saved.1,
        r.saved.2
    );
    r
}

#[test]
fn a_small_corpus_builds_and_answers_within_loose_bounds() {
    let mut r = report("3000 docs", run(3_000, 20, 80, 300));
    assert!(r.empty_ok);
    // Loose: a debug build on a slow runner. A scan of every posting per query is far above this.
    assert!(r.build.as_secs() < 60, "{:?}", r.build);
    assert!(percentile(&mut r.queries, 95) < Duration::from_secs(2));
}

#[test]
#[ignore = "release run for docs/measurements.md"]
fn a_corpus_of_100000_short_documents_builds_and_answers() {
    // 20 to 99 words: titles, snippets and catalog entries.
    let mut r = report("100000 short docs", run(100_000, 20, 80, 2_000));
    assert!(r.empty_ok);
    assert!(r.build.as_secs() < 120, "{:?}", r.build);
    assert!(percentile(&mut r.queries, 95) < Duration::from_secs(1));
}

#[test]
#[ignore = "release run for docs/measurements.md"]
fn a_corpus_of_25000_pages_builds_and_answers() {
    // 200 to 399 words: page text. About 7 million postings, near the cap.
    let mut r = report("25000 pages", run(25_000, 200, 200, 2_000));
    assert!(r.empty_ok);
    assert!(r.build.as_secs() < 120, "{:?}", r.build);
    assert!(percentile(&mut r.queries, 95) < Duration::from_secs(1));
}
