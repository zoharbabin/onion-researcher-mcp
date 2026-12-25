use super::*;
use crate::index::{Doc, Query};
use crate::sanitize::{SanitizeReport, Sanitized};
use sha3::Sha3_256;

/// A valid generated v3 host. No real service has this address.
fn host(seed: u32) -> String {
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

fn sample() -> Index {
    let texts = [
        "alpha beta beta",
        "beta gamma",
        "alpha delta",
        "ünïcode Привет 日本語",
        "alpha alpha alpha",
    ];
    let mut ix = Index::new();
    for (i, t) in texts.iter().enumerate() {
        let text = Sanitized {
            text: (*t).to_owned(),
            report: SanitizeReport::default(),
        };
        ix.add(Doc {
            key: 1000 + i as u64,
            host: &host(i as u32 % 2),
            day: 19_000 + i as u32,
            text: &text,
        })
        .unwrap();
    }
    ix
}

fn answers(ix: &Index) -> Vec<String> {
    [
        "alpha",
        "beta",
        "alpha beta",
        "gamma",
        "привет",
        "日本語",
        "nothing",
    ]
    .iter()
    .map(|q| format!("{:?}", ix.search(&Query::parse(q).unwrap(), 10)))
    .collect()
}

/// Puts the right trailer on a body, so a test can break one rule and keep the checksum valid.
fn seal(mut body: Vec<u8>) -> Vec<u8> {
    let sum = Sha256::digest(&body);
    body.extend_from_slice(&sum);
    body
}

fn body_of(bytes: &[u8]) -> Vec<u8> {
    bytes[..bytes.len() - TRAILER].to_vec()
}

fn load(bytes: &[u8]) -> Result<Index, LoadError> {
    Index::from_bytes(bytes, Limits::MAX)
}

/// The byte offsets of the parts of a saved sample, found by reading it back.
struct Map {
    n_sites: usize,
    first_site: usize,
    n_docs: usize,
    first_doc: usize,
    n_terms: usize,
    first_term: usize,
}

fn map(body: &[u8]) -> Map {
    let n_sites = 5;
    let first_site = n_sites + 4;
    let sites = u32::from_be_bytes(body[n_sites..first_site].try_into().unwrap()) as usize;
    let n_docs = first_site + sites * (1 + 62);
    let first_doc = n_docs + 4;
    let docs = u32::from_be_bytes(body[n_docs..first_doc].try_into().unwrap()) as usize;
    let n_terms = first_doc + docs * 16;
    Map {
        n_sites,
        first_site,
        n_docs,
        first_doc,
        n_terms,
        first_term: n_terms + 4,
    }
}

#[test]
fn a_saved_index_loads_back_with_the_same_answers_and_the_same_bytes() {
    let ix = sample();
    let bytes = ix.to_bytes();
    let back = load(&bytes).unwrap();
    assert_eq!(answers(&ix), answers(&back));
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(
        (back.len(), back.term_count(), back.posting_count()),
        (ix.len(), ix.term_count(), ix.posting_count())
    );
    // Same adds in the same order, same bytes. The hash map order does not show.
    assert_eq!(sample().to_bytes(), bytes);
    // An empty index is a valid file.
    let empty = Index::new().to_bytes();
    assert!(load(&empty).unwrap().is_empty());
    // The loaded index takes more documents.
    let mut back = back;
    let text = Sanitized {
        text: "late".to_owned(),
        report: SanitizeReport::default(),
    };
    back.add(Doc {
        key: 1,
        host: &host(0),
        day: 1,
        text: &text,
    })
    .unwrap();
    assert!(
        back.add(Doc {
            key: 1000,
            host: &host(0),
            day: 1,
            text: &text
        })
        .is_err()
    );
}

#[test]
fn every_cut_and_every_flipped_byte_is_refused() {
    let bytes = sample().to_bytes();
    for n in 0..bytes.len() {
        assert!(load(&bytes[..n]).is_err(), "cut at {n}");
    }
    for i in 0..bytes.len() {
        let mut b = bytes.clone();
        b[i] ^= 0x01;
        assert!(load(&b).is_err(), "flip at {i}");
    }
    // A cut that was sealed again is a shorter body, and the shape check refuses it.
    let body = body_of(&bytes);
    for n in 0..body.len() {
        assert!(
            load(&seal(body[..n].to_vec())).is_err(),
            "sealed cut at {n}"
        );
    }
    assert_eq!(load(&[]).map(|_| ()), Err(LoadError::Malformed));
}

#[test]
fn a_file_with_a_good_checksum_is_still_checked_field_by_field() {
    let body = body_of(&sample().to_bytes());
    let m = map(&body);
    let put = |at: usize, with: &[u8]| {
        let mut b = body.clone();
        b[at..at + with.len()].copy_from_slice(with);
        seal(b)
    };
    let first_term_len = body[m.first_term] as usize;
    let first_postings = m.first_term + 1 + first_term_len;
    let cases: Vec<(&str, Vec<u8>, LoadError)> = vec![
        ("magic", put(0, b"ONIY"), LoadError::Malformed),
        ("version", put(4, &[2]), LoadError::BadVersion),
        (
            "host count over the cap",
            put(m.n_sites, &u32::MAX.to_be_bytes()),
            LoadError::OverLimit,
        ),
        (
            "host count past the bytes",
            put(m.n_sites, &9000u32.to_be_bytes()),
            LoadError::Malformed,
        ),
        (
            "host in capitals",
            {
                let mut b = body.clone();
                b[m.first_site + 1] = b[m.first_site + 1].to_ascii_uppercase();
                seal(b)
            },
            LoadError::Malformed,
        ),
        (
            "host not an address",
            put(m.first_site + 1, b"nnnn"),
            LoadError::Malformed,
        ),
        (
            "host not utf-8",
            put(m.first_site + 1, &[0xff, 0xfe]),
            LoadError::Malformed,
        ),
        (
            "doc count past the bytes",
            put(m.n_docs, &90_000u32.to_be_bytes()),
            LoadError::Malformed,
        ),
        (
            "doc count over the cap",
            put(m.n_docs, &u32::MAX.to_be_bytes()),
            LoadError::OverLimit,
        ),
        (
            "doc names a host that is not there",
            put(m.first_doc + 8, &9u32.to_be_bytes()),
            LoadError::Malformed,
        ),
        (
            "two docs with one key",
            {
                let mut b = body.clone();
                let key = b[m.first_doc..m.first_doc + 8].to_vec();
                b[m.first_doc + 16..m.first_doc + 24].copy_from_slice(&key);
                seal(b)
            },
            LoadError::Malformed,
        ),
        (
            "word count over the cap",
            put(m.n_terms, &u32::MAX.to_be_bytes()),
            LoadError::OverLimit,
        ),
        (
            "word count past the bytes",
            put(m.n_terms, &400_000u32.to_be_bytes()),
            LoadError::Malformed,
        ),
        (
            "word too short",
            put(m.first_term, &[1]),
            LoadError::Malformed,
        ),
        (
            "word too long",
            put(m.first_term, &[65]),
            LoadError::Malformed,
        ),
        (
            "word with a capital",
            {
                let mut b = body.clone();
                b[m.first_term + 1] = b[m.first_term + 1].to_ascii_uppercase();
                seal(b)
            },
            LoadError::Malformed,
        ),
        (
            "word with a space",
            put(m.first_term + 1, b" "),
            LoadError::Malformed,
        ),
        (
            "no postings",
            put(first_postings, &0u32.to_be_bytes()),
            LoadError::Malformed,
        ),
        (
            "more postings than documents",
            put(first_postings, &6u32.to_be_bytes()),
            LoadError::Malformed,
        ),
        (
            "posting of a document that is not there",
            put(first_postings + 4, &9u32.to_be_bytes()),
            LoadError::Malformed,
        ),
    ];
    for (name, bytes, want) in cases {
        assert_eq!(load(&bytes).map(|_| ()), Err(want), "{name}");
    }
    // The unchanged body passes, so the cases above fail for their own reason only.
    assert!(load(&seal(body)).is_ok());
}

#[test]
fn words_must_ascend_and_postings_must_ascend_and_uses_must_count() {
    // Built by hand: one host, 3 documents, two words.
    let h = host(0);
    let mut head = Vec::new();
    head.extend_from_slice(b"ONIX\x01");
    head.extend_from_slice(&1u32.to_be_bytes());
    head.push(h.len() as u8);
    head.extend_from_slice(h.as_bytes());
    head.extend_from_slice(&3u32.to_be_bytes());
    for k in 0..3u64 {
        head.extend_from_slice(&k.to_be_bytes());
        head.extend_from_slice(&0u32.to_be_bytes());
        head.extend_from_slice(&7u32.to_be_bytes());
    }
    let word = |t: &str, docs: &[u32], tf: &[u8]| {
        let mut w = vec![t.len() as u8];
        w.extend_from_slice(t.as_bytes());
        w.extend_from_slice(&(docs.len() as u32).to_be_bytes());
        for d in docs {
            w.extend_from_slice(&d.to_be_bytes());
        }
        w.extend_from_slice(tf);
        w
    };
    let file = |words: &[Vec<u8>]| {
        let mut b = head.clone();
        b.extend_from_slice(&(words.len() as u32).to_be_bytes());
        for w in words {
            b.extend_from_slice(w);
        }
        seal(b)
    };
    // A word in every document is allowed.
    assert!(load(&file(&[word("aa", &[0, 1, 2], &[1, 1, 1])])).is_ok());
    let good = file(&[word("aa", &[0, 2], &[1, 3]), word("bb", &[1], &[1])]);
    let ix = load(&good).unwrap();
    assert_eq!(ix.len(), 3);
    assert_eq!(
        format!(
            "{:?}",
            ix.search(&Query::parse("aa").unwrap(), 5).hits.len()
        ),
        "2"
    );
    let bad: Vec<(&str, Vec<u8>)> = vec![
        ("a word with no postings", file(&[word("aa", &[], &[])])),
        (
            "words out of order",
            file(&[word("bb", &[1], &[1]), word("aa", &[0], &[1])]),
        ),
        (
            "one word twice",
            file(&[word("aa", &[0], &[1]), word("aa", &[1], &[1])]),
        ),
        (
            "postings out of order",
            file(&[word("aa", &[2, 0], &[1, 1])]),
        ),
        ("one posting twice", file(&[word("aa", &[1, 1], &[1, 1])])),
        ("a use count of 0", file(&[word("aa", &[0, 1], &[1, 0])])),
    ];
    for (name, bytes) in bad {
        assert_eq!(
            load(&bytes).map(|_| ()),
            Err(LoadError::Malformed),
            "{name}"
        );
    }
    // Bytes after the last word.
    let mut extra = body_of(&good);
    extra.push(0);
    assert_eq!(load(&seal(extra)).map(|_| ()), Err(LoadError::Malformed));
}

#[test]
fn the_reader_caps_hold_and_a_hostile_count_allocates_nothing() {
    let bytes = sample().to_bytes();
    let lim = |docs, terms, postings| Limits {
        docs,
        terms,
        postings,
    };
    assert_eq!(
        Index::from_bytes(&bytes, lim(4, 1000, 1000)).map(|_| ()),
        Err(LoadError::OverLimit)
    );
    assert_eq!(
        Index::from_bytes(&bytes, lim(10, 3, 1000)).map(|_| ()),
        Err(LoadError::OverLimit)
    );
    assert_eq!(
        Index::from_bytes(&bytes, lim(10, 1000, 5)).map(|_| ()),
        Err(LoadError::OverLimit)
    );
    assert!(Index::from_bytes(&bytes, lim(5, 1000, 1000)).is_ok());
    // The caps are exact: the count of the sample passes and one less does not.
    let sample = sample();
    let (terms, pairs) = (sample.term_count(), sample.posting_count());
    assert!(Index::from_bytes(&bytes, lim(5, terms, pairs)).is_ok());
    assert_eq!(
        Index::from_bytes(&bytes, lim(5, terms - 1, pairs)).map(|_| ()),
        Err(LoadError::OverLimit)
    );
    assert_eq!(
        Index::from_bytes(&bytes, lim(5, terms, pairs - 1)).map(|_| ()),
        Err(LoadError::OverLimit)
    );
    // A caller cannot raise the caps: a file over the hard cap is refused with any limits.
    let mut big = body_of(&bytes);
    let m = map(&big);
    big[m.n_docs..m.n_docs + 4].copy_from_slice(&((MAX_DOCS + 1) as u32).to_be_bytes());
    let hostile = seal(big);
    let huge = Limits {
        docs: usize::MAX,
        terms: usize::MAX,
        postings: usize::MAX,
    };
    assert_eq!(
        Index::from_bytes(&hostile, huge).map(|_| ()),
        Err(LoadError::OverLimit)
    );
}

#[test]
fn random_bytes_and_random_edits_never_panic() {
    let valid = body_of(&sample().to_bytes());
    let mut state = 0x5eed_u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    let iterations = if cfg!(debug_assertions) {
        2_000
    } else {
        100_000
    };
    for _ in 0..iterations {
        let mut b = valid.clone();
        for _ in 0..1 + next() % 4 {
            let i = next() % b.len();
            b[i] = next() as u8;
        }
        if next() % 3 == 0 {
            b.truncate(next() % (b.len() + 1));
        }
        let _ = load(&seal(b));
        let junk: Vec<u8> = (0..next() % 200).map(|_| next() as u8).collect();
        let _ = load(&junk);
        let _ = load(&seal(junk));
    }
}

#[test]
fn codes_are_fixed_and_different() {
    let all = [
        LoadError::Malformed,
        LoadError::BadVersion,
        LoadError::Checksum,
        LoadError::OverLimit,
    ];
    let mut codes: Vec<&str> = all.iter().map(|e| e.code()).collect();
    assert!(
        codes
            .iter()
            .all(|c| c.starts_with("index_load_") && c.len() > 11)
    );
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
}
