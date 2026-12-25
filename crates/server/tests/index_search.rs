#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `server::local_index`: step 2 of the privacy ladder, in process (task P5-7, plan 10.5). The
//! sealed file is written by the real writer (`StateWriter::replace_index`), so the reader of
//! `mcp` reads what `watch` writes. Every host is a Tor Project address, every word synthetic,
//! the key built at run time. No network.

use std::fs;
use std::path::{Path, PathBuf};

use onion_researcher_core::engagement::{Engagement, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{Doc, Index, Limits};
use onion_researcher_core::sanitize::{SanitizeReport, Sanitized};
use onion_researcher_core::state::RootKey;
use onion_researcher_mcp::engagement::EngagementState;
use onion_researcher_mcp::hex::sha256_hex;
use onion_researcher_mcp::index_store::IndexReader;
use onion_researcher_mcp::local_index::LocalIndex;
use onion_researcher_mcp::state_writer::StateWriter;

const ENG: &str = "eng-ix-1";
// A and B are pins of the Tor Project (tests/live/pinned_hosts.txt). C is a generated test address
// (scripts/gen-onion-address.py, listed in tests/test_onions.txt): no service runs at it.
const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const B: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";
const C: &str = "sg4offkt4hqnlcbeqem7ludqdys6htwiqze2wvacn4luwxxxqslj6hid.onion";
const OPEN: (&str, &str) = ("2020-01-01T00:00:00Z", "2090-01-01T00:00:00Z");
const PAST: (&str, &str) = ("2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z");
const FUTURE: (&str, &str) = ("2088-01-01T00:00:00Z", "2090-01-01T00:00:00Z");
/// 2026-12-20 in Unix seconds, inside `OPEN`.
const NOW: u64 = 1_797_724_800;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onion-ixs-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("state")).unwrap();
        Scratch(dir)
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    fn key_file(&self) -> PathBuf {
        self.0.join("state.key")
    }

    fn index_file(&self) -> PathBuf {
        let dir = fs::read_dir(self.state())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        dir.join("index")
    }

    fn local(&self) -> LocalIndex {
        LocalIndex::new(self.state(), self.key_file())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key_hex(seed: &str) -> String {
    sha256_hex(format!("index-search-key-{seed}").as_bytes())
}

fn root(seed: &str) -> RootKey {
    RootKey::from_hex(&key_hex(seed)).unwrap()
}

fn engagement(window: (&str, &str)) -> EngagementState {
    let text = format!(
        r#"id = "{ENG}"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = {}
expires = {}
modes = ["leak_site_watch"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
domains = ["example.com"]
"#,
        window.0, window.1
    );
    EngagementState::Loaded(Box::new(
        Engagement::parse(text.as_bytes(), &SubjectKey::stable([7; 32])).unwrap(),
    ))
}

fn doc_text(t: &str) -> Sanitized {
    Sanitized {
        text: t.to_owned(),
        report: SanitizeReport::default(),
    }
}

/// Three pages on three hosts. `zebrafjord` is on all of them, most often on B.
fn sample() -> Index {
    let mut ix = Index::new();
    let pages = [
        (1, A, "zebrafjord quillmonk"),
        (2, B, "zebrafjord zebrafjord zebrafjord zebrafjord"),
        (3, C, "zebrafjord marbleowl"),
        (4, B, "zebrafjord quillmonk again"),
    ];
    for (key, host, t) in pages {
        let text = doc_text(t);
        ix.add(Doc {
            key,
            host,
            day: 20_000,
            text: &text,
        })
        .unwrap();
    }
    ix
}

/// Writes the key file and saves `ix` through the writer of `watch`.
fn saved(tag: &str, ix: &Index) -> Scratch {
    let s = Scratch::new(tag);
    fs::write(s.key_file(), format!("{}\n", key_hex("one"))).unwrap();
    StateWriter::new(s.state())
        .replace_index(&root("one"), &Id::new(ENG).unwrap(), &ix.to_bytes())
        .unwrap();
    s
}

fn hosts(
    r: Result<Vec<onion_researcher_core::address::OnionAddress>, &'static str>,
) -> Vec<String> {
    r.unwrap().iter().map(|a| a.host().to_owned()).collect()
}

/// Every file under `dir` with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn a_saved_index_answers_with_hosts_best_first_each_once_and_nothing_is_written() {
    let s = saved("ok", &sample());
    let before = files(&s.0);
    let ix = s.local();
    let open = engagement(OPEN);
    // B has two matching pages: it is listed once, first, because one page scores best. A and
    // C score the same on the same day, so the lower document key comes first.
    assert_eq!(hosts(ix.search(&open, "zebrafjord", NOW)), [B, A, C]);
    assert_eq!(hosts(ix.search(&open, "quillmonk zebrafjord", NOW)), [A, B]);
    assert_eq!(hosts(ix.search(&open, "Marbleowl", NOW)), [C]);
    // A word the index does not hold is an empty answer, not an error.
    assert!(hosts(ix.search(&open, "absentword", NOW)).is_empty());
    // Every word must match.
    assert!(hosts(ix.search(&open, "marbleowl quillmonk", NOW)).is_empty());
    assert_eq!(files(&s.0), before, "the reader changed a file");
}

#[test]
fn the_index_is_not_read_when_it_cannot_be_used_and_each_case_has_its_code() {
    let s = saved("codes", &sample());
    let ix = s.local();
    let open = engagement(OPEN);
    let invalid = EngagementState::Invalid {
        code: "engagement_parse",
        at: String::new(),
    };
    #[rustfmt::skip]
    let cases: [(&str, &EngagementState, &str, &str); 8] = [
        ("no engagement", &EngagementState::Absent, "zebrafjord", "no_engagement"),
        ("broken engagement", &invalid, "zebrafjord", "engagement_invalid"),
        ("window not started", &engagement(FUTURE), "zebrafjord", "engagement_not_started"),
        ("window over", &engagement(PAST), "zebrafjord", "engagement_expired"),
        ("one letter words", &open, "a b c", "index_query_no_terms"),
        ("word over 64 bytes", &open, &"z".repeat(65), "index_query_term_too_long"),
        ("17 words", &open, "aa ab ac ad ae af ag ah ai aj ak al am an ao ap aq", "index_query_too_many_terms"),
        ("since twice", &open, "zebrafjord since:2026-01-01 since:2026-01-02", "index_query_repeated_filter"),
    ];
    for (what, e, q, want) in cases {
        assert_eq!(ix.search(e, q, NOW).unwrap_err(), want, "{what}");
    }
}

#[test]
fn a_bad_key_a_damaged_file_and_a_missing_file_are_codes_and_never_hits() {
    let s = saved("bad", &sample());
    let open = engagement(OPEN);
    let code = |s: &Scratch| s.local().search(&open, "zebrafjord", NOW).unwrap_err();
    let path = s.index_file();
    let good = fs::read_to_string(&path).unwrap();

    // A wrong key.
    fs::write(s.key_file(), format!("{}\n", key_hex("two"))).unwrap();
    assert_eq!(code(&s), "state_authentication_failed");
    // A key file that is not a key.
    fs::write(s.key_file(), "not a key\n").unwrap();
    assert_eq!(code(&s), "state_bad_key");
    // A key file this process may not read, and one every user may write.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |m| fs::set_permissions(s.key_file(), fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        assert_eq!(code(&s), "state_key_file_unreadable");
        mode(0o646);
        assert_eq!(code(&s), "state_key_file_writable");
        mode(0o600);
    }
    // No key file.
    fs::remove_file(s.key_file()).unwrap();
    assert_eq!(code(&s), "state_key_file_missing");
    fs::write(s.key_file(), format!("{}\n", key_hex("one"))).unwrap();

    // One changed character in a record.
    let mut bytes = good.clone().into_bytes();
    let at = bytes.len() / 2;
    bytes[at] = if bytes[at] == b'a' { b'b' } else { b'a' };
    fs::write(&path, &bytes).unwrap();
    assert_eq!(code(&s), "state_authentication_failed");
    // A file that is not hex records.
    fs::write(&path, "<<<UNTRUSTED_CONTENT source=page_text>>>\n").unwrap();
    assert_eq!(code(&s), "state_malformed");

    // An empty file and no file: nothing to search.
    fs::write(&path, "").unwrap();
    assert_eq!(code(&s), "absent");
    fs::remove_file(&path).unwrap();
    assert_eq!(code(&s), "absent");
    // No state folder at all.
    fs::remove_dir_all(s.state()).unwrap();
    assert_eq!(code(&s), "state_dir_missing");
}

#[test]
fn the_key_file_is_read_only_when_an_index_file_is_there() {
    let s = Scratch::new("nokey");
    let open = engagement(OPEN);
    let code = || s.local().search(&open, "zebrafjord", NOW).unwrap_err();
    // No index: neither a missing nor a broken key file is read.
    assert_eq!(code(), "absent");
    fs::write(s.key_file(), "not a key\n").unwrap();
    assert_eq!(code(), "absent");
    // With an index file the same broken key file is read and refused.
    StateWriter::new(s.state())
        .replace_index(&root("one"), &Id::new(ENG).unwrap(), &sample().to_bytes())
        .unwrap();
    assert_eq!(code(), "state_bad_key");
}

#[test]
fn a_cut_file_an_oversized_file_and_an_index_over_the_caps_are_refused() {
    // Many records: the bytes of a big index are sealed in records of 256 KiB.
    let mut big = Index::new();
    let text = doc_text(
        &(0..2000)
            .map(|i| format!("w{i:05}"))
            .collect::<Vec<_>>()
            .join(" "),
    );
    for key in 0..60u64 {
        let text = doc_text(&format!("{} k{key:04}", text.text));
        big.add(Doc {
            key,
            host: A,
            day: 1,
            text: &text,
        })
        .unwrap();
    }
    let s = saved("cut", &big);
    let open = engagement(OPEN);
    assert_eq!(hosts(s.local().search(&open, "w00001 k0003", NOW)), [A]);
    let path = s.index_file();
    let good = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = good.lines().collect();
    assert!(lines.len() >= 2, "the test needs two records");

    // The last record removed: the chain is valid, the payload is short.
    fs::write(&path, format!("{}\n", lines[..lines.len() - 1].join("\n"))).unwrap();
    assert_eq!(
        s.local().search(&open, "w00001", NOW).unwrap_err(),
        "index_load_checksum"
    );
    fs::write(&path, &good).unwrap();

    // Over the size cap of the reader.
    let small = s
        .local()
        .with_reader(IndexReader::new(s.state()).with_max_file_bytes(1024));
    assert_eq!(
        small.search(&open, "w00001", NOW).unwrap_err(),
        "state_too_large"
    );
    // More documents than the caps of the reader allow.
    let capped = s
        .local()
        .with_reader(IndexReader::new(s.state()).with_limits(Limits {
            docs: 10,
            ..Limits::MAX
        }));
    assert_eq!(
        capped.search(&open, "w00001", NOW).unwrap_err(),
        "index_load_over_limit"
    );
}

/// Two searches never hold two loaded indexes: the second waits until the first dropped its
/// copy. Each search pauses while it holds the index, so without the lock they would overlap.
#[test]
fn concurrent_searches_load_one_index_at_a_time() {
    let s = saved("one-at-a-time", &sample());
    let local = std::sync::Arc::new(s.local().with_hold(std::time::Duration::from_millis(60)));
    let open = std::sync::Arc::new(engagement(OPEN));
    let start = std::sync::Arc::new(std::sync::Barrier::new(4));
    let calls: Vec<_> = (0..4)
        .map(|_| {
            let (local, open, start) = (local.clone(), open.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                hosts(local.search(&open, "zebrafjord", NOW))
            })
        })
        .collect();
    for c in calls {
        assert_eq!(c.join().unwrap(), [B, A, C]);
    }
    assert_eq!(local.peak_holding(), 1);
}

fn big_dir() -> PathBuf {
    std::env::temp_dir().join("onion-ixs-big")
}

/// Release runs for `docs/measurements.md`, in two processes so that `/usr/bin/time -l` shows the
/// peak memory of the search alone: an index whose sealed file is near the 96 MiB cap, then
/// one `LocalIndex::search` on it. `BIG_WORD` (default 40) and `BIG_DOCS` (default 97230) set the size.
/// `cargo test --release -p onion-researcher-mcp --test index_search -- --ignored --exact big_1_save`
/// and then `big_2_search`.
#[test]
#[ignore = "release run for docs/measurements.md"]
fn big_1_save() {
    let env = |name, default| std::env::var(name).map_or(default, |v| v.parse().unwrap());
    let (len, docs): (usize, u64) = (env("BIG_WORD", 40), env("BIG_DOCS", 97_230) as u64);
    let mut ix = Index::new();
    let mut x = 7u64;
    for k in 0..docs {
        let text: Vec<String> = (0..60)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                format!("w{:0>len$}", (x >> 33) % 400_000)
            })
            .collect();
        let text = Sanitized {
            text: format!("zebrafjord {}", text.join(" ")),
            report: SanitizeReport::default(),
        };
        let host = [A, B, C][usize::try_from(k % 3).unwrap()];
        ix.add(Doc {
            key: k,
            host,
            day: 1,
            text: &text,
        })
        .unwrap();
    }
    let _ = fs::remove_dir_all(big_dir());
    fs::create_dir_all(big_dir().join("state")).unwrap();
    fs::write(big_dir().join("state.key"), format!("{}\n", key_hex("one"))).unwrap();
    let started = std::time::Instant::now();
    StateWriter::new(big_dir().join("state"))
        .replace_index(&root("one"), &Id::new(ENG).unwrap(), &ix.to_bytes())
        .unwrap();
    let dir = fs::read_dir(big_dir().join("state"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let size = fs::metadata(dir.join("index")).unwrap().len();
    eprintln!(
        "{} docs, file {size} bytes, seal and write {:?}",
        ix.len(),
        started.elapsed()
    );
}

#[test]
#[ignore = "release run for docs/measurements.md"]
fn big_2_search() {
    let local = LocalIndex::new(big_dir().join("state"), big_dir().join("state.key"));
    let started = std::time::Instant::now();
    let found = hosts(local.search(&engagement(OPEN), "zebrafjord", NOW));
    eprintln!("search {:?}, {} hosts", started.elapsed(), found.len());
    assert_eq!(found.len(), 3);
    fs::remove_dir_all(big_dir()).unwrap();
}
