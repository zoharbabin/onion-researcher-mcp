#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The saved local index on a real folder (tasks P5-7b and P5-7). No network. The reader tests
//! write the sealed `index` file with their own code (`save`), so the reader is not tested only
//! against the writer it ships with. The writer tests (`replace_index`) read back with the real
//! reader.

use std::fs;
use std::path::{Path, PathBuf};

use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{Doc, Index, Query};
use onion_researcher_core::sanitize::{SanitizeReport, Sanitized};
use onion_researcher_core::state::{Appender, ENTROPY_LEN, EngagementKeys, Head, RootKey, Salt};
use onion_researcher_mcp::index_store::{IndexReader, IndexStoreError, MAX_INDEX_FILE_BYTES};
use onion_researcher_mcp::state_writer::StateWriter;

/// The Tor Project's own address (allowed by AGENTS.md), valid and public.
const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onion-index-it-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id() -> Id {
    Id::new("eng-a").unwrap()
}

// Key bytes from arithmetic, not pasted literals.
fn root(seed: u8) -> RootKey {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::try_from(i).unwrap().wrapping_mul(29).wrapping_add(seed);
    }
    RootKey::from_bytes(b)
}

fn sample() -> Index {
    let mut ix = Index::new();
    for (k, t) in ["alpha beta", "beta gamma", "alpha alpha"]
        .iter()
        .enumerate()
    {
        let text = Sanitized {
            text: (*t).to_owned(),
            report: SanitizeReport::default(),
        };
        let doc = Doc {
            key: k as u64,
            host: HOST,
            day: 100 + k as u32,
            text: &text,
        };
        ix.add(doc).unwrap();
    }
    ix
}

/// Makes the engagement folder and its salt with the real writer, then writes the index file in
/// sealed chunks of `chunk` bytes. Returns the engagement folder.
fn save(root_dir: &Path, ix: &Index, chunk: usize, key: &RootKey) -> PathBuf {
    StateWriter::new(root_dir)
        .append(key, &id(), b"x", None)
        .unwrap();
    let dir = fs::read_dir(root_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let salt: [u8; 32] = fs::read(dir.join("salt")).unwrap().try_into().unwrap();
    let keys = EngagementKeys::derive(key, &Salt::from_bytes(salt), &id()).unwrap();
    let mut appender = Appender::new(Head::EMPTY);
    let mut text = String::new();
    for (i, part) in ix.to_bytes().chunks(chunk).enumerate() {
        let entropy = [u8::try_from(i % 250).unwrap() + 1; ENTROPY_LEN];
        text.push_str(&appender.seal(&keys, entropy, part).unwrap());
        text.push('\n');
    }
    fs::write(dir.join("index"), text).unwrap();
    dir
}

fn code(r: Result<Option<Index>, IndexStoreError>) -> &'static str {
    r.map(|_| ()).unwrap_err().code()
}

fn found(ix: &Index, q: &str) -> Vec<u64> {
    let q = Query::parse(q).unwrap();
    ix.search(&q, 10).hits.iter().map(|h| h.key).collect()
}

#[test]
fn a_saved_index_in_many_records_loads_back() {
    let s = Scratch::new("round");
    let ix = sample();
    save(&s.0, &ix, 40, &root(1));
    let back = IndexReader::new(&s.0)
        .read(&root(1), &id())
        .unwrap()
        .unwrap();
    assert_eq!(back.to_bytes(), ix.to_bytes());
    assert_eq!(found(&back, "alpha"), [2, 0]);
}

#[test]
fn no_file_and_an_empty_file_are_no_index_and_nothing_is_created() {
    let s = Scratch::new("none");
    let reader = IndexReader::new(&s.0);
    assert!(reader.read(&root(1), &id()).unwrap().is_none());
    assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
    let dir = save(&s.0, &sample(), 1000, &root(1));
    fs::write(dir.join("index"), "").unwrap();
    assert!(reader.read(&root(1), &id()).unwrap().is_none());
    // Another engagement id has no folder.
    let other = Id::new("eng-b").unwrap();
    assert!(reader.read(&root(1), &other).unwrap().is_none());
}

#[test]
fn a_wrong_key_a_missing_salt_and_a_changed_record_are_typed_errors() {
    let s = Scratch::new("bad");
    let dir = save(&s.0, &sample(), 40, &root(1));
    let reader = IndexReader::new(&s.0);
    assert_eq!(
        code(reader.read(&root(2), &id())),
        "state_authentication_failed"
    );
    let good = fs::read_to_string(dir.join("index")).unwrap();
    let mut lines: Vec<String> = good.lines().map(str::to_owned).collect();
    assert!(lines.len() > 3);
    // One hex digit changed in the second record.
    let flipped = if lines[1].ends_with('0') { '1' } else { '0' };
    lines[1].pop();
    lines[1].push(flipped);
    fs::write(dir.join("index"), lines.join("\n") + "\n").unwrap();
    assert_eq!(
        code(reader.read(&root(1), &id())),
        "state_authentication_failed"
    );
    // The last record is gone: the chain is fine and the index is short.
    lines = good.lines().map(str::to_owned).collect();
    lines.pop();
    fs::write(dir.join("index"), lines.join("\n") + "\n").unwrap();
    assert!(matches!(
        reader.read(&root(1), &id()),
        Err(IndexStoreError::Load(_))
    ));
    // The first record is gone: the chain starts at the wrong place.
    lines = good.lines().skip(1).map(str::to_owned).collect();
    fs::write(dir.join("index"), lines.join("\n") + "\n").unwrap();
    assert_eq!(code(reader.read(&root(1), &id())), "state_out_of_sequence");
    // A line cut in the middle.
    fs::write(dir.join("index"), &good[..good.len() - 7]).unwrap();
    assert!(reader.read(&root(1), &id()).is_err());
    // The same file, whole, and then without its salt.
    fs::write(dir.join("index"), &good).unwrap();
    assert!(reader.read(&root(1), &id()).unwrap().is_some());
    fs::remove_file(dir.join("salt")).unwrap();
    assert_eq!(code(reader.read(&root(1), &id())), "state_key_missing");
}

#[test]
fn a_file_over_the_cap_a_link_a_folder_and_an_unreadable_file_are_refused() {
    let s = Scratch::new("kind");
    let dir = save(&s.0, &sample(), 40, &root(1));
    let size = fs::metadata(dir.join("index")).unwrap().len();
    let reader = IndexReader::new(&s.0);
    assert!(
        reader
            .clone()
            .with_max_file_bytes(size)
            .read(&root(1), &id())
            .is_ok()
    );
    assert_eq!(
        code(
            reader
                .clone()
                .with_max_file_bytes(size - 1)
                .read(&root(1), &id())
        ),
        "state_too_large"
    );
    assert!(size < MAX_INDEX_FILE_BYTES);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("index");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged user can still open it, and then this case cannot be made.
        if fs::File::open(&path).is_err() {
            assert_eq!(code(reader.read(&root(1), &id())), "state_io");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let real = dir.join("real");
        fs::rename(&path, &real).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert_eq!(code(reader.read(&root(1), &id())), "state_not_regular_file");
        fs::remove_file(&path).unwrap();
    }
    fs::create_dir(dir.join("index")).unwrap();
    assert_eq!(code(reader.read(&root(1), &id())), "state_not_regular_file");
}

#[test]
fn a_purge_removes_the_index_with_the_rest_of_the_engagement() {
    let s = Scratch::new("purge");
    let reader = IndexReader::new(&s.0);
    save(&s.0, &sample(), 1000, &root(1));
    assert!(reader.read(&root(1), &id()).unwrap().is_some());
    // A crash in a save leaves a temporary file: a purge takes it too.
    fs::write(folder(&s.0).join("index.tmp"), "x").unwrap();
    assert!(StateWriter::new(&s.0).purge(&id()).unwrap());
    assert!(reader.read(&root(1), &id()).unwrap().is_none());
    assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0);
}

/// An index of `docs` documents with `words` distinct words each.
fn index_of_size(docs: u64, words: u64) -> Index {
    let mut ix = Index::new();
    for k in 0..docs {
        let text = Sanitized {
            text: (0..words)
                .map(|w| format!("w{k}x{w}"))
                .collect::<Vec<_>>()
                .join(" "),
            report: SanitizeReport::default(),
        };
        ix.add(Doc {
            key: k,
            host: HOST,
            day: 1,
            text: &text,
        })
        .unwrap();
    }
    ix
}

fn folder(root: &Path) -> PathBuf {
    fs::read_dir(root).unwrap().next().unwrap().unwrap().path()
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn the_writer_saves_an_index_that_the_reader_loads_back_and_a_second_save_replaces_it() {
    let s = Scratch::new("w-round");
    let w = StateWriter::new(&s.0);
    let r = IndexReader::new(&s.0);
    assert!(r.read(&root(1), &id()).unwrap().is_none());
    // The first save makes the folder and the salt.
    let first = sample();
    w.replace_index(&root(1), &id(), &first.to_bytes()).unwrap();
    let back = r.read(&root(1), &id()).unwrap().unwrap();
    assert_eq!(back.to_bytes(), first.to_bytes());
    assert_eq!(found(&back, "alpha"), [2, 0]);
    let dir = folder(&s.0);
    // Salt, the index and the empty log that holds the lock. No temporary file is left.
    assert_eq!(names(&dir), ["index", "log", "salt"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join("index"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A second save replaces the file whole.
    let mut second = sample();
    let text = Sanitized {
        text: "delta alpha".to_owned(),
        report: SanitizeReport::default(),
    };
    second
        .add(Doc {
            key: 9,
            host: HOST,
            day: 200,
            text: &text,
        })
        .unwrap();
    w.replace_index(&root(1), &id(), &second.to_bytes())
        .unwrap();
    let back = r.read(&root(1), &id()).unwrap().unwrap();
    assert_eq!(back.len(), 4);
    assert_eq!(found(&back, "delta"), [9]);
    assert_eq!(names(&dir), ["index", "log", "salt"]);
    // The file is sealed: no word of the index is in it.
    let raw = fs::read_to_string(dir.join("index")).unwrap();
    assert!(!raw.contains("delta") && !raw.contains("alpha"));
    // An index save does not touch the log: it is still empty.
    assert_eq!(fs::metadata(dir.join("log")).unwrap().len(), 0);
}

#[test]
fn a_saved_index_in_many_records_loads_back_and_every_record_is_sealed_in_order() {
    let s = Scratch::new("w-many");
    // 3000 documents of 30 words: well over one record of 256 KiB.
    let ix = index_of_size(3000, 30);
    let bytes = ix.to_bytes();
    assert!(bytes.len() > 2 * 256 * 1024, "{}", bytes.len());
    StateWriter::new(&s.0)
        .replace_index(&root(1), &id(), &bytes)
        .unwrap();
    let lines = fs::read_to_string(folder(&s.0).join("index"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(lines, bytes.len().div_ceil(256 * 1024));
    let back = IndexReader::new(&s.0)
        .read(&root(1), &id())
        .unwrap()
        .unwrap();
    assert_eq!(back.to_bytes(), bytes);
}

/// The 16 bytes of entropy of every record of the saved file, as hex. The layout is in
/// `core::state`: 1 byte of version, 8 of `seq`, 32 of `prev`, then the entropy.
fn entropies(dir: &Path) -> Vec<String> {
    const FROM: usize = (1 + 8 + 32) * 2;
    fs::read_to_string(dir.join("index"))
        .unwrap()
        .lines()
        .map(|l| l[FROM..FROM + ENTROPY_LEN * 2].to_owned())
        .collect()
}

#[test]
fn every_record_of_every_save_gets_its_own_entropy() {
    let s = Scratch::new("w-nonce");
    let w = StateWriter::new(&s.0);
    // Several records, saved twice from the same bytes under the same key.
    let bytes = index_of_size(3000, 30).to_bytes();
    assert!(bytes.len() > 2 * 256 * 1024);
    w.replace_index(&root(1), &id(), &bytes).unwrap();
    let dir = folder(&s.0);
    let first = entropies(&dir);
    let first_file = fs::read_to_string(dir.join("index")).unwrap();
    w.replace_index(&root(1), &id(), &bytes).unwrap();
    let second = entropies(&dir);
    assert!(first.len() >= 3 && first.len() == second.len());
    // The same plain bytes and the same `seq` give another nonce, so another file.
    for (i, (a, b)) in first.iter().zip(&second).enumerate() {
        assert_ne!(a, b, "record {i} reused its entropy across two saves");
    }
    assert_ne!(first_file, fs::read_to_string(dir.join("index")).unwrap());
    // No record uses all zero entropy, and none repeats inside one save.
    let zero = "0".repeat(ENTROPY_LEN * 2);
    let mut all: Vec<&String> = first.iter().chain(&second).collect();
    assert!(all.iter().all(|e| **e != zero));
    all.sort();
    all.dedup();
    assert_eq!(all.len(), first.len() + second.len());
}

#[test]
fn a_save_over_the_cap_is_refused_leaves_the_old_file_and_no_temporary_file() {
    let s = Scratch::new("w-cap");
    let w = StateWriter::new(&s.0);
    let small = sample();
    w.replace_index(&root(1), &id(), &small.to_bytes()).unwrap();
    let dir = folder(&s.0);
    let size = fs::metadata(dir.join("index")).unwrap().len();
    // The cap is exact: the same index fits at its own size and not one byte below.
    w.clone()
        .with_max_index_bytes(size)
        .replace_index(&root(1), &id(), &small.to_bytes())
        .unwrap();
    assert_eq!(fs::metadata(dir.join("index")).unwrap().len(), size);
    let before = fs::read(dir.join("index")).unwrap();
    let e = w
        .clone()
        .with_max_index_bytes(size - 1)
        .replace_index(&root(1), &id(), &small.to_bytes())
        .unwrap_err();
    assert_eq!(e.code(), "state_too_large");
    assert_eq!(fs::read(dir.join("index")).unwrap(), before);
    assert_eq!(names(&dir), ["index", "log", "salt"]);
    // A cap above the reader's is lowered to it.
    StateWriter::new(&s.0)
        .with_max_index_bytes(u64::MAX)
        .replace_index(&root(1), &id(), &small.to_bytes())
        .unwrap();
}

#[test]
fn a_wrong_key_a_link_a_folder_and_a_held_lock_stop_a_save_and_change_nothing() {
    let s = Scratch::new("w-refuse");
    let w = StateWriter::new(&s.0);
    // A log with a record, so a wrong key can be seen.
    w.append(&root(1), &id(), b"x", None).unwrap();
    w.replace_index(&root(1), &id(), &sample().to_bytes())
        .unwrap();
    let dir = folder(&s.0);
    let before = fs::read(dir.join("index")).unwrap();
    // Another key is not a way to replace the file.
    let e = w
        .replace_index(&root(2), &id(), &sample().to_bytes())
        .unwrap_err();
    assert_eq!(e.code(), "state_authentication_failed");
    assert_eq!(fs::read(dir.join("index")).unwrap(), before);
    assert_eq!(names(&dir), ["index", "log", "salt"]);
    // Another writer holds the log.
    {
        let held = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(dir.join("log"))
            .unwrap();
        held.try_lock().unwrap();
        let e = w
            .replace_index(&root(1), &id(), &sample().to_bytes())
            .unwrap_err();
        assert_eq!(e.code(), "state_locked");
        assert_eq!(fs::read(dir.join("index")).unwrap(), before);
        assert_eq!(names(&dir), ["index", "log", "salt"]);
    }
    #[cfg(unix)]
    {
        // A link in place of the temporary file, then of the index.
        let target = s.0.join("elsewhere");
        fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("index.tmp")).unwrap();
        let e = w
            .replace_index(&root(1), &id(), &sample().to_bytes())
            .unwrap_err();
        assert_eq!(e.code(), "state_not_regular_file");
        fs::remove_file(dir.join("index.tmp")).unwrap();
        let real = dir.join("real");
        fs::rename(dir.join("index"), &real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("index")).unwrap();
        let e = w
            .replace_index(&root(1), &id(), &sample().to_bytes())
            .unwrap_err();
        assert_eq!(e.code(), "state_not_regular_file");
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        fs::remove_file(dir.join("index")).unwrap();
        fs::rename(&real, dir.join("index")).unwrap();
    }
    // A folder in place of the index.
    fs::remove_file(dir.join("index")).unwrap();
    fs::create_dir(dir.join("index")).unwrap();
    let e = w
        .replace_index(&root(1), &id(), &sample().to_bytes())
        .unwrap_err();
    assert_eq!(e.code(), "state_not_regular_file");
    assert!(dir.join("index").is_dir());
}

#[test]
fn a_stale_temporary_file_is_overwritten_and_the_reader_never_reads_it() {
    let s = Scratch::new("w-stale");
    let w = StateWriter::new(&s.0);
    w.replace_index(&root(1), &id(), &sample().to_bytes())
        .unwrap();
    let dir = folder(&s.0);
    // A crash left a temporary file with junk. The next save overwrites it.
    fs::write(dir.join("index.tmp"), "junk ".repeat(100_000)).unwrap();
    assert!(
        IndexReader::new(&s.0)
            .read(&root(1), &id())
            .unwrap()
            .is_some()
    );
    w.replace_index(&root(1), &id(), &sample().to_bytes())
        .unwrap();
    assert_eq!(names(&dir), ["index", "log", "salt"]);
    let back = IndexReader::new(&s.0)
        .read(&root(1), &id())
        .unwrap()
        .unwrap();
    assert_eq!(found(&back, "alpha"), [2, 0]);
}

fn big_root() -> PathBuf {
    std::env::temp_dir().join("onion-index-big")
}

/// Release runs for `docs/measurements.md`, in two processes so that `/usr/bin/time -l` shows the
/// peak memory of the read alone: 100000 documents saved in 256 KiB records, then read back.
/// `cargo test --release -p onion-researcher-mcp --test index_store -- --ignored --exact big_1_save`
/// and then `big_2_load`.
#[test]
#[ignore = "release run for docs/measurements.md"]
fn big_1_save() {
    let mut ix = Index::new();
    let mut x = 7u64;
    for k in 0..100_000u64 {
        let text: Vec<String> = (0..60)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                format!("w{}", (x >> 33) % 200_000)
            })
            .collect();
        let text = Sanitized {
            text: text.join(" "),
            report: SanitizeReport::default(),
        };
        let doc = Doc {
            key: k,
            host: HOST,
            day: 1,
            text: &text,
        };
        ix.add(doc).unwrap();
    }
    let _ = fs::remove_dir_all(big_root());
    fs::create_dir_all(big_root()).unwrap();
    let started = std::time::Instant::now();
    let dir = save(&big_root(), &ix, 256 * 1024, &root(1));
    let size = fs::metadata(dir.join("index")).unwrap().len();
    eprintln!("file {size} bytes, seal and write {:?}", started.elapsed());
}

#[test]
#[ignore = "release run for docs/measurements.md"]
fn big_2_load() {
    let started = std::time::Instant::now();
    let back = IndexReader::new(big_root())
        .read(&root(1), &id())
        .unwrap()
        .unwrap();
    eprintln!("read {:?}, {} documents", started.elapsed(), back.len());
    assert_eq!(back.len(), 100_000);
    fs::remove_dir_all(big_root()).unwrap();
}
