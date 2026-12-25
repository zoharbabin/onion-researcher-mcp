#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The watcher state store on a real folder (task P5-1). No network.

use std::fs;
use std::path::{Path, PathBuf};

use onion_researcher_core::grading::Id;
use onion_researcher_core::state::{ErrorKind, Head, RootKey};
use onion_researcher_mcp::state_store::{StateReader, StoreError, load_root_key};
use onion_researcher_mcp::state_writer::StateWriter;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onion-state-it-{}-{tag}", std::process::id()));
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

// Key bytes from arithmetic, not pasted literals.
fn root(seed: u8) -> RootKey {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::try_from(i).unwrap().wrapping_mul(29).wrapping_add(seed);
    }
    RootKey::from_bytes(b)
}

fn id(s: &str) -> Id {
    Id::new(s).unwrap()
}

/// The one engagement folder under `root`.
fn only_folder(root: &Path) -> PathBuf {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    dirs.pop().unwrap()
}

fn tree_snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                out.push((p.clone(), Vec::new()));
                walk(&p, out);
            } else {
                out.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

fn fill(w: &StateWriter, key: &RootKey, eng: &Id, n: usize) -> Head {
    let mut head = Head::EMPTY;
    for i in 0..n {
        head = w
            .append(key, eng, format!("payload-{i}").as_bytes(), None)
            .unwrap();
    }
    head
}

fn code(e: StoreError) -> &'static str {
    e.code()
}

#[test]
fn records_survive_a_restart_and_read_back_in_order() {
    let dir = Scratch::new("roundtrip");
    let (key, eng) = (root(1), id("eng-a"));
    let head = fill(&StateWriter::new(&dir.0), &key, &eng, 3);
    // A new writer, as after a restart, continues the same chain.
    let head2 = StateWriter::new(&dir.0)
        .append(&key, &eng, b"payload-3", Some(&head))
        .unwrap();
    assert_eq!(head2.count, 4);
    let (read, records) = StateReader::new(&dir.0)
        .read(&key, &eng, Some(&head2))
        .unwrap();
    assert_eq!(read, head2);
    let payloads: Vec<String> = records
        .iter()
        .map(|r| String::from_utf8(r.payload.clone()).unwrap())
        .collect();
    assert_eq!(
        payloads,
        ["payload-0", "payload-1", "payload-2", "payload-3"]
    );
}

#[test]
fn the_folder_name_is_not_the_id_and_the_files_are_private() {
    let dir = Scratch::new("layout");
    fill(
        &StateWriter::new(&dir.0),
        &root(1),
        &id("eng-secret-name"),
        2,
    );
    let folder = only_folder(&dir.0);
    assert!(!folder.to_string_lossy().contains("eng-secret-name"));
    assert_eq!(fs::read(folder.join("salt")).unwrap().len(), 32);
    let log = fs::read_to_string(folder.join("log")).unwrap();
    assert_eq!(log.lines().count(), 2);
    assert!(log.ends_with('\n'));
    assert!(!log.contains("payload"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&folder), 0o700);
        assert_eq!(mode(&folder.join("salt")), 0o600);
        assert_eq!(mode(&folder.join("log")), 0o600);
    }
}

#[test]
fn the_outbox_is_private_like_the_log_and_not_in_the_chain() {
    let dir = Scratch::new("outboxmode");
    let (w, eng) = (StateWriter::new(&dir.0), id("eng-outbox"));
    fill(&w, &root(1), &eng, 1);
    w.append_outbox(&eng, b"{\"event\":\"item_new\"}").unwrap();
    w.append_outbox(&eng, b"{\"event\":\"item_new\"}").unwrap();
    let folder = only_folder(&dir.0);
    let outbox = folder.join("outbox.jsonl");
    assert_eq!(fs::read_to_string(&outbox).unwrap().lines().count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&outbox), 0o600);
        // A second write keeps the mode.
        assert_eq!(mode(&folder), 0o700);
    }
    // The chain does not know the outbox: it still reads one record, and a cut outbox changes
    // nothing there.
    fs::write(&outbox, b"").unwrap();
    let (_, records) = StateReader::new(&dir.0).read(&root(1), &eng, None).unwrap();
    assert_eq!(records.len(), 1);
}

#[test]
fn the_reader_changes_nothing_on_disk() {
    let dir = Scratch::new("readonly");
    let (key, eng) = (root(1), id("eng-a"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 2);
    let before = tree_snapshot(&dir.0);
    let reader = StateReader::new(&dir.0);
    reader.read(&key, &eng, None).unwrap();
    // An engagement that was never written makes no folder.
    let (head, records) = reader.read(&key, &id("eng-none"), None).unwrap();
    assert_eq!(head, Head::EMPTY);
    assert!(records.is_empty());
    assert_eq!(tree_snapshot(&dir.0), before);
    // A tampered log is an error and still no write.
    let log = only_folder(&dir.0).join("log");
    let mut text = fs::read_to_string(&log).unwrap();
    text.replace_range(10..11, if &text[10..11] == "0" { "1" } else { "0" });
    fs::write(&log, &text).unwrap();
    let tampered = tree_snapshot(&dir.0);
    assert!(reader.read(&key, &eng, None).is_err());
    assert_eq!(tree_snapshot(&dir.0), tampered);
}

#[test]
fn a_flipped_bit_in_the_file_is_a_typed_error_for_reader_and_writer() {
    let dir = Scratch::new("flip");
    let (key, eng) = (root(1), id("eng-a"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 3);
    let log = only_folder(&dir.0).join("log");
    let good = fs::read(&log).unwrap();
    // Flip one hex digit in the third record's ciphertext.
    let mut bad = good.clone();
    let pos = bad.len() - 8;
    bad[pos] = if bad[pos] == b'0' { b'1' } else { b'0' };
    fs::write(&log, &bad).unwrap();
    let e = StateReader::new(&dir.0).read(&key, &eng, None).unwrap_err();
    assert_eq!(code(e), "state_authentication_failed");
    // The writer refuses to extend a log it cannot verify, and leaves it as it was.
    let e = StateWriter::new(&dir.0)
        .append(&key, &eng, b"x", None)
        .unwrap_err();
    assert_eq!(code(e), "state_authentication_failed");
    assert_eq!(fs::read(&log).unwrap(), bad);
}

#[test]
fn a_cut_log_is_caught_in_the_middle_of_a_record_and_at_a_boundary_with_the_anchor() {
    let dir = Scratch::new("cut");
    let (key, eng) = (root(1), id("eng-a"));
    let head = fill(&StateWriter::new(&dir.0), &key, &eng, 3);
    let log = only_folder(&dir.0).join("log");
    let full = fs::read_to_string(&log).unwrap();
    let reader = StateReader::new(&dir.0);

    // Torn last line, no line feed.
    fs::write(&log, &full[..full.len() - 20]).unwrap();
    let e = reader.read(&key, &eng, None).unwrap_err();
    assert!(
        matches!(e, StoreError::State(s) if s.kind == ErrorKind::Malformed && s.record == Some(2))
    );
    let torn = fs::read(&log).unwrap();
    assert!(
        StateWriter::new(&dir.0)
            .append(&key, &eng, b"x", None)
            .is_err()
    );
    assert_eq!(fs::read(&log).unwrap(), torn);

    // A clean cut after record 2: valid alone, caught with the anchor.
    let two: String = full.lines().take(2).map(|l| format!("{l}\n")).collect();
    fs::write(&log, &two).unwrap();
    assert_eq!(reader.read(&key, &eng, None).unwrap().0.count, 2);
    let e = reader.read(&key, &eng, Some(&head)).unwrap_err();
    assert_eq!(code(e), "state_behind_anchor");
    // The writer with the anchor refuses too.
    let e = StateWriter::new(&dir.0)
        .append(&key, &eng, b"x", Some(&head))
        .unwrap_err();
    assert_eq!(code(e), "state_behind_anchor");

    // An empty file and a missing file with an anchor.
    fs::write(&log, "").unwrap();
    assert_eq!(
        code(reader.read(&key, &eng, Some(&head)).unwrap_err()),
        "state_behind_anchor"
    );
    fs::remove_file(&log).unwrap();
    assert_eq!(
        code(reader.read(&key, &eng, Some(&head)).unwrap_err()),
        "state_behind_anchor"
    );
}

#[test]
fn reordered_removed_and_replayed_lines_are_out_of_sequence() {
    let dir = Scratch::new("order");
    let (key, eng) = (root(1), id("eng-a"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 4);
    let log = only_folder(&dir.0).join("log");
    let full = fs::read_to_string(&log).unwrap();
    let l: Vec<&str> = full.lines().collect();
    let cases = [
        vec![l[0], l[2], l[1], l[3]],
        vec![l[0], l[1], l[3]],
        vec![l[1], l[2], l[3]],
        vec![l[0], l[1], l[2], l[3], l[1]],
        vec![l[0], l[1], l[2], l[3], l[3]],
        vec![l[0], l[0], l[1], l[2], l[3]],
    ];
    for c in cases {
        let text: String = c.iter().map(|x| format!("{x}\n")).collect();
        fs::write(&log, text).unwrap();
        let e = StateReader::new(&dir.0).read(&key, &eng, None).unwrap_err();
        assert_eq!(code(e), "state_out_of_sequence", "{c:?}");
    }
}

#[test]
fn an_old_copy_of_the_whole_store_is_caught_by_the_anchor_only() {
    let dir = Scratch::new("rollback");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 2);
    let folder = only_folder(&dir.0);
    let old_log = fs::read(folder.join("log")).unwrap();
    let head = w.append(&key, &eng, b"newer", None).unwrap();
    fs::write(folder.join("log"), old_log).unwrap();
    let r = StateReader::new(&dir.0);
    assert_eq!(r.read(&key, &eng, None).unwrap().0.count, 2);
    assert_eq!(
        code(r.read(&key, &eng, Some(&head)).unwrap_err()),
        "state_behind_anchor"
    );
}

#[test]
fn a_wrong_key_a_changed_salt_or_no_salt_is_an_error() {
    let dir = Scratch::new("keys");
    let (key, eng) = (root(1), id("eng-a"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 2);
    let folder = only_folder(&dir.0);
    let r = StateReader::new(&dir.0);
    assert_eq!(
        code(r.read(&root(2), &eng, None).unwrap_err()),
        "state_authentication_failed"
    );
    let e = StateWriter::new(&dir.0)
        .append(&root(2), &eng, b"x", None)
        .unwrap_err();
    assert_eq!(code(e), "state_authentication_failed");

    let salt = fs::read(folder.join("salt")).unwrap();
    let mut other = salt.clone();
    other[0] ^= 1;
    fs::write(folder.join("salt"), other).unwrap();
    assert_eq!(
        code(r.read(&key, &eng, None).unwrap_err()),
        "state_authentication_failed"
    );
    fs::write(folder.join("salt"), &salt[..31]).unwrap();
    assert_eq!(
        code(r.read(&key, &eng, None).unwrap_err()),
        "state_salt_damaged"
    );
    fs::remove_file(folder.join("salt")).unwrap();
    assert_eq!(
        code(r.read(&key, &eng, None).unwrap_err()),
        "state_key_missing"
    );
    // The writer does not make a new salt for an existing log.
    let e = StateWriter::new(&dir.0)
        .append(&key, &eng, b"x", None)
        .unwrap_err();
    assert_eq!(code(e), "state_key_missing");
    assert!(!folder.join("salt").exists());
}

#[test]
fn a_record_copied_into_another_engagement_is_rejected() {
    let dir = Scratch::new("moved");
    let key = root(1);
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &id("eng-a"), 2);
    let a = only_folder(&dir.0);
    fill(&w, &key, &id("eng-b"), 1);
    let b: PathBuf = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| *p != a)
        .unwrap();
    // A's log and A's salt under B's folder: only the id inside the tag tells them apart.
    fs::copy(a.join("log"), b.join("log")).unwrap();
    fs::copy(a.join("salt"), b.join("salt")).unwrap();
    let e = StateReader::new(&dir.0)
        .read(&key, &id("eng-b"), None)
        .unwrap_err();
    assert_eq!(code(e), "state_authentication_failed");
    // A still reads.
    assert_eq!(
        StateReader::new(&dir.0)
            .read(&key, &id("eng-a"), None)
            .unwrap()
            .0
            .count,
        2
    );
}

#[test]
fn purge_removes_the_records_and_keys_and_touches_nothing_else() {
    let dir = Scratch::new("purge");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 3);
    fill(&w, &key, &id("eng-b"), 2);
    let a: PathBuf = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| fs::read_to_string(p.join("log")).unwrap().lines().count() == 3)
        .unwrap();
    let backup_log = fs::read(a.join("log")).unwrap();

    assert!(a.exists());
    assert!(w.purge(&eng).unwrap());
    assert!(!a.exists());
    assert!(!w.purge(&eng).unwrap());
    assert!(!w.purge(&id("eng-unknown")).unwrap());
    let r = StateReader::new(&dir.0);
    assert!(r.read(&key, &eng, None).unwrap().1.is_empty());
    assert_eq!(r.read(&key, &id("eng-b"), None).unwrap().0.count, 2);

    // A copy of the old log is unreadable without the old salt, also after the engagement is
    // used again with a new salt.
    fs::create_dir_all(&a).unwrap();
    fs::write(a.join("log"), &backup_log).unwrap();
    assert_eq!(
        code(r.read(&key, &eng, None).unwrap_err()),
        "state_key_missing"
    );
    fs::remove_dir_all(&a).unwrap();
    w.append(&key, &eng, b"fresh", None).unwrap();
    fs::write(a.join("log"), &backup_log).unwrap();
    assert_eq!(
        code(r.read(&key, &eng, None).unwrap_err()),
        "state_authentication_failed"
    );
}

#[test]
fn only_one_writer_holds_the_log_and_parallel_writers_keep_one_chain() {
    let dir = Scratch::new("lock");
    let (key, eng) = (root(1), id("eng-a"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 1);
    let log = only_folder(&dir.0).join("log");
    {
        let held = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(&log)
            .unwrap();
        held.try_lock().unwrap();
        let e = StateWriter::new(&dir.0)
            .append(&key, &eng, b"x", None)
            .unwrap_err();
        assert_eq!(e, StoreError::Locked);
        assert_eq!(
            fs::read(&log)
                .unwrap()
                .iter()
                .filter(|b| **b == b'\n')
                .count(),
            1
        );
    }
    let root_dir = dir.0.clone();
    let threads: Vec<_> = (0..4)
        .map(|t| {
            let root_dir = root_dir.clone();
            let eng = eng.clone();
            std::thread::spawn(move || {
                let w = StateWriter::new(&root_dir);
                for i in 0..10 {
                    loop {
                        match w.append(&root(1), &eng, format!("t{t}-{i}").as_bytes(), None) {
                            Ok(_) => break,
                            Err(StoreError::Locked) => std::thread::yield_now(),
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let (head, records) = StateReader::new(&dir.0).read(&key, &eng, None).unwrap();
    assert_eq!(head.count, 41);
    assert_eq!(records.len(), 41);
}

#[test]
fn the_root_key_file_is_read_strictly() {
    let dir = Scratch::new("keyfile");
    let hex = "1f".repeat(32);
    let cases: [(&str, String, bool); 7] = [
        ("good", hex.clone(), true),
        ("newline", format!("{hex}\n"), true),
        ("short", "1f".repeat(31), false),
        ("upper", hex.to_uppercase(), false),
        ("two_newlines", format!("{hex}\n\n"), false),
        ("huge", "1f".repeat(4000), false),
        (
            "binary",
            String::from_utf8_lossy(&[0xff; 64]).into_owned(),
            false,
        ),
    ];
    for (name, text, ok) in cases {
        let p = dir.0.join(name);
        fs::write(&p, text).unwrap();
        assert_eq!(load_root_key(&p).is_ok(), ok, "{name}");
    }
    assert!(matches!(
        load_root_key(&dir.0.join("missing")),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn error_codes_hold_no_path_id_or_payload() {
    let dir = Scratch::new("codes");
    let (key, eng) = (root(1), id("eng-secret-name"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 1);
    let e = StateReader::new(&dir.0)
        .read(&root(2), &eng, None)
        .unwrap_err();
    let shown = format!("{e:?} {}", e.code());
    assert!(
        !shown.contains("eng-secret-name") && !shown.contains("onion-state-it"),
        "{shown}"
    );
}

#[test]
fn a_log_over_the_size_cap_is_refused_by_reader_and_writer() {
    let dir = Scratch::new("cap");
    let (key, eng) = (root(1), id("eng-a"));
    fill(&StateWriter::new(&dir.0), &key, &eng, 1);
    let log = only_folder(&dir.0).join("log");
    // A sparse file: it costs no disk.
    let f = fs::OpenOptions::new().write(true).open(&log).unwrap();
    f.set_len(onion_researcher_mcp::state_store::MAX_LOG_BYTES + 1)
        .unwrap();
    drop(f);
    let e = StateReader::new(&dir.0).read(&key, &eng, None).unwrap_err();
    assert_eq!(e, StoreError::TooLarge);
    let e = StateWriter::new(&dir.0)
        .append(&key, &eng, b"x", None)
        .unwrap_err();
    assert_eq!(e, StoreError::TooLarge);
    // A caller cannot raise the cap above the built-in one.
    let e = StateReader::new(&dir.0)
        .with_max_log_bytes(u64::MAX)
        .read(&key, &eng, None)
        .unwrap_err();
    assert_eq!(e, StoreError::TooLarge);
    let e = StateWriter::new(&dir.0)
        .with_max_log_bytes(u64::MAX)
        .append(&key, &eng, b"x", None)
        .unwrap_err();
    assert_eq!(e, StoreError::TooLarge);
}

/// The entropy field of a log line: 16 bytes after version, seq and prev, as 32 hex characters.
fn entropy_of(line: &str) -> &str {
    &line[2 * (1 + 8 + 32)..2 * (1 + 8 + 32 + 16)]
}

fn log_text(dir: &Path) -> String {
    fs::read_to_string(only_folder(dir).join("log")).unwrap()
}

#[test]
fn a_log_without_its_final_line_feed_is_never_appended_to() {
    let dir = Scratch::new("torn-tail");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 3);
    let log = only_folder(&dir.0).join("log");
    let mut text = fs::read_to_string(&log).unwrap();
    assert_eq!(text.pop(), Some('\n'));
    fs::write(&log, &text).unwrap();
    let r = StateReader::new(&dir.0);
    // The reader accepts the last record: it is complete, only the line feed is missing.
    assert_eq!(r.read(&key, &eng, None).unwrap().0.count, 3);
    // The writer must not glue a new record to it. The glued log would break records 2 and 3.
    let e = w.append(&key, &eng, b"x", None).unwrap_err();
    assert_eq!(e, StoreError::TornTail);
    assert_eq!(e.code(), "state_torn_tail");
    assert_eq!(fs::read_to_string(&log).unwrap(), text);
    assert_eq!(r.read(&key, &eng, None).unwrap().0.count, 3);
    // A purge is the explicit way out.
    assert!(w.purge(&eng).unwrap());
    assert_eq!(w.append(&key, &eng, b"y", None).unwrap().count, 1);
}

#[test]
fn every_record_gets_fresh_entropy_also_after_a_restore() {
    let dir = Scratch::new("entropy-restore");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 1);
    let log = only_folder(&dir.0).join("log");
    let backup = fs::read_to_string(&log).unwrap();
    w.append(&key, &eng, b"second", None).unwrap();
    let first_try = log_text(&dir.0).lines().nth(1).unwrap().to_owned();
    // Restore the old log. The next writer reuses seq 1, so only the entropy tells the nonces apart.
    fs::write(&log, &backup).unwrap();
    w.append(&key, &eng, b"second", None).unwrap();
    let second_try = log_text(&dir.0).lines().nth(1).unwrap().to_owned();
    assert_ne!(entropy_of(&first_try), entropy_of(&second_try));
    assert_ne!(first_try, second_try);
}

#[test]
fn entropy_is_never_zero_and_never_repeats_across_writers_and_engagements() {
    let dir = Scratch::new("entropy-many");
    let key = root(1);
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0;
    for name in ["eng-a", "eng-b", "eng-c"] {
        // A new writer for each pass, as after a restart.
        for _ in 0..2 {
            let w = StateWriter::new(&dir.0);
            for _ in 0..10 {
                w.append(&key, &id(name), b"p", None).unwrap();
            }
        }
    }
    for entry in fs::read_dir(&dir.0).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path().join("log")).unwrap();
        for line in text.lines() {
            let e = entropy_of(line);
            assert_ne!(e, "0".repeat(32));
            seen.insert(e.to_owned());
            total += 1;
        }
    }
    assert_eq!(total, 60);
    assert_eq!(seen.len(), total);
}

#[test]
fn a_damaged_salt_is_a_typed_error_and_only_a_purge_clears_it() {
    let dir = Scratch::new("salt-damaged");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 1);
    let folder = only_folder(&dir.0);
    let good = fs::read(folder.join("salt")).unwrap();
    // Too short or too long, with records and with an empty log.
    for bad in [
        good[..31].to_vec(),
        [good.clone(), vec![0]].concat(),
        vec![],
    ] {
        for empty_log in [false, true] {
            let saved_log = fs::read(folder.join("log")).unwrap();
            if empty_log {
                fs::write(folder.join("log"), "").unwrap();
            }
            fs::write(folder.join("salt"), &bad).unwrap();
            let e = w.append(&key, &eng, b"x", None).unwrap_err();
            assert_eq!(e, StoreError::SaltDamaged, "{} bytes", bad.len());
            assert_eq!(e.code(), "state_salt_damaged");
            // Nothing is repaired or replaced.
            assert_eq!(fs::read(folder.join("salt")).unwrap(), bad);
            fs::write(folder.join("log"), saved_log).unwrap();
        }
    }
    assert!(w.purge(&eng).unwrap());
    assert_eq!(w.append(&key, &eng, b"y", None).unwrap().count, 1);
}

#[test]
fn the_size_cap_is_exact_for_the_reader_and_the_writer() {
    let dir = Scratch::new("cap-exact");
    let (key, eng) = (root(1), id("eng-a"));
    // Equal payload sizes give equal line sizes.
    let w = StateWriter::new(&dir.0);
    for i in 0..3 {
        w.append(&key, &eng, format!("payload-{i}").as_bytes(), None)
            .unwrap();
    }
    let log = only_folder(&dir.0).join("log");
    let size = fs::metadata(&log).unwrap().len();
    let line = size / 3;
    assert_eq!(line * 3, size);

    // Reader: a log of exactly the cap reads. One byte over is `TooLarge`, not a parse error.
    let r = |cap| StateReader::new(&dir.0).with_max_log_bytes(cap);
    assert_eq!(r(size).read(&key, &eng, None).unwrap().0.count, 3);
    assert_eq!(
        r(size - 1).read(&key, &eng, None).unwrap_err(),
        StoreError::TooLarge
    );

    // Writer: the log fits under this cap, so the reader accepts it, and the new line does not.
    let backup = fs::read(&log).unwrap();
    let tight = StateWriter::new(&dir.0).with_max_log_bytes(size + line - 1);
    assert_eq!(
        r(size + line - 1).read(&key, &eng, None).unwrap().0.count,
        3
    );
    let e = tight.append(&key, &eng, b"payload-3", None).unwrap_err();
    assert_eq!(e, StoreError::TooLarge);
    assert_eq!(fs::read(&log).unwrap(), backup);
    // One byte more room: the same append fits and the log ends exactly at the cap.
    let fits = StateWriter::new(&dir.0).with_max_log_bytes(size + line);
    fits.append(&key, &eng, b"payload-3", None).unwrap();
    assert_eq!(fs::metadata(&log).unwrap().len(), size + line);
    // A cap above the built-in one does not raise it.
    assert_eq!(
        StateWriter::new(&dir.0)
            .with_max_log_bytes(u64::MAX)
            .append(&key, &eng, b"x", None)
            .unwrap()
            .count,
        5
    );
}

#[test]
fn concurrent_first_writers_end_with_one_salt_and_one_readable_log() {
    for round in 0..10 {
        let dir = Scratch::new(&format!("first-writers-{round}"));
        let eng = id("eng-a");
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let (root_dir, eng) = (dir.0.clone(), eng.clone());
                std::thread::spawn(move || {
                    let w = StateWriter::new(&root_dir);
                    loop {
                        match w.append(&root(1), &eng, format!("t{t}").as_bytes(), None) {
                            Ok(_) => break,
                            Err(StoreError::Locked) => std::thread::yield_now(),
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let folder = only_folder(&dir.0);
        assert_eq!(fs::read(folder.join("salt")).unwrap().len(), 32);
        let (head, records) = StateReader::new(&dir.0).read(&root(1), &eng, None).unwrap();
        assert_eq!((head.count, records.len()), (4, 4));
    }
}

#[test]
fn purge_fails_while_a_writer_holds_the_log() {
    let dir = Scratch::new("purge-lock");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 2);
    let folder = only_folder(&dir.0);
    let before = tree_snapshot(&dir.0);
    {
        let held = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(folder.join("log"))
            .unwrap();
        held.try_lock().unwrap();
        let e = w.purge(&eng).unwrap_err();
        assert_eq!(e, StoreError::Locked);
        assert_eq!(e.code(), "state_locked");
        assert_eq!(
            tree_snapshot(&dir.0),
            before,
            "a failed purge changed files"
        );
    }
    assert!(w.purge(&eng).unwrap());
    assert!(!folder.exists());
}

#[cfg(unix)]
mod links {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn bytes_of(p: &Path) -> Vec<u8> {
        fs::read(p).unwrap()
    }

    #[test]
    fn a_linked_salt_is_refused_and_purge_never_writes_through_it() {
        let dir = Scratch::new("link-salt");
        let outside = Scratch::new("link-salt-target");
        let (key, eng) = (root(1), id("eng-a"));
        let w = StateWriter::new(&dir.0);
        fill(&w, &key, &eng, 1);
        let folder = only_folder(&dir.0);
        let victim = outside.0.join("victim");
        fs::write(&victim, [0x5au8; 32]).unwrap();
        fs::remove_file(folder.join("salt")).unwrap();
        symlink(&victim, folder.join("salt")).unwrap();
        assert_eq!(w.purge(&eng).unwrap_err(), StoreError::NotRegular);
        assert_eq!(bytes_of(&victim), [0x5au8; 32]);
        assert!(folder.exists());
        let r = StateReader::new(&dir.0).read(&key, &eng, None);
        assert_eq!(r.unwrap_err(), StoreError::NotRegular);
        let a = w.append(&key, &eng, b"x", None);
        assert_eq!(a.unwrap_err(), StoreError::NotRegular);
        assert_eq!(bytes_of(&victim), [0x5au8; 32]);
    }

    #[test]
    fn a_linked_log_or_folder_is_refused() {
        let dir = Scratch::new("link-log");
        let outside = Scratch::new("link-log-target");
        let (key, eng) = (root(1), id("eng-a"));
        let w = StateWriter::new(&dir.0);
        fill(&w, &key, &eng, 2);
        let folder = only_folder(&dir.0);
        let r = StateReader::new(&dir.0);

        // The log is a link to a copy elsewhere.
        let copy = outside.0.join("log-copy");
        fs::copy(folder.join("log"), &copy).unwrap();
        fs::remove_file(folder.join("log")).unwrap();
        symlink(&copy, folder.join("log")).unwrap();
        let before = bytes_of(&copy);
        assert_eq!(
            r.read(&key, &eng, None).unwrap_err(),
            StoreError::NotRegular
        );
        let e = w.append(&key, &eng, b"x", None).unwrap_err();
        assert_eq!(e, StoreError::NotRegular);
        assert_eq!(e.code(), "state_not_regular_file");
        assert_eq!(bytes_of(&copy), before);
        // Purge refuses it too, and removes nothing.
        assert_eq!(w.purge(&eng).unwrap_err(), StoreError::NotRegular);
        assert!(folder.join("salt").exists());
        fs::remove_file(folder.join("log")).unwrap();
        fs::copy(&copy, folder.join("log")).unwrap();

        // The engagement folder is a link to another folder.
        let moved = outside.0.join("moved");
        fs::rename(&folder, &moved).unwrap();
        symlink(&moved, &folder).unwrap();
        assert_eq!(
            r.read(&key, &eng, None).unwrap_err(),
            StoreError::NotRegular
        );
        assert_eq!(
            w.append(&key, &eng, b"x", None).unwrap_err(),
            StoreError::NotRegular
        );
        assert_eq!(w.purge(&eng).unwrap_err(), StoreError::NotRegular);
        assert!(moved.join("log").exists());
    }

    #[test]
    fn the_key_file_must_be_a_plain_file_that_others_cannot_write() {
        let dir = Scratch::new("key-modes");
        let hex = "1f".repeat(32);
        let file = |name: &str, mode: u32| {
            let p = dir.0.join(name);
            fs::write(&p, &hex).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        // Docker secrets are often 0444. Group-writable is accepted, world-writable is not.
        for (name, mode) in [("m600", 0o600), ("m444", 0o444), ("m664", 0o664)] {
            assert!(load_root_key(&file(name, mode)).is_ok(), "{name}");
        }
        for (name, mode) in [("m666", 0o666), ("m602", 0o602)] {
            assert_eq!(
                load_root_key(&file(name, mode)).unwrap_err(),
                StoreError::KeyFileWritable,
                "{name}"
            );
        }
        let target = file("target", 0o600);
        let link = dir.0.join("link");
        symlink(&target, &link).unwrap();
        let e = load_root_key(&link).unwrap_err();
        assert_eq!(e, StoreError::NotRegular);
        assert_eq!(e.code(), "state_not_regular_file");
        assert_eq!(
            load_root_key(&dir.0).unwrap_err(),
            StoreError::NotRegular,
            "a folder"
        );
    }
}

/// Measures what one append costs at a given log size. Run it in a release build:
/// `cargo test --release -p onion-researcher-mcp --test state_store -- --ignored --nocapture`.
/// It asserts nothing about time, so it cannot fail on a slow machine.
#[test]
#[ignore = "measures time, run by hand in a release build"]
fn append_cost_by_log_size() {
    use onion_researcher_core::state::{Appender, EngagementKeys, Salt};
    for (mib, record_len) in [
        (1usize, 64 * 1024),
        (8, 64 * 1024),
        (32, 64 * 1024),
        (1, 512),
        (8, 512),
        (32, 512),
    ] {
        let dir = Scratch::new(&format!("cost-{mib}"));
        let (key, eng) = (root(1), id("eng-a"));
        let w = StateWriter::new(&dir.0);
        w.append(&key, &eng, b"first", None).unwrap();
        let folder = only_folder(&dir.0);
        let salt = Salt::from_bytes(fs::read(folder.join("salt")).unwrap().try_into().unwrap());
        let keys = EngagementKeys::derive(&key, &salt, &eng).unwrap();
        // Grow the log with sealed records, written straight to the file.
        let (head, _) = StateReader::new(&dir.0).read(&key, &eng, None).unwrap();
        let mut app = Appender::new(head);
        let payload = vec![0x61u8; record_len];
        let mut text = String::new();
        let mut n = 0u64;
        while text.len() < mib * 1024 * 1024 {
            let mut entropy = [0u8; 16];
            entropy[..8].copy_from_slice(&n.to_be_bytes());
            text.push_str(&app.seal(&keys, entropy, &payload).unwrap());
            text.push('\n');
            n += 1;
        }
        let log = folder.join("log");
        let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
        drop(file);
        let size = fs::metadata(&log).unwrap().len();
        let start = std::time::Instant::now();
        w.append(&key, &eng, b"timed", None).unwrap();
        let append = start.elapsed();
        let start = std::time::Instant::now();
        StateReader::new(&dir.0).read(&key, &eng, None).unwrap();
        let read = start.elapsed();
        eprintln!("log {size} bytes, {record_len} byte records: append {append:?}, read {read:?}");
    }
}

#[test]
fn a_plain_file_where_the_folder_should_be_is_refused() {
    let dir = Scratch::new("file-for-folder");
    let (key, eng) = (root(1), id("eng-a"));
    let w = StateWriter::new(&dir.0);
    fill(&w, &key, &eng, 1);
    let folder = only_folder(&dir.0);
    fs::remove_dir_all(&folder).unwrap();
    fs::write(&folder, "not a folder").unwrap();
    let r = StateReader::new(&dir.0);
    assert_eq!(
        r.read(&key, &eng, None).unwrap_err(),
        StoreError::NotRegular
    );
    assert_eq!(
        w.append(&key, &eng, b"x", None).unwrap_err(),
        StoreError::NotRegular
    );
    assert_eq!(w.purge(&eng).unwrap_err(), StoreError::NotRegular);
    assert_eq!(fs::read(&folder).unwrap(), b"not a folder");
}
