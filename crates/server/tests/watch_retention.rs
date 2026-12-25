#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Retention of the watcher state (control DAT-06): what is removed, when, and every doubt that
//! keeps data. The clock is a number the test gives. No process, no socket, no network.
//!
//! The run of the shipped binary is in `watch_once.rs`, and the loop in `watch_run.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onion_researcher_core::engagement::{Engagement, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{Doc, Index};
use onion_researcher_core::index_feed::day_of;
use onion_researcher_core::policy::Policy;
use onion_researcher_core::retention::Expiry;
use onion_researcher_core::runlog::{Record, RunStart, encode};
use onion_researcher_core::sanitize::sanitize;
use onion_researcher_core::selfcheck::CanaryOutcome;
use onion_researcher_core::state::RootKey;
use onion_researcher_mcp::fetch_tool::FetchTool;
use onion_researcher_mcp::hex::{sha256, sha256_hex};
use onion_researcher_mcp::index_store::IndexReader;
use onion_researcher_mcp::selfcheck::Health;
use onion_researcher_mcp::state_store::{StateReader, StoreError};
use onion_researcher_mcp::state_writer::StateWriter;
use onion_researcher_mcp::watch::{
    Fetcher, Recorded, Step, Store, Sweep, ToolFetcher, clock_verified,
};

const DAY: u64 = 86_400;
/// 2030-01-01T00:00:00Z, the `expires` of the engagement that ran out.
const ENDS: u64 = 1_893_456_000;
/// A time inside the window of an engagement that expires at [`ENDS`].
const NOW: u64 = ENDS - 100 * DAY;
const OPEN: &str = "2090-01-01T00:00:00Z";
const CLOSED: &str = "2030-01-01T00:00:00Z";
// A valid v3 address from the Tor Project list. It is never dialed.
const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

fn engagement(id: &str, expires: &str, retention: u32) -> Engagement {
    Engagement::parse(
        engagement_text(id, expires, retention).as_bytes(),
        &SubjectKey::stable([7; 32]),
    )
    .unwrap()
}

fn engagement_text(id: &str, expires: &str, retention: u32) -> String {
    format!(
        r#"id = "{id}"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = 2020-01-01T00:00:00Z
expires = {expires}
modes = ["leak_site_watch"]
retention_days = {retention}

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#
    )
}

fn key_hex() -> String {
    sha256_hex(b"watch-retention-key")
}

fn root() -> RootKey {
    RootKey::from_hex(&key_hex()).unwrap()
}

fn eid(id: &str) -> Id {
    Id::new(id).unwrap()
}

struct Volume(PathBuf);

impl Volume {
    fn new(tag: &str) -> Volume {
        let d = std::env::temp_dir().join(format!("onion-retention-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Volume(d)
    }

    fn store(&self, id: &str) -> Store {
        Store::new(&self.0, root(), eid(id)).with_local_index(true)
    }

    /// The folder of `id`, whether it exists or not.
    fn dir(&self, id: &str) -> PathBuf {
        // The layout of `state_store.rs`, written out: a change of it must change this test.
        let hash = sha256_hex(format!("onion-researcher/state/dir/{id}").as_bytes());
        self.0.join(format!("e-{}", &hash[..32]))
    }

    /// One engagement with a log, an expiry record, and one outbox line and one index document
    /// per entry of `days`.
    fn seed(&self, e: &Engagement, days: &[u32]) {
        let store = self.store(e.id());
        let record = Record::RunStart(RunStart {
            monitor: eid("mon-one"),
            at: NOW,
            skipped: 0,
            hosts: Vec::new(),
        });
        store.keys().unwrap();
        store.append(&record).unwrap();
        store.record_expiry(e).unwrap();
        let mut index = Index::new();
        for (n, day) in days.iter().enumerate() {
            assert_eq!(store.outbox(&[line(*day)]), 0);
            let text = sanitize(&format!("word{day}"), sha256);
            index
                .add(Doc {
                    key: n as u64,
                    host: HOST,
                    day: *day,
                    text: &text,
                })
                .unwrap();
        }
        store.save_index(&mut index).unwrap();
    }

    fn outbox(&self, id: &str) -> String {
        fs::read_to_string(self.dir(id).join("outbox.jsonl")).unwrap()
    }

    fn index_len(&self, id: &str) -> usize {
        IndexReader::new(&self.0)
            .read(&root(), &eid(id))
            .unwrap()
            .map_or(0, |ix| ix.len())
    }

    fn expiry(&self, id: &str) -> Option<Expiry> {
        StateReader::new(&self.0)
            .expiry(&root(), &self.dir(id))
            .unwrap()
            .map(|(_, x)| x)
    }

    /// Every path of the volume with its bytes. A link is its target.
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for e in fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                let meta = fs::symlink_metadata(&p).unwrap();
                if meta.is_dir() {
                    out.insert(p.clone(), Vec::new());
                    walk(&p, out);
                } else if meta.is_symlink() {
                    out.insert(p.clone(), format!("{:?}", fs::read_link(&p)).into_bytes());
                } else {
                    out.insert(p.clone(), fs::read(&p).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.0, &mut out);
        out
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn line(day: u32) -> String {
    format!("{{\"v\":2,\"at\":{},\"day\":{day}}}", u64::from(day) * DAY)
}

fn codes(s: &Sweep) -> Vec<&'static str> {
    s.codes.iter().copied().collect()
}

fn nothing_removed(s: &Sweep) -> bool {
    (s.purged, s.outbox_removed, s.index_removed) == (0, 0, 0)
}

#[test]
fn data_older_than_the_retention_goes_and_data_of_exactly_that_age_stays() {
    let v = Volume::new("boundary");
    let e = engagement("eng-a", OPEN, 30);
    let today = day_of(NOW);
    v.seed(&e, &[today - 31, today - 30, today]);
    let log = fs::read(v.dir("eng-a").join("log")).unwrap();

    let store = v.store("eng-a");
    let s = store.sweep(&e, NOW + DAY - 1, true);
    assert_eq!((s.purged, s.outbox_removed, s.index_removed), (0, 1, 1));
    assert_eq!(codes(&s), Vec::<&str>::new());
    assert_eq!(
        v.outbox("eng-a"),
        format!("{}\n{}\n", line(today - 30), line(today))
    );
    assert_eq!(v.index_len("eng-a"), 2);
    // The log is append-only: a trim does not touch it.
    assert_eq!(fs::read(v.dir("eng-a").join("log")).unwrap(), log);

    // A second run changes nothing, with the same process or a new one.
    let after = v.snapshot();
    assert_eq!(store.sweep(&e, NOW + DAY - 1, true), Sweep::default());
    assert_eq!(v.store("eng-a").sweep(&e, NOW, true), Sweep::default());
    assert_eq!(v.snapshot(), after);

    // The next day the edge moves, also in a process that has trimmed before.
    let s = store.sweep(&e, NOW + DAY, true);
    assert_eq!((s.outbox_removed, s.index_removed), (1, 1));
    assert_eq!(v.outbox("eng-a"), format!("{}\n", line(today)));
    assert_eq!(v.index_len("eng-a"), 1);
}

#[test]
fn the_whole_state_goes_one_second_after_the_end_plus_the_retention() {
    let v = Volume::new("purge");
    let e = engagement("eng-a", CLOSED, 30);
    let edge = ENDS + 30 * DAY;
    v.seed(&e, &[day_of(edge)]);
    let s = v.store("eng-a").sweep(&e, edge - 1, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert!(nothing_removed(&v.store("eng-a").sweep(&e, edge, true)));
    assert!(v.dir("eng-a").join("salt").exists());

    let store = v.store("eng-a");
    let s = store.sweep(&e, edge + 1, true);
    assert_eq!(s.purged, 1, "{s:?}");
    assert!(!v.dir("eng-a").exists());
    assert_eq!(v.snapshot(), BTreeMap::new());
    // Again: nothing to do, and no folder comes back.
    assert_eq!(store.sweep(&e, edge + 2, true), Sweep::default());
    assert_eq!(v.snapshot(), BTreeMap::new());
}

#[test]
fn a_later_end_or_a_longer_retention_of_the_same_engagement_applies() {
    let v = Volume::new("extend");
    v.seed(&engagement("eng-a", CLOSED, 30), &[day_of(NOW)]);
    let due = ENDS + 30 * DAY + 1;

    let later = engagement("eng-a", "2030-06-01T00:00:00Z", 30);
    assert_eq!(v.store("eng-a").sweep(&later, due, true).purged, 0);
    assert_eq!(v.expiry("eng-a"), Some(Expiry::of(&later)));

    let longer = engagement("eng-a", CLOSED, 700);
    assert_eq!(v.store("eng-a").sweep(&longer, due, true).purged, 0);
    assert_eq!(v.expiry("eng-a"), Some(Expiry::of(&longer)));

    // The same for a shorter time: the file of the operator decides.
    let shorter = engagement("eng-a", CLOSED, 1);
    assert_eq!(v.store("eng-a").sweep(&shorter, due, true).purged, 1);
}

#[test]
fn a_replaced_engagement_is_still_trimmed_and_purged_by_its_own_numbers() {
    let v = Volume::new("replaced");
    let old = engagement("eng-old", CLOSED, 30);
    let new = engagement("eng-new", OPEN, 700);
    let edge = ENDS + 30 * DAY;
    // In both engagements a line that is 31 days old at the edge.
    let day = day_of(edge) - 31;
    v.seed(&old, &[day, day_of(edge)]);
    v.seed(&new, &[day, day_of(edge)]);

    let s = v.store("eng-new").sweep(&new, edge, true);
    assert_eq!((s.purged, s.outbox_removed, s.index_removed), (0, 1, 1));
    assert_eq!(v.index_len("eng-old"), 1, "trimmed by its own 30 days");
    assert_eq!(v.index_len("eng-new"), 2, "700 days");

    let s = v.store("eng-new").sweep(&new, edge + 1, true);
    assert_eq!(s.purged, 1, "{s:?}");
    assert!(!v.dir("eng-old").exists());
    assert_eq!(v.index_len("eng-new"), 2);
    assert_eq!(v.expiry("eng-new"), Some(Expiry::of(&new)));
}

/// Each case damages a folder that is past its time. Nothing may be deleted, and the volume stays
/// byte for byte.
#[test]
fn a_doubt_about_the_record_the_folder_or_the_key_deletes_nothing() {
    type Damage = fn(&Volume, &Path);
    fn sealed(dir: &Path) -> (String, String) {
        let text = fs::read_to_string(dir.join("expiry")).unwrap();
        let (a, b) = text.split_once('\n').unwrap();
        (a.to_owned(), b.to_owned())
    }
    fn put(dir: &Path, name: &str, line: &str) {
        fs::write(dir.join("expiry"), format!("{name}\n{line}")).unwrap();
    }
    fn link(v: &Volume, dir: &Path, name: &str) {
        fs::hard_link(dir.join(name), v.0.join(format!("second-{name}"))).unwrap();
    }
    let cases: [(&str, &str, Damage); 17] = [
        ("no record", "retention_no_record", |_, d| {
            fs::remove_file(d.join("expiry")).unwrap();
        }),
        ("flipped bit", "state_authentication_failed", |_, d| {
            let (name, line) = sealed(d);
            let mut b = line.into_bytes();
            let last = b.len() - 2;
            b[last] = if b[last] == b'0' { b'1' } else { b'0' };
            put(d, &name, &String::from_utf8(b).unwrap());
        }),
        ("another id", "state_malformed", |_, d| {
            let (_, line) = sealed(d);
            put(d, "eng-new", &line);
        }),
        ("record of another folder", "state_malformed", |v, d| {
            fs::copy(v.dir("eng-new").join("expiry"), d.join("expiry")).unwrap();
        }),
        ("a log record as expiry", "state_malformed", |_, d| {
            let log = fs::read_to_string(d.join("log")).unwrap();
            put(d, "eng-old", &log);
        }),
        ("empty record", "state_malformed", |_, d| {
            fs::write(d.join("expiry"), "").unwrap();
        }),
        ("record is a folder", "state_not_regular_file", |_, d| {
            fs::remove_file(d.join("expiry")).unwrap();
            fs::create_dir(d.join("expiry")).unwrap();
        }),
        ("record is a link", "state_not_regular_file", |v, d| {
            let elsewhere = v.0.join("elsewhere");
            fs::rename(d.join("expiry"), &elsewhere).unwrap();
            std::os::unix::fs::symlink(elsewhere, d.join("expiry")).unwrap();
        }),
        ("no salt", "state_key_missing", |_, d| {
            fs::remove_file(d.join("salt")).unwrap();
        }),
        ("second name of salt", "state_not_regular_file", |v, d| {
            link(v, d, "salt");
        }),
        ("second name of log", "state_not_regular_file", |v, d| {
            link(v, d, "log");
        }),
        ("second name of outbox", "state_not_regular_file", |v, d| {
            link(v, d, "outbox.jsonl");
        }),
        ("second name of index", "state_not_regular_file", |v, d| {
            link(v, d, "index");
        }),
        ("second name of record", "state_not_regular_file", |v, d| {
            link(v, d, "expiry");
        }),
        ("linked outbox", "state_not_regular_file", |v, d| {
            let elsewhere = v.0.join("elsewhere");
            fs::rename(d.join("outbox.jsonl"), &elsewhere).unwrap();
            std::os::unix::fs::symlink(elsewhere, d.join("outbox.jsonl")).unwrap();
        }),
        ("subfolder", "state_not_regular_file", |_, d| {
            fs::create_dir(d.join("sub")).unwrap();
        }),
        ("record too long", "state_too_large", |_, d| {
            put(d, "eng-old", &"a".repeat(2000));
        }),
    ];
    let old = engagement("eng-old", CLOSED, 30);
    let new = engagement("eng-new", OPEN, 700);
    let due = ENDS + 31 * DAY;
    for (n, (name, code, damage)) in cases.into_iter().enumerate() {
        let v = Volume::new(&format!("doubt{n}"));
        v.seed(&old, &[1]);
        v.seed(&new, &[day_of(due)]);
        damage(&v, &v.dir("eng-old"));
        let before = v.snapshot();
        let s = v.store("eng-new").sweep(&new, due, true);
        assert!(nothing_removed(&s), "{name}: {s:?}");
        assert_eq!(codes(&s), [code], "{name}");
        assert_eq!(v.snapshot(), before, "{name}");
    }
    // The positive control: the same volume with no damage.
    let v = Volume::new("doubt-control");
    v.seed(&old, &[1]);
    v.seed(&new, &[day_of(due)]);
    assert_eq!(v.store("eng-new").sweep(&new, due, true).purged, 1);
}

#[test]
fn a_damaged_record_of_the_loaded_engagement_is_not_replaced_and_nothing_goes() {
    let v = Volume::new("own-damaged");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    fs::write(v.dir("eng-a").join("expiry"), "eng-a\nzz\n").unwrap();
    let before = v.snapshot();
    let s = v.store("eng-a").sweep(&e, ENDS + 31 * DAY, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_malformed"]);
    assert_eq!(v.snapshot(), before);
}

#[test]
fn a_wrong_key_or_an_unverified_clock_or_a_held_lock_deletes_nothing() {
    let old = engagement("eng-old", CLOSED, 30);
    let new = engagement("eng-new", OPEN, 700);
    let due = ENDS + 31 * DAY;
    let v = Volume::new("key-clock");
    v.seed(&old, &[1]);
    let before = v.snapshot();

    // Another root key: no record authenticates, also not as the loaded engagement.
    for (id, e) in [("eng-new", &new), ("eng-old", &old)] {
        let wrong = RootKey::from_hex(&sha256_hex(b"another key")).unwrap();
        let s = Store::new(&v.0, wrong, eid(id)).sweep(e, due, true);
        assert!(nothing_removed(&s), "{s:?}");
        assert_eq!(codes(&s), ["state_authentication_failed"], "{id}");
        assert_eq!(v.snapshot(), before);
    }

    // A folder from before the record: a wrong key writes none for it, so nothing is due later.
    let legacy = Volume::new("legacy-key");
    legacy.seed(&old, &[1]);
    fs::remove_file(legacy.dir("eng-old").join("expiry")).unwrap();
    let unrecorded = legacy.snapshot();
    let wrong = RootKey::from_hex(&sha256_hex(b"another key")).unwrap();
    let s = Store::new(&legacy.0, wrong, eid("eng-old")).sweep(&old, due, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_authentication_failed"]);
    assert_eq!(legacy.snapshot(), unrecorded);

    let s = v.store("eng-new").sweep(&new, due, false);
    assert!(nothing_removed(&s), "{s:?}");
    assert!(s.waiting);
    assert_eq!(codes(&s), ["retention_clock_unverified"]);
    assert_eq!(v.snapshot(), before);
    // Nothing is due yet: it waits, with nothing to report.
    let s = v.store("eng-new").sweep(&new, ENDS, false);
    assert!(s.waiting && s.codes.is_empty(), "{s:?}");

    let log = fs::File::open(v.dir("eng-old").join("log")).unwrap();
    log.lock().unwrap();
    let s = v.store("eng-new").sweep(&new, due, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_locked"]);
    assert_eq!(v.snapshot(), before);
    drop(log);
    assert_eq!(v.store("eng-new").sweep(&new, due, true).purged, 1);
}

#[test]
fn a_changed_or_missing_engagement_file_stops_every_deletion_until_a_restart() {
    let v = Volume::new("changed");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    let config = Volume::new("changed-config");
    let file = config.0.join("engagement.toml");
    let store = || v.store("eng-a").with_engagement_file(&file);
    let due = ENDS + 31 * DAY;
    // Also a purge that was cut short is not finished while the file differs.
    let other = engagement("eng-b", CLOSED, 30);
    v.seed(&other, &[1]);
    fs::rename(v.dir("eng-b"), parked(&v, "eng-b")).unwrap();
    let before = v.snapshot();

    for text in [None, Some(engagement_text("eng-a", OPEN, 30))] {
        if let Some(t) = text {
            fs::write(&file, t).unwrap();
        }
        let s = store().sweep(&e, due, true);
        assert!(nothing_removed(&s), "{s:?}");
        assert_eq!(codes(&s), ["retention_config_changed"]);
        // A run does not write the old numbers over newer ones either.
        store()
            .record_expiry(&engagement("eng-a", CLOSED, 1))
            .unwrap();
        assert_eq!(v.snapshot(), before);
    }
    fs::write(&file, engagement_text("eng-a", CLOSED, 30)).unwrap();
    assert_eq!(store().sweep(&e, due, true).purged, 2);
}

#[test]
fn a_temporary_outbox_left_by_a_crash_goes_with_the_next_trim() {
    let v = Volume::new("tmp");
    let e = engagement("eng-a", OPEN, 30);
    v.seed(&e, &[day_of(NOW)]);
    fs::write(v.dir("eng-a").join("outbox.tmp"), "old page text\n").unwrap();
    let s = v.store("eng-a").sweep(&e, NOW, true);
    assert!(nothing_removed(&s) && s.codes.is_empty(), "{s:?}");
    assert!(!v.dir("eng-a").join("outbox.tmp").exists());
}

/// The sweep deletes folders by name, so only the exact names count: `e-` or `p-` and 32 hex
/// characters. A link or a plain file under such a name is refused.
#[test]
fn a_folder_that_is_not_ours_is_left_alone() {
    let v = Volume::new("foreign");
    let hex = "0123456789abcdef0123456789abcdef";
    let mut names = vec![
        "lost+found".to_owned(),
        "p-notes".to_owned(),
        "p-".to_owned(),
    ];
    for prefix in ["e-", "p-"] {
        names.push(format!("{prefix}{}", &hex[..31]));
        names.push(format!("{prefix}{hex}0"));
        names.push(format!("{prefix}{}", "z".repeat(32)));
    }
    names.push(format!("x-{hex}"));
    for name in &names {
        fs::create_dir(v.0.join(name)).unwrap();
        fs::write(v.0.join(name).join("salt"), [7; 32]).unwrap();
        fs::write(v.0.join(name).join("outbox.jsonl"), "kept\n").unwrap();
    }
    fs::write(v.0.join("e-short"), "x").unwrap();
    let e = engagement("eng-a", CLOSED, 30);
    let due = ENDS + 31 * DAY;
    let before = v.snapshot();
    assert_eq!(v.store("eng-a").sweep(&e, due, true), Sweep::default());
    assert_eq!(v.snapshot(), before);

    // The exact purge name, but not a folder of this volume.
    let target = Volume::new("foreign-target");
    fs::write(target.0.join("salt"), [7; 32]).unwrap();
    fs::write(target.0.join("outbox.jsonl"), "kept\n").unwrap();
    let kept = target.snapshot();
    let name = v.0.join(format!("p-{hex}"));
    let store = v.store("eng-a");
    std::os::unix::fs::symlink(&target.0, &name).unwrap();
    let linked = v.snapshot();
    let s = store.sweep(&e, due, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_not_regular_file"]);
    assert_eq!(v.snapshot(), linked);
    assert_eq!(target.snapshot(), kept);

    fs::remove_file(&name).unwrap();
    fs::write(&name, "a file").unwrap();
    let filed = v.snapshot();
    let s = store.sweep(&e, due, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_not_regular_file"]);
    assert_eq!(v.snapshot(), filed);
}

#[test]
fn a_record_payload_of_the_run_log_is_never_an_expiry() {
    let record = encode(&Record::RunStart(RunStart {
        monitor: eid("mon-one"),
        at: NOW,
        skipped: 0,
        hosts: Vec::new(),
    }))
    .unwrap();
    assert_eq!(Expiry::decode(&record), None);
}

#[test]
fn the_clock_is_verified_only_while_a_canary_pass_is_recent() {
    let now = NOW;
    let health = Health::new();
    assert!(!clock_verified(&health, None, now), "no canary yet");
    health.record_canary(CanaryOutcome::Pass, now * 1000);
    assert!(clock_verified(&health, None, now));
    assert!(clock_verified(&health, Some(now), now));
    assert!(
        !clock_verified(&health, Some(now + 1), now),
        "a clock before the build"
    );
    assert!(clock_verified(&health, None, now + 900));
    assert!(
        !clock_verified(&health, None, now + 901),
        "a jump of the clock"
    );
    for bad in [CanaryOutcome::ClockSkew, CanaryOutcome::Unreachable] {
        health.record_canary(bad, now * 1000);
        assert!(!clock_verified(&health, None, now), "{bad:?}");
    }
}

/// The fetcher that ships: a ready Tor alone does not make the clock verified.
#[test]
fn the_shipped_fetcher_verifies_the_clock_by_the_canary_age_and_the_build_time() {
    let policy = Policy::from_toml("mode = \"strict\"\n").unwrap();
    let health = Arc::new(Health::new());
    health.record_canary(CanaryOutcome::Pass, NOW * 1000);
    let fetcher = |build_epoch| ToolFetcher {
        tool: FetchTool::new(&policy, None, Arc::clone(&health)).unwrap(),
        health: Arc::clone(&health),
        build_epoch,
    };
    assert!(fetcher(None).ready());
    assert!(fetcher(None).clock_verified(NOW));
    assert!(fetcher(None).ready() && !fetcher(None).clock_verified(NOW + 901));
    assert!(!fetcher(Some(NOW + 1)).clock_verified(NOW));
    assert!(fetcher(Some(NOW)).clock_verified(NOW));
}

/// The run that first sees an overdue engagement never deletes it: also not its next sweep,
/// which `--once` makes a second later after the canary passed.
#[test]
fn an_overdue_folder_whose_record_this_process_made_is_held_for_a_day() {
    let v = Volume::new("held");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
    let due = ENDS + 31 * DAY;

    let store = v.store("eng-a");
    // No verified clock yet: the record is made, and nothing is judged.
    let s = store.sweep(&e, due, false);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["retention_clock_unverified"]);
    assert!(s.waiting);
    assert_eq!(v.expiry("eng-a"), Some(Expiry::of(&e)));
    let kept = v.snapshot();
    let first = due + 5 * DAY;
    for now in [first, first + 1, first + DAY - 1] {
        let s = store.sweep(&e, now, true);
        assert!(nothing_removed(&s), "{now}: {s:?}");
        assert_eq!(codes(&s), ["retention_held"], "{now}");
        assert_eq!(v.snapshot(), kept);
    }
    assert_eq!(store.sweep(&e, first + DAY, true).purged, 1);
}

/// A clock that is behind at boot makes an overdue folder look fine. The first verified clock
/// judges it.
#[test]
fn a_record_made_on_an_unverified_clock_is_judged_by_the_first_verified_one() {
    let e = engagement("eng-a", CLOSED, 30);
    let due = ENDS + 31 * DAY;
    for (tag, boot, then, held) in [("behind", NOW, due, true), ("ahead", due, NOW, false)] {
        let v = Volume::new(&format!("judged-{tag}"));
        v.seed(&e, &[day_of(NOW)]);
        fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
        let store = v.store("eng-a");
        let s = store.sweep(&e, boot, false);
        assert!(nothing_removed(&s) && s.waiting, "{tag}: {s:?}");
        assert!(!s.codes.contains("retention_held"), "{tag}: {s:?}");
        // Also a second look with no verified clock decides nothing.
        assert!(store.sweep(&e, boot, false).waiting, "{tag}");

        let s = store.sweep(&e, then, true);
        assert!(nothing_removed(&s), "{tag}: {s:?}");
        assert_eq!(s.codes.contains("retention_held"), held, "{tag}: {s:?}");
        // Held: a day more. Not due then: not held when it falls due later.
        let s = store.sweep(&e, due + 1, true);
        assert_eq!(s.purged, usize::from(!held), "{tag}: {s:?}");
    }
}

/// The record is on disk, and then the sync of the folder fails: the hold is noted already.
#[test]
fn a_failure_after_the_record_is_written_does_not_lose_the_hold() {
    let v = Volume::new("held-failure");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
    let due = ENDS + 31 * DAY;
    let store = v.store("eng-a");
    // Files can be made and renamed in it, and it cannot be opened for the sync.
    let dir = v.dir("eng-a");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
    let s = store.sweep(&e, due, true);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_io"]);
    assert_eq!(v.expiry("eng-a"), Some(Expiry::of(&e)), "written");

    let s = store.sweep(&e, due + 1, true);
    assert_eq!((s.purged, codes(&s)), (0, vec!["retention_held"]));
}

/// The hold is of one folder. Another overdue one goes in the same sweep.
#[test]
fn a_hold_keeps_only_its_own_folder() {
    let v = Volume::new("held-own");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
    let due = ENDS + 31 * DAY;
    let store = v.store("eng-a");
    assert_eq!(codes(&store.sweep(&e, due, true)), ["retention_held"]);
    v.seed(&engagement("eng-b", CLOSED, 30), &[1]);
    let s = store.sweep(&e, due + 1, true);
    assert_eq!((s.purged, codes(&s)), (1, vec!["retention_held"]));
    assert!(!v.dir("eng-b").exists() && v.dir("eng-a").exists());
}

#[test]
fn a_restart_ends_the_hold() {
    let v = Volume::new("held-restart");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
    let due = ENDS + 31 * DAY;
    let s = v.store("eng-a").sweep(&e, due, true);
    assert_eq!((s.purged, codes(&s)), (0, vec!["retention_held"]));
    assert_eq!(v.store("eng-a").sweep(&e, due + 1, true).purged, 1);
}

#[test]
fn a_record_made_before_the_engagement_is_due_is_not_held() {
    let v = Volume::new("not-held");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[day_of(ENDS)]);
    fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
    let edge = ENDS + 30 * DAY;
    let store = v.store("eng-a");
    let s = store.sweep(&e, edge, true);
    assert!(nothing_removed(&s) && s.codes.is_empty(), "{s:?}");
    assert_eq!(store.sweep(&e, edge + 1, true).purged, 1);
}

#[test]
fn no_record_is_made_over_an_empty_log_in_a_folder_that_holds_data() {
    let v = Volume::new("unproven");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    fs::remove_file(v.dir("eng-a").join("expiry")).unwrap();
    fs::write(v.dir("eng-a").join("log"), "").unwrap();
    let before = v.snapshot();
    let due = ENDS + 31 * DAY;
    let wrong = RootKey::from_hex(&sha256_hex(b"another key")).unwrap();
    for store in [Store::new(&v.0, wrong, eid("eng-a")), v.store("eng-a")] {
        assert_eq!(store.record_expiry(&e).unwrap(), Recorded::Unproven);
        for _ in 0..2 {
            let s = store.sweep(&e, due, true);
            assert!(nothing_removed(&s), "{s:?}");
            assert_eq!(codes(&s), ["retention_key_unproven"]);
        }
        assert_eq!(v.snapshot(), before);
    }
    // A record that opens shows the key, so new numbers are written over an empty log too.
    let known = Volume::new("unproven-known");
    known.seed(&e, &[1]);
    fs::write(known.dir("eng-a").join("log"), "").unwrap();
    let longer = engagement("eng-a", CLOSED, 700);
    let got = known.store("eng-a").record_expiry(&longer).unwrap();
    assert_eq!(got, Recorded::Kept);
    assert_eq!(known.expiry("eng-a"), Some(Expiry::of(&longer)));
    // A new engagement has only its salt there: the first run records its expiry.
    let new = engagement("eng-new", OPEN, 30);
    let store = v.store("eng-new");
    store.keys().unwrap();
    assert_eq!(store.record_expiry(&new).unwrap(), Recorded::Created);
    assert_eq!(store.record_expiry(&new).unwrap(), Recorded::Kept);
}

/// The file or the record changes after the sweep read them: at each step, before anything goes.
#[test]
fn a_change_during_the_sweep_stops_the_purge_and_the_trim() {
    let longer = engagement("eng-old", CLOSED, 700);
    let due = ENDS + 31 * DAY;
    let new = engagement("eng-new", OPEN, 700);
    for (n, at) in [Step::Read, Step::Locked].into_iter().enumerate() {
        for (old, what) in [
            (engagement("eng-old", CLOSED, 30), "purge"),
            (engagement("eng-old", OPEN, 30), "trim"),
        ] {
            // The file of the loaded engagement gets more time.
            let v = Volume::new(&format!("during-file-{what}{n}"));
            v.seed(&old, &[1]);
            v.seed(&new, &[day_of(due)]);
            let config = Volume::new(&format!("during-config-{what}{n}"));
            let file = config.0.join("engagement.toml");
            fs::write(&file, engagement_text("eng-new", OPEN, 700)).unwrap();
            let store = v.store("eng-new").with_engagement_file(&file);
            let before = v.snapshot();
            let s = store.sweep_observed(&new, due, true, |step, dir| {
                if step == at && dir == v.dir("eng-old") {
                    fs::write(&file, engagement_text("eng-new", OPEN, 800)).unwrap();
                }
            });
            assert!(nothing_removed(&s), "{what} {at:?}: {s:?}");
            assert_eq!(codes(&s), ["retention_config_changed"], "{what} {at:?}");
            assert_eq!(v.snapshot(), before, "{what} {at:?}");

            // Another process writes new numbers into the record. At `Locked` the lock is
            // held, so it cannot.
            if at == Step::Locked {
                continue;
            }
            let other = v.store("eng-old");
            let s = v
                .store("eng-new")
                .sweep_observed(&new, due, true, |step, dir| {
                    if step == at && dir == v.dir("eng-old") {
                        other.record_expiry(&longer).unwrap();
                    }
                });
            assert!(nothing_removed(&s), "{what}: {s:?}");
            assert_eq!(codes(&s), ["retention_record_changed"], "{what}");
            assert_eq!(v.index_len("eng-old"), 1, "{what}");
            assert!(!v.outbox("eng-old").is_empty(), "{what}");
        }
    }
}

/// One process reads the index, adds to it and saves it. A second one must not save between.
#[test]
fn the_index_is_read_and_saved_under_one_lock() {
    let v = Volume::new("lock");
    let e = engagement("eng-a", OPEN, 30);
    let today = day_of(NOW);
    v.seed(&e, &[today - 31, today]);
    // A trim in the middle of a run that is adding pages: it gets `state_locked` and waits.
    let run = v.store("eng-a");
    let trim = v.store("eng-a");
    run.update_index(|index| {
        let s = trim.sweep(&e, NOW, true);
        assert_eq!(codes(&s), ["state_locked"]);
        assert_eq!((s.outbox_removed, s.index_removed), (0, 0));
        (false, index.len())
    })
    .unwrap();
    // A run in the middle of a trim: it cannot read the index that is about to be replaced.
    let mut tried = 0;
    let s = trim.sweep_observed(&e, NOW, true, |step, _| {
        if step == Step::Locked {
            let got = run.update_index(|_| (true, ()));
            assert_eq!(got.unwrap_err().code(), "state_locked");
            tried += 1;
        }
    });
    // Asked once for the outbox and once for the index.
    assert_eq!(tried, 2);
    assert_eq!((s.outbox_removed, s.index_removed), (1, 1), "{s:?}");
    assert_eq!(v.index_len("eng-a"), 1);
}

#[test]
fn old_data_that_comes_back_on_the_same_day_is_trimmed_again() {
    let v = Volume::new("again");
    let e = engagement("eng-a", OPEN, 30);
    let today = day_of(NOW);
    v.seed(&e, &[today]);
    let store = v.store("eng-a");
    assert_eq!(store.sweep(&e, NOW, true), Sweep::default());
    // A restore puts old data back.
    let mut index = Index::new();
    index
        .add(Doc {
            key: 7,
            host: HOST,
            day: today - 31,
            text: &sanitize("old words", sha256),
        })
        .unwrap();
    store.save_index(&mut index).unwrap();
    assert_eq!(store.outbox(&[line(today - 31)]), 0);
    let s = store.sweep(&e, NOW, true);
    assert_eq!((s.outbox_removed, s.index_removed), (1, 1), "{s:?}");
}

#[test]
fn temporary_files_left_by_a_crash_go_also_when_the_index_is_empty() {
    let v = Volume::new("tmp-index");
    let e = engagement("eng-a", OPEN, 30);
    v.seed(&e, &[]);
    for name in ["index.tmp", "outbox.tmp", "expiry.tmp"] {
        fs::write(v.dir("eng-a").join(name), "left").unwrap();
    }
    assert_eq!(v.index_len("eng-a"), 0);
    v.store("eng-a").sweep(&e, NOW, true);
    for name in ["index.tmp", "outbox.tmp", "expiry.tmp"] {
        assert!(!v.dir("eng-a").join(name).exists(), "{name}");
    }
}

#[test]
fn a_trim_keeps_the_mode_of_the_outbox() {
    let today = day_of(NOW);
    for mode in [0o640, 0o600] {
        let v = Volume::new(&format!("mode{mode:o}"));
        let e = engagement("eng-a", OPEN, 30);
        v.seed(&e, &[today - 31, today]);
        let outbox = v.dir("eng-a").join("outbox.jsonl");
        fs::set_permissions(&outbox, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(v.store("eng-a").sweep(&e, NOW, true).outbox_removed, 1);
        let got = fs::metadata(&outbox).unwrap().permissions().mode() & 0o777;
        assert_eq!(got, mode, "{got:o}");
    }
}

/// The name a folder has once a purge has started on it.
fn parked(v: &Volume, id: &str) -> PathBuf {
    let name = v.dir(id).file_name().unwrap().to_str().unwrap().to_owned();
    v.0.join(name.replace("e-", "p-"))
}

/// A purge can stop after any of its steps: the rename, the zeros, the removal of the salt, and
/// then any part of the folder. Each of those is finished, and no plain text stays.
#[test]
fn every_partial_state_of_a_purge_is_finished() {
    const FILES: [&str; 4] = ["outbox.jsonl", "index", "log", "expiry"];
    let e = engagement("eng-a", CLOSED, 30);
    let new = engagement("eng-new", OPEN, 700);
    let due = ENDS + 31 * DAY;
    for salt in ["kept", "zeroed", "removed"] {
        for gone in 0..(1_u32 << FILES.len()) {
            for manual in [false, true] {
                let v = Volume::new(&format!("partial-{salt}-{gone}-{manual}"));
                v.seed(&e, &[1]);
                v.seed(&new, &[day_of(due)]);
                let p = parked(&v, "eng-a");
                fs::rename(v.dir("eng-a"), &p).unwrap();
                match salt {
                    "zeroed" => fs::write(p.join("salt"), [0; 32]).unwrap(),
                    "removed" => fs::remove_file(p.join("salt")).unwrap(),
                    _ => {}
                }
                for (bit, name) in FILES.iter().enumerate() {
                    if gone & (1 << bit) != 0 {
                        fs::remove_file(p.join(name)).unwrap();
                    }
                }
                let case = format!("salt {salt}, gone {gone:04b}, manual {manual}");
                if manual {
                    assert_eq!(
                        StateWriter::new(&v.0).purge(&eid("eng-a")),
                        Ok(true),
                        "{case}"
                    );
                } else {
                    let s = v.store("eng-new").sweep(&new, due, true);
                    assert_eq!((s.purged, codes(&s)), (1, vec![]), "{case}");
                }
                assert!(!p.exists() && !v.dir("eng-a").exists(), "{case}");
                assert_eq!(v.index_len("eng-new"), 1, "{case}");
            }
        }
    }
}

/// A folder inside that cannot be emptied stops the removal after the salt is gone. Only
/// `watch purge` goes into such a folder: the sweep refuses a subfolder.
#[test]
fn a_purge_that_stops_has_already_renamed_the_folder_and_is_finished_later() {
    let v = Volume::new("stopped");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    let stuck = v.dir("eng-a").join("stuck");
    fs::create_dir(&stuck).unwrap();
    fs::write(stuck.join("file"), "x").unwrap();
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
    let writer = StateWriter::new(&v.0);
    let got = writer.purge(&eid("eng-a"));
    let p = parked(&v, "eng-a");
    fs::set_permissions(p.join("stuck"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(got.map_err(StoreError::code), Err("state_io"));
    assert!(!v.dir("eng-a").exists());
    assert!(!p.join("salt").exists(), "the salt goes first");

    let new = engagement("eng-new", OPEN, 700);
    let s = v.store("eng-new").sweep(&new, ENDS + 31 * DAY, true);
    assert_eq!(s.purged, 1, "{s:?}");
    assert!(s.purged_ids.is_empty(), "no id to name");
    assert_eq!(v.snapshot(), BTreeMap::new());
}

#[test]
fn a_purge_that_another_process_is_finishing_is_left_to_it() {
    let v = Volume::new("finishing");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    let p = parked(&v, "eng-a");
    fs::rename(v.dir("eng-a"), &p).unwrap();
    let log = fs::File::open(p.join("log")).unwrap();
    log.lock().unwrap();
    let before = v.snapshot();
    let new = engagement("eng-new", OPEN, 700);
    let s = v.store("eng-new").sweep(&new, ENDS + 31 * DAY, true);
    assert!(nothing_removed(&s), "{s:?}");
    assert_eq!(codes(&s), ["state_locked"]);
    assert_eq!(
        StateWriter::new(&v.0).purge(&eid("eng-a")),
        Err(StoreError::Locked)
    );
    assert_eq!(v.snapshot(), before);
    drop(log);
    assert_eq!(StateWriter::new(&v.0).purge(&eid("eng-a")), Ok(true));
}

/// A leftover of an earlier purge of the same id is not a purge of the engagement that is
/// there now.
#[test]
fn a_refused_purge_is_not_reported_as_done_because_of_an_old_leftover() {
    let v = Volume::new("leftover");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    let p = parked(&v, "eng-a");
    fs::rename(v.dir("eng-a"), &p).unwrap();
    v.seed(&e, &[2]);
    let writer = StateWriter::new(&v.0);
    let before = v.snapshot();
    assert_eq!(writer.purge_if(&eid("eng-a"), || false), Ok(false));
    assert_eq!(v.snapshot(), before);
    // A purge that goes ahead clears the leftover first, so its name is free.
    assert_eq!(writer.purge_if(&eid("eng-a"), || true), Ok(true));
    assert_eq!(v.snapshot(), BTreeMap::new());
}

/// The loop stops on a failed append, so an append waits a while for a held lock, and no
/// longer.
#[test]
fn an_append_waits_a_bounded_time_for_a_held_log_lock() {
    let v = Volume::new("append-wait");
    let e = engagement("eng-a", OPEN, 30);
    v.seed(&e, &[day_of(NOW)]);
    let record = Record::RunStart(RunStart {
        monitor: eid("mon-one"),
        at: NOW,
        skipped: 0,
        hosts: Vec::new(),
    });
    let store = v.store("eng-a");
    let log = v.dir("eng-a").join("log");
    let held = fs::File::open(&log).unwrap();
    held.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        drop(held);
    });
    store.append(&record).unwrap();
    release.join().unwrap();

    let held = fs::File::open(&log).unwrap();
    held.lock().unwrap();
    let started = Instant::now();
    assert_eq!(store.append(&record).unwrap_err().code(), "state_locked");
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(4), "{waited:?}");
    assert!(waited < Duration::from_secs(60), "{waited:?}");
    drop(held);

    // Any other failure is not tried again.
    let text = fs::read(&log).unwrap();
    fs::write(&log, &text[..text.len() - 1]).unwrap();
    let started = Instant::now();
    assert_eq!(store.append(&record).unwrap_err().code(), "state_torn_tail");
    let waited = started.elapsed();
    assert!(waited < Duration::from_secs(4), "{waited:?}");
}

#[test]
fn a_purge_that_is_refused_leaves_the_folder_under_its_name() {
    let v = Volume::new("refused");
    let e = engagement("eng-a", CLOSED, 30);
    v.seed(&e, &[1]);
    let writer = StateWriter::new(&v.0);
    let before = v.snapshot();
    assert_eq!(writer.purge_if(&eid("eng-a"), || false), Ok(false));
    assert_eq!(v.snapshot(), before);
    fs::hard_link(v.dir("eng-a").join("salt"), v.0.join("second")).unwrap();
    let before = v.snapshot();
    assert_eq!(writer.purge(&eid("eng-a")), Err(StoreError::NotRegular));
    assert_eq!(v.snapshot(), before);
    // A salt that may only be read cannot be wiped: the folder keeps its name too.
    fs::remove_file(v.0.join("second")).unwrap();
    let salt = v.dir("eng-a").join("salt");
    fs::set_permissions(&salt, fs::Permissions::from_mode(0o400)).unwrap();
    let before = v.snapshot();
    assert_eq!(
        writer.purge(&eid("eng-a")).map_err(StoreError::code),
        Err("state_io")
    );
    assert_eq!(v.snapshot(), before);
    fs::set_permissions(&salt, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(writer.purge(&eid("eng-a")), Ok(true));
}
