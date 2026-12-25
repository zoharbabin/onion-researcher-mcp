#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The run and the loop step of `watch` in one process, with a scripted fetcher and a fixed clock
//! (P5-4, P5-5). No process, no socket, no network. The cases that need the fetch path itself
//! (policy, denylist, sanitizer, redaction) are in `watch_once.rs`.
//!
//! What this file adds: a crash between the fetch and the write, a cut page, and the loop
//! step on a clock that jumps.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onion_researcher_core::audit::{AuditKey, Digest};
use onion_researcher_core::engagement::{Engagement, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{Index, Limits, Query};
use onion_researcher_core::monitors_file::MonitorsFile;
use onion_researcher_core::policy::Redaction;
use onion_researcher_core::redact::{Level, RedactReport};
use onion_researcher_core::retention::Expiry;
use onion_researcher_core::runlog::{self, Record};
use onion_researcher_core::state::RootKey;
use onion_researcher_core::status::Status;
use onion_researcher_mcp::audit::{AuditLog, Facts};
use onion_researcher_mcp::fetch_tool::{HuntFetch, HuntPage};
use onion_researcher_mcp::hex::sha256_hex;
use onion_researcher_mcp::index_store::IndexReader;
use onion_researcher_mcp::state_store::StateReader;
use onion_researcher_mcp::state_writer::{OUTBOX_FILE, StateWriter};
use onion_researcher_mcp::watch::{
    EXIT_BUDGET, EXIT_FAILED, Fail, Fetcher, IndexSummary, Runner, Store, run_loop,
};

const ENGAGEMENT: &str = "eng-run-1";
const MONITOR: &str = "mon-run";
// Two valid v3 addresses from the Tor Project list. They are never dialed here.
const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const B: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";

const START: u64 = 1_900_000_000;
const INTERVAL_SECS: u64 = 15 * 60;

fn engagement() -> Engagement {
    let text = format!(
        r#"id = "{ENGAGEMENT}"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = 2020-01-01T00:00:00Z
expires = 2090-01-01T00:00:00Z
modes = ["leak_site_watch"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
domains = ["example.com"]
"#
    );
    Engagement::parse(text.as_bytes(), &SubjectKey::stable([7; 32])).unwrap()
}

fn monitors() -> MonitorsFile {
    let text = format!(
        r#"[[monitor]]
id = "{MONITOR}"
engagement = "{ENGAGEMENT}"
mode = "leak_site_watch"
subject = "org-main"
interval_minutes = 15

[[monitor.source]]
address = "{A}"
parser = "line_list"

[[monitor.source]]
address = "{B}"
parser = "line_list"
"#
    );
    MonitorsFile::parse(text.as_bytes()).unwrap()
}

/// A fetch that gave this text.
fn page(text: &str, truncated: bool) -> Result<HuntFetch, &'static str> {
    Ok(HuntFetch {
        facts: Facts {
            status: Some(Status::Fetched),
            ..Facts::default()
        },
        page: Some(HuntPage {
            text: text.to_owned(),
            truncated,
            content: Digest::sha256(text.as_bytes()),
            redaction: RedactReport::default(),
            level: Level::Standard,
            final_host: None,
            unredacted: None,
            links: Default::default(),
        }),
        warnings: Vec::new(),
    })
}

/// Answers the calls in order. `Err` is a crash: the run stops where it stands.
struct Script {
    answers: Mutex<VecDeque<Result<HuntFetch, &'static str>>>,
    calls: AtomicU64,
    /// After the first call, the clock jumps to this time (the engagement ends mid run).
    jump: Option<(Arc<AtomicU64>, u64)>,
    /// What [`Fetcher::blocked`] answers.
    blocked: Option<&'static str>,
}

impl Script {
    fn new(answers: Vec<Result<HuntFetch, &'static str>>) -> Script {
        Script {
            answers: Mutex::new(answers.into()),
            calls: AtomicU64::new(0),
            jump: None,
            blocked: None,
        }
    }

    fn jumping(mut self, clock: &Arc<AtomicU64>, to: u64) -> Script {
        self.jump = Some((Arc::clone(clock), to));
        self
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Fetcher for Script {
    fn ready(&self) -> bool {
        true
    }

    fn blocked(&self) -> Option<&'static str> {
        self.blocked
    }

    fn clock_verified(&self, _now: u64) -> bool {
        true
    }

    async fn fetch(
        &self,
        _url: &str,
        _now: u64,
        _redact: Redaction,
    ) -> Result<HuntFetch, &'static str> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0
            && let Some((clock, to)) = &self.jump
        {
            clock.store(*to, Ordering::SeqCst);
        }
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err("script_empty"))
    }
}

struct Rig {
    dir: PathBuf,
    key: String,
    store: Store,
    audit: AuditLog,
    audit_key: AuditKey,
    engagement: Engagement,
    file: MonitorsFile,
    now: Arc<AtomicU64>,
    /// How often the store waited for a held lock.
    waits: Arc<AtomicU64>,
    /// A lock of "another process". The store's next wait lets it go.
    release: Arc<Mutex<Option<std::fs::File>>>,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        Rig::build(tag, None, false, None, None)
    }

    /// A rig whose log cannot grow past `cap` bytes.
    fn capped(tag: &str, cap: u64) -> Rig {
        Rig::build(tag, Some(cap), false, None, None)
    }

    /// A rig with `[watch] local_index = true`.
    fn indexed(tag: &str) -> Rig {
        Rig::build(tag, None, true, None, None)
    }

    /// An indexed rig whose index takes at most `limits` (the real caps need 200000 pages).
    fn indexed_with(tag: &str, limits: Limits) -> Rig {
        Rig::build(tag, None, true, Some(limits), None)
    }

    /// An indexed rig whose sealed index file cannot pass `bytes`.
    fn indexed_file_cap(tag: &str, bytes: u64) -> Rig {
        Rig::build(tag, None, true, None, Some(bytes))
    }

    fn build(
        tag: &str,
        cap: Option<u64>,
        index: bool,
        limits: Option<Limits>,
        index_bytes: Option<u64>,
    ) -> Rig {
        let dir =
            std::env::temp_dir().join(format!("onion-watch-run-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Made at run time from a label, so no key text is in the source.
        let key = sha256_hex(format!("watch-run-key-{tag}").as_bytes());
        let root = RootKey::from_hex(&key).unwrap();
        let mut store =
            Store::new(&dir, root, Id::new(ENGAGEMENT).unwrap()).with_local_index(index);
        if let Some(l) = limits {
            store = store.with_index_limits(l);
        }
        if let Some(b) = index_bytes {
            store = store.with_max_index_bytes(b);
        }
        let waits = Arc::new(AtomicU64::new(0));
        let release = Arc::new(Mutex::new(None::<std::fs::File>));
        let (count, lock) = (Arc::clone(&waits), Arc::clone(&release));
        store = store.with_on_wait(move || {
            count.fetch_add(1, Ordering::SeqCst);
            lock.lock().unwrap().take();
        });
        Rig {
            waits,
            release,
            key,
            store: match cap {
                Some(c) => store.with_max_log_bytes(c),
                None => store,
            },
            dir,
            audit: AuditLog::from_os(
                onion_researcher_mcp::audit::system_clock(),
                Box::new(std::io::sink()),
            )
            .unwrap(),
            audit_key: AuditKey::from_bytes([3; 32]),
            engagement: engagement(),
            file: monitors(),
            now: Arc::new(AtomicU64::new(START)),
        }
    }

    fn at(&self, secs: u64) {
        self.now.store(secs, Ordering::SeqCst);
    }

    async fn run(&self, fetcher: &Script) -> Result<onion_researcher_mcp::watch::Summary, Fail> {
        let now = Arc::clone(&self.now);
        let clock = move || now.load(Ordering::SeqCst);
        let runner = Runner {
            fetcher,
            store: &self.store,
            audit: &self.audit,
            audit_key: &self.audit_key,
            engagement: &self.engagement,
            mode: onion_researcher_core::policy::Mode::Strict,
            clock: &clock,
        };
        runner
            .run_monitor(self.file.monitor(MONITOR).unwrap(), 0)
            .await
    }

    async fn tick(&self, fetcher: &Script) -> onion_researcher_mcp::watch::Tick {
        let now = Arc::clone(&self.now);
        let clock = move || now.load(Ordering::SeqCst);
        let runner = Runner {
            fetcher,
            store: &self.store,
            audit: &self.audit,
            audit_key: &self.audit_key,
            engagement: &self.engagement,
            mode: onion_researcher_core::policy::Mode::Strict,
            clock: &clock,
        };
        runner.tick(&self.file, 7).await.unwrap()
    }

    /// The real loop, on the rig's clock. It returns only on a signal or a fatal state.
    async fn the_loop(&self, fetcher: &Script) -> u8 {
        let now = Arc::clone(&self.now);
        let clock = move || now.load(Ordering::SeqCst);
        let runner = Runner {
            fetcher,
            store: &self.store,
            audit: &self.audit,
            audit_key: &self.audit_key,
            engagement: &self.engagement,
            mode: onion_researcher_core::policy::Mode::Strict,
            clock: &clock,
        };
        run_loop(&runner, &self.file).await
    }

    /// The saved index, read back with the real reader.
    fn index(&self) -> Option<Index> {
        IndexReader::new(&self.dir)
            .read(
                &RootKey::from_hex(&self.key).unwrap(),
                &Id::new(ENGAGEMENT).unwrap(),
            )
            .unwrap()
    }

    /// The folder of the engagement, once the first record made it.
    fn folder(&self) -> PathBuf {
        std::fs::read_dir(&self.dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
    }

    fn records(&self) -> Vec<Record> {
        self.store.records().unwrap()
    }

    fn state(&self) -> onion_researcher_core::monitor::State {
        runlog::replay(&self.records(), &Id::new(MONITOR).unwrap()).unwrap()
    }

    fn starts(&self) -> Vec<u64> {
        self.records()
            .iter()
            .filter_map(|r| match r {
                Record::RunStart(s) => Some(s.at),
                Record::SourceUpdate(_) => None,
            })
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The text the fetch path hands over: one line for each item.
fn html(items: &[&str]) -> String {
    items.join("\n")
}

#[tokio::test(flavor = "current_thread")]
async fn a_crash_between_the_fetch_and_the_write_leaves_the_last_whole_state() {
    let rig = Rig::new("crash");
    // Run 1 reads both sources.
    let first = Script::new(vec![
        page(&html(&["a one", "a two"]), false),
        page(&html(&["b one"]), false),
    ]);
    let s = rig.run(&first).await.unwrap();
    assert_eq!((s.new, s.answered), (3, 2));
    let whole = rig.state();
    let records = rig.records().len();
    assert_eq!(records, 3, "one start and one update per source");

    // Run 2: the first source gave a new page, then the process dies at the second fetch.
    rig.at(START + INTERVAL_SECS + 5);
    let crash = Script::new(vec![page(&html(&["a one", "a two", "a three"]), false)]);
    let err = rig.run(&crash).await.unwrap_err();
    assert_eq!(err, Fail::Broken("script_empty"));
    // Only the start record was added. The state is what run 1 left.
    let after = rig.records();
    assert_eq!(after.len(), records + 1);
    assert!(matches!(after.last(), Some(Record::RunStart(_))));
    assert_eq!(rig.state(), whole);
    // The crashed run counts for the schedule (its start is stored).
    assert_eq!(rig.starts(), vec![START, START + INTERVAL_SECS + 5]);

    // Run 3 starts from the whole state and loses nothing: "a three" is new now.
    rig.at(START + 2 * INTERVAL_SECS + 10);
    let third = Script::new(vec![
        page(&html(&["a one", "a two", "a three"]), false),
        page(&html(&["b one"]), false),
    ]);
    let s = rig.run(&third).await.unwrap();
    assert_eq!((s.new, s.changed, s.removed), (1, 0, 0));
}

/// A rig after one run, its outbox file, and that file locked as another process has it.
async fn rig_with_a_locked_outbox(tag: &str) -> (Rig, PathBuf, std::fs::File) {
    let rig = Rig::new(tag);
    let first = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    rig.run(&first).await.unwrap();
    let outbox = rig.folder().join(OUTBOX_FILE);
    let other = std::fs::File::open(&outbox).unwrap();
    other.try_lock().unwrap();
    rig.at(START + INTERVAL_SECS + 5);
    (rig, outbox, other)
}

/// A `--once` or a retention trim beside the loop holds the outbox lock for a moment. The run
/// waits for it. The state is written after the outbox, so a line dropped here is never sent.
/// The holder lets go at the first wait, so the run must meet the lock.
#[tokio::test(flavor = "current_thread")]
async fn an_outbox_line_waits_for_a_held_lock_and_is_not_lost() {
    let (rig, outbox, other) = rig_with_a_locked_outbox("outbox-lock").await;
    *rig.release.lock().unwrap() = Some(other);
    let second = Script::new(vec![
        page(&html(&["a one", "a two"]), false),
        page(&html(&["b one"]), false),
    ]);
    let s = rig.run(&second).await.unwrap();
    assert_eq!(rig.waits.load(Ordering::SeqCst), 1);
    assert_eq!((s.new, s.outbox_failed), (1, 0));
    let lines = std::fs::read_to_string(&outbox).unwrap();
    assert_eq!(lines.lines().count(), 3);
}

/// `watch` has one thread and sees no stop signal while it waits. So the lines of a run share
/// the waits: a lock that stays held costs about 5 seconds, not 5 seconds a line.
#[tokio::test(flavor = "current_thread")]
async fn the_outbox_lines_of_a_run_share_one_wait() {
    let (rig, outbox, other) = rig_with_a_locked_outbox("outbox-held").await;
    let before = std::fs::read_to_string(&outbox).unwrap();
    let pages = || {
        Script::new(vec![
            page(&html(&["a one", "a two", "a three", "a four"]), false),
            page(&html(&["b one"]), false),
        ])
    };
    let s = rig.run(&pages()).await.unwrap();
    assert_eq!((s.new, s.outbox_failed), (3, 3));
    assert_eq!(rig.waits.load(Ordering::SeqCst), 49);
    drop(other);
    // The state moved on: the lines are dropped, not sent by the next run.
    rig.at(START + 2 * INTERVAL_SECS + 10);
    assert_eq!(rig.run(&pages()).await.unwrap().new, 0);
    assert_eq!(std::fs::read_to_string(&outbox).unwrap(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cut_page_is_a_degraded_parse_and_removes_nothing() {
    let rig = Rig::new("cut");
    let first = Script::new(vec![
        page(&html(&["a one", "a two"]), false),
        page(&html(&["b one"]), false),
    ]);
    rig.run(&first).await.unwrap();
    let whole = rig.state();

    rig.at(START + INTERVAL_SECS + 5);
    // The first source comes back cut after one line: the second line would read as removed.
    let cut = Script::new(vec![
        page(&html(&["a one"]), true),
        page(&html(&["b one"]), false),
    ]);
    let s = rig.run(&cut).await.unwrap();
    assert_eq!((s.removed, s.degraded), (0, 1));
    let now = rig.state();
    let pages: Vec<_> = now.sources().iter().map(|x| x.page.clone()).collect();
    let before: Vec<_> = whole.sources().iter().map(|x| x.page.clone()).collect();
    assert_eq!(pages, before, "no page was replaced");
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_source_with_a_typed_status_is_recorded_without_a_removal() {
    let rig = Rig::new("typed");
    let ok = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    rig.run(&ok).await.unwrap();
    rig.at(START + INTERVAL_SECS + 5);
    let down = HuntFetch {
        facts: Facts {
            status: Some(Status::Timeout),
            ..Facts::default()
        },
        page: None,
        warnings: Vec::new(),
    };
    let script = Script::new(vec![Ok(down), page(&html(&["b one"]), false)]);
    let s = rig.run(&script).await.unwrap();
    assert_eq!((s.answered, s.removed), (1, 0));
    assert_eq!(
        rig.state()
            .sources()
            .iter()
            .filter(|x| x.failures == 1)
            .count(),
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_loop_step_runs_once_waits_and_never_makes_up_missed_runs() {
    let rig = Rig::new("tick");
    let script = |n: usize| {
        Script::new(
            (0..n)
                .flat_map(|_| {
                    [
                        page(&html(&["a one"]), false),
                        page(&html(&["b one"]), false),
                    ]
                })
                .collect(),
        )
    };
    let fetch = script(4);

    // Never ran: due at once.
    let t = rig.tick(&fetch).await;
    assert_eq!(t.ran.len(), 1);
    assert!(t.ran[0].1.is_ok());
    assert_eq!(fetch.calls(), 2);

    // A minute later: nothing runs, and the scheduler names a time after now.
    rig.at(START + 60);
    let t = rig.tick(&fetch).await;
    assert!(t.ran.is_empty());
    assert!(t.next.is_some_and(|n| n > START + 60), "{:?}", t.next);
    assert_eq!(fetch.calls(), 2, "no request while nothing is due");

    // Ten days later (the service was down): one run, not one for each missed time.
    let late = START + 10 * 24 * 3600;
    rig.at(late);
    let t = rig.tick(&fetch).await;
    assert_eq!(t.ran.len(), 1);
    assert_eq!(fetch.calls(), 4);
    let skipped = rig
        .records()
        .iter()
        .filter_map(|r| match r {
            Record::RunStart(s) if s.at == late => Some(s.skipped),
            _ => None,
        })
        .next()
        .unwrap();
    assert!(skipped > 100, "the missed runs are counted: {skipped}");
    assert_eq!(rig.starts().len(), 2);

    // And the next look is quiet again.
    rig.at(late + 30);
    let t = rig.tick(&fetch).await;
    assert!(t.ran.is_empty());
    assert_eq!(fetch.calls(), 4);
}

#[tokio::test(flavor = "current_thread")]
async fn a_blocked_fetcher_runs_nothing_writes_nothing_and_is_listed_as_refused() {
    let rig = Rig::new("blocked");
    let mut script = Script::new(vec![]);
    script.blocked = Some("denylist_untrusted");
    let got = rig.run(&script).await;
    assert_eq!(got.unwrap_err(), Fail::Refused("denylist_untrusted"));
    // The loop step lists it as refused, so it is logged once and not as a run at every look.
    let tick = rig.tick(&script).await;
    assert!(tick.ran.is_empty());
    assert_eq!(tick.refused.len(), 1);
    assert_eq!(tick.refused[0].1, "denylist_untrusted");
    assert_eq!(script.calls(), 0);
    assert!(rig.records().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_monitor_of_another_engagement_is_not_run() {
    let rig = Rig::new("other");
    let text = format!(
        r#"[[monitor]]
id = "mon-else"
engagement = "eng-other"
mode = "leak_site_watch"
subject = "org-main"
interval_minutes = 15

[[monitor.source]]
address = "{A}"
parser = "line_list"
"#
    );
    let file = MonitorsFile::parse(text.as_bytes()).unwrap();
    let fetch = Script::new(vec![]);
    let now = Arc::clone(&rig.now);
    let clock = move || now.load(Ordering::SeqCst);
    let runner = Runner {
        fetcher: &fetch,
        store: &rig.store,
        audit: &rig.audit,
        audit_key: &rig.audit_key,
        engagement: &rig.engagement,
        mode: onion_researcher_core::policy::Mode::Strict,
        clock: &clock,
    };
    let t = runner.tick(&file, 7).await.unwrap();
    assert!(t.ran.is_empty());
    assert_eq!(fetch.calls(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_monitor_that_is_due_but_over_the_daily_budget_waits_and_makes_no_request() {
    let mut rig = Rig::new("budget");
    // Two sources cost two requests a run. The budget is two requests in any 24 hours.
    let text = format!(
        r#"[watch]
daily_request_budget = 2

[[monitor]]
id = "{MONITOR}"
engagement = "{ENGAGEMENT}"
mode = "leak_site_watch"
subject = "org-main"
interval_minutes = 15

[[monitor.source]]
address = "{A}"
parser = "line_list"

[[monitor.source]]
address = "{B}"
parser = "line_list"
"#
    );
    rig.file = MonitorsFile::parse(text.as_bytes()).unwrap();
    let fetch = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    assert_eq!(rig.tick(&fetch).await.ran.len(), 1);
    assert_eq!(fetch.calls(), 2);

    // Well past the interval and its jitter, and still inside the day.
    rig.at(START + 3 * INTERVAL_SECS);
    let t = rig.tick(&fetch).await;
    assert!(t.ran.is_empty());
    assert_eq!(t.refused.len(), 1);
    assert_eq!(t.refused[0].1, "over_budget");
    assert!(
        t.next.is_some_and(|n| n > START + 3 * INTERVAL_SECS),
        "{:?}",
        t.next
    );
    assert_eq!(fetch.calls(), 2, "no request over the budget");

    // A day after the first run the window has room again.
    rig.at(START + 24 * 3600 + 60);
    let again = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    assert_eq!(rig.tick(&again).await.ran.len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn an_engagement_that_ends_during_a_run_stops_it_before_the_next_source() {
    let rig = Rig::new("midrun");
    let first = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    rig.run(&first).await.unwrap();
    let whole = rig.state();
    let records = rig.records().len();

    // The first fetch of the next run ends the engagement (the window closes in 2090).
    rig.at(START + INTERVAL_SECS + 5);
    let ends = Script::new(vec![
        page(&html(&["a one", "a two"]), false),
        page(&html(&["b one"]), false),
    ])
    .jumping(&rig.now, 3_800_000_000);
    let err = rig.run(&ends).await.unwrap_err();
    assert_eq!(err, Fail::Refused("engagement_ended_mid_run"));
    assert_eq!(ends.calls(), 1, "the second source was not asked");
    // The run is stored as started, and nothing else changed.
    assert_eq!(rig.records().len(), records + 1);
    assert_eq!(rig.state(), whole);
}

#[tokio::test(flavor = "current_thread")]
async fn a_full_outbox_is_counted_and_never_stops_the_state_write() {
    let mut rig = Rig::new("fullbox");
    // The same key as the rig made, with a cap of ten bytes on the outbox.
    let key = sha256_hex(b"watch-run-key-fullbox");
    rig.store = Store::new(
        &rig.dir,
        RootKey::from_hex(&key).unwrap(),
        Id::new(ENGAGEMENT).unwrap(),
    )
    .with_max_outbox_bytes(10);
    let fetch = Script::new(vec![
        page(&html(&["a one", "a two"]), false),
        page(&html(&["b one"]), false),
    ]);
    let s = rig.run(&fetch).await.unwrap();
    assert_eq!((s.new, s.outbox_failed), (3, 3));
    // The state is whole.
    let items: usize = rig
        .state()
        .sources()
        .iter()
        .map(|x| x.page.as_ref().unwrap().items.len())
        .sum();
    assert_eq!(items, 3);
}

/// A fetch that the policy refused for a budget of this side.
fn budget_refused() -> Result<HuntFetch, &'static str> {
    Ok(HuntFetch {
        facts: Facts {
            status: Some(Status::RefusedPolicy),
            reason: Some("budget_requests"),
            ..Facts::default()
        },
        page: None,
        warnings: Vec::new(),
    })
}

#[tokio::test(flavor = "current_thread")]
async fn the_loop_exits_1_when_the_state_cannot_be_written() {
    // A log of 10 bytes cannot hold one record: the first write fails.
    let rig = Rig::capped("brokenloop", 10);
    let fetcher = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    let code = tokio::time::timeout(Duration::from_secs(20), rig.the_loop(&fetcher))
        .await
        .expect("the loop must stop by itself on a broken state");
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(
        fetcher.calls(),
        0,
        "nothing is fetched when the start cannot be written"
    );
    // The same rig without a cap runs a tick and goes on: the loop does not stop by itself.
    let ok = Rig::new("okloop");
    let fetcher = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    let waited = tokio::time::timeout(Duration::from_secs(3), ok.the_loop(&fetcher)).await;
    assert!(waited.is_err(), "a healthy loop does not return");
    assert_eq!(fetcher.calls(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn the_loop_exits_5_when_every_source_failed_on_the_budget() {
    let rig = Rig::new("budgetloop");
    let fetcher = Script::new(vec![budget_refused(), budget_refused()]);
    let code = tokio::time::timeout(Duration::from_secs(20), rig.the_loop(&fetcher))
        .await
        .expect("the loop must stop by itself when the budget is used up");
    assert_eq!(code, EXIT_BUDGET);
    assert_ne!(code, 0, "a restart policy on failure needs a non-zero code");
    // The run was written whole: both sources are not read, none is down, nothing is removed.
    assert_eq!(rig.starts(), vec![START]);
    let state = rig.state();
    assert!(
        state
            .sources()
            .iter()
            .all(|s| s.failures == 0 && !s.down && s.page.is_none())
    );
    assert_eq!(fetcher.calls(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn one_source_that_still_reads_keeps_the_loop_running() {
    // Budget gone for one source only: a part of the monitor was read, so the loop goes on.
    let rig = Rig::new("budgetpart");
    let fetcher = Script::new(vec![page(&html(&["a one"]), false), budget_refused()]);
    let waited = tokio::time::timeout(Duration::from_secs(3), rig.the_loop(&fetcher)).await;
    assert!(waited.is_err(), "the loop stopped: {waited:?}");
    assert_eq!(fetcher.calls(), 2);
    // The summary counts the sources that failed on the budget.
    let rig = Rig::new("budgetcount");
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["a one"]), false),
            budget_refused(),
        ]))
        .await
        .unwrap();
    assert_eq!((s.sources, s.answered, s.budget_failed), (2, 1, 1));
}

#[tokio::test(flavor = "current_thread")]
async fn a_valid_chain_with_a_payload_that_is_not_ours_fails_loud_and_skips_nothing() {
    let rig = Rig::new("undecodable");
    // A sealed record the chain accepts and the run log cannot read: made by hand.
    let root = RootKey::from_hex(&sha256_hex(b"watch-run-key-undecodable")).unwrap();
    let id = Id::new(ENGAGEMENT).unwrap();
    StateWriter::new(&rig.dir)
        .append(&root, &id, b"not a record of the run log", None)
        .unwrap();
    let code = match rig.store.records() {
        Err(Fail::Broken(c)) => c,
        other => panic!("the log was read: {other:?}"),
    };
    assert!(code.starts_with("runlog_"), "{code}");
    // A good record after the bad one does not make the log readable: nothing is skipped.
    let good = Record::RunStart(runlog::RunStart {
        monitor: Id::new(MONITOR).unwrap(),
        at: START,
        skipped: 0,
        hosts: Vec::new(),
    });
    rig.store.append(&good).unwrap();
    assert_eq!(rig.store.records(), Err(Fail::Broken(code)));
    let fetcher = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    assert_eq!(rig.run(&fetcher).await, Err(Fail::Broken(code)));
    assert_eq!(
        fetcher.calls(),
        0,
        "a run on an unreadable log fetches nothing"
    );
    // The loop stops with 1 and never fetches.
    let code = tokio::time::timeout(Duration::from_secs(20), rig.the_loop(&fetcher))
        .await
        .expect("the loop must stop on an unreadable log");
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(fetcher.calls(), 0);
}

// ---------------------------------------------------------------------------------------------
// The local index (task P5-7)

fn hits(ix: &Index, q: &str) -> Vec<(String, u32)> {
    let q = Query::parse(q).unwrap();
    ix.search(&q, 10)
        .hits
        .iter()
        .map(|h| (h.host.to_owned(), h.day))
        .collect()
}

fn summary(added: usize, known: usize) -> Option<IndexSummary> {
    Some(IndexSummary {
        added,
        known,
        refused: 0,
        evicted: 0,
        error: None,
    })
}

/// How many documents of `ix` hold every word of `q`.
fn ix_hits(ix: &Index, q: &str) -> usize {
    ix.search(&Query::parse(q).unwrap(), 10).matched
}

#[tokio::test(flavor = "current_thread")]
async fn with_the_index_off_a_run_writes_no_index() {
    let rig = Rig::new("index-off");
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["zebra crossing"]), false),
            page(&html(&["quartz"]), false),
        ]))
        .await
        .unwrap();
    assert_eq!(s.index, None);
    assert!(rig.index().is_none());
    assert!(!rig.folder().join("index").exists());
}

#[tokio::test(flavor = "current_thread")]
async fn the_pages_of_a_run_are_searchable_a_repeat_adds_nothing_and_a_change_adds_one() {
    let rig = Rig::indexed("index-on");
    let day = u32::try_from(START / 86_400).unwrap();
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["zebra crossing"]), false),
            page(&html(&["quartz"]), false),
        ]))
        .await
        .unwrap();
    assert_eq!(s.index, summary(2, 0));
    let ix = rig.index().unwrap();
    assert_eq!(ix.len(), 2);
    assert_eq!(hits(&ix, "zebra"), [(A.to_owned(), day)]);
    assert_eq!(hits(&ix, "quartz"), [(B.to_owned(), day)]);
    assert_eq!(hits(&ix, &format!("site:{B} quartz")).len(), 1);
    assert!(hits(&ix, &format!("site:{A} quartz")).is_empty());
    // The saved file is sealed: no word of a page is in it.
    let raw = std::fs::read_to_string(rig.folder().join("index")).unwrap();
    assert!(!raw.contains("zebra") && !raw.contains("quartz"));
    // The log holds no word either (MON log rule, LLM-08).
    let log = std::fs::read_to_string(rig.folder().join("log")).unwrap();
    assert!(!log.contains("zebra") && !log.contains("quartz"));

    // The same pages a quarter of an hour later: nothing is new, and the file is not rewritten.
    rig.at(START + INTERVAL_SECS + 5);
    let again = Script::new(vec![
        page(&html(&["zebra crossing"]), false),
        page(&html(&["quartz"]), false),
    ]);
    let s = rig.run(&again).await.unwrap();
    assert_eq!(s.index, summary(0, 2));
    assert_eq!(
        std::fs::read_to_string(rig.folder().join("index")).unwrap(),
        raw,
        "an unchanged run does not touch the file"
    );

    // One page changes, one day later: one new document, and the old one stays.
    rig.at(START + 86_400 + 7);
    let changed = Script::new(vec![
        page(&html(&["zebra crossing", "ahead sign"]), false),
        page(&html(&["quartz"]), false),
    ]);
    let s = rig.run(&changed).await.unwrap();
    assert_eq!(s.index, summary(1, 1));
    let ix = rig.index().unwrap();
    assert_eq!(ix.len(), 3);
    assert_eq!(hits(&ix, "sign"), [(A.to_owned(), day + 1)]);
    assert_eq!(hits(&ix, "zebra").len(), 2);
    // A date filter reads the day of the run.
    // START is in March 2030.
    let late = Query::parse("zebra since:2031-01-01").unwrap();
    assert!(ix.search(&late, 10).hits.is_empty());
    let early = Query::parse("zebra since:2030-01-01 until:2030-12-31").unwrap();
    assert_eq!(ix.search(&early, 10).hits.len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cut_page_a_redirected_page_and_a_failed_source_each_do_what_the_index_says() {
    let rig = Rig::indexed("index-kinds");
    // A cut page is read and indexed (a finding aid, not a diff). The second source was served by
    // another host after a redirect: the index names the host that served it.
    let mut redirected = page(&html(&["moved here"]), false);
    if let Ok(f) = &mut redirected
        && let Some(p) = &mut f.page
    {
        p.final_host = Some(A.to_owned());
    }
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["cut text"]), true),
            redirected,
        ]))
        .await
        .unwrap();
    assert_eq!(s.index, summary(2, 0));
    let ix = rig.index().unwrap();
    assert_eq!(hits(&ix, "cut").len(), 1);
    assert_eq!(hits(&ix, "moved")[0].0, A);

    // A source that did not answer adds nothing.
    rig.at(START + INTERVAL_SECS + 5);
    let down = HuntFetch {
        facts: Facts {
            status: Some(Status::Timeout),
            ..Facts::default()
        },
        page: None,
        warnings: Vec::new(),
    };
    let s = rig
        .run(&Script::new(vec![
            Ok(down),
            page(&html(&["moved here"]), false),
        ]))
        .await
        .unwrap();
    assert_eq!(s.index, summary(0, 1));
    assert_eq!(rig.index().unwrap().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_damaged_index_is_counted_and_neither_fails_the_run_nor_is_replaced() {
    let rig = Rig::indexed("index-damaged");
    rig.run(&Script::new(vec![
        page(&html(&["one"]), false),
        page(&html(&["two"]), false),
    ]))
    .await
    .unwrap();
    let path = rig.folder().join("index");
    let mut raw = std::fs::read_to_string(&path).unwrap();
    // One hex digit of the sealed record changed.
    let last = raw.trim_end().len() - 1;
    let flipped = if raw.as_bytes()[last] == b'0' {
        "1"
    } else {
        "0"
    };
    raw.replace_range(last..=last, flipped);
    std::fs::write(&path, &raw).unwrap();
    let before = rig.records().len();

    rig.at(START + INTERVAL_SECS + 5);
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["one", "three"]), false),
            page(&html(&["two"]), false),
        ]))
        .await
        .unwrap();
    let i = s.index.unwrap();
    assert_eq!((i.added, i.known), (0, 0));
    assert_eq!(i.error, Some("state_authentication_failed"));
    // The run itself went through, and the damaged file is as it was.
    assert_eq!(s.new, 1);
    assert_eq!(rig.records().len(), before + 3);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
}

#[tokio::test(flavor = "current_thread")]
async fn a_save_that_fails_is_counted_with_a_code_and_the_state_is_still_written() {
    let rig = Rig::indexed("index-save-fails");
    rig.run(&Script::new(vec![
        page(&html(&["one"]), false),
        page(&html(&["two"]), false),
    ]))
    .await
    .unwrap();
    // The temporary file cannot be made: a folder stands in its place.
    std::fs::create_dir(rig.folder().join("index.tmp")).unwrap();
    let before = std::fs::read(rig.folder().join("index")).unwrap();
    rig.at(START + INTERVAL_SECS + 5);
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["one", "more"]), false),
            page(&html(&["two"]), false),
        ]))
        .await
        .unwrap();
    let i = s.index.unwrap();
    assert_eq!(i.error, Some("state_not_regular_file"));
    assert_eq!(i.added, 0, "nothing of this run is in the file");
    assert_eq!(s.new, 1);
    assert_eq!(std::fs::read(rig.folder().join("index")).unwrap(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn a_full_index_drops_its_oldest_pages_and_a_page_too_big_is_refused() {
    // Room for one document. Each new page pushes the older one out.
    let rig = Rig::indexed_with(
        "index-cap",
        Limits {
            docs: 1,
            ..Limits::MAX
        },
    );
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["zebra crossing"]), false),
            page(&html(&["quartz"]), false),
        ]))
        .await
        .unwrap();
    assert_eq!(
        s.index,
        Some(IndexSummary {
            added: 2,
            known: 0,
            refused: 0,
            evicted: 1,
            error: None
        })
    );
    let ix = rig.index().unwrap();
    assert_eq!(ix.len(), 1);
    assert_eq!(ix_hits(&ix, "quartz"), 1);
    assert_eq!(ix_hits(&ix, "zebra"), 0);
    rig.at(START + INTERVAL_SECS + 5);
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["amber"]), false),
            page(&html(&["basalt"]), false),
        ]))
        .await
        .unwrap();
    assert_eq!(s.index.unwrap().evicted, 2);
    assert_eq!(ix_hits(&rig.index().unwrap(), "basalt"), 1);

    // Room for one word: a page of two words fits in no index, so it is refused and the
    // file stays as it was.
    let rig = Rig::indexed_with(
        "index-too-big",
        Limits {
            terms: 1,
            ..Limits::MAX
        },
    );
    rig.run(&Script::new(vec![
        page(&html(&["amber"]), false),
        page(&html(&["amber"]), false),
    ]))
    .await
    .unwrap();
    let before = std::fs::read_to_string(rig.folder().join("index")).unwrap();
    rig.at(START + INTERVAL_SECS + 5);
    let s = rig
        .run(&Script::new(vec![
            page(&html(&["basalt quartz"]), false),
            page(&html(&["amber"]), false),
        ]))
        .await
        .unwrap();
    let i = s.index.unwrap();
    assert_eq!((i.added, i.refused, i.evicted), (0, 1, 0), "{i:?}");
    assert_eq!(
        std::fs::read_to_string(rig.folder().join("index")).unwrap(),
        before
    );
}

/// Forty words of 60 bytes, all starting with `p`: long words fill the file before the word
/// and pair caps.
fn long_words(p: char) -> String {
    (0..40)
        .map(|i| format!("{p}{i:0>59}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test(flavor = "current_thread")]
async fn an_index_file_over_its_cap_drops_the_oldest_pages_before_the_save() {
    // The file of two pages (the monitor has two sources), to set a cap that holds three
    // pages and not four.
    let two = || {
        Script::new(vec![
            page(&long_words('a'), false),
            page(&long_words('x'), false),
        ])
    };
    let probe = Rig::indexed("index-file-probe");
    probe.run(&two()).await.unwrap();
    let cap = std::fs::metadata(probe.folder().join("index"))
        .unwrap()
        .len()
        * 3
        / 2;

    let rig = Rig::indexed_file_cap("index-file-cap", cap);
    rig.run(&two()).await.unwrap();
    rig.at(START + INTERVAL_SECS + 5);
    let s = rig
        .run(&Script::new(vec![
            page(&long_words('b'), false),
            page(&long_words('c'), false),
        ]))
        .await
        .unwrap();
    assert_eq!(
        s.index,
        Some(IndexSummary {
            added: 2,
            known: 0,
            refused: 0,
            evicted: 1,
            error: None
        })
    );
    assert!(std::fs::metadata(rig.folder().join("index")).unwrap().len() <= cap);
    let ix = rig.index().unwrap();
    assert_eq!(ix.len(), 3);
    let first = |p: char| ix_hits(&ix, &format!("{p}{:0>59}", 0));
    assert_eq!(first('a'), 0, "the oldest page went");
    assert_eq!((first('x'), first('b'), first('c')), (1, 1, 1));
}

/// A cap that not even an empty index fits: the save stops with `state_too_large` and writes no
/// file. Without the empty-index stop the loop would remove nothing forever.
#[tokio::test(flavor = "current_thread")]
async fn a_file_cap_below_an_empty_index_fails_the_save_and_ends() {
    let rig = Rig::indexed_file_cap("index-file-tiny", 10);
    let s = rig
        .run(&Script::new(vec![
            page(&long_words('a'), false),
            page(&long_words('b'), false),
        ]))
        .await
        .unwrap();
    let i = s.index.unwrap();
    assert_eq!(
        (i.added, i.evicted, i.error),
        (0, 0, Some("state_too_large"))
    );
    assert!(!rig.folder().join("index").exists());
}

// ---------------------------------------------------------------------------------------------
// Retention (control DAT-06). The rules are in `watch_retention.rs`.

/// 2090-01-01T00:00:00Z, the `expires` of the engagement of this rig.
const EXPIRES: u64 = 3_786_912_000;

/// The loop, on a paused tokio clock: it records the expiry on the first run, deletes the state
/// once the clock of the run passes the end plus the retention, and makes no new folder.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn the_loop_purges_an_expired_engagement_without_a_restart() {
    let rig = Rig::new("retloop");
    let fetcher = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    let folders = || std::fs::read_dir(&rig.dir).unwrap().count();
    let steps = async {
        while fetcher.calls() < 2 || !rig.folder().join("expiry").exists() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        // Past the window, not yet past the retention of 90 days.
        rig.at(EXPIRES + 89 * 86_400);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(folders(), 1);
        rig.at(EXPIRES + 90 * 86_400 + 1);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(folders(), 0);
    };
    tokio::select! {
        code = rig.the_loop(&fetcher) => panic!("the loop stopped: {code}"),
        () = steps => {}
    }
    assert_eq!(fetcher.calls(), 2);
}

/// The loop makes the record of a folder that is already overdue. It keeps the folder for a
/// day by the clock of the run, and then purges it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn the_loop_holds_an_overdue_folder_for_a_day_after_it_made_its_record() {
    let rig = Rig::new("retheld");
    let fetcher = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    rig.run(&fetcher).await.unwrap();
    let folder = rig.folder();
    std::fs::remove_file(folder.join("expiry")).unwrap();
    let first = EXPIRES + 91 * 86_400;
    rig.at(first);
    let steps = async {
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(folder.join("expiry").exists());
        rig.at(first + 86_399);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(folder.join("salt").exists());
        rig.at(first + 86_400);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(!folder.exists());
    };
    tokio::select! {
        code = rig.the_loop(&fetcher) => panic!("the loop stopped: {code}"),
        () = steps => {}
    }
}

/// The first run of a new engagement leaves the record, so a replaced `engagement.toml` still
/// finds the numbers.
#[tokio::test(flavor = "current_thread")]
async fn the_first_run_records_the_expiry_of_the_engagement() {
    let rig = Rig::new("retrecord");
    let fetcher = Script::new(vec![
        page(&html(&["a one"]), false),
        page(&html(&["b one"]), false),
    ]);
    rig.run(&fetcher).await.unwrap();
    let root = RootKey::from_hex(&rig.key).unwrap();
    let (id, expiry) = StateReader::new(&rig.dir)
        .expiry(&root, &rig.folder())
        .unwrap()
        .unwrap();
    assert_eq!(id.as_str(), ENGAGEMENT);
    assert_eq!(expiry, Expiry::of(&rig.engagement));
}
