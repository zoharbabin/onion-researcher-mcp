//! The `watch` service: runs monitors with no model and no client (plan 12, tasks P5-4, P5-5).
//!
//! | Command | What it does |
//! |---|---|
//! | `watch` | The loop. Asks the scheduler (`core::schedule::due`) what to run, runs it, sleeps. Stops on SIGTERM or SIGINT. |
//! | `watch --once <monitor-id>` | One run of one monitor now. The schedule is skipped. The run still counts for the budget and the gaps. |
//! | `watch purge <engagement-id>` | Deletes the state of one engagement (its salt, log, outbox and local index). Needs no key. Separate from every run. |
//!
//! The loop and `--once` also apply the retention time (`retention.rs`).
//!
//! # One run
//!
//! 1. The scope is checked (`Monitor::check_scope`): engagement window, mode, subject, intent.
//!    A refusal ends the run before the network and before any write.
//! 2. The `RunStart` record is written. From here the run counts for the scheduler and the budget,
//!    also if the process dies.
//! 3. Each source is fetched with [`FetchTool::fetch_for_hunt`]: the same path as `onion_fetch`
//!    and `onion_hunt` (policy, denylist, budgets, breaker, sanitizer, redaction, audit line).
//!    The engagement window is checked before every source.
//! 4. The sanitized text is parsed (`core::pageparse`). A cut page is a degraded parse.
//! 5. `core::monitor::run` diffs the pages against the stored state.
//! 6. Outbox lines are written, then one `SourceUpdate` per source. A crash between the two
//!    repeats the outbox lines of that run on the next change, and never loses them.
//!
//! Only this file names the state writer (`state_store_writer_is_named_only_here`). Nothing here
//! prints a host, an address, a URL, a path or a term. Logs carry monitor ids, fixed codes and
//! counts. Audit lines carry the keyed host hash that `AuditLog` makes.

use onion_researcher_core::frame::Source;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onion_researcher_core::audit::{
    AuditKey, ConfigBinding, Digest, HuntFact, Label, Reason, Tool as AuditTool,
};
use onion_researcher_core::coverage::FailReason;
use onion_researcher_core::diff::{self, Hash, RawItem};
use onion_researcher_core::engagement::{Engagement, Redaction as EngRedaction, Subject, Validity};
use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{EVICT_DIVISOR, Index, Limits};
use onion_researcher_core::index_feed::{self, Page};
use onion_researcher_core::monitor::{self, Event, Fetch, Observation, Outcome, source_hash};
use onion_researcher_core::monitors_file::{self, MonitorDef, MonitorsFile, SourceDef};
use onion_researcher_core::pageparse;
use onion_researcher_core::policy::{Mode, Redaction as PolicyRedaction};
use onion_researcher_core::runlog::{self, Record, RunStart};
use onion_researcher_core::sanitize::{self, Sanitized};
use onion_researcher_core::schedule::{self, Action, Entry, RunRecord};
use onion_researcher_core::state::{EngagementKeys, RootKey};
use onion_researcher_core::status::Status;
use onion_researcher_net::remote::Upstream;
use serde_json::{Value, json};

use crate::audit::{AuditLog, Facts, system_clock};
use crate::catalogs::{ReadFail, read_capped};
use crate::config;
use crate::denylist::{self, Snapshot};
use crate::engagement::{EngagementState, engagement_code};
use crate::fetch_tool::{FetchTool, HuntFetch};
use crate::hex::{random_array, sha256};
use crate::index_store::IndexReader;
use crate::mcp::EXIT_SELF_CHECK;
use crate::selfcheck::{self, Gate, Health, Platform, Real, Timing};
use crate::state_store::{StateReader, StoreError, load_root_key};
use crate::state_writer::StateWriter;

mod retention;
pub use retention::{Recorded, Step, Sweep, clock_verified};

const NAME: &str = "watch";
/// Env var that names the state volume folder.
pub const STATE_DIR_ENV: &str = "ONION_STATE_DIR";
/// Env var that names the file with the root key of the state.
pub const STATE_KEY_FILE_ENV: &str = "ONION_STATE_KEY_FILE";
/// Env var: how many seconds `--once` waits for the canary before it gives up (1 to 600).
pub const CANARY_WAIT_ENV: &str = "ONION_WATCH_CANARY_WAIT_SECS";
const DEFAULT_CANARY_WAIT_SECS: u64 = 60;

/// Exit codes. `0` is also the answer to a stop by signal in the loop.
pub const EXIT_OK: u8 = 0;
/// A write or a read of the state failed, or a run could not finish.
pub const EXIT_FAILED: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
/// The run was refused: engagement missing, not started, expired, or the scope does not allow
/// the monitor. Nothing was fetched.
pub const EXIT_REFUSED: u8 = 3;
/// Tor was not ready in time. Nothing was fetched and nothing was written.
pub const EXIT_TOR_NOT_READY: u8 = 4;
/// The loop stopped because every source of a run failed on this side's budget (the session
/// budget of `policy.toml` lasts as long as the process). A restart gives a new budget, so the
/// compose file restarts the service on failure.
pub const EXIT_BUDGET: u8 = 5;
/// A signal stopped a run. The state is consistent.
pub const EXIT_INTERRUPTED: u8 = 75;
const EXIT_CONFIG: u8 = 78;

/// Longest sleep of the loop between two looks at the schedule.
const MAX_SLEEP_SECS: u64 = 60;
/// Sleep when the scheduler has no time to name (nothing is due and nothing waits).
const IDLE_SLEEP_SECS: u64 = 30;
/// Sleep while Tor is not ready.
const NOT_READY_SLEEP_SECS: u64 = 1;
/// How many waits for a held lock one log append, or all the outbox lines of one run, may use,
/// and how long one is.
const LOCK_WAITS: u32 = 49;
const LOCK_WAIT: Duration = Duration::from_millis(100);
/// Longest text of one field in the outbox, in characters.
const OUTBOX_FIELD_CHARS: usize = 200;

// ---------------------------------------------------------------- arguments

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Loop,
    Once(Id),
    Purge(Id),
}

/// `[]`, `--once <id>` or `purge <id>`. Anything else is `None`.
pub fn parse_args(args: &[String]) -> Option<Command> {
    match args {
        [] => Some(Command::Loop),
        [flag, id] if flag == "--once" => Id::new(id).map(Command::Once),
        [verb, id] if verb == "purge" => Id::new(id).map(Command::Purge),
        _ => None,
    }
}

const USAGE: &str =
    "usage: onion-researcher-mcp watch [--once <monitor-id> | purge <engagement-id>]";

// ---------------------------------------------------------------- the fetch seam

/// How a run reads a page. The shipped one is [`ToolFetcher`]. Tests also use a fake that
/// stops a run between the fetch and the write.
pub trait Fetcher {
    /// False while Tor is not usable. The loop then waits, and `--once` refuses.
    fn ready(&self) -> bool;

    /// A fixed code when no run may start: `block` mode with no denylist to rely on. A run is
    /// then refused before it writes anything, so no source is reported as down.
    fn blocked(&self) -> Option<&'static str> {
        None
    }

    /// True when `host` is on the abuse denylist and the mode is `tag`: the outbox lines of its
    /// source carry the tag. The default says no, as in `block` mode.
    fn denylisted(&self, _host: &str) -> bool {
        false
    }

    /// True when the clock at `now` may be trusted to delete expired data. No default: a
    /// fetcher that says yes by mistake deletes data.
    fn clock_verified(&self, now: u64) -> bool;

    fn fetch(
        &self,
        url: &str,
        now: u64,
        redact: PolicyRedaction,
    ) -> impl Future<Output = Result<HuntFetch, &'static str>>;
}

/// The one fetch path of the server.
pub struct ToolFetcher {
    pub tool: FetchTool,
    pub health: Arc<Health>,
    /// The build time of this binary, when it has one.
    pub build_epoch: Option<u64>,
}

impl Fetcher for ToolFetcher {
    fn ready(&self) -> bool {
        self.health.gate() == Gate::Open
    }

    fn blocked(&self) -> Option<&'static str> {
        self.tool.blocks_all().then_some(denylist::WARN_UNTRUSTED)
    }

    fn denylisted(&self, host: &str) -> bool {
        self.tool.is_denylisted(host)
    }

    fn clock_verified(&self, now: u64) -> bool {
        clock_verified(&self.health, self.build_epoch, now)
    }

    async fn fetch(
        &self,
        url: &str,
        now: u64,
        redact: PolicyRedaction,
    ) -> Result<HuntFetch, &'static str> {
        self.tool
            .fetch_for_hunt(url, now, redact, false)
            .await
            .map_err(|_| "fetch_internal")
    }
}

// ---------------------------------------------------------------- the store

/// The state of one engagement: read side, write side and the root key.
pub struct Store {
    reader: StateReader,
    writer: StateWriter,
    index_reader: IndexReader,
    root: RootKey,
    id: Id,
    /// `[watch] local_index` of `monitors.toml`.
    local_index: bool,
    /// Caps of the index a run loads. The hard caps unless a test lowers them.
    index_limits: Limits,
    /// The `engagement.toml` this process read. Retention stops when the file changes.
    engagement_file: Option<PathBuf>,
    /// Per folder, what the last trim saw.
    trimmed: Mutex<HashMap<PathBuf, retention::Trimmed>>,
    /// The folders whose record this process made and that are not yet judged, or are kept.
    held: Mutex<HashMap<PathBuf, retention::Mark>>,
    /// Runs before each wait for a held lock. For tests.
    on_wait: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>, root: RootKey, id: Id) -> Self {
        let dir = dir.into();
        Store {
            reader: StateReader::new(dir.clone()),
            writer: StateWriter::new(dir.clone()),
            index_reader: IndexReader::new(dir),
            root,
            id,
            local_index: false,
            index_limits: Limits::MAX,
            engagement_file: None,
            trimmed: Mutex::default(),
            held: Mutex::default(),
            on_wait: None,
        }
    }

    /// Turns the local index on: every page a run reads is added to the saved index of the
    /// engagement (plan 10.4). Off unless the operator sets `[watch] local_index`.
    #[must_use]
    pub fn with_local_index(mut self, on: bool) -> Self {
        self.local_index = on;
        self
    }

    pub const fn local_index(&self) -> bool {
        self.local_index
    }

    /// Lowers the caps of the index (documents, words, pairs). For tests: the real caps need
    /// 200000 documents.
    #[must_use]
    pub fn with_index_limits(mut self, limits: Limits) -> Self {
        self.index_limits = limits.lowered();
        self.index_reader = self.index_reader.with_limits(limits);
        self
    }

    /// Reads the saved index (an empty one when there is none yet), lets `change` edit it, and
    /// saves it when `change` returns `true`, all under the lock of the engagement. So no other
    /// process saves between the read and the write: a second writer gets `state_locked`. A
    /// damaged file is an error and is never replaced. Returns what `change` gave and how many
    /// documents the size cap removed.
    pub fn update_index<T>(
        &self,
        change: impl FnOnce(&mut Index) -> (bool, T),
    ) -> Result<(T, usize), Fail> {
        self.update_index_of(&self.id, change)
    }

    fn update_index_of<T>(
        &self,
        id: &Id,
        change: impl FnOnce(&mut Index) -> (bool, T),
    ) -> Result<(T, usize), Fail> {
        let lock = self.writer.lock_index(&self.root, id).map_err(store_fail)?;
        let mut index = match self.index_reader.read(&self.root, id) {
            Ok(Some(ix)) => ix,
            Ok(None) => Index::with_limits(self.index_limits),
            Err(e) => return Err(Fail::Broken(e.code())),
        };
        let (save, out) = change(&mut index);
        let mut evicted = 0;
        if save {
            evicted = self.fit(&mut index);
            lock.replace(&index.to_bytes()).map_err(store_fail)?;
        }
        Ok((out, evicted))
    }

    /// Removes the oldest documents, in rounds of [`EVICT_DIVISOR`], until the sealed file
    /// fits its cap. An empty index is kept as it is: the writer refuses it if even that is too
    /// big. Returns how many went.
    fn fit(&self, index: &mut Index) -> usize {
        let mut evicted = 0;
        while !index.is_empty() && !self.writer.index_fits(index.to_bytes().len()) {
            evicted += index.evict_oldest((index.len() / EVICT_DIVISOR).max(1));
        }
        evicted
    }

    /// Seals and saves `index`. Long words can make the file pass its 96 MiB cap before the
    /// word and pair caps are reached, so the oldest documents go first, in rounds of
    /// [`EVICT_DIVISOR`], until the file fits. Returns how many went.
    pub fn save_index(&self, index: &mut Index) -> Result<usize, Fail> {
        let evicted = self.fit(index);
        self.writer
            .replace_index(&self.root, &self.id, &index.to_bytes())
            .map_err(store_fail)?;
        Ok(evicted)
    }

    /// Lowers the cap of the saved index file. For tests: the real cap is 96 MiB.
    #[must_use]
    pub fn with_max_index_bytes(mut self, bytes: u64) -> Self {
        self.writer = self.writer.with_max_index_bytes(bytes);
        self
    }

    /// Lowers the outbox cap. For tests: the real cap is 16 MiB.
    #[must_use]
    pub fn with_max_outbox_bytes(mut self, bytes: u64) -> Self {
        self.writer = self.writer.with_max_outbox_bytes(bytes);
        self
    }

    /// Lowers the log cap. For tests: the real cap is 64 MiB.
    #[must_use]
    pub fn with_max_log_bytes(mut self, bytes: u64) -> Self {
        self.writer = self.writer.with_max_log_bytes(bytes);
        self
    }

    /// `f` runs before each wait for a held lock. For tests: they act as the holder there.
    #[must_use]
    pub fn with_on_wait(mut self, f: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_wait = Some(Box::new(f));
        self
    }

    pub fn keys(&self) -> Result<EngagementKeys, Fail> {
        self.writer
            .engagement_keys(&self.root, &self.id)
            .map_err(store_fail)
    }

    /// Every record of the log, decoded. A record that is not ours is an error: nothing is
    /// skipped. The read has no anchor, so a cut at a record boundary or a roll back is not seen.
    pub fn records(&self) -> Result<Vec<Record>, Fail> {
        let (_, raw) = self
            .reader
            .read(&self.root, &self.id, None)
            .map_err(store_fail)?;
        raw.iter()
            .map(|r| runlog::decode(&r.payload).map_err(|e| Fail::Broken(e.code())))
            .collect()
    }

    /// A failed append stops the loop, so a held lock is waited for.
    pub fn append(&self, record: &Record) -> Result<(), Fail> {
        let payload = runlog::encode(record).map_err(|e| Fail::Broken(e.code()))?;
        let mut waits = LOCK_WAITS;
        self.when_free(&mut waits, || {
            self.writer
                .append(&self.root, &self.id, &payload, None)
                .map(|_| ())
        })
    }

    /// Adds the lines of one run to the outbox and returns how many could not be written. A line
    /// that is not written now is never written: the state moves on. So a held lock is waited
    /// for. The waits are shared by all lines: `watch` has one thread and sees no stop signal
    /// while it waits. Past them, each line is still tried once.
    pub fn outbox(&self, lines: &[String]) -> usize {
        let mut waits = LOCK_WAITS;
        let mut failed = 0;
        for line in lines {
            let write = || self.writer.append_outbox(&self.id, line.as_bytes());
            failed += usize::from(self.when_free(&mut waits, write).is_err());
        }
        failed
    }

    /// Runs `write` again while another holder has the lock, as long as `waits` are left: a trim
    /// or a `--once` beside the loop holds it for a moment.
    fn when_free(
        &self,
        waits: &mut u32,
        mut write: impl FnMut() -> Result<(), StoreError>,
    ) -> Result<(), Fail> {
        loop {
            match write() {
                Err(StoreError::Locked) if *waits > 0 => {
                    *waits -= 1;
                    if let Some(f) = &self.on_wait {
                        f();
                    }
                    pause(LOCK_WAIT);
                }
                result => return result.map_err(store_fail),
            }
        }
    }
}

/// Blocks for `wait` on a futex. The seccomp profile of `watch` refuses the system call of the
/// standard sleep, and the standard library panics on that.
fn pause(wait: Duration) {
    let until = Instant::now() + wait;
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        std::thread::park_timeout(left);
    }
}

fn store_fail(e: StoreError) -> Fail {
    Fail::Broken(e.code())
}

/// Why a run did not finish. The code is fixed text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// Not allowed to run. Nothing was fetched.
    Refused(&'static str),
    /// The state or the run failed.
    Broken(&'static str),
    /// Tor was not ready.
    NotReady,
}

impl Fail {
    pub const fn code(self) -> &'static str {
        match self {
            Fail::Refused(c) | Fail::Broken(c) => c,
            Fail::NotReady => "tor_not_ready",
        }
    }

    pub const fn exit(self) -> u8 {
        match self {
            Fail::Refused(_) => EXIT_REFUSED,
            Fail::Broken(_) => EXIT_FAILED,
            Fail::NotReady => EXIT_TOR_NOT_READY,
        }
    }
}

// ---------------------------------------------------------------- one run

/// Counts of one run. No text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub sources: usize,
    pub answered: usize,
    pub new: usize,
    pub changed: usize,
    pub removed: usize,
    pub down: usize,
    pub up: usize,
    pub degraded: usize,
    /// Sources that could not be read because a budget of this side was used up.
    pub budget_failed: usize,
    /// Outbox lines that could not be written. The state was written.
    pub outbox_failed: usize,
    /// What the run did to the local index. `None` when the index is off.
    pub index: Option<IndexSummary>,
}

/// Counts of the local index step of a run. No text. A failure of this step never fails the run:
/// the index is derived data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexSummary {
    /// Pages added as new documents.
    pub added: usize,
    /// Pages already in the index.
    pub known: usize,
    /// Pages the index refused: too big for an empty index, still too big after the bounded
    /// rounds of eviction, or the host was not a valid address.
    pub refused: usize,
    /// Old documents removed, oldest first, to make room for new pages or to fit the file cap.
    /// Counted only when the run saved the index.
    pub evicted: usize,
    /// A fixed code when the index could not be read or saved. The saved file is as it was.
    pub error: Option<&'static str>,
}

/// A page a run read, kept for the local index.
struct Seen {
    host: String,
    source: Hash,
    content: Digest,
    text: Sanitized,
}

/// What a run needs. The clock is injected: tests pass a fixed one.
pub struct Runner<'a, F: Fetcher> {
    pub fetcher: &'a F,
    pub store: &'a Store,
    pub audit: &'a AuditLog,
    pub audit_key: &'a AuditKey,
    pub engagement: &'a Engagement,
    pub mode: Mode,
    pub clock: &'a dyn Fn() -> u64,
}

impl<F: Fetcher> Runner<'_, F> {
    /// One run of `def`. `skipped` is the count of runs the scheduler says were missed.
    pub async fn run_monitor(&self, def: &MonitorDef, skipped: u32) -> Result<Summary, Fail> {
        let monitor = def.monitor();
        let now = (self.clock)();
        monitor
            .check_scope(self.engagement, now)
            .map_err(|e| Fail::Refused(e.code()))?;
        if let Some(code) = self.fetcher.blocked() {
            return Err(Fail::Refused(code));
        }
        let hunt = hunt_fact(self.engagement, def, next_run_number());
        let keys = self.store.keys()?;
        // The folder is there now, so its expiry is recorded from the first run on.
        if let Err(f) = self.store.record_expiry(self.engagement) {
            eprintln!("{NAME}: retention record failed reason={}", f.code());
        }
        let records = self.store.records()?;
        let prev = runlog::replay(&records, monitor.id()).map_err(|e| Fail::Broken(e.code()))?;
        let hosts: Vec<Hash> = monitor
            .sources()
            .iter()
            .map(|a| source_hash(&keys, a))
            .collect();
        self.store.append(&Record::RunStart(RunStart {
            monitor: monitor.id().clone(),
            at: now,
            skipped,
            hosts,
        }))?;

        let redact = policy_redaction(self.engagement.redaction());
        let mut observed: Vec<Observation> = Vec::new();
        let mut raw: Vec<Vec<RawItem>> = Vec::new();
        let mut seen: Vec<Seen> = Vec::new();
        for src in def.sources() {
            // The window may close while a run goes on (ENG-01).
            let at = (self.clock)();
            if !matches!(self.engagement.check(at), Validity::Active { .. }) {
                return Err(Fail::Refused("engagement_ended_mid_run"));
            }
            let (fetch, items, page) = self.read_source(src, &keys, at, redact, hunt).await?;
            raw.push(items);
            seen.extend(page);
            observed.push(Observation {
                source: src.address().clone(),
                fetch,
            });
        }

        let outcome = monitor::run(
            self.engagement,
            monitor,
            &keys,
            self.audit_key,
            &prev,
            &observed,
            now,
        )
        .map_err(|e| Fail::Broken(e.code()))?;
        let mut summary = summarize(&outcome, def.sources().len());
        summary.budget_failed = observed
            .iter()
            .filter(|o| matches!(o.fetch, Fetch::Failed(FailReason::Budget)))
            .count();

        // The outbox first: a crash after it and before the state repeats lines, and never
        // loses them.
        let tagged = |h: &str| self.fetcher.denylisted(h);
        let lines = outbox_lines(self.engagement, def, &keys, &outcome, &raw, now, &tagged);
        summary.outbox_failed = self.store.outbox(&lines);
        for u in runlog::updates(&prev, &outcome, monitor, &keys, now) {
            self.store.append(&Record::SourceUpdate(u))?;
        }
        if self.store.local_index() {
            summary.index = Some(self.feed_index(&keys, &seen, now));
        }
        Ok(summary)
    }

    /// Adds the pages of this run to the saved index. Last, after the state is written: a
    /// failure here is counted and never undoes or fails the run. The file is replaced only when
    /// a page was added, so a run of unchanged pages writes nothing.
    fn feed_index(&self, keys: &EngagementKeys, seen: &[Seen], now: u64) -> IndexSummary {
        let mut out = IndexSummary::default();
        if seen.is_empty() {
            return out;
        }
        let pages: Vec<Page<'_>> = seen
            .iter()
            .map(|s| Page {
                host: &s.host,
                source: &s.source,
                content: &s.content,
                text: &s.text,
            })
            .collect();
        // Read, add and save under one lock, so a trim of another process is not undone.
        let mut fed = None;
        let saved = self.store.update_index(|index| {
            let got = index_feed::feed(index, keys, &pages, index_feed::day_of(now));
            // Only a run that adds a page saves. Documents removed for a page that was then
            // refused are kept only when that save happens, and counted only then.
            let save = got.added > 0;
            fed = Some(got);
            (save, ())
        });
        if let Some(fed) = &fed {
            out.known = fed.known;
            out.refused = fed.full + fed.refused;
        }
        match (saved, fed) {
            (Ok(((), evicted)), Some(fed)) if fed.added > 0 => {
                out.added = fed.added;
                out.evicted = fed.evicted + evicted;
            }
            // The file is as it was: nothing of this run is in it.
            (Err(f), _) => out.error = Some(f.code()),
            _ => {}
        }
        out
    }

    /// One source: the fetch, the audit line, the parse. Returns what `monitor::run` takes and
    /// the raw items (for the outbox text).
    async fn read_source(
        &self,
        src: &SourceDef,
        keys: &EngagementKeys,
        now: u64,
        redact: PolicyRedaction,
        hunt: Option<HuntFact>,
    ) -> Result<(Fetch, Vec<RawItem>, Option<Seen>), Fail> {
        let got = self
            .fetcher
            .fetch(&src.url(), now, redact)
            .await
            .map_err(Fail::Broken)?;
        let mut facts: Facts = got.facts;
        facts.hunt = hunt;
        let (status, reason) = (facts.status, facts.reason);
        // The fetch lines of a watcher say `onion_fetch`: the session is its own, and `hunt`
        // names the monitor mode and the engagement.
        self.audit.call(AuditTool::Fetch, self.mode, facts);
        let Some(page) = got.page else {
            return Ok((Fetch::Failed(fail_reason(status, reason)), Vec::new(), None));
        };
        // The index takes every page that was read, also a cut one or one that does not parse:
        // it is a finding aid, not a diff. The text is sanitized again, as the index asks.
        let seen = self.store.local_index().then(|| Seen {
            host: page
                .final_host
                .clone()
                .unwrap_or_else(|| src.address().host().to_owned()),
            source: source_hash(keys, src.address()),
            content: page.content,
            text: sanitize::sanitize(&page.text, sha256),
        });
        // A cut page would report the missing items as removed.
        if page.truncated {
            return Ok((Fetch::Failed(FailReason::ParserDegraded), Vec::new(), seen));
        }
        match pageparse::parse(src.parser(), &page.text) {
            Err(_) => Ok((Fetch::Failed(FailReason::ParserDegraded), Vec::new(), seen)),
            Ok(parsed) => Ok((
                Fetch::Page {
                    content: page.content,
                    items: parsed.items.clone(),
                    parser_warnings: parsed.warnings,
                    intentionally_empty: src.may_be_empty(),
                },
                parsed.items,
                seen,
            )),
        }
    }
}

fn fail_reason(status: Option<Status>, reason: Option<&'static str>) -> FailReason {
    match (status, reason) {
        (Some(Status::RefusedPolicy), Some(r)) if r.starts_with("budget_") => FailReason::Budget,
        (Some(s), _) => FailReason::Status(s),
        (None, _) => FailReason::Status(Status::HttpError),
    }
}

fn policy_redaction(r: EngRedaction) -> PolicyRedaction {
    match r {
        EngRedaction::Strict => PolicyRedaction::Strict,
        EngRedaction::Standard => PolicyRedaction::Standard,
    }
}

/// The number of a run in this process, from 1. Every fetch line of one run carries it, so a
/// reader can tell two runs apart in the audit trail.
fn next_run_number() -> u32 {
    static RUNS: AtomicU32 = AtomicU32::new(0);
    RUNS.fetch_add(1, Ordering::Relaxed).saturating_add(1)
}

fn hunt_fact(e: &Engagement, def: &MonitorDef, run: u32) -> Option<HuntFact> {
    let m = def.monitor();
    Some(HuntFact {
        mode: Reason::new(m.mode().code()),
        engagement: Label::new(e.id())?,
        engagement_sha256: e.file_hash(),
        // The monitors file names the subject by the operator's label. The trail gets the opaque
        // id. A subject that is not in the file has no line.
        subject: Label::new(e.operator_subject(m.subject().as_str())?.id())?,
        run,
        // A monitor reads operator subjects only, and `person_exposure` is never unattended.
        declared: false,
        person_run: false,
        result: None,
    })
}

fn summarize(o: &Outcome, sources: usize) -> Summary {
    let mut s = Summary {
        sources,
        answered: o.coverage.answered(),
        ..Summary::default()
    };
    for e in &o.events {
        match e {
            Event::Item { change, .. } => match change {
                diff::Change::New(_) => s.new += 1,
                diff::Change::Changed { .. } => s.changed += 1,
                diff::Change::Removed(_) => s.removed += 1,
            },
            Event::SourceDown { .. } => s.down += 1,
            Event::SourceUp { .. } => s.up += 1,
            Event::ParserDegraded { .. } => s.degraded += 1,
        }
    }
    s
}

// ---------------------------------------------------------------- the outbox

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// The text of one field: lossy UTF-8, control characters as spaces, cut at a character count.
fn field_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(OUTBOX_FIELD_CHARS)
        .collect()
}

/// JSON lines for the item and flag events of a run. A new or changed item carries the
/// sanitized, redacted text of its fields (cut). A removed item carries its key hash only: its
/// text is not kept anywhere. `source_n` is the place of the source in the monitor.
fn outbox_lines(
    e: &Engagement,
    def: &MonitorDef,
    keys: &EngagementKeys,
    outcome: &Outcome,
    raw: &[Vec<RawItem>],
    at: u64,
    tagged: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let m = def.monitor();
    let mut out = Vec::new();
    // The file names the subject by a label, which can hold a term. The outbox gets the opaque
    // id. A scope check has passed before a run, so the subject is there: the early return is
    // not reached, and it only keeps an unwrap out.
    let Some(subject_id) = e.operator_subject(m.subject().as_str()).map(Subject::id) else {
        return out;
    };
    for (n, addr) in m.sources().iter().enumerate() {
        let sh = source_hash(keys, addr);
        let items = raw.get(n).map_or(&[][..], Vec::as_slice);
        // The parser's keys can repeat across lines only by a counter suffix, so each maps once.
        let by_key: HashMap<Hash, &RawItem> = items
            .iter()
            .map(|r| (diff::item_key(keys, &sh, &r.key), r))
            .collect();
        for ev in outcome.events.iter().filter(|ev| *ev.source() == sh) {
            let mut v = json!({
                "v": 2,
                "at": at,
                "engagement": e.id(),
                "monitor": m.id().as_str(),
                "mode": m.mode().code(),
                "subject": subject_id,
                "source": hex(&sh),
                "source_n": n,
            });
            let map = v.as_object_mut();
            let Some(map) = map else { continue };
            // In `tag` mode a source on the abuse denylist says so on every line.
            if tagged(addr.host()) {
                map.insert("denylisted".into(), json!(true));
            }
            match ev {
                Event::Item { change, .. } => {
                    map.insert("item".into(), json!(hex(&change.key())));
                    match change {
                        diff::Change::New(i) => {
                            map.insert("event".into(), json!("item_new"));
                            map.insert("fields".into(), fields_json(by_key.get(&i.key)));
                        }
                        diff::Change::Changed { item, fields } => {
                            map.insert("event".into(), json!("item_changed"));
                            let names: Vec<&str> = fields.iter().map(Id::as_str).collect();
                            map.insert("changed".into(), json!(names));
                            map.insert("fields".into(), fields_json(by_key.get(&item.key)));
                        }
                        diff::Change::Removed(_) => {
                            map.insert("event".into(), json!("item_removed"));
                        }
                    }
                }
                Event::SourceDown { .. } => {
                    map.insert("event".into(), json!("source_down"));
                }
                Event::SourceUp { .. } => {
                    map.insert("event".into(), json!("source_up"));
                }
                Event::ParserDegraded { .. } => {
                    map.insert("event".into(), json!("parser_degraded"));
                }
            }
            out.push(v.to_string());
        }
    }
    out
}

/// The field text of one item. Every value is network text, so each one sits inside the untrusted
/// markers, with one fresh nonce for the line. Without a nonce no text is written: the fields are
/// empty, never unframed.
fn fields_json(raw: Option<&&RawItem>) -> Value {
    let mut m = serde_json::Map::new();
    let Some(r) = raw else {
        return Value::Object(m);
    };
    let Ok(nonce) = crate::hex::random_hex(16) else {
        return Value::Object(m);
    };
    for (name, value) in &r.fields {
        if let Ok(f) = crate::fetch_tool::framed(&field_text(value), &nonce, Source::MonitorField) {
            m.insert(name.as_str().to_owned(), f);
        }
    }
    Value::Object(m)
}

// ---------------------------------------------------------------- the loop

/// What one look at the schedule did.
#[derive(Debug, Default)]
pub struct Tick {
    /// Monitors that ran, with their summary or their failure.
    pub ran: Vec<(Id, Result<Summary, Fail>)>,
    /// Unix seconds when the scheduler wants to be asked again, if it said so.
    pub next: Option<u64>,
    /// Monitors the scheduler refused, with the fixed code.
    pub refused: Vec<(Id, &'static str)>,
}

impl<F: Fetcher> Runner<'_, F> {
    /// One look at the schedule: runs every monitor that is due, one after the other. No run is
    /// made up for a missed time: the scheduler counts missed runs and says "run now" once.
    pub async fn tick(&self, file: &MonitorsFile, seed: u64) -> Result<Tick, Fail> {
        let now = (self.clock)();
        // Monitors of another engagement are not ours: the scheduler would refuse them.
        let defs: Vec<&MonitorDef> = file
            .monitors()
            .iter()
            .filter(|d| d.monitor().engagement().as_str() == self.engagement.id())
            .collect();
        // Outside the window nothing is read or written: a purged engagement must not get a new
        // folder.
        if !matches!(self.engagement.check(now), Validity::Active { .. }) {
            let refused = defs
                .iter()
                .filter_map(|d| {
                    let e = d.monitor().check_scope(self.engagement, now).err()?;
                    Some((d.monitor().id().clone(), e.code()))
                })
                .collect();
            return Ok(Tick {
                refused,
                ..Tick::default()
            });
        }
        let keys = self.store.keys()?;
        let records = self.store.records()?;
        let history: Vec<RunRecord> = runlog::history(&records, now);
        let entries: Vec<Entry<'_>> = defs
            .iter()
            .map(|d| Entry {
                monitor: d.monitor(),
                schedule: d.schedule(),
            })
            .collect();
        let plans = schedule::due(
            now,
            self.engagement,
            &keys,
            &entries,
            file.settings().budget,
            &history,
            seed,
        );
        let mut tick = Tick::default();
        for p in plans {
            match p.action {
                Action::RunNow { skipped } => {
                    // Listed as refused, so the loop logs it once and not at every tick.
                    if let Some(code) = self.fetcher.blocked() {
                        tick.refused.push((p.monitor, code));
                        continue;
                    }
                    let Some(def) = defs.iter().find(|d| d.monitor().id() == &p.monitor) else {
                        continue;
                    };
                    let r = self.run_monitor(def, skipped).await;
                    let stop = matches!(r, Err(Fail::Broken(_)));
                    tick.ran.push((p.monitor, r));
                    if stop {
                        break;
                    }
                }
                Action::Wait { until, .. } => {
                    tick.next = Some(tick.next.map_or(until, |n| n.min(until)));
                }
                Action::OverBudget { retry_at } => {
                    if let Some(t) = retry_at {
                        tick.next = Some(tick.next.map_or(t, |n| n.min(t)));
                    }
                    tick.refused.push((p.monitor, "over_budget"));
                }
                Action::Refused(e) => tick.refused.push((p.monitor, e.code())),
            }
        }
        Ok(tick)
    }
}

/// True when a run had sources and every one of them failed on a budget of this side.
fn budget_used_up(s: &Summary) -> bool {
    s.sources > 0 && s.budget_failed == s.sources
}

/// The refusals to log: those whose code is new for the monitor. `last` holds what was logged
/// the time before. A monitor that is allowed again is dropped from it, so a later refusal is
/// logged again. This keeps a loop that is refused for days from writing a line every tick.
fn new_refusals(
    last: &mut HashMap<Id, &'static str>,
    now: &[(Id, &'static str)],
) -> Vec<(Id, &'static str)> {
    let fresh: Vec<(Id, &'static str)> = now
        .iter()
        .filter(|(id, code)| last.get(id) != Some(code))
        .cloned()
        .collect();
    last.retain(|id, _| now.iter().any(|(r, _)| r == id));
    for (id, code) in &fresh {
        last.insert(id.clone(), code);
    }
    fresh
}

/// Seconds to sleep after a tick at `now`: until the scheduler's time, but never less than 1
/// and never more than [`MAX_SLEEP_SECS`].
pub fn sleep_secs(now: u64, next: Option<u64>) -> u64 {
    match next {
        Some(t) => t.saturating_sub(now).clamp(1, MAX_SLEEP_SECS),
        None => IDLE_SLEEP_SECS,
    }
}

// ---------------------------------------------------------------- start up

/// The real binary: the real platform.
pub fn run(args: &[String]) -> ExitCode {
    run_with(Real, args)
}

/// Starts the watcher with `platform` as the source of the self-check facts. Tests pass their
/// own through `mcp-harness`.
pub fn run_with<P: Platform>(platform: P, args: &[String]) -> ExitCode {
    let Some(cmd) = parse_args(args) else {
        eprintln!("{NAME}: {USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{NAME}: runtime: {}", e.kind());
            return ExitCode::from(EXIT_FAILED);
        }
    };
    if let Command::Purge(id) = &cmd {
        return purge(id);
    }
    ExitCode::from(rt.block_on(serve(platform, cmd)))
}

fn state_dir() -> Result<PathBuf, &'static str> {
    match std::env::var_os(STATE_DIR_ENV) {
        Some(v) if !v.is_empty() => Ok(PathBuf::from(v)),
        _ => Err("state_dir_unset"),
    }
}

fn purge(id: &Id) -> ExitCode {
    let dir = match state_dir() {
        Ok(d) => d,
        Err(c) => {
            eprintln!("{NAME}: refusing to start: {c}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    match StateWriter::new(dir).purge(id) {
        Ok(true) => {
            eprintln!("{NAME}: purged the state of engagement {}", id.as_str());
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("{NAME}: nothing to purge for engagement {}", id.as_str());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{NAME}: purge failed: {}", e.code());
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn canary_wait() -> Duration {
    let secs = std::env::var(CANARY_WAIT_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| (1..=600).contains(n))
        .unwrap_or(DEFAULT_CANARY_WAIT_SECS);
    Duration::from_secs(secs)
}

/// The inputs that every command needs, read once at start.
struct Setup {
    policy_mode: Mode,
    policy: onion_researcher_core::policy::Policy,
    proxy: Upstream,
    engagement: Box<Engagement>,
    file: MonitorsFile,
    store: Store,
    audit: Arc<AuditLog>,
    denylist: Arc<Snapshot>,
}

fn config_error(code: &str) -> u8 {
    eprintln!("{NAME}: refusing to start: {code}");
    EXIT_CONFIG
}

fn load_setup() -> Result<Setup, u8> {
    let dir = config::config_dir(std::env::var_os(config::CONFIG_DIR_ENV));
    let cfg = config::load(&dir).map_err(|e| {
        eprintln!("{NAME}: refusing to start: {e}");
        EXIT_CONFIG
    })?;
    // No upstream, no run: there is no other path. The shipped service has no network and uses
    // the socket of the `net` service.
    let proxy = match config::upstream_from_env(
        std::env::var_os(config::SOCKS_ADDR_ENV),
        std::env::var_os(config::NET_SOCKET_ENV),
    ) {
        Ok(Some(p)) => p,
        Ok(None) => return Err(config_error("upstream_unset")),
        Err(e) => {
            eprintln!("{NAME}: {e}");
            return Err(config_error("upstream_invalid"));
        }
    };
    let engagement = match EngagementState::load(&dir) {
        EngagementState::Loaded(e) => e,
        EngagementState::Absent => return Err(config_error("no_engagement")),
        EngagementState::Invalid { code, .. } => {
            return Err(config_error(&engagement_code(code)));
        }
    };
    let bytes = match read_capped(&dir.join("monitors.toml"), monitors_file::MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(ReadFail::Missing) => return Err(config_error("no_monitors_file")),
        Err(ReadFail::TooLarge) => return Err(config_error("monitors_too_large")),
        Err(ReadFail::Other) => return Err(config_error("monitors_unreadable")),
    };
    let file = MonitorsFile::parse(&bytes).map_err(|e| {
        match e.line() {
            Some(l) => eprintln!(
                "{NAME}: refusing to start: {} at {} line {l}",
                e.code(),
                e.path()
            ),
            None => eprintln!("{NAME}: refusing to start: {} at {}", e.code(), e.path()),
        }
        EXIT_CONFIG
    })?;
    let state = state_dir().map_err(config_error)?;
    let key_path = match std::env::var_os(STATE_KEY_FILE_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => return Err(config_error("state_key_file_unset")),
    };
    let root = load_root_key(&key_path).map_err(|e| config_error(e.code()))?;
    let eid = Id::new(engagement.id()).ok_or_else(|| config_error("engagement_id_form"))?;
    let audit = AuditLog::from_os(system_clock(), Box::new(std::io::stderr())).map_err(|e| {
        eprintln!("{NAME}: {e}");
        EXIT_FAILED
    })?;
    let deny_dir = denylist::dir(std::env::var_os(denylist::DIR_ENV), &dir);
    let denylist = match Snapshot::load(&deny_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "{NAME}: WARNING: no denylist snapshot loaded ({}), set it up (README, \"Denylist setup\")",
                e.code()
            );
            Snapshot::none()
        }
    }
    .with_mode(cfg.policy.denylist_mode());
    if denylist.tag_active() {
        eprintln!("{NAME}: {}", denylist::TAG_MODE_NOTICE);
    }
    if denylist.blocks_all() {
        eprintln!("{NAME}: WARNING: {}", denylist::BLOCK_NO_LIST_NOTICE);
    }
    if let Some(line) = denylist.startup_notice(audit.now_ms() / 1000) {
        eprintln!("{NAME}: WARNING: {line}");
    }
    // The start event comes first, as in `mcp`: `audit-verify` refuses a trail that does not begin
    // with it. The image digests and the build time are not known here and read `unknown`.
    audit.start(
        cfg.policy.mode(),
        ConfigBinding {
            policy: cfg.policy_sha256.as_deref().and_then(Digest::from_hex),
            engagement: Some(engagement.file_hash()),
            monitors: Some(file.file_hash()),
            ..ConfigBinding::default()
        },
        Some(denylist.fact(audit.now_ms() / 1000)),
    );
    if denylist.tag_active() {
        audit.session_decision(cfg.policy.mode(), denylist::TAG_MODE_ON);
    }
    let local_index = file.settings().local_index;
    Ok(Setup {
        policy_mode: cfg.policy.mode(),
        policy: cfg.policy,
        proxy,
        engagement,
        file,
        store: Store::new(state, root, eid)
            .with_local_index(local_index)
            .with_engagement_file(dir.join(crate::engagement::FILE)),
        audit: Arc::new(audit),
        denylist: Arc::new(denylist),
    })
}

async fn serve<P: Platform>(platform: P, cmd: Command) -> u8 {
    let s = match load_setup() {
        Ok(s) => s,
        Err(code) => return code,
    };
    let health = Arc::new(Health::new());
    let tool = match FetchTool::with_denylist(
        &s.policy,
        Some(s.proxy),
        Arc::clone(&health),
        Arc::clone(&s.denylist),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{NAME}: {e}");
            return EXIT_FAILED;
        }
    };
    let key_bytes = match random_array::<32>() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{NAME}: {e}");
            return EXIT_FAILED;
        }
    };
    let audit_key = AuditKey::from_bytes(key_bytes);
    let startup = selfcheck::run_startup(&platform, Some(s.proxy), true).await;
    health.set_startup(startup);
    s.audit
        .self_check(s.policy_mode, health.results(), "startup");
    if !startup.startup_ok() {
        for item in startup.failed() {
            eprintln!("{NAME}: self-check failed: {}", item.code());
        }
        eprintln!("{NAME}: refusing to start: the startup self-check did not pass");
        s.audit.end(s.policy_mode);
        return EXIT_SELF_CHECK;
    }
    let platform = Arc::new(platform);
    let canary = tokio::spawn(selfcheck::canary_loop(
        platform,
        Some(s.proxy),
        Arc::clone(&health),
        Arc::clone(&s.audit),
        s.policy_mode,
        Timing::default(),
    ));
    let fetcher = ToolFetcher {
        tool,
        health: Arc::clone(&health),
        build_epoch: retention::compiled_epoch(),
    };
    let audit = Arc::clone(&s.audit);
    let clock = move || audit.now_ms() / 1000;
    let runner = Runner {
        fetcher: &fetcher,
        store: &s.store,
        audit: &s.audit,
        audit_key: &audit_key,
        engagement: &s.engagement,
        mode: s.policy_mode,
        clock: &clock,
    };
    let code = match cmd {
        Command::Once(id) => once(&runner, &s.file, &id).await,
        Command::Loop => run_loop(&runner, &s.file).await,
        Command::Purge(_) => EXIT_USAGE,
    };
    canary.abort();
    s.audit.end(s.policy_mode);
    code
}

/// Resolves on SIGTERM or SIGINT. Never resolves if the handlers cannot be set.
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

fn log_run(id: &Id, r: &Result<Summary, Fail>) {
    match r {
        Ok(s) => eprintln!(
            "{NAME}: run monitor={} sources={} answered={} new={} changed={} removed={} down={} up={} degraded={} outbox_failed={}{}",
            id.as_str(),
            s.sources,
            s.answered,
            s.new,
            s.changed,
            s.removed,
            s.down,
            s.up,
            s.degraded,
            s.outbox_failed,
            index_text(s.index)
        ),
        Err(f) => eprintln!(
            "{NAME}: run failed monitor={} reason={}",
            id.as_str(),
            f.code()
        ),
    }
}

/// The index part of the run line: empty when the index is off.
fn index_text(i: Option<IndexSummary>) -> String {
    match i {
        None => String::new(),
        Some(i) => format!(
            " index_added={} index_known={} index_refused={} index_evicted={} index_error={}",
            i.added,
            i.known,
            i.refused,
            i.evicted,
            i.error.unwrap_or("none")
        ),
    }
}

/// False when Tor is still not ready at `deadline`. `None` after a stop signal.
async fn wait_ready<F: Fetcher>(
    runner: &Runner<'_, F>,
    deadline: tokio::time::Instant,
) -> Option<bool> {
    while !runner.fetcher.ready() {
        if tokio::time::Instant::now() >= deadline {
            return Some(false);
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
            () = stop_signal() => return None,
        }
    }
    Some(true)
}

async fn once<F: Fetcher>(runner: &Runner<'_, F>, file: &MonitorsFile, id: &Id) -> u8 {
    let deadline = tokio::time::Instant::now() + canary_wait();
    // Retention first: it applies also when the run is refused below. It waits for the canary
    // only when there is data whose age the clock must be trusted for.
    let mut swept = runner.sweep();
    if swept.waiting {
        if wait_ready(runner, deadline).await.is_none() {
            return EXIT_INTERRUPTED;
        }
        swept = runner.sweep();
    }
    runner.report_sweep(&swept, &mut Sweep::default());
    let Some(def) = file.monitor(id.as_str()) else {
        eprintln!(
            "{NAME}: refused monitor={} reason=unknown_monitor",
            id.as_str()
        );
        return EXIT_REFUSED;
    };
    // An expired engagement is refused before the wait for Tor, and reads nothing. Only the
    // retention sweep above may have waited for the canary.
    let now = (runner.clock)();
    if let Err(e) = def.monitor().check_scope(runner.engagement, now) {
        eprintln!(
            "{NAME}: refused monitor={} reason={}",
            id.as_str(),
            e.code()
        );
        return EXIT_REFUSED;
    }
    if let Some(code) = runner.fetcher.blocked() {
        eprintln!("{NAME}: refused monitor={} reason={code}", id.as_str());
        return EXIT_REFUSED;
    }
    match wait_ready(runner, deadline).await {
        None => return EXIT_INTERRUPTED,
        Some(false) => {
            eprintln!(
                "{NAME}: refused monitor={} reason={}",
                id.as_str(),
                Fail::NotReady.code()
            );
            return EXIT_TOR_NOT_READY;
        }
        Some(true) => {}
    }
    let r = tokio::select! {
        r = runner.run_monitor(def, 0) => r,
        () = stop_signal() => {
            eprintln!("{NAME}: stopped by a signal during the run of monitor={}", id.as_str());
            return EXIT_INTERRUPTED;
        }
    };
    log_run(id, &r);
    match r {
        Ok(_) => EXIT_OK,
        Err(f) => f.exit(),
    }
}

/// The loop. Returns the exit code: `EXIT_OK` after a signal, `EXIT_FAILED` when the state breaks,
/// `EXIT_BUDGET` when a run could read no source for lack of budget. Public so a test can run it
/// with a scripted fetcher and a clock it controls.
pub async fn run_loop<F: Fetcher>(runner: &Runner<'_, F>, file: &MonitorsFile) -> u8 {
    let seed = match random_array::<8>() {
        Ok(b) => u64::from_be_bytes(b),
        Err(e) => {
            eprintln!("{NAME}: {e}");
            return EXIT_FAILED;
        }
    };
    eprintln!("{NAME}: loop started, monitors={}", file.monitors().len());
    let mut last_refusal: HashMap<Id, &'static str> = HashMap::new();
    let mut was_ready = true;
    let mut last_sweep = Sweep::default();
    loop {
        // Before the tick, and also while Tor is down or the engagement has ended.
        runner.report_sweep(&runner.sweep(), &mut last_sweep);
        let ready = runner.fetcher.ready();
        if ready != was_ready {
            eprintln!("{NAME}: tor_ready={ready}");
            was_ready = ready;
        }
        let wait = if ready {
            let step = tokio::select! {
                r = runner.tick(file, seed) => r,
                () = stop_signal() => {
                    eprintln!("{NAME}: stopped by a signal during a run");
                    return EXIT_OK;
                }
            };
            match step {
                Err(f) => {
                    eprintln!("{NAME}: tick failed reason={}", f.code());
                    return f.exit();
                }
                Ok(t) => {
                    for (id, r) in &t.ran {
                        log_run(id, r);
                    }
                    for (id, code) in new_refusals(&mut last_refusal, &t.refused) {
                        eprintln!("{NAME}: refused monitor={} reason={code}", id.as_str());
                    }
                    if t.ran.iter().any(|(_, r)| matches!(r, Err(Fail::Broken(_)))) {
                        return EXIT_FAILED;
                    }
                    // Nothing can be read until the budget is new, and nothing renews it in
                    // this process. Stop with a code that makes the container restart.
                    if t.ran
                        .iter()
                        .any(|(_, r)| matches!(r, Ok(s) if budget_used_up(s)))
                    {
                        eprintln!("{NAME}: stopping reason=session_budget_used_up");
                        return EXIT_BUDGET;
                    }
                    sleep_secs((runner.clock)(), t.next)
                }
            }
        } else {
            NOT_READY_SLEEP_SECS
        };
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(wait)) => {}
            () = stop_signal() => {
                eprintln!("{NAME}: stopped by a signal");
                return EXIT_OK;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn arguments() {
        assert_eq!(parse_args(&[]), Some(Command::Loop));
        assert_eq!(
            parse_args(&s(&["--once", "mon-a"])),
            Id::new("mon-a").map(Command::Once)
        );
        assert_eq!(
            parse_args(&s(&["purge", "eng-1"])),
            Id::new("eng-1").map(Command::Purge)
        );
        // Known-false: each is a usage error.
        for bad in [
            vec!["--once"],
            vec!["--once", "MON"],
            vec!["--once", ""],
            vec!["--once", "a", "b"],
            vec!["purge"],
            vec!["purge", "a b"],
            vec!["--loop"],
            vec!["once", "mon-a"],
            vec!["mon-a"],
        ] {
            assert_eq!(parse_args(&s(&bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn a_refusal_is_logged_once_until_it_changes_or_clears() {
        let a = Id::new("mon-a").unwrap();
        let b = Id::new("mon-b").unwrap();
        let mut last = HashMap::new();
        let ids = |v: Vec<(Id, &'static str)>| {
            v.into_iter()
                .map(|(i, c)| (i.as_str().to_owned(), c))
                .collect::<Vec<_>>()
        };
        let first = new_refusals(&mut last, &[(a.clone(), "x"), (b.clone(), "y")]);
        assert_eq!(
            ids(first),
            vec![("mon-a".to_owned(), "x"), ("mon-b".to_owned(), "y")]
        );
        // The same again: nothing.
        assert!(new_refusals(&mut last, &[(a.clone(), "x"), (b.clone(), "y")]).is_empty());
        // One code changes: only that one.
        let changed = new_refusals(&mut last, &[(a.clone(), "x"), (b.clone(), "z")]);
        assert_eq!(ids(changed), vec![("mon-b".to_owned(), "z")]);
        // `a` is allowed for a tick, then refused again: logged again.
        assert!(new_refusals(&mut last, &[(b.clone(), "z")]).is_empty());
        let back = new_refusals(&mut last, &[(a.clone(), "x"), (b, "z")]);
        assert_eq!(ids(back), vec![("mon-a".to_owned(), "x")]);
        assert!(new_refusals(&mut last, &[]).is_empty());
        assert!(last.is_empty());
    }

    #[test]
    fn sleep_is_bounded() {
        assert_eq!(sleep_secs(100, None), IDLE_SLEEP_SECS);
        assert_eq!(sleep_secs(100, Some(100)), 1);
        assert_eq!(sleep_secs(100, Some(50)), 1);
        assert_eq!(sleep_secs(100, Some(110)), 10);
        assert_eq!(sleep_secs(100, Some(100_000)), MAX_SLEEP_SECS);
        assert_eq!(sleep_secs(u64::MAX, Some(0)), 1);
    }

    #[test]
    fn field_text_is_one_line_and_cut() {
        assert_eq!(field_text(b"a\nb\tc\x00d"), "a b c d");
        let long = "x".repeat(500);
        assert_eq!(
            field_text(long.as_bytes()).chars().count(),
            OUTBOX_FIELD_CHARS
        );
        // Multi byte text is cut on a character, never inside one.
        let multi = "é".repeat(500);
        assert_eq!(
            field_text(multi.as_bytes()).chars().count(),
            OUTBOX_FIELD_CHARS
        );
        assert!(field_text(&[0xff, 0xfe]).contains('\u{fffd}'));
    }

    #[test]
    fn a_failed_fetch_maps_to_a_reason() {
        assert_eq!(
            fail_reason(Some(Status::RefusedPolicy), Some("budget_requests")),
            FailReason::Budget
        );
        assert_eq!(
            fail_reason(Some(Status::RefusedPolicy), Some("not_allowed")),
            FailReason::Status(Status::RefusedPolicy)
        );
        assert_eq!(
            fail_reason(Some(Status::Timeout), None),
            FailReason::Status(Status::Timeout)
        );
        assert_eq!(
            fail_reason(None, None),
            FailReason::Status(Status::HttpError)
        );
    }

    #[test]
    fn exit_codes_are_distinct_per_kind() {
        assert_eq!(Fail::Refused("x").exit(), EXIT_REFUSED);
        assert_eq!(Fail::Broken("x").exit(), EXIT_FAILED);
        assert_eq!(Fail::NotReady.exit(), EXIT_TOR_NOT_READY);
        assert_eq!(EXIT_BUDGET, 5);
    }

    #[test]
    fn every_run_gets_its_own_number_from_one() {
        let (a, b) = (next_run_number(), next_run_number());
        assert!(a >= 1 && b == a + 1, "{a} {b}");
    }

    #[test]
    fn the_budget_stop_needs_sources_and_every_one_of_them_failed_on_the_budget() {
        let run = |sources, budget_failed| Summary {
            sources,
            budget_failed,
            ..Summary::default()
        };
        assert!(budget_used_up(&run(2, 2)));
        assert!(budget_used_up(&run(1, 1)));
        assert!(!budget_used_up(&run(2, 1)));
        assert!(!budget_used_up(&run(2, 0)));
        // No source at all is not "every source failed".
        assert!(!budget_used_up(&run(0, 0)));
    }
}
