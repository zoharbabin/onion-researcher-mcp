//! What a reader sees of the monitor run log (plan 12, task P5-6). Pure code: no file, no key, no
//! clock. The server decrypts the log (`StateReader`), decodes it ([`runlog::decode`]) and hands
//! the records here.
//!
//! The stored records hold hashes, counts, ids and fixed codes, never page text. So a view holds
//! none either: an item is its keyed hash and the names of the fields that changed. The text of
//! an item is only in the plain-text outbox that the operator reads on the host.
//!
//! # Runs and the cursor
//!
//! A run is a [`RunStart`] and the [`SourceUpdate`] records that follow it for the same monitor.
//! The run number counts every `RunStart` of the engagement log from 1, in log order. It is the
//! cursor: [`findings`] gives the runs above `since` in ascending order, and `next_since` is the
//! number to pass next. A purge empties the log, so the numbers start again from 1.
//!
//! An update joins the latest run of its monitor. Two runs of one monitor that overlap (the loop
//! and `watch --once` together, see the limits) can put an update into the wrong run. An update
//! with no run, for a source the run does not list, or a second update for one source of a run is
//! counted in [`Findings::unattributed`] and not shown.
//!
//! # Coverage of a run
//!
//! | Source state in the run | Counts as |
//! |---|---|
//! | an update with `read` | answered |
//! | an update without `read` (failed fetch, budget, breaker, degraded parse) | failed |
//! | no update (the run is still going, or it stopped) | not recorded |
//!
//! `outcome` follows the hunt rule ([`HuntOutcome`]): any event gives `results`. With none, no
//! source read gives `could_not_look`, every source read in full gives `nothing_found`, and
//! anything else `partly_read`. `complete` is true only when every listed source was recorded and
//! read, with no parser warning. A run is never `nothing_found` while a source is missing.
//!
//! # Caps
//!
//! A call returns at most [`MAX_RUNS`] runs and [`MAX_EVENTS`] events (the caller may ask for
//! less). Whole runs only: a run that does not fit is left for the next call, except the first
//! run of a call, which is shown with its events cut (`events_cut`) so a call always moves on.
//!
//! A cut is recoverable. Events of a run are counted in order, source by source. `events_offset`
//! skips that many events of the first run of the call. When the first run is cut,
//! [`Findings::next_events_offset`] is the offset that shows the next events, and `next_since`
//! is the number before that run, so the same query with these two values shows the rest. Any
//! other run is shown whole, so only the first run of a call is ever cut. When the offset is
//! past the last event, the run shows no events and is not cut.
//!
//! # The cursor when nothing matches
//!
//! A call that shows no run returns the latest run number of the log (or the old `since_run`
//! when that is higher), so the next call asks only for runs that came after this one.
//!
//! # Overdue
//!
//! [`health`] says per monitor when its next run must start at the latest: the last run, plus the
//! interval, plus the jitter, plus a grace of half an interval (at least [`MIN_GRACE_SECS`]). A
//! monitor with no run counts from `baseline` (the caller gives the start of the engagement).
//! Past that time the monitor is overdue by the difference. The deadline does not know about the
//! daily budget or the host gap, so a monitor that waits for them may show as overdue: that is a
//! warning to look, not a verdict.

use crate::coverage::HuntOutcome;
use crate::diff::Hash;
use crate::grading::Id;
use crate::monitor::Event;
use crate::runlog::{Record, RunStart, SourceUpdate};

/// Runs a call returns when the caller names no number.
pub const DEFAULT_RUNS: usize = 10;
/// Most runs one call returns.
pub const MAX_RUNS: usize = 50;
/// Events a call returns when the caller names no number.
pub const DEFAULT_EVENTS: usize = 100;
/// Most events one call returns.
pub const MAX_EVENTS: usize = 500;
/// Largest `events_offset`. A run holds at most a few thousand events.
pub const MAX_EVENTS_OFFSET: usize = 100_000;
/// Smallest grace after the latest expected start of a run.
pub const MIN_GRACE_SECS: u64 = 900;

/// Where a read starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Since {
    /// From the first run.
    Beginning,
    /// Runs with a number above this one.
    Run(u64),
    /// Runs that started after this Unix second.
    At(u64),
}

/// What to read. The caps are clamped inside [`findings`]: 1 to [`MAX_RUNS`] runs and 1 to
/// [`MAX_EVENTS`] events.
#[derive(Clone, Copy, Debug)]
pub struct Query<'a> {
    /// Only this monitor. The run numbers do not change.
    pub monitor: Option<&'a Id>,
    pub since: Since,
    pub max_runs: usize,
    pub max_events: usize,
    /// Events of the first run to skip, up to [`MAX_EVENTS_OFFSET`].
    pub events_offset: usize,
}

/// One listed source in one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceView {
    /// Place of the source in the monitor, from 0.
    pub n: usize,
    /// The keyed hash of the host. It is the same in every run of the engagement.
    pub source: Hash,
    /// False when the run wrote no update for this source.
    pub recorded: bool,
    /// Parser warnings when the run read the page, `None` when it did not.
    pub read: Option<u32>,
    pub failures: u32,
    pub down: bool,
    pub degraded: bool,
    /// Every event of the source in this run.
    pub events_total: usize,
    /// The events that are shown, at most `events_total`.
    pub events: Vec<Event>,
}

/// One run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunView {
    pub number: u64,
    pub monitor: Id,
    /// Unix seconds.
    pub at: u64,
    /// Runs the schedule missed before this one. Counted, never made up.
    pub skipped: u32,
    pub sources: Vec<SourceView>,
    pub tried: usize,
    pub answered: usize,
    /// Recorded and not read.
    pub failed: usize,
    pub not_recorded: usize,
    pub parser_warnings: u64,
    pub outcome: HuntOutcome,
    pub complete: bool,
    pub events_total: usize,
    /// More events of this run wait after the last one shown.
    pub events_cut: bool,
    /// Events skipped before the first one shown (`events_offset`, first run of a call only).
    pub events_skipped: usize,
}

/// The answer to a [`Query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Findings {
    pub runs: Vec<RunView>,
    /// Runs in the log, whatever the query.
    pub runs_in_log: u64,
    /// Runs that match the monitor and `since`.
    pub runs_matching: usize,
    /// Pass this as `since` to go on. The last run shown, the run before it when it is cut, or the
    /// latest run of the log (at least the old `since`) when none is shown.
    pub next_since: u64,
    /// Pass this as `events_offset` with `next_since` when the first run is cut.
    pub next_events_offset: Option<usize>,
    /// More matching runs wait after the last one shown, or the first run is cut.
    pub more: bool,
    /// Updates that could not be joined to a run.
    pub unattributed: usize,
}

pub(crate) struct Build {
    pub(crate) start: RunStart,
    pub(crate) number: u64,
    pub(crate) updates: Vec<Option<SourceUpdate>>,
}

pub(crate) fn runs_of(records: &[Record]) -> (Vec<Build>, usize) {
    let mut runs: Vec<Build> = Vec::new();
    let mut unattributed = 0;
    for r in records {
        match r {
            Record::RunStart(s) => runs.push(Build {
                number: runs.len() as u64 + 1,
                updates: vec![None; s.hosts.len()],
                start: s.clone(),
            }),
            Record::SourceUpdate(u) => {
                let slot = runs
                    .iter_mut()
                    .rev()
                    .find(|b| b.start.monitor == u.monitor)
                    .and_then(|b| {
                        let at = b.start.hosts.iter().position(|h| *h == u.source)?;
                        Some(&mut b.updates[at])
                    });
                match slot {
                    Some(slot) if slot.is_none() => *slot = Some(u.clone()),
                    _ => unattributed += 1,
                }
            }
        }
    }
    (runs, unattributed)
}

fn view(b: &Build) -> RunView {
    let sources: Vec<SourceView> = b
        .start
        .hosts
        .iter()
        .zip(&b.updates)
        .enumerate()
        .map(|(n, (source, u))| match u {
            Some(u) => SourceView {
                n,
                source: *source,
                recorded: true,
                read: u.read,
                failures: u.failures,
                down: u.down,
                degraded: u.degraded,
                events_total: u.events.len(),
                events: u.events.clone(),
            },
            None => SourceView {
                n,
                source: *source,
                recorded: false,
                read: None,
                failures: 0,
                down: false,
                degraded: false,
                events_total: 0,
                events: Vec::new(),
            },
        })
        .collect();
    let tried = sources.len();
    let answered = sources.iter().filter(|s| s.read.is_some()).count();
    let not_recorded = sources.iter().filter(|s| !s.recorded).count();
    let failed = tried - answered - not_recorded;
    let parser_warnings: u64 = sources.iter().filter_map(|s| s.read).map(u64::from).sum();
    let events_total: usize = sources.iter().map(|s| s.events_total).sum();
    let complete = tried > 0 && answered == tried && parser_warnings == 0;
    let outcome = if events_total > 0 {
        HuntOutcome::Results
    } else if answered == 0 {
        HuntOutcome::CouldNotLook
    } else if complete {
        HuntOutcome::NothingFound
    } else {
        HuntOutcome::PartlyRead
    };
    RunView {
        number: b.number,
        monitor: b.start.monitor.clone(),
        at: b.start.at,
        skipped: b.start.skipped,
        sources,
        tried,
        answered,
        failed,
        not_recorded,
        parser_warnings,
        outcome,
        complete,
        events_total,
        events_cut: false,
        events_skipped: 0,
    }
}

/// Skips `skip` events, then keeps `keep`, in source order. Returns how many are shown.
fn cut_events(run: &mut RunView, mut skip: usize, mut keep: usize) -> usize {
    let mut shown = 0;
    for s in &mut run.sources {
        let n = skip.min(s.events.len());
        s.events.drain(..n);
        skip -= n;
        run.events_skipped += n;
        if s.events.len() > keep {
            s.events.truncate(keep);
            run.events_cut = true;
        }
        keep -= s.events.len();
        shown += s.events.len();
    }
    shown
}

/// The runs that match `q`, oldest first, within the caps. See the module docs.
pub fn findings(records: &[Record], q: &Query<'_>) -> Findings {
    let max_runs = q.max_runs.clamp(1, MAX_RUNS);
    let max_events = q.max_events.clamp(1, MAX_EVENTS);
    let offset = q.events_offset.min(MAX_EVENTS_OFFSET);
    let (builds, unattributed) = runs_of(records);
    let runs_in_log = builds.len() as u64;
    let matching: Vec<&Build> = builds
        .iter()
        .filter(|b| q.monitor.is_none_or(|m| *m == b.start.monitor))
        .filter(|b| match q.since {
            Since::Beginning => true,
            Since::Run(n) => b.number > n,
            Since::At(t) => b.start.at > t,
        })
        .collect();
    let mut runs: Vec<RunView> = Vec::new();
    let mut left = max_events;
    for b in &matching {
        // A cut run ends the call: the caller goes on inside it.
        if runs.len() == max_runs || runs.last().is_some_and(|r| r.events_cut) {
            break;
        }
        let mut v = view(b);
        if !runs.is_empty() && v.events_total > left {
            break;
        }
        // The offset belongs to the first run of the call.
        let skip = if runs.is_empty() { offset } else { 0 };
        left -= cut_events(&mut v, skip, left);
        runs.push(v);
    }
    // The first run is the only one that can be cut. The caller goes on inside it.
    let cut_first = runs.first().filter(|r| r.events_cut);
    let next_events_offset = cut_first
        .map(|r| r.events_skipped + r.sources.iter().map(|s| s.events.len()).sum::<usize>());
    let next_since = match (cut_first, runs.last(), q.since) {
        (Some(r), _, _) => r.number.saturating_sub(1),
        (None, Some(r), _) => r.number,
        (None, None, Since::Run(n)) => n.max(runs_in_log),
        (None, None, _) => runs_in_log,
    };
    Findings {
        more: matching.len() > runs.len() || cut_first.is_some(),
        runs_matching: matching.len(),
        runs,
        runs_in_log,
        next_since,
        next_events_offset,
        unattributed,
    }
}

// ---------------------------------------------------------------- overdue

/// The timing of one monitor, from `monitors.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timing {
    pub monitor: Id,
    pub interval_secs: u64,
    pub jitter_secs: u64,
}

/// The grace after the latest expected start: half an interval, and at least [`MIN_GRACE_SECS`].
pub const fn grace_secs(interval_secs: u64) -> u64 {
    let half = interval_secs / 2;
    if half > MIN_GRACE_SECS {
        half
    } else {
        MIN_GRACE_SECS
    }
}

/// One monitor against its schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    pub monitor: Id,
    /// Start of the latest run. `None`: no run in the log.
    pub last_run_at: Option<u64>,
    /// The time by which the next run must have started.
    pub due_by: u64,
    /// Seconds past `due_by`. `None` when the monitor is on time.
    pub overdue_secs: Option<u64>,
}

/// Every monitor of `timings`, in that order. `baseline` is the time to count from for a monitor
/// that never ran.
pub fn health(timings: &[Timing], records: &[Record], baseline: u64, now: u64) -> Vec<Health> {
    timings
        .iter()
        .map(|t| {
            let last_run_at = records
                .iter()
                .filter_map(|r| match r {
                    Record::RunStart(s) if s.monitor == t.monitor => Some(s.at),
                    _ => None,
                })
                .max();
            let due_by = last_run_at
                .unwrap_or(baseline)
                .saturating_add(t.interval_secs)
                .saturating_add(t.jitter_secs)
                .saturating_add(grace_secs(t.interval_secs));
            Health {
                monitor: t.monitor.clone(),
                last_run_at,
                due_by,
                overdue_secs: now.checked_sub(due_by).filter(|s| *s > 0),
            }
        })
        .collect()
}

/// The lower-case hex of a hash.
pub fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
#[path = "monitor_view_tests.rs"]
mod tests;
