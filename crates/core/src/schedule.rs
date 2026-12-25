//! Scheduler of the watcher (plan 12, task P5-5).
//!
//! [`due`] answers one question for every monitor of one engagement: may it run now? It reads no
//! clock and no random source. The caller passes the time, a seed and the run history, and does
//! the run itself (see [`crate::monitor::run`]). The same inputs give the same answer.
//!
//! # Rules
//!
//! | Rule | How it holds |
//! |---|---|
//! | Jitter | The next run of a monitor is `interval` after its last run, moved by up to `jitter_percent` of the interval in either direction. The shift is a keyed hash of the seed, the monitor and the last run, so it is stable between calls and not guessable without the engagement key. Fixed polling times are a fingerprint, so a jitter below [`MIN_JITTER_PERCENT`] is refused. |
//! | Gap between runs | A monitor never runs twice within `run_gap_secs`, whatever the jitter says. |
//! | Gap between requests to one host | No two runs that list the same source host start within `host_gap_secs`, also across monitors. Monitors that are due together wait for each other, in a fixed order. |
//! | Daily budget | A run costs one request per source. The requests of the last [`WINDOW_SECS`] seconds, counted back from `now`, plus the new run, stay within the budget. The window is rolling, so a reset at midnight cannot let two days of requests go out in a short time. |
//! | No catch-up | After downtime a monitor is due once. The runs it missed are counted in [`Action::RunNow::skipped`] and are never replayed. The next run is one interval after the run that was made. |
//! | Scope | A monitor runs only when [`Monitor::check_scope`] says so: inside the dates of its engagement, with a mode, subject and intent the engagement allows. That includes the fixed limits of plan 8.3. |
//!
//! # History
//!
//! One [`RunRecord`] per run that was started, kept by the caller for one engagement. Keep the
//! last [`WINDOW_SECS`] seconds and the latest run of each monitor. A monitor with no record is
//! treated as never run and is due now. A record is counted as made at the start of the run, and
//! one request per source host.
//!
//! # Limits
//!
//! - The run history has no stored form yet, and nothing calls this module.
//! - A record dated after `now` (the clock went back) is trusted. The monitor waits for it, which
//!   is slow and never a burst.
//! - The gap between requests inside one run belongs to the network limiter, not to this module.
//! - A run that fails at once still counts: the request budget errs on the side of waiting.

use std::cmp::Reverse;

use crate::diff::Hash;
use crate::engagement::Engagement;
use crate::grading::Id;
use crate::monitor::{Monitor, RunError, source_hash};
use crate::state::EngagementKeys;

/// Shortest interval between two runs of a monitor.
pub const MIN_INTERVAL_SECS: u64 = 900;
/// Longest interval between two runs of a monitor.
pub const MAX_INTERVAL_SECS: u64 = 30 * 86_400;
/// Smallest jitter, in percent of the interval.
pub const MIN_JITTER_PERCENT: u8 = 10;
/// Largest jitter, in percent of the interval.
pub const MAX_JITTER_PERCENT: u8 = 50;
/// Smallest gap between two runs of one monitor.
pub const MIN_RUN_GAP_SECS: u64 = 300;
/// Smallest gap between two runs that list one source host.
pub const MIN_HOST_GAP_SECS: u64 = 60;
/// Largest daily request budget.
pub const MAX_DAILY_BUDGET: u32 = 10_000;
/// The length of the budget window: one day.
pub const WINDOW_SECS: u64 = 86_400;

/// Why a [`Schedule`] or a [`DailyBudget`] is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    Interval,
    Jitter,
    RunGap,
    HostGap,
    Budget,
}

impl ScheduleError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Interval => "bad_interval",
            Self::Jitter => "bad_jitter",
            Self::RunGap => "bad_run_gap",
            Self::HostGap => "bad_host_gap",
            Self::Budget => "bad_budget",
        }
    }
}

/// The timing of one monitor, as `monitors.toml` will give it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    interval_secs: u64,
    jitter_percent: u8,
    run_gap_secs: u64,
    host_gap_secs: u64,
}

impl Schedule {
    /// The interval is [`MIN_INTERVAL_SECS`] to [`MAX_INTERVAL_SECS`]. The jitter is
    /// [`MIN_JITTER_PERCENT`] to [`MAX_JITTER_PERCENT`]. The run gap is at least
    /// [`MIN_RUN_GAP_SECS`] and at most the interval. The host gap is at least
    /// [`MIN_HOST_GAP_SECS`].
    pub fn new(
        interval_secs: u64,
        jitter_percent: u8,
        run_gap_secs: u64,
        host_gap_secs: u64,
    ) -> Result<Self, ScheduleError> {
        if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&interval_secs) {
            return Err(ScheduleError::Interval);
        }
        if !(MIN_JITTER_PERCENT..=MAX_JITTER_PERCENT).contains(&jitter_percent) {
            return Err(ScheduleError::Jitter);
        }
        if run_gap_secs < MIN_RUN_GAP_SECS || run_gap_secs > interval_secs {
            return Err(ScheduleError::RunGap);
        }
        if host_gap_secs < MIN_HOST_GAP_SECS {
            return Err(ScheduleError::HostGap);
        }
        Ok(Schedule {
            interval_secs,
            jitter_percent,
            run_gap_secs,
            host_gap_secs,
        })
    }

    pub const fn interval_secs(&self) -> u64 {
        self.interval_secs
    }

    /// The most the next run moves from one interval after the last, in either direction.
    pub fn jitter_secs(&self) -> u64 {
        // The interval is at most 30 days, so the product cannot overflow.
        self.interval_secs * u64::from(self.jitter_percent) / 100
    }

    pub const fn run_gap_secs(&self) -> u64 {
        self.run_gap_secs
    }

    pub const fn host_gap_secs(&self) -> u64 {
        self.host_gap_secs
    }
}

/// Requests one engagement may make in any [`WINDOW_SECS`] seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyBudget(u32);

impl DailyBudget {
    /// 1 to [`MAX_DAILY_BUDGET`]. Zero would make every monitor wait for ever without saying so.
    pub fn new(requests: u32) -> Result<Self, ScheduleError> {
        if (1..=MAX_DAILY_BUDGET).contains(&requests) {
            Ok(DailyBudget(requests))
        } else {
            Err(ScheduleError::Budget)
        }
    }

    pub const fn requests(self) -> u32 {
        self.0
    }
}

/// A monitor and its timing.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    pub monitor: &'a Monitor,
    pub schedule: Schedule,
}

/// One run that was started. Hashes and numbers only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    monitor: Id,
    at: u64,
    hosts: Vec<Hash>,
}

impl RunRecord {
    /// A run from its stored parts (`core::runlog::RunStart`): the monitor id, the start time and
    /// the keyed hash of each source host.
    pub fn from_parts(monitor: Id, at: u64, hosts: Vec<Hash>) -> Self {
        RunRecord { monitor, at, hosts }
    }

    /// A run of `monitor` that started at `at`, Unix seconds.
    pub fn new(monitor: &Monitor, keys: &EngagementKeys, at: u64) -> Self {
        RunRecord {
            monitor: monitor.id().clone(),
            at,
            hosts: host_hashes(monitor, keys),
        }
    }

    pub fn monitor(&self) -> &Id {
        &self.monitor
    }

    pub fn at(&self) -> u64 {
        self.at
    }

    /// One request per source.
    pub fn requests(&self) -> u64 {
        self.hosts.len() as u64
    }
}

/// What holds a monitor back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// The interval and the jitter.
    Interval,
    /// The gap between two runs of this monitor.
    RunGap,
    /// A source host was used by a run (of any monitor) less than `host_gap_secs` ago.
    HostGap,
}

impl Wait {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Interval => "interval",
            Self::RunGap => "run_gap",
            Self::HostGap => "host_gap",
        }
    }
}

/// The answer for one monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Run now. `skipped` runs were missed since the planned time, and are not replayed.
    RunNow { skipped: u32 },
    /// Not yet. Ask again at `until`, Unix seconds.
    Wait { until: u64, why: Wait },
    /// Time allows a run, the budget does not. `retry_at` is when the window has room for it, or
    /// `None` when one run needs more requests than the whole budget and can never run.
    OverBudget { retry_at: Option<u64> },
    /// Not allowed: outside the engagement, a fixed limit, or the mode is `person_exposure`, which a monitor never runs.
    Refused(RunError),
}

impl Action {
    /// Fixed code, safe to log.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RunNow { .. } => "run_now",
            Self::Wait { .. } => "wait",
            Self::OverBudget { .. } => "over_budget",
            Self::Refused(e) => e.code(),
        }
    }
}

/// One monitor and what to do with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub monitor: Id,
    pub action: Action,
}

/// The first time the timing rules allow a run. The budget and the scope are not looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Earliest {
    pub at: u64,
    pub why: Wait,
    /// Where the interval and the jitter alone put the run. `0` for a monitor that never ran.
    planned: u64,
}

fn host_hashes(monitor: &Monitor, keys: &EngagementKeys) -> Vec<Hash> {
    monitor
        .sources()
        .iter()
        .map(|s| source_hash(keys, s))
        .collect()
}

/// The shift of one run, from `-jitter_secs` to `+jitter_secs`, as a value from `0` to
/// `2 * jitter_secs`.
fn jitter_offset(keys: &EngagementKeys, seed: u64, monitor: &Id, last: u64, span: u64) -> u64 {
    let mut msg = Vec::with_capacity(16 + monitor.as_str().len());
    msg.extend_from_slice(&seed.to_be_bytes());
    msg.extend_from_slice(&last.to_be_bytes());
    msg.extend_from_slice(monitor.as_str().as_bytes());
    let h = keys.keyed_hash("schedule_jitter", &msg);
    let mut eight = [0u8; 8];
    eight.copy_from_slice(&h[..8]);
    u64::from_be_bytes(eight) % (span + 1)
}

fn earliest_in(
    entry: &Entry<'_>,
    hosts: &[Hash],
    keys: &EngagementKeys,
    history: &[RunRecord],
    seed: u64,
) -> Earliest {
    let id = entry.monitor.id();
    let s = &entry.schedule;
    let last = history
        .iter()
        .filter(|r| &r.monitor == id)
        .map(|r| r.at)
        .max();
    let host_last = history
        .iter()
        .filter(|r| r.hosts.iter().any(|h| hosts.contains(h)))
        .map(|r| r.at)
        .max();

    let jitter = s.jitter_secs();
    let planned = last.map_or(0, |l| {
        let base = l.saturating_add(s.interval_secs - jitter);
        base.saturating_add(jitter_offset(keys, seed, id, l, 2 * jitter))
    });
    let mut out = Earliest {
        at: planned,
        why: Wait::Interval,
        planned,
    };
    if let Some(l) = last {
        let gap = l.saturating_add(s.run_gap_secs);
        if gap > out.at {
            out.at = gap;
            out.why = Wait::RunGap;
        }
    }
    if let Some(h) = host_last {
        let gap = h.saturating_add(s.host_gap_secs);
        if gap > out.at {
            out.at = gap;
            out.why = Wait::HostGap;
        }
    }
    out
}

/// When the timing rules first allow the next run of one monitor, for `onion_status`. It does
/// not look at the budget or the scope, and it assumes no other monitor runs first.
pub fn next_run_at(
    entry: &Entry<'_>,
    keys: &EngagementKeys,
    history: &[RunRecord],
    seed: u64,
) -> Earliest {
    earliest_in(
        entry,
        &host_hashes(entry.monitor, keys),
        keys,
        history,
        seed,
    )
}

/// Says what to do with every entry at `now`. The entries are ordered by their earliest time and
/// then by monitor id, and so is the answer. A monitor that gets [`Action::RunNow`] counts as
/// started for the entries after it, so two monitors with one source host do not both run.
///
/// `keys` and `history` belong to one engagement. A monitor of another engagement is refused.
pub fn due(
    now: u64,
    engagement: &Engagement,
    keys: &EngagementKeys,
    entries: &[Entry<'_>],
    budget: DailyBudget,
    history: &[RunRecord],
    seed: u64,
) -> Vec<Plan> {
    let mut working: Vec<RunRecord> = history.to_vec();
    let mut order: Vec<(u64, &Entry<'_>, Vec<Hash>)> = entries
        .iter()
        .map(|e| {
            let hosts = host_hashes(e.monitor, keys);
            (earliest_in(e, &hosts, keys, history, seed).at, e, hosts)
        })
        .collect();
    order.sort_by(|a, b| (a.0, a.1.monitor.id().as_str()).cmp(&(b.0, b.1.monitor.id().as_str())));

    let call = Call {
        now,
        engagement,
        keys,
        budget,
        seed,
    };
    let mut plans = Vec::with_capacity(entries.len());
    for (_, entry, hosts) in order {
        let action = decide(&call, entry, &hosts, &working);
        if matches!(action, Action::RunNow { .. }) {
            working.push(RunRecord {
                monitor: entry.monitor.id().clone(),
                at: now,
                hosts,
            });
        }
        plans.push(Plan {
            monitor: entry.monitor.id().clone(),
            action,
        });
    }
    plans
}

/// What one call of [`due`] shares between its monitors.
#[derive(Clone, Copy)]
struct Call<'a> {
    now: u64,
    engagement: &'a Engagement,
    keys: &'a EngagementKeys,
    budget: DailyBudget,
    seed: u64,
}

fn decide(c: &Call<'_>, entry: &Entry<'_>, hosts: &[Hash], history: &[RunRecord]) -> Action {
    let Call {
        now,
        engagement,
        keys,
        budget,
        seed,
    } = *c;
    if keys.id() != entry.monitor.engagement() {
        return Action::Refused(RunError::WrongEngagement);
    }
    if let Err(e) = entry.monitor.check_scope(engagement, now) {
        return Action::Refused(e);
    }
    let t = earliest_in(entry, hosts, keys, history, seed);
    if t.at > now {
        return Action::Wait {
            until: t.at,
            why: t.why,
        };
    }

    let need = entry.monitor.sources().len() as u64;
    let cap = u64::from(budget.requests());
    if need > cap {
        return Action::OverBudget { retry_at: None };
    }
    let mut window: Vec<(u64, u64)> = history
        .iter()
        .filter(|r| r.at.saturating_add(WINDOW_SECS) > now)
        .map(|r| (r.at, r.requests()))
        .collect();
    let mut used: u64 = window.iter().map(|(_, n)| n).sum();
    if used + need > cap {
        // Oldest first: the window has room once enough old runs have left it.
        window.sort_by_key(|&(at, _)| Reverse(at));
        let mut retry = 0;
        while used + need > cap {
            let Some((at, n)) = window.pop() else { break };
            used -= n;
            retry = at.saturating_add(WINDOW_SECS);
        }
        return Action::OverBudget {
            retry_at: Some(retry),
        };
    }

    // Whole intervals that passed since the planned time. A run that is late by less than one
    // interval is on time.
    let skipped = if t.planned == 0 {
        0
    } else {
        (now - t.planned) / entry.schedule.interval_secs
    };
    Action::RunNow {
        skipped: u32::try_from(skipped).unwrap_or(u32::MAX),
    }
}
