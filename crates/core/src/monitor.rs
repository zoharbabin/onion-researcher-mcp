//! One monitor run as a pure function (plan 12, task P5-2).
//!
//! [`run`] takes the engagement, the monitor definition, the state of the last run and what the
//! caller fetched. It returns the new state, the changes and a coverage report. It reads no
//! file, no clock and no network. The caller fetches, parses and stores.
//!
//! # Scope
//!
//! The run refuses before it looks at any page unless all of these hold:
//!
//! | Check | Refusal |
//! |---|---|
//! | the monitor and the keys belong to this engagement | [`RunError::WrongEngagement`] |
//! | `Engagement::authorize_operator` allows the mode, subject and intent at `now` | [`RunError::Refused`] |
//! | the grant needs no human per run | [`RunError::NeedsApproval`]: nobody is there to approve an unattended run |
//! | every observation is for a listed source, once | [`RunError::UnlistedSource`], [`RunError::DuplicateObservation`] |
//! | every listed source has an observation, a page or a failure | [`RunError::MissingObservation`] |
//!
//! A run that was given only some of the sources would report "all read" for a part of the
//! monitor, so it is refused. The caller must pass a failure for a source it could not ask.
//!
//! The run never adds a source. A source in the old state that the monitor no longer lists stays
//! in the state untouched.
//!
//! # Per source
//!
//! | Observation | Effect |
//! |---|---|
//! | page read | the page is built and diffed ([`crate::diff`]). Failures reset. A source that was down raises `SourceUp`. |
//! | failed fetch about the site (see below) | the failure count goes up. At [`DOWN_AFTER`] in a row the source raises `SourceDown` once. The old page stays, and nothing is diffed. A single failure that the next run clears raises no event. |
//! | failed fetch about this side (see below) | nothing changes in the state: not the count, not the flag. The coverage report lists the source as not read. |
//! | `ParserDegraded`, or a page that cannot be built | `ParserDegraded` is raised once, until a page reads again. The old page stays and nothing is diffed. |
//! | a page that parsed to no items, after a page with items | the same as `ParserDegraded`, unless the observation says the page is meant to be empty (`intentionally_empty`). An empty list would report every item as removed. |
//! | a page with the stored content hash and other items | the same as `ParserDegraded` ([`PageDiff::Mismatch`]). The old page stays. It repeats every run until the page text changes. |
//!
//! Which failures count toward `SourceDown` ([`counts_toward_down`]): only those about the
//! remote site. A timeout, an unreachable service, a missing descriptor, an HTTP error, a bot,
//! login or queue wall, content the fetcher does not accept and a page that is too large. Not
//! counted: a spent budget, an open breaker, Tor that is starting or down, a policy or denylist
//! refusal and an approval that is missing. Those say nothing about the site.
//!
//! A source that is down stays down while its pages only fail to parse. `SourceUp` comes with
//! the first page that reads.
//!
//! Coverage lists every listed source with its outcome, so a run that could not look is never
//! the same output as a run that found nothing.

use crate::address::OnionAddress;
use crate::audit::{AuditKey, Digest, HostHash};
use crate::coverage::{FailReason, HuntCoverage, SourceKind, SourceOutcome};
use crate::diff::{self, Change, Hash, Page, PageDiff, RawItem};
use crate::engagement::{Engagement, HuntMode, Intent, Refusal};
use crate::grading::Id;
use crate::state::EngagementKeys;
use crate::status::Status;

/// Most sources one monitor may list.
pub const MAX_SOURCES: usize = 20;
/// Failures in a row before a source is reported down. One failure can be a slow circuit.
pub const DOWN_AFTER: u32 = 2;

/// Why a monitor definition is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorError {
    NoSources,
    TooManySources,
    DuplicateSource,
}

/// What `monitors.toml` says about one monitor, after parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Monitor {
    id: Id,
    engagement: Id,
    mode: HuntMode,
    intent: Intent,
    subject: Id,
    sources: Vec<OnionAddress>,
}

impl Monitor {
    pub fn new(
        id: Id,
        engagement: Id,
        mode: HuntMode,
        intent: Intent,
        subject: Id,
        sources: Vec<OnionAddress>,
    ) -> Result<Self, MonitorError> {
        if sources.is_empty() {
            return Err(MonitorError::NoSources);
        }
        if sources.len() > MAX_SOURCES {
            return Err(MonitorError::TooManySources);
        }
        let mut hosts: Vec<&str> = sources.iter().map(OnionAddress::host).collect();
        hosts.sort_unstable();
        if hosts.windows(2).any(|w| w[0] == w[1]) {
            return Err(MonitorError::DuplicateSource);
        }
        Ok(Monitor {
            id,
            engagement,
            mode,
            intent,
            subject,
            sources,
        })
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn sources(&self) -> &[OnionAddress] {
        &self.sources
    }

    pub fn engagement(&self) -> &Id {
        &self.engagement
    }

    pub fn mode(&self) -> HuntMode {
        self.mode
    }

    pub fn subject(&self) -> &Id {
        &self.subject
    }

    /// The scope checks of [`run`], without keys and without a page: the monitor belongs to the
    /// engagement, the engagement authorizes its mode, subject and intent at `now_secs`, and the
    /// mode is not `person_exposure` (nobody is there to ask). The scheduler asks this before it
    /// says "run now".
    pub fn check_scope(&self, engagement: &Engagement, now_secs: u64) -> Result<(), RunError> {
        if self.engagement.as_str() != engagement.id() {
            return Err(RunError::WrongEngagement);
        }
        let grant = engagement
            .authorize_operator(now_secs, self.mode, self.subject.as_str(), self.intent)
            .map_err(RunError::Refused)?;
        if grant.needs_human_approval_per_run {
            return Err(RunError::NeedsApproval);
        }
        Ok(())
    }
}

/// The keyed hash that names a source in the state and in the run history.
pub fn source_hash(keys: &EngagementKeys, source: &OnionAddress) -> Hash {
    keys.keyed_hash("source", source.host().as_bytes())
}

/// What the caller got from one source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// The page was fetched and parsed. `content` is the SHA-256 of its sanitized text.
    Page {
        content: Digest,
        items: Vec<RawItem>,
        parser_warnings: u32,
        /// The page is meant to have no items now, for example a listing that was emptied. Only
        /// then is an empty parse after a page with items a read and not a degraded parse.
        intentionally_empty: bool,
    },
    Failed(FailReason),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub source: OnionAddress,
    pub fetch: Fetch,
}

/// What is kept about one source between runs. Hashes and counts only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceState {
    /// Keyed hash of the host.
    pub source: Hash,
    pub page: Option<Page>,
    /// Failures in a row.
    pub failures: u32,
    pub down: bool,
    pub degraded: bool,
}

impl SourceState {
    fn new(source: Hash) -> Self {
        SourceState {
            source,
            page: None,
            failures: 0,
            down: false,
            degraded: false,
        }
    }
}

/// The state of one monitor, sorted by source hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    sources: Vec<SourceState>,
}

impl State {
    /// A state from its sources, sorted by source hash. A source hash that comes twice keeps its
    /// first entry. For the stored form (`core::runlog`): [`run`] builds states on its own.
    pub fn from_sources(mut sources: Vec<SourceState>) -> State {
        sources.sort_by_key(|s| s.source);
        sources.dedup_by_key(|s| s.source);
        State { sources }
    }

    pub fn sources(&self) -> &[SourceState] {
        &self.sources
    }

    fn get(&self, source: &Hash) -> Option<&SourceState> {
        self.sources.iter().find(|s| s.source == *source)
    }
}

/// A change worth a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Item { source: Hash, change: Change },
    SourceDown { source: Hash },
    SourceUp { source: Hash },
    ParserDegraded { source: Hash },
}

impl Event {
    pub const fn code(&self) -> &'static str {
        match self {
            Event::Item { change, .. } => change.code(),
            Event::SourceDown { .. } => "source_down",
            Event::SourceUp { .. } => "source_up",
            Event::ParserDegraded { .. } => "parser_degraded",
        }
    }

    pub const fn source(&self) -> &Hash {
        match self {
            Event::Item { source, .. }
            | Event::SourceDown { source }
            | Event::SourceUp { source }
            | Event::ParserDegraded { source } => source,
        }
    }
}

/// What a run produces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub state: State,
    /// By source hash, then by item key.
    pub events: Vec<Event>,
    pub coverage: HuntCoverage,
    /// The sources that were read in this run, with their parser warnings, by source hash. The
    /// coverage report names hosts by a key that changes with each process, so the stored form
    /// needs this list.
    pub read: Vec<(Hash, u32)>,
}

/// Why a run did not start. Nothing was looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunError {
    WrongEngagement,
    Refused(Refusal),
    NeedsApproval,
    UnlistedSource,
    DuplicateObservation,
    /// A listed source has neither a page nor a failure. The run would claim a coverage it
    /// does not have.
    MissingObservation,
}

impl RunError {
    pub fn code(self) -> &'static str {
        match self {
            RunError::WrongEngagement => "wrong_engagement",
            RunError::Refused(r) => r.code(),
            RunError::NeedsApproval => "needs_approval",
            RunError::UnlistedSource => "unlisted_source",
            RunError::DuplicateObservation => "duplicate_observation",
            RunError::MissingObservation => "missing_observation",
        }
    }
}

/// Runs a monitor once. `audit` keys the host hashes of the coverage report, which match only
/// inside one process run. The state uses the engagement keys and matches across runs.
pub fn run(
    engagement: &Engagement,
    monitor: &Monitor,
    keys: &EngagementKeys,
    audit: &AuditKey,
    prev: &State,
    observed: &[Observation],
    now_secs: u64,
) -> Result<Outcome, RunError> {
    if keys.id() != &monitor.engagement {
        return Err(RunError::WrongEngagement);
    }
    monitor.check_scope(engagement, now_secs)?;
    let mut seen: Vec<&str> = Vec::new();
    for o in observed {
        let host = o.source.host();
        if !monitor.sources.iter().any(|s| s.host() == host) {
            return Err(RunError::UnlistedSource);
        }
        if seen.contains(&host) {
            return Err(RunError::DuplicateObservation);
        }
        seen.push(host);
    }
    if monitor.sources.iter().any(|s| !seen.contains(&s.host())) {
        return Err(RunError::MissingObservation);
    }

    let mut rows: Vec<(Hash, &Observation)> = observed
        .iter()
        .map(|o| (source_hash(keys, &o.source), o))
        .collect();
    rows.sort_by_key(|(h, _)| *h);

    let mut coverage = HuntCoverage::default();
    let mut events = Vec::new();
    let mut touched: Vec<SourceState> = Vec::new();
    let mut read: Vec<(Hash, u32)> = Vec::new();
    for (hash, obs) in rows {
        let mut s = prev
            .get(&hash)
            .cloned()
            .unwrap_or_else(|| SourceState::new(hash));
        let host = Some(HostHash::new(audit, obs.source.host()));
        let failure = match &obs.fetch {
            Fetch::Failed(reason) => Some(*reason),
            Fetch::Page {
                content,
                items,
                parser_warnings,
                intentionally_empty,
            } => match diff::build_page(keys, &hash, content, items) {
                Ok(page) => match judge(&s, &page, *intentionally_empty) {
                    Some(changes) => {
                        let outcome = SourceOutcome::Answered {
                            parser_warnings: *parser_warnings,
                        };
                        coverage.record(SourceKind::Site, host, outcome);
                        read.push((hash, *parser_warnings));
                        read_page(&mut s, page, changes, &mut events);
                        None
                    }
                    None => Some(FailReason::ParserDegraded),
                },
                Err(_) => Some(FailReason::ParserDegraded),
            },
        };
        if let Some(reason) = failure {
            coverage.record(SourceKind::Site, host, SourceOutcome::Failed(reason));
            note_failure(&mut s, reason, &mut events);
        }
        touched.push(s);
    }

    let mut sources: Vec<SourceState> = prev
        .sources
        .iter()
        .filter(|p| !touched.iter().any(|t| t.source == p.source))
        .cloned()
        .collect();
    sources.extend(touched);
    sources.sort_by_key(|s| s.source);
    Ok(Outcome {
        state: State { sources },
        events,
        coverage,
        read,
    })
}

/// The item changes of a page that may be read, or `None` when the page must be treated as a
/// degraded parse: an empty list after a list with items (unless it is meant to be empty), or the
/// stored content hash with other items.
fn judge(s: &SourceState, page: &Page, intentionally_empty: bool) -> Option<Vec<Change>> {
    let had_items = s.page.as_ref().is_some_and(|p| !p.items.is_empty());
    if had_items && page.items.is_empty() && !intentionally_empty {
        return None;
    }
    match diff::diff_page(s.page.as_ref(), page) {
        PageDiff::Mismatch => None,
        PageDiff::Skipped => Some(Vec::new()),
        PageDiff::Items(changes) => Some(changes),
    }
}

fn read_page(s: &mut SourceState, page: Page, changes: Vec<Change>, events: &mut Vec<Event>) {
    s.failures = 0;
    s.degraded = false;
    if s.down {
        s.down = false;
        events.push(Event::SourceUp { source: s.source });
    }
    events.extend(changes.into_iter().map(|change| Event::Item {
        source: s.source,
        change,
    }));
    s.page = Some(page);
}

/// Whether a failed fetch says something about the remote site. A failure on this side (budget,
/// breaker, Tor, policy, a missing approval) does not. Every status is listed, so a new one
/// must be decided here.
pub const fn counts_toward_down(reason: FailReason) -> bool {
    match reason {
        FailReason::Status(status) => match status {
            Status::Fetched
            | Status::NotModified
            | Status::BotWall
            | Status::LoginWall
            | Status::QueueOrPowPage
            | Status::ServiceUnreachable
            | Status::DescriptorNotFound
            | Status::Timeout
            | Status::HttpError
            | Status::UnsupportedContent
            | Status::TooLarge => true,
            Status::RefusedPolicy
            | Status::RefusedScope
            | Status::RefusedDenylist
            | Status::RefusedOutboundSecret
            | Status::TorBootstrapping
            | Status::TorUnavailable
            | Status::ApprovalRequired => false,
        },
        FailReason::BreakerOpen | FailReason::Budget | FailReason::ParserDegraded => false,
    }
}

fn note_failure(s: &mut SourceState, reason: FailReason, events: &mut Vec<Event>) {
    if reason == FailReason::ParserDegraded {
        if !s.degraded {
            s.degraded = true;
            events.push(Event::ParserDegraded { source: s.source });
        }
        return;
    }
    if !counts_toward_down(reason) {
        return;
    }
    s.failures = s.failures.saturating_add(1);
    if s.failures >= DOWN_AFTER && !s.down {
        s.down = true;
        events.push(Event::SourceDown { source: s.source });
    }
}
