//! The report of `onion_report` (plan 13.7, task P4-7, control LLM-09).
//!
//! A report is built by this code from an audit trail and from nothing else. No model writes it,
//! and no page text can reach it, because the trail holds none (plan 14). The input is a list of
//! audit lines. The output has three forms, Markdown, JSON and a STIX 2.1 bundle, from one
//! [`Report`] value, so they cannot disagree. The same trail gives the same bytes: nothing here
//! reads a clock or a random source.
//!
//! # Order of work
//!
//! 1. The chain is checked first ([`audit::verify_prefix`]), then the start event, then the head
//!    lines and the trusted head. Only the lines that pass are read. [`Integrity`] says which
//!    lines are used, which are not, and why. A damaged trail is stated at the top of the report.
//! 2. Each used line is read strictly ([`read`]). A line with a value outside its set is
//!    unreadable: it is counted and never shown.
//! 3. The events are grouped. A hunt is the set of lines that carry one `run` number.
//!
//! # Which lines are used
//!
//! | Finding | Lines used |
//! |---|---|
//! | Line `L` fails the chain check | The `L - 2` before it. Line `L - 1` passed its own check, but line `L` does not agree with it, so it may have been changed. |
//! | The first line is not the start event | None. |
//! | The head line, or the trusted head, differs from the head of the chain | All but the last. The last line was changed, or lines after it were cut. |
//! | The trail is cut by a cap | All the lines that were read. The report says how many were not. |
//! | A used line is unreadable | The others. The line is counted. |
//!
//! # What a report may hold
//!
//! Codes from fixed sets, counts, 16-hex keyed host hashes, 32-hex finding ids, 16-hex MAC prefixes
//! of notes, 64-hex digests of files, engagement and subject ids, and times. No URL, address, term, name, page text or
//! excerpt: the trail has none of them. The keyed host hash matches only inside one server run
//! (invariant 20), so a hash in a report of an older trail names a host nobody can look up.
//!
//! # Declared subjects and person runs
//!
//! A `subject_declared` line (control ENG-07) becomes one row of [`DeclaredScope`]: ids, fixed
//! codes, a depth and the MAC prefix of the note. The hunt lines tag the subject (`origin`) and a
//! `person_exposure` call (`person_run`). The report shows both in a banner at the top, a section
//! and the origin of each hunt, and the STIX form adds a note and labels. `why`, the parent and
//! `finding_ref` are the agent's claims and the report says so. The values and the note text are
//! not in the trail, so no form of the report can show them. A subject that hunt lines tag and no
//! line records is listed with the note `no_declared_line`.
//!
//! The Markdown puts every value from the trail inside a code span. A value has an alphabet
//! that holds no backtick, bracket, angle bracket or quote. The whole text then passes the
//! output sanitizer, which must leave it unchanged.
//!
//! # Limits
//!
//! At most [`MAX_AUDIT_LINES`] lines are read, the newest [`MAX_HUNTS_LISTED`] hunts are listed in
//! full, and at most [`MAX_FINDINGS_LISTED`] findings and [`MAX_SOURCES_LISTED`] sources of one
//! hunt. Lists of sessions, subjects and engines hold at most `MAX_LIST` values. The totals count
//! everything that was read. The report says what a cap left out.
//!
//! # Trust
//!
//! | Value | Meaning |
//! |---|---|
//! | `intact` | Every line verified, and the chain head matches a head kept apart from the lines. |
//! | `intact_unanchored` | Every line verified, but no head was compared. A change to the last line cannot be seen. |
//! | `incomplete` | The used lines are consistent. Some lines are missing or the end is not confirmed. |
//! | `damaged` | A check failed, or a used line holds a value outside the fixed sets. |

mod read;
mod render;
mod stix;

#[cfg(test)]
mod tests;

pub use stix::{InvalidCause, MAX_STIX_BYTES, MAX_STIX_ENGAGEMENTS, StixError, check_bundle};

use std::collections::{BTreeMap, BTreeSet};

use crate::audit::{self, Digest, Kind, Tool, VerifyReason};
use crate::redact::Class;

use read::{Ev, read_line};

pub use read::{Budget, Config, DeclaredRow, Denylist, FindingRow, HuntResult, SourceRow};

pub use read::MAX_LINE_BYTES;

/// Most audit lines one report reads.
pub const MAX_AUDIT_LINES: usize = 10_000;
/// Most hunts listed in full.
pub const MAX_HUNTS_LISTED: usize = 20;
/// Most findings listed for one hunt.
pub const MAX_FINDINGS_LISTED: usize = 30;
/// Most sources listed for one hunt.
pub const MAX_SOURCES_LISTED: usize = 30;
/// Most declared subjects listed in full. The default is 25 per session
/// (`[agent_scope] max_subjects`), and an operator may allow 200. A STIX note of a subject takes
/// about 1 KiB and the bundle is held to [`MAX_STIX_BYTES`], so 100 are listed and the hunts keep
/// room. The totals count every subject and the report says what the cap left out.
pub const MAX_DECLARED_LISTED: usize = 100;
/// Most distinct values in a list such as the subjects of an engagement.
///
/// `onion_status` lists the subjects of the loaded engagement under the same cap.
pub const MAX_LIST: usize = 50;

/// Where the trail came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The lines this server run kept in memory.
    Session,
    /// A saved trail the operator put in the config folder.
    File,
}

impl Origin {
    pub const fn code(self) -> &'static str {
        match self {
            Origin::Session => "session",
            Origin::File => "file",
        }
    }
}

/// What the caller knows about the loaded engagement file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    /// SHA-256 of the file.
    pub engagement_sha256: Digest,
    /// The purpose code of the file.
    pub purpose: &'static str,
}

/// What the caller read.
#[derive(Debug)]
pub struct TrailInput<'a> {
    pub origin: Origin,
    /// The audit lines, in input order, without the end of line.
    pub lines: Vec<&'a str>,
    /// The plain head lines that the server writes at a clean shutdown. `None` is one that holds
    /// no valid digest.
    pub head_lines: Vec<Option<Digest>>,
    /// A head the caller trusts: the live head of this run for a session trail. It is checked
    /// only when every line of the trail was read.
    pub expected_head: Option<Digest>,
    /// Audit lines the caller dropped because of a cap, when it knows how many.
    pub lines_not_read: u64,
    /// The input was cut by a size cap, so more lines may exist.
    pub input_cut: bool,
    /// The loaded engagement file, if any. Its purpose is shown only for a trail that names it.
    pub scope: Option<Scope>,
}

/// How far the trail can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Every line was read and verified, and the head of the chain was compared with a head that
    /// was kept apart from the lines (the live head of this run, or a head line).
    Intact,
    /// Every line was read and verified, but nothing was compared with the head of the chain. The
    /// lines agree with each other. A change to the last line cannot be seen, and a rebuilt
    /// file would pass.
    IntactUnanchored,
    /// The lines used are consistent. Some lines are missing or the end is not confirmed.
    Incomplete,
    /// A check failed. Part of the trail is not used.
    Damaged,
}

impl Trust {
    pub const fn code(self) -> &'static str {
        match self {
            Trust::Intact => "intact",
            Trust::IntactUnanchored => "intact_unanchored",
            Trust::Incomplete => "incomplete",
            Trust::Damaged => "damaged",
        }
    }
}

/// One thing wrong with the trail, with the part it makes untrustworthy. Line numbers count audit
/// lines from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// No audit line at all.
    NoAuditLines,
    /// Line `line` did not verify.
    ChainBroken { line: usize, reason: VerifyReason },
    /// The first line is not the start event.
    NotAStart,
    /// A head line is not a valid digest.
    HeadLineMalformed,
    /// A head line differs from the head of the chain.
    HeadLineMismatch,
    /// The trusted head differs from the head of the chain.
    HeadMismatch,
    /// Audit lines were dropped by a cap.
    LinesNotRead(u64),
    /// The input was cut by a size cap.
    InputCut,
    /// The trail has no `session_end` line.
    NotEnded,
    /// Used lines that the reader refused.
    Unreadable(usize),
}

impl Problem {
    pub const fn code(&self) -> &'static str {
        match self {
            Problem::NoAuditLines => "no_audit_lines",
            Problem::ChainBroken { .. } => "chain_broken",
            Problem::NotAStart => "not_a_start",
            Problem::HeadLineMalformed => "head_line_malformed",
            Problem::HeadLineMismatch => "head_line_mismatch",
            Problem::HeadMismatch => "head_mismatch",
            Problem::LinesNotRead(_) => "lines_not_read",
            Problem::InputCut => "input_cut",
            Problem::NotEnded => "not_ended",
            Problem::Unreadable(_) => "unreadable_lines",
        }
    }

    /// Whether the problem is damage (a check failed) and not only a gap.
    const fn damages(&self) -> bool {
        !matches!(
            self,
            Problem::LinesNotRead(_) | Problem::InputCut | Problem::NotEnded
        )
    }
}

/// What the head of the chain was compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// The live head of this server run.
    LiveHead,
    /// The head line the server wrote at a clean shutdown. It is in the same file as the lines,
    /// so it catches a change at the end, not a rebuilt file.
    HeadLine,
    /// Nothing: the lines agree with each other, and that is all that was shown.
    None,
}

impl Anchor {
    pub const fn code(self) -> &'static str {
        match self {
            Anchor::LiveHead => "live_head",
            Anchor::HeadLine => "head_line",
            Anchor::None => "none",
        }
    }
}

/// The result of the chain checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    pub trust: Trust,
    pub lines_read: usize,
    /// The lines the report uses.
    pub lines_used: usize,
    /// The head after every line read, when the whole chain verified.
    pub head: Option<Digest>,
    pub anchor: Anchor,
    /// The last used line is `session_end`, and all lines were used.
    pub ended: bool,
    pub problems: Vec<Problem>,
}

/// One source of a hunt, as the trail records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntSource {
    pub host: String,
    pub fetch_status: Option<&'static str>,
    pub fetch_reason: Option<String>,
    pub fetch_bytes: Option<u64>,
    pub detail: Option<SourceRow>,
}

impl HuntSource {
    /// The deadline of the hunt call cut the fetch. The source has a fetch line and no read
    /// record, and the hunt counts it as not tried.
    pub fn cut_by_call_deadline(&self) -> bool {
        self.detail.is_none() && self.fetch_reason.as_deref() == Some("call_deadline")
    }
}

/// One refusal inside a hunt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntRefusal {
    pub status: Option<&'static str>,
    pub reason: Option<String>,
}

/// How a hunt ended, as far as the trail says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntState {
    /// The hunt line is there.
    Finished,
    /// The call was refused and read nothing.
    Refused,
    /// No hunt line: the call is still running, was cut, or the trail ends before it.
    Unfinished,
}

impl HuntState {
    pub const fn code(self) -> &'static str {
        match self {
            HuntState::Finished => "finished",
            HuntState::Refused => "refused",
            HuntState::Unfinished => "unfinished",
        }
    }
}

/// The mode code of a person run.
const PERSON_MODE: &str = "person_exposure";

/// One hunt: all the lines with one `run` number of one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunt {
    pub session: String,
    pub run: u64,
    pub mode: &'static str,
    pub engagement: String,
    pub engagement_sha256: String,
    pub subject: String,
    /// A line of the hunt says the subject was declared by the agent (`origin` `agent_declared`).
    pub declared: bool,
    /// A line of the hunt says `person_run` and the mode is `person_exposure`: a call that no
    /// person was asked about (control ENG-07). A `person_exposure` hunt without the tag has the
    /// note `person_run_untagged`.
    pub person_run: bool,
    pub state: HuntState,
    pub result: Option<HuntResult>,
    pub first_ms: u64,
    pub last_ms: u64,
    pub sources: Vec<HuntSource>,
    pub findings: Vec<FindingRow>,
    pub decisions: Vec<String>,
    pub refusals: Vec<HuntRefusal>,
    /// The budget after the last line of the hunt that carries one.
    pub budget: Option<Budget>,
    /// What the lines say that the result line does not, or the other way round.
    pub notes: Vec<&'static str>,
    /// Findings and sources the trail holds and the report does not list, because of a cap.
    pub findings_not_listed: usize,
    pub sources_not_listed: usize,
}

/// One subject that the calling agent declared (design (c) of `plans/AGENT_DECLARED_SCOPE.md`,
/// control ENG-07). It comes from the `subject_declared` line, and from the hunt lines that tag
/// the subject. A subject that hunt lines tag and no line records is listed with `record` `None`
/// and the note `no_declared_line`.
///
/// `why`, `parent` and `finding_ref` are what the agent said. Only `finding_ref` is checked by
/// the server, and only against the ids it returned in the session. The values and the note text
/// are not in the trail, so they are not here: the note shows as a MAC prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredSubject {
    pub session: String,
    pub id: String,
    /// What the `subject_declared` line says.
    pub record: Option<DeclaredRow>,
    /// Unix milliseconds of that line.
    pub declared_at: Option<u64>,
    /// Unix milliseconds of the first line about the subject: the declare line, or the first
    /// hunt when no line records it.
    pub first_ms: u64,
    /// Unix milliseconds of the last line about the subject (declare, repeat or hunt). The STIX
    /// note names it as `modified`.
    pub last_ms: u64,
    /// Hunts of the trail on this subject, also those the hunt cap does not list.
    pub hunts: u64,
    /// Of those, the `person_exposure` hunts.
    pub person_runs: u64,
    /// What the lines say that does not fit: `no_declared_line`, `declared_line_repeated` or
    /// `hunt_without_tag`.
    pub notes: Vec<&'static str>,
}

/// The declared subjects and the person runs of a trail.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeclaredScope {
    /// The subjects, in the order the trail names them, at most [`MAX_DECLARED_LISTED`].
    pub subjects: Vec<DeclaredSubject>,
    /// Every declared subject of the trail.
    pub total: usize,
    pub not_listed: usize,
    /// Subjects that hunt lines tag and no `subject_declared` line records.
    pub without_line: usize,
    /// `person_exposure` hunts tagged `person_run`, refused calls included when their line has
    /// the hunt object, over every hunt of the trail.
    pub person_runs: u64,
    /// Of those, the hunts on a declared subject.
    pub person_runs_declared: u64,
}

impl DeclaredScope {
    /// Whether the report carries the banner: a subject was declared or a person run happened.
    pub fn tagged(&self) -> bool {
        self.total > 0 || self.person_runs > 0
    }
}

/// One engagement named by the trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementRow {
    pub id: String,
    pub sha256: String,
    /// The purpose code, when the loaded file is this one.
    pub purpose: Option<&'static str>,
    pub subjects: Vec<String>,
    /// Subjects of this engagement that `subjects` does not hold, because of the cap.
    pub subjects_not_listed: usize,
    pub modes: Vec<&'static str>,
}

/// Policy events of the whole trail, as counts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyEvents {
    /// `(tool, status or none, reason or none)` of every refusal, with its count.
    pub refusals: BTreeMap<(String, String, String), u64>,
    pub decisions: BTreeMap<String, u64>,
    pub staleness: BTreeMap<String, u64>,
    pub engines_enabled: BTreeSet<String>,
    /// Engines the trail names that `engines_enabled` does not hold, because of the cap.
    pub engines_not_listed: usize,
    pub breaker_changes: u64,
    /// Characters of each class that redaction removed, over the fetch lines of the trail.
    pub redactions: [u64; Class::ALL.len()],
    pub pages_flagged: u64,
    pub regions_withheld: u64,
}

/// A report. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub origin: Origin,
    pub integrity: Integrity,
    pub config: Option<Config>,
    pub denylist: Option<Denylist>,
    pub self_check: Vec<(&'static str, &'static str)>,
    pub mode: Option<&'static str>,
    pub sessions: Vec<String>,
    /// Every session the trail names, also past the cap of [`Report::sessions`].
    pub sessions_total: usize,
    pub period: Option<(u64, u64)>,
    pub engagements: Vec<EngagementRow>,
    /// Calls per tool, in the order of [`Tool::ALL`].
    pub calls: Vec<(&'static str, u64)>,
    /// The budget after the last line that carries one.
    pub budget: Option<Budget>,
    pub policy: PolicyEvents,
    pub hunts_total: usize,
    pub hunts: Vec<Hunt>,
    pub hunts_not_listed: usize,
    pub findings_total: u64,
    /// Findings listed in the trail by severity, in the order info, low, medium, high.
    pub severities: [u64; 4],
    /// The subjects the agent declared and the person runs (control ENG-07).
    pub declared: DeclaredScope,
}

impl Report {
    pub fn to_markdown(&self) -> String {
        render::markdown(self)
    }

    pub fn to_json(&self) -> String {
        render::json(self)
    }
}

/// Builds the report of a trail.
pub fn build(input: &TrailInput<'_>) -> Report {
    let read_lines: Vec<&str> = input.lines.iter().copied().take(MAX_AUDIT_LINES).collect();
    let over_cap = u64::try_from(input.lines.len() - read_lines.len()).unwrap_or(u64::MAX);
    let not_read = input.lines_not_read.saturating_add(over_cap);
    let (mut integrity, used) = check(input, &read_lines, not_read);

    let mut events: Vec<Ev> = Vec::with_capacity(used);
    let mut unreadable = 0usize;
    for line in read_lines.iter().take(used) {
        match read_line(line) {
            Some(ev) => events.push(ev),
            None => unreadable += 1,
        }
    }
    if unreadable > 0 {
        integrity.problems.push(Problem::Unreadable(unreadable));
    }
    integrity.trust = trust_of(&integrity.problems, integrity.anchor);
    aggregate(input, integrity, &events)
}

fn trust_of(problems: &[Problem], anchor: Anchor) -> Trust {
    if problems.iter().any(Problem::damages) {
        Trust::Damaged
    } else if problems.is_empty() {
        if anchor == Anchor::None {
            Trust::IntactUnanchored
        } else {
            Trust::Intact
        }
    } else {
        Trust::Incomplete
    }
}

/// The chain checks. Returns the integrity so far and how many lines are used.
fn check(input: &TrailInput<'_>, lines: &[&str], not_read: u64) -> (Integrity, usize) {
    let n = lines.len();
    let mut problems = Vec::new();
    let mut used = n;
    let mut head = None;
    let mut anchor = Anchor::None;
    let mut ended = false;

    let chain = audit::verify_prefix(lines.iter().copied());
    if n == 0 {
        problems.push(Problem::NoAuditLines);
    } else if let Some(e) = chain.error {
        // Line `e.line` disagrees with the line before it, which may be the changed one.
        used = chain.ok.saturating_sub(1);
        problems.push(Problem::ChainBroken {
            line: e.line,
            reason: e.reason,
        });
    } else {
        head = Some(chain.head);
        if lines.first().and_then(|l| read::kind_of(l)) != Some(Kind::ConfigBound) {
            used = 0;
            problems.push(Problem::NotAStart);
        } else {
            // A cut trail has no end to check a head against.
            let whole = not_read == 0 && !input.input_cut;
            let mut end_bad = false;
            if whole {
                for h in &input.head_lines {
                    match h {
                        None => {
                            problems.push(Problem::HeadLineMalformed);
                            end_bad = true;
                        }
                        Some(d) if *d != chain.head => {
                            problems.push(Problem::HeadLineMismatch);
                            end_bad = true;
                        }
                        Some(_) => anchor = Anchor::HeadLine,
                    }
                }
                if let Some(want) = input.expected_head {
                    if want == chain.head {
                        anchor = Anchor::LiveHead;
                    } else {
                        problems.push(Problem::HeadMismatch);
                        end_bad = true;
                    }
                }
            }
            if end_bad {
                used = n - 1;
                anchor = Anchor::None;
            }
            ended = !end_bad
                && lines
                    .last()
                    .and_then(|l| read::kind_of(l))
                    .is_some_and(|k| k == Kind::SessionEnd);
        }
    }
    if not_read > 0 {
        problems.push(Problem::LinesNotRead(not_read));
    }
    if input.input_cut {
        problems.push(Problem::InputCut);
    }
    // A live session has no end yet. A saved trail that does not end was cut, or its session did
    // not close.
    if input.origin == Origin::File
        && n > 0
        && !ended
        && !problems.iter().any(Problem::damages)
        && not_read == 0
        && !input.input_cut
    {
        problems.push(Problem::NotEnded);
    }
    let trust = trust_of(&problems, anchor);
    (
        Integrity {
            trust,
            lines_read: n,
            lines_used: used,
            head,
            anchor,
            ended,
            problems,
        },
        used,
    )
}

#[derive(Default)]
struct HuntBuild {
    hunt: Option<Hunt>,
    /// Index of the last event of the hunt in the trail. The newest hunts are the ones with the
    /// highest index.
    last_event: usize,
}

fn aggregate(input: &TrailInput<'_>, integrity: Integrity, events: &[Ev]) -> Report {
    let mut config = None;
    let mut denylist = None;
    let mut self_check: Vec<(&'static str, &'static str)> = Vec::new();
    let mut mode = None;
    let mut sessions: BTreeSet<String> = BTreeSet::new();
    let mut sessions_all: BTreeSet<String> = BTreeSet::new();
    let mut engines_all: BTreeSet<String> = BTreeSet::new();
    let mut period: Option<(u64, u64)> = None;
    let mut calls: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut budget = None;
    let mut policy = PolicyEvents::default();
    let mut hunts: BTreeMap<(String, u64), HuntBuild> = BTreeMap::new();
    let mut declared_lines: Vec<(&Ev, &DeclaredRow)> = Vec::new();

    for (index, ev) in events.iter().enumerate() {
        period = Some(match period {
            None => (ev.t, ev.t),
            Some((a, b)) => (a.min(ev.t), b.max(ev.t)),
        });
        sessions_all.insert(ev.session.clone());
        if sessions.len() < MAX_LIST {
            sessions.insert(ev.session.clone());
        }
        if mode.is_none() {
            mode = ev.mode;
        }
        if ev.budget.is_some() {
            budget = ev.budget;
        }
        match ev.kind {
            Kind::ConfigBound => {
                if config.is_none() {
                    config.clone_from(&ev.config);
                    denylist.clone_from(&ev.denylist);
                }
            }
            Kind::SelfCheck => {
                if let Some(c) = &ev.checks {
                    // The latest state of each item wins.
                    for (item, state) in c {
                        match self_check.iter_mut().find(|(i, _)| i == item) {
                            Some(slot) => slot.1 = state,
                            None => self_check.push((item, state)),
                        }
                    }
                }
            }
            Kind::ToolCall | Kind::Refusal => {
                if let Some(t) = ev.tool
                    && !is_inner_hunt_line(ev)
                {
                    *calls.entry(t.code()).or_default() += 1;
                }
            }
            _ => {}
        }
        if ev.kind == Kind::Refusal {
            let key = (
                ev.tool.map_or("none", Tool::code).to_owned(),
                ev.status.unwrap_or("none").to_owned(),
                ev.reason.clone().unwrap_or_else(|| "none".to_owned()),
            );
            *policy.refusals.entry(key).or_default() += 1;
        }
        if ev.kind == Kind::PolicyDecision {
            *policy
                .decisions
                .entry(ev.reason.clone().unwrap_or_else(|| "none".to_owned()))
                .or_default() += 1;
        }
        if ev.kind == Kind::Staleness {
            *policy
                .staleness
                .entry(ev.reason.clone().unwrap_or_else(|| "none".to_owned()))
                .or_default() += 1;
        }
        if ev.kind == Kind::EngineEnabled
            && let Some(r) = &ev.reason
        {
            engines_all.insert(r.clone());
            if policy.engines_enabled.len() < MAX_LIST {
                policy.engines_enabled.insert(r.clone());
            }
        }
        if ev.kind == Kind::BreakerChange {
            policy.breaker_changes += 1;
        }
        if let Some(r) = &ev.redaction {
            for (total, n) in policy.redactions.iter_mut().zip(r.counts) {
                *total = total.saturating_add(n);
            }
        }
        if let (Kind::SubjectDeclared, Some(d)) = (ev.kind, &ev.declared) {
            declared_lines.push((ev, d));
        }
        if let Some(h) = &ev.hunt {
            let entry = hunts.entry((ev.session.clone(), h.run)).or_default();
            entry.last_event = index;
            absorb(entry, ev, h);
        }
    }

    // Trail order, oldest first, so a cap can drop the oldest hunts.
    let mut ordered: Vec<(usize, Hunt)> = hunts
        .into_values()
        .filter_map(|b| b.hunt.map(|h| (b.last_event, h)))
        .collect();
    ordered.sort_by_key(|(last, _)| *last);
    let mut hunt_list: Vec<Hunt> = ordered.into_iter().map(|(_, h)| h).collect();
    for h in &mut hunt_list {
        finish(h);
        if let Some(r) = &h.result {
            policy.pages_flagged = policy.pages_flagged.saturating_add(r.pages_flagged);
            policy.regions_withheld = policy.regions_withheld.saturating_add(r.regions_withheld);
        }
    }
    let hunts_total = hunt_list.len();
    let declared = declared_scope(&declared_lines, &hunt_list);
    policy.engines_not_listed = engines_all.len() - policy.engines_enabled.len();
    let mut severities = [0u64; 4];
    let mut findings_total = 0u64;
    for h in &hunt_list {
        for f in &h.findings {
            findings_total += 1;
            if let Some(i) = ["info", "low", "medium", "high"]
                .iter()
                .position(|s| *s == f.severity)
            {
                severities[i] += 1;
            }
        }
    }
    // The newest hunts are listed. The one a caller just ran is the last in the trail.
    let hunts_not_listed = hunts_total.saturating_sub(MAX_HUNTS_LISTED);
    hunt_list.drain(..hunts_not_listed);
    for h in &mut hunt_list {
        h.findings_not_listed = h.findings.len().saturating_sub(MAX_FINDINGS_LISTED);
        h.sources_not_listed = h.sources.len().saturating_sub(MAX_SOURCES_LISTED);
        h.findings.truncate(MAX_FINDINGS_LISTED);
        h.sources.truncate(MAX_SOURCES_LISTED);
    }

    let engagements = engagement_rows(input, &hunt_list_for_scope(events));
    Report {
        origin: input.origin,
        integrity,
        config,
        denylist,
        self_check,
        mode,
        sessions: sessions.into_iter().collect(),
        sessions_total: sessions_all.len(),
        period,
        engagements,
        calls: Tool::ALL
            .iter()
            .filter_map(|t| calls.get(t.code()).map(|n| (t.code(), *n)))
            .collect(),
        budget,
        policy,
        hunts_total,
        hunts: hunt_list,
        hunts_not_listed,
        findings_total,
        severities,
        declared,
    }
}

/// The declared subjects: one per `subject_declared` line, and one for each subject that hunt
/// lines tag as declared and no line records. `hunts` holds every hunt of the trail, in trail
/// order, so the counts do not depend on the hunt cap.
fn declared_scope(lines: &[(&Ev, &DeclaredRow)], hunts: &[Hunt]) -> DeclaredScope {
    let mut subjects: Vec<DeclaredSubject> = Vec::new();
    let mut index: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (ev, row) in lines {
        let key = (ev.session.clone(), row.subject.clone());
        if let Some(&i) = index.get(&key) {
            // The server writes one line per subject and session. A repeat is not shown as a
            // second subject.
            if !subjects[i].notes.contains(&"declared_line_repeated") {
                subjects[i].notes.push("declared_line_repeated");
            }
            subjects[i].last_ms = subjects[i].last_ms.max(ev.t);
            continue;
        }
        index.insert(key, subjects.len());
        subjects.push(DeclaredSubject {
            session: ev.session.clone(),
            id: row.subject.clone(),
            record: Some((*row).clone()),
            declared_at: Some(ev.t),
            first_ms: ev.t,
            last_ms: ev.t,
            hunts: 0,
            person_runs: 0,
            notes: Vec::new(),
        });
    }
    let (mut person_runs, mut person_runs_declared) = (0u64, 0u64);
    for h in hunts {
        let key = (h.session.clone(), h.subject.clone());
        let i = match index.get(&key) {
            Some(&i) => i,
            None if h.declared => {
                index.insert(key, subjects.len());
                subjects.push(DeclaredSubject {
                    session: h.session.clone(),
                    id: h.subject.clone(),
                    record: None,
                    declared_at: None,
                    first_ms: h.first_ms,
                    last_ms: h.last_ms,
                    hunts: 0,
                    person_runs: 0,
                    notes: vec!["no_declared_line"],
                });
                subjects.len() - 1
            }
            None => {
                person_runs += u64::from(h.person_run);
                continue;
            }
        };
        let s = &mut subjects[i];
        s.last_ms = s.last_ms.max(h.last_ms);
        s.hunts += 1;
        s.person_runs += u64::from(h.person_run);
        person_runs += u64::from(h.person_run);
        person_runs_declared += u64::from(h.person_run);
        if !h.declared && !s.notes.contains(&"hunt_without_tag") {
            s.notes.push("hunt_without_tag");
        }
    }
    let total = subjects.len();
    let without_line = subjects.iter().filter(|s| s.record.is_none()).count();
    subjects.truncate(MAX_DECLARED_LISTED);
    DeclaredScope {
        not_listed: total - subjects.len(),
        subjects,
        total,
        without_line,
        person_runs,
        person_runs_declared,
    }
}

/// A line inside a hunt call: the fetch of one source. The call itself is counted once, on its
/// own line.
fn is_inner_hunt_line(ev: &Ev) -> bool {
    ev.hunt.as_ref().is_some_and(|h| h.result.is_none()) && ev.host.is_some()
}

/// `(engagement id, file hash, subject, mode)` of every line that names a hunt.
fn hunt_list_for_scope(events: &[Ev]) -> Vec<(String, String, String, &'static str)> {
    let mut out = BTreeSet::new();
    for ev in events {
        if let Some(h) = &ev.hunt {
            out.insert((
                h.engagement.clone(),
                h.engagement_sha256.clone(),
                h.subject.clone(),
                h.mode,
            ));
        }
    }
    out.into_iter().collect()
}

fn engagement_rows(
    input: &TrailInput<'_>,
    named: &[(String, String, String, &'static str)],
) -> Vec<EngagementRow> {
    let mut rows: BTreeMap<(String, String), EngagementRow> = BTreeMap::new();
    let mut overflow: BTreeMap<(String, String), BTreeSet<&str>> = BTreeMap::new();
    for (id, sha, subject, mode) in named {
        let purpose = input
            .scope
            .filter(|s| s.engagement_sha256.to_hex() == *sha)
            .map(|s| s.purpose);
        let row = rows
            .entry((id.clone(), sha.clone()))
            .or_insert_with(|| EngagementRow {
                id: id.clone(),
                sha256: sha.clone(),
                purpose,
                subjects: Vec::new(),
                subjects_not_listed: 0,
                modes: Vec::new(),
            });
        if !row.subjects.contains(subject) {
            if row.subjects.len() < MAX_LIST {
                row.subjects.push(subject.clone());
            } else {
                overflow
                    .entry((id.clone(), sha.clone()))
                    .or_default()
                    .insert(subject);
            }
        }
        if !row.modes.contains(mode) {
            row.modes.push(mode);
        }
    }
    for (key, row) in &mut rows {
        row.subjects_not_listed = overflow.get(key).map_or(0, BTreeSet::len);
    }
    rows.into_values().collect()
}

/// Adds one event of a hunt to its group.
fn absorb(entry: &mut HuntBuild, ev: &Ev, h: &read::HuntRef) {
    let hunt = entry.hunt.get_or_insert_with(|| Hunt {
        session: ev.session.clone(),
        run: h.run,
        mode: h.mode,
        engagement: h.engagement.clone(),
        engagement_sha256: h.engagement_sha256.clone(),
        subject: h.subject.clone(),
        declared: false,
        person_run: false,
        state: HuntState::Unfinished,
        result: None,
        first_ms: ev.t,
        last_ms: ev.t,
        sources: Vec::new(),
        findings: Vec::new(),
        decisions: Vec::new(),
        refusals: Vec::new(),
        budget: None,
        notes: Vec::new(),
        findings_not_listed: 0,
        sources_not_listed: 0,
    });
    hunt.first_ms = hunt.first_ms.min(ev.t);
    hunt.last_ms = hunt.last_ms.max(ev.t);
    if ev.budget.is_some() {
        hunt.budget = ev.budget;
    }
    // Lines of one run name one engagement, subject and mode. A line that disagrees is noted
    // and not mixed in.
    if hunt.mode != h.mode || hunt.subject != h.subject || hunt.engagement != h.engagement {
        if !hunt.notes.contains(&"lines_disagree") {
            hunt.notes.push("lines_disagree");
        }
        return;
    }
    hunt.declared |= h.declared;
    // The tag counts only on a `person_exposure` hunt: a forged tag on another mode is not a
    // person run.
    hunt.person_run |= h.person_run && hunt.mode == PERSON_MODE;
    match ev.kind {
        Kind::HuntSource => {
            if let (Some(host), Some(detail)) = (&ev.host, &ev.source) {
                match hunt.sources.iter_mut().find(|s| s.host == *host) {
                    Some(s) => s.detail = Some(detail.clone()),
                    None => hunt.sources.push(HuntSource {
                        host: host.clone(),
                        fetch_status: None,
                        fetch_reason: None,
                        fetch_bytes: None,
                        detail: Some(detail.clone()),
                    }),
                }
            }
        }
        Kind::HuntFinding => {
            if let Some(f) = &ev.finding {
                let mut row = f.clone();
                row.host.clone_from(&ev.host);
                hunt.findings.push(row);
            }
        }
        Kind::PolicyDecision => {
            hunt.decisions
                .push(ev.reason.clone().unwrap_or_else(|| "none".to_owned()));
        }
        Kind::ToolCall | Kind::Refusal => {
            if ev.kind == Kind::Refusal {
                hunt.refusals.push(HuntRefusal {
                    status: ev.status,
                    reason: ev.reason.clone(),
                });
            }
            if let Some(r) = &h.result {
                hunt.result = Some(r.clone());
            } else if let Some(host) = &ev.host {
                // A fetch inside the hunt.
                match hunt.sources.iter_mut().find(|s| s.host == *host) {
                    Some(s) => {
                        s.fetch_status = ev.status;
                        s.fetch_reason.clone_from(&ev.reason);
                        s.fetch_bytes = ev.bytes;
                    }
                    None => hunt.sources.push(HuntSource {
                        host: host.clone(),
                        fetch_status: ev.status,
                        fetch_reason: ev.reason.clone(),
                        fetch_bytes: ev.bytes,
                        detail: None,
                    }),
                }
            }
        }
        _ => {}
    }
}

/// Sets the state of a hunt and notes what the lines do not agree on.
fn finish(h: &mut Hunt) {
    if h.mode == PERSON_MODE && !h.person_run {
        h.notes.push("person_run_untagged");
    }
    h.state = if h.result.is_some() {
        HuntState::Finished
    } else if !h.refusals.is_empty() && h.sources.is_empty() {
        HuntState::Refused
    } else {
        HuntState::Unfinished
    };
    if let Some(r) = &h.result {
        let listed = u64::try_from(h.findings.len()).unwrap_or(u64::MAX);
        if listed != r.findings_listed {
            h.notes.push("finding_lines_differ_from_result");
        }
        let tried = h
            .sources
            .iter()
            .filter(|s| !s.cut_by_call_deadline())
            .count();
        let tried = u64::try_from(tried).unwrap_or(u64::MAX);
        if tried != r.sources_tried {
            h.notes.push("source_lines_differ_from_result");
        }
        let answered = h
            .sources
            .iter()
            .filter(|s| s.detail.as_ref().is_some_and(|d| d.answered))
            .count();
        if u64::try_from(answered).unwrap_or(u64::MAX) != r.sources_answered {
            h.notes.push("answered_sources_differ_from_result");
        }
    }
}
