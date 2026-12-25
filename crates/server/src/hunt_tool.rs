//! `onion_hunt`. Plan 8.2, 8.3, 9.5, 11, 11.2, 11.3 and 13.
//!
//! The input is a hunt mode and a subject id: the opaque id that `onion_status` lists, or an old
//! label of the engagement file. It may also hold one `declare` object: a kind, values and a
//! reason code, that add a subject for this session and hunt it at once (control ENG-06). A
//! declared subject lives in memory ([`crate::session_scope`]), is bounded by `[agent_scope]` and
//! is tagged `agent_declared` in the result and the audit line (control ENG-07). Nothing else
//! takes a name, term, address or URL from the caller (invariant 18, control ENG-01). The result
//! and the audit line show the opaque id only (control ENG-05) and never a declared value.
//!
//! Order of a call, fixed:
//!
//! 1. Arguments. A wrong shape is a JSON-RPC error with a fixed message. A `subject_id` that is
//!    not shaped like an id (a name, an address, any text with a space) is refused here, and
//!    nothing about it is written to the log. A `declare` object has a closed set of keys.
//! 2. The engagement: loaded, and valid at this moment. A `declare` is checked and added in one
//!    step ([`SessionState::declare`]). Then [`SessionScope::authorize`]: fixed limits, dates,
//!    mode list, subject, intent and the person basis (`refused_scope`). A refusal of either
//!    dials nothing and spends no budget.
//! 3. The mode is built, and the subject has terms this mode can match ([`hunt::Plan`]).
//! 4. `person_exposure` asks no person. The audit line of every run says `person_run`.
//! 5. Sources: catalog hosts by the tags of the mode, at most [`hunt::MAX_SOURCES`] in one call.
//!    A repeat for the same subject and mode takes the next batch ([`crate::hunt_batches`]).
//! 6. For each source: one `GET` of the root page through [`FetchTool::fetch_for_hunt`], which
//!    applies the denylist, the policy, the outbound scanner, the budgets and the audit line like
//!    `onion_fetch`. The page text is matched, scanned for injection, and dropped as soon as the
//!    page arrives. Sources start in order, at most [`READS_AT_ONCE`] at a time, and only within
//!    that many places of the first source with no audit line yet. So for each running hunt no
//!    more dialed sources than that can lack one, 9 at most over all hunts. The result and the
//!    audit lines are in source order, whatever order the pages arrive in. A source starts beside
//!    another, of this hunt or of one that runs at the same time, only when the budget covers the
//!    worst case of each and [`SPARE_REQUESTS`] more ([`fits`]). So with reads at once the
//!    budget refuses no source of the hunt, and not up to two other calls beside it. The limiter
//!    is shared: sources that redirect to one host share its streams, and a slow one can time out
//!    there.
//!    The call has a deadline (`[budget.hunt] deadline_secs`, [`FetchTool::hunt_deadline`]),
//!    counted from its start. No fetch gets more time than the call has left, and no source starts
//!    with less than [`MIN_SOURCE_TIME`] left. A source that is cut or not started counts as not
//!    tried: it is no failed source, no failure for the host breaker, and it stays in front for
//!    the next call. One that was cut although it had the whole call moves back, still not
//!    answered ([`crate::hunt_batches`]).
//! 7. Findings, grades and the coverage report from what was read.
//!
//! What a hunt never does: follow a link (only catalog hosts are read, at their root, and a
//! declared onion address is only matched), ask a person about a host, send a term to any site, call a model, change policy or the engagement
//! file, or write a file. Network text reaches the result only as the sanitized excerpt of a
//! finding, between untrusted markers with a fresh nonce (the block of `onion_fetch`), and not
//! in sealed output.
//!
//! Audit: one line for every fetch (host hash, status, reason, bytes, budget) and one for the
//! hunt (engagement id and hash, mode, subject id, counts). A declare that makes a subject writes
//! one `subject_declared` line first: ids, codes, a depth and the note MAC prefix. No address, no
//! term, no value, no note text, no excerpt.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use serde_json::{Map, Value, json};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::{Instant, timeout_at};

use crate::audit::{AuditLog, Facts};
use crate::catalogs::{CatalogSet, HostMatch};
use crate::engagement::EngagementState;
use crate::fetch_tool::{FetchTool, HuntFetch, REASON_CALL_DEADLINE, Spend};
use crate::hex::random_hex;
use crate::hunt_batches::HuntBatches;
use crate::mirror_groups::MirrorGroups;
use crate::session_scope::{DeclareInput, Resolved, SessionState};
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::{
    CodeList, DeclaredFact, Digest, HostHash, HuntFact, HuntResultFact, Label, NoteMac, Reason,
    SourceFact,
};
use onion_researcher_core::budget::{Left, Tracker};
use onion_researcher_core::coverage::{
    FailReason, HuntCoverage, HuntOutcome, SourceKind, SourceOutcome,
};
use onion_researcher_core::engagement::{
    DeclareWhy, Engagement, HuntMode, Intent, Origin, Redaction as EngRedaction, Subject,
    SubjectKind, Validity,
};
use onion_researcher_core::federation;
use onion_researcher_core::finding::{Finding, MatchInfo, MatchKind, NewFinding, Redirected, Tag};
use onion_researcher_core::grading::claims::{self, CheckState, Claim, Observed};
use onion_researcher_core::grading::independence::{Fingerprint, Source};
use onion_researcher_core::grading::{
    self, AddressLevel, CatalogFacts, Confidence as GradeConfidence, SourceFacts, SourceGrade,
};
use onion_researcher_core::hunt::{self, PageAnalysis, PageContext, Plan, batch};
use onion_researcher_core::matcher::{self, Confidence, Matcher};
use onion_researcher_core::next_step;
use onion_researcher_core::policy::{DenylistMode, Mode, Redaction as PolicyRedaction};
use onion_researcher_core::redact::Redacted;
use onion_researcher_core::status::Status;
use onion_researcher_net::client::Limits;
use onion_researcher_net::session::{MAX_ATTEMPTS, MAX_REDIRECTS};

use onion_researcher_core::audit::Tool as AuditTool;

/// Most sources that are read at once, by all hunts of the session together. The limiter allows
/// 6 streams, so 3 stay free for the other tools.
pub const READS_AT_ONCE: usize = 3;

/// A source starts only while the call has at least this long left. With less, an onion service
/// rarely answers, and the dial would be spent for nothing.
pub const MIN_SOURCE_TIME: Duration = Duration::from_secs(10);

/// A source that starts this soon after the reads began had the whole call.
const WHOLE_CALL_SLACK: Duration = Duration::from_secs(1);

/// Requests of other calls that the budget still holds when sources are read side by side: for
/// each, one request, one new host and one whole page.
const SPARE_REQUESTS: u32 = 2;

/// Most findings in one result. The rest are counted in `findings_dropped`.
pub const MAX_FINDINGS: usize = 100;

/// Most `hunt_finding` audit lines for one hunt: the first findings of the result. The hunt line
/// carries the real count. The cap keeps the volume on stderr low, because a client that does
/// not read stderr stops the server when the pipe is full.
pub const MAX_FINDING_LINES: usize = onion_researcher_core::report::MAX_FINDINGS_LISTED;

/// The reasons a call can be refused before it reads anything. Fixed codes.
const NO_ENGAGEMENT: &str = "no_engagement";
const ENGAGEMENT_INVALID: &str = "engagement_invalid";
/// `block` mode with no list to rely on: nothing is read and nothing is declared.
const DENYLIST_UNTRUSTED: &str = "denylist_untrusted";
/// Warning: the engagement ended while the hunt ran, so the later sources were not tried.
const WARN_EXPIRED_MID_HUNT: &str = "engagement_expired_mid_hunt";
/// Warning: the call deadline cut a source, or left one not started.
const WARN_CALL_DEADLINE: &str = "call_deadline_reached";
/// Warning: no source was listed for this mode, or every one was the subject's own.
const WARN_NO_SOURCES: &str = "no_sources";
/// `source_health` on a subject with no PGP fingerprint: the key check did not run.
const WARN_NO_PINS: &str = "pgp_pins_not_listed";
/// Reason code of a lookalike finding (clone_hunt).
const LOOKALIKE_MATCHER: &str = "lookalike_address";
const LOOKALIKE_REASON: &str = "shared_prefix_or_suffix";

pub struct HuntTool {
    engagement: std::sync::Arc<EngagementState>,
    catalogs: std::sync::Arc<CatalogSet>,
    audit: std::sync::Arc<AuditLog>,
    /// The subjects the agent declared in this session.
    session: std::sync::Arc<SessionState>,
    /// The access mode of the session, for the audit lines.
    mode: Mode,
    /// Calls so far. A call takes the next number, and every audit line of the call carries it.
    next_run: AtomicU32,
    /// The signed mirror groups that `onion_verify` proved in this session (plan 13.4).
    mirror_groups: std::sync::Arc<MirrorGroups>,
    /// Which sources of each (subject, mode) pair were tried in this session.
    batches: HuntBatches,
    /// One permit for each source that is being read ([`READS_AT_ONCE`]).
    reads: Semaphore,
    /// The host of each source that is being read, by any hunt of the session.
    reading: Mutex<Vec<String>>,
}

struct Args {
    mode: HuntMode,
    subject_id: String,
    intent: Option<Intent>,
    sealed: bool,
    declare: Option<DeclareArg>,
    /// `sources: "same"`: the batch of the last hunt of this subject and mode again.
    same_sources: bool,
}

/// The `declare` object, after its shape was checked. The values are the agent's raw strings:
/// the core set checks them, and no refusal repeats one.
struct DeclareArg {
    kind: SubjectKind,
    values: Vec<String>,
    why: DeclareWhy,
    finding_id: Option<String>,
    note: Option<String>,
}

/// Most characters of a note (the schema says the same).
const MAX_NOTE_CHARS: usize = crate::session_scope::MAX_NOTE_CHARS;

/// `declare`, key by key. Fixed messages only: a message never holds a key or a value.
fn parse_declare(v: &Value) -> Result<DeclareArg, &'static str> {
    let o = v.as_object().ok_or("declare must be an object")?;
    let (mut kind, mut values, mut why, mut finding_id, mut note) = (None, None, None, None, None);
    for (key, v) in o {
        match key.as_str() {
            "kind" => {
                kind = Some(v.as_str().and_then(SubjectKind::from_code).ok_or(
                    "declare.kind must be a subject kind named in the declare description",
                )?);
            }
            "values" => {
                let list = v
                    .as_array()
                    .ok_or("declare.values must be a list of strings")?;
                if list.is_empty()
                    || list.len() > onion_researcher_core::engagement::MAX_DECLARE_VALUES
                {
                    return Err("declare.values must hold 1 to 10 strings");
                }
                values = Some(
                    list.iter()
                        .map(|x| x.as_str().map(str::to_owned))
                        .collect::<Option<Vec<String>>>()
                        .ok_or("declare.values must be a list of strings")?,
                );
            }
            "why" => {
                why =
                    Some(v.as_str().and_then(DeclareWhy::from_code).ok_or(
                        "declare.why must be one of the codes named in the declare schema",
                    )?);
            }
            "finding_id" => {
                let s = v.as_str().ok_or("declare.finding_id must be a string")?;
                if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err("declare.finding_id must be 32 lower case hex characters");
                }
                finding_id = Some(s.to_owned());
            }
            "note" => {
                let s = v.as_str().ok_or("declare.note must be a string")?;
                if s.chars().count() > MAX_NOTE_CHARS {
                    return Err("declare.note must be at most 200 characters");
                }
                note = Some(s.to_owned());
            }
            _ => return Err("unknown declare key"),
        }
    }
    Ok(DeclareArg {
        kind: kind.ok_or("declare needs kind, values and why")?,
        values: values.ok_or("declare needs kind, values and why")?,
        why: why.ok_or("declare needs kind, values and why")?,
        finding_id,
        note,
    })
}

/// Fixed messages only. A message never holds a key, a value or any request text.
fn parse_args(args: Option<&JsonObject>) -> Result<Args, &'static str> {
    let args = args.ok_or("mode and subject_id are required")?;
    let (mut mode, mut subject, mut intent, mut sealed, mut declare) =
        (None, None, None, false, None);
    let mut same_sources = false;
    for (key, v) in args {
        match key.as_str() {
            "mode" => {
                mode =
                    Some(v.as_str().and_then(HuntMode::from_code).ok_or(
                        "mode must be one of the hunt modes named in the tool description",
                    )?);
            }
            "subject_id" => {
                let s = v.as_str().ok_or("subject_id must be a string")?;
                // An id, not a name: the same alphabet the engagement parser holds ids to.
                if Label::new(s).is_none() {
                    return Err(
                        "subject_id must be an id from the engagement file (letters, digits, '.', '_' and '-', at most 64 characters, and not shaped like an onion address)",
                    );
                }
                subject = Some(s.to_owned());
            }
            "intent" => {
                intent =
                    Some(v.as_str().and_then(Intent::from_code).ok_or(
                        "intent must be one of the intents named in the tool description",
                    )?);
            }
            "output" => {
                sealed = match v.as_str() {
                    Some("text") => false,
                    Some("sealed") => true,
                    _ => return Err("output must be \"text\" or \"sealed\""),
                };
            }
            "declare" => declare = Some(parse_declare(v)?),
            "sources" => {
                same_sources = match v.as_str() {
                    Some("next") => false,
                    Some("same") => true,
                    _ => return Err("sources must be \"next\" or \"same\""),
                };
            }
            _ => return Err("unknown argument"),
        }
    }
    Ok(Args {
        mode: mode.ok_or("mode and subject_id are required")?,
        subject_id: subject.ok_or("mode and subject_id are required")?,
        intent,
        sealed,
        declare,
        same_sources,
    })
}

/// Remembers the ids of the findings that a result returns. A later declare may name one
/// (`finding_ref: this_session`).
fn note_returned_findings(session: &SessionState, listed: &[Value]) {
    session.note_findings(listed.iter().filter_map(|v| v["id"].as_str()));
}

/// A grading id from an engagement or subject id: lower case, and `.` becomes `_`. The engagement
/// parser allows upper case and dots, the finding record does not.
fn grading_id(s: &str) -> Option<grading::Id> {
    let mapped: String = s
        .chars()
        .map(|c| {
            if c == '.' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    grading::Id::new(&mapped)
}

fn policy_redaction(r: EngRedaction) -> PolicyRedaction {
    match r {
        EngRedaction::Strict => PolicyRedaction::Strict,
        EngRedaction::Standard => PolicyRedaction::Standard,
    }
}

fn match_kind(m: Matcher) -> MatchKind {
    match m {
        Matcher::Exact => MatchKind::Exact,
        Matcher::WordBoundary => MatchKind::WordBoundary,
        Matcher::Normalized => MatchKind::Normalized,
        Matcher::Fuzzy => MatchKind::Fuzzy,
    }
}

fn grade_confidence(c: Confidence) -> GradeConfidence {
    match c {
        Confidence::Low => GradeConfidence::Low,
        Confidence::Medium => GradeConfidence::Medium,
        Confidence::High => GradeConfidence::High,
    }
}

/// One page that was read, with what the analysis found on it.
struct PageHit {
    host_hash: HostHash,
    content: Digest,
    redaction: onion_researcher_core::redact::RedactReport,
    tags: Vec<String>,
    grade: SourceGrade,
    analysis: PageAnalysis,
    fingerprint: Option<Fingerprint>,
    /// Set when a redirect led to another host than the listed one.
    redirected: Option<Redirected>,
    /// The listed host or the host that served the page is on the abuse denylist (`tag` mode).
    denylisted: bool,
}

/// One address-only finding: a source host that looks like an own address (`clone_hunt`).
struct Lookalike {
    host: String,
    host_hash: HostHash,
    tags: Vec<String>,
    grade: SourceGrade,
}

impl HuntTool {
    pub fn new(
        engagement: std::sync::Arc<EngagementState>,
        catalogs: std::sync::Arc<CatalogSet>,
        audit: std::sync::Arc<AuditLog>,
        session: std::sync::Arc<SessionState>,
        mode: Mode,
        mirror_groups: std::sync::Arc<MirrorGroups>,
    ) -> Self {
        HuntTool {
            engagement,
            catalogs,
            audit,
            session,
            mode,
            next_run: AtomicU32::new(0),
            mirror_groups,
            batches: HuntBatches::default(),
            reads: Semaphore::new(READS_AT_ONCE),
            reading: Mutex::new(Vec::new()),
        }
    }

    /// The result for a call that is refused because the build is too old.
    pub fn refuse_stale(&self, left: Left) -> (CallToolResult, Facts) {
        refusal_result(
            Status::RefusedPolicy,
            crate::build_info::STALE_REASON,
            left,
            None,
            Some(crate::build_info::STALE_DETAIL),
        )
    }

    pub async fn call(
        &self,
        fetch: &FetchTool,
        args: Option<&JsonObject>,
    ) -> Result<(CallToolResult, Facts), McpError> {
        let a = parse_args(args).map_err(|m| McpError::invalid_params(m, None))?;
        let end = Instant::now() + fetch.hunt_deadline();
        let run = self
            .next_run
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let now_ms = self.audit.now_ms();
        let now = now_ms / 1000;
        let left = || fetch.budget_left();

        if fetch.blocks_all() {
            return Ok(refusal_result(
                Status::RefusedPolicy,
                DENYLIST_UNTRUSTED,
                left(),
                None,
                None,
            ));
        }

        // 2. The engagement.
        let e = match self.engagement.as_ref() {
            EngagementState::Loaded(e) => e.as_ref(),
            EngagementState::Absent => return Ok(self.refuse(NO_ENGAGEMENT, left(), None)),
            EngagementState::Invalid { .. } => {
                return Ok(self.refuse(ENGAGEMENT_INVALID, left(), None));
            }
        };
        let intent = a
            .intent
            .or_else(|| hunt::default_intent(a.mode))
            .ok_or_else(|| McpError::internal_error("the mode has no intent", None))?;
        // A declare adds its subject here, before anything is read or spent, and the hunt runs
        // on it. A refusal adds nothing. Only ids and codes reach the audit line.
        let target = match &a.declare {
            None => a.subject_id.clone(),
            Some(d) => {
                let input = DeclareInput {
                    now,
                    mode: a.mode,
                    intent,
                    parent: &a.subject_id,
                    kind: d.kind,
                    why: d.why,
                    values: &d.values,
                    finding_id: d.finding_id.as_deref(),
                    note: d.note.as_deref(),
                };
                match self.session.declare(e, &input) {
                    Ok(r) => {
                        self.write_declared(&r);
                        r.subject.id().to_owned()
                    }
                    Err(r) => {
                        // The parent is a subject of this session if it is known at all.
                        let fact = self
                            .session
                            .find(e, &a.subject_id)
                            .and_then(|(s, o)| self.fact(e, a.mode, &s, o, run, None));
                        return Ok(self.refuse(r.code(), left(), fact));
                    }
                }
            }
        };
        let (subject, origin, _grant) = match self.session.resolve(e, now, a.mode, &target, intent)
        {
            Ok(found) => found,
            Err(r) => {
                // Only a subject that is known may appear in the audit line.
                let fact = self
                    .session
                    .find(e, &target)
                    .and_then(|(s, o)| self.fact(e, a.mode, &s, o, run, None));
                return Ok(self.refuse(r.code(), left(), fact));
            }
        };
        let subject = &subject;
        let fact = self.fact(e, a.mode, subject, origin, run, None);

        // 3. The plan.
        let plan = match Plan::new(a.mode, e, subject) {
            Ok(p) => p,
            Err(err) => return Ok(self.refuse(err.code(), left(), fact)),
        };

        // 5. Sources. The batch is held from here, so a second hunt of this pair that runs now
        // takes other sources. It moves only at the end of the call.
        let mut held = None;
        let sources = self
            .catalogs
            .hunt_sources(hunt::source_tags(a.mode), |total| {
                let h = self
                    .batches
                    .take(subject.id(), a.mode, total, a.same_sources);
                let positions = h.batch().positions.clone();
                held = Some(h);
                positions
            });
        let Some(held) = held else {
            return Err(McpError::internal_error("no source batch was taken", None));
        };
        let started_over = held.batch().started_over;

        // 6. Read the sources.
        let redact = policy_redaction(e.redaction());
        // Three modes read the page before redaction (in memory only), and a fourth for an email term. A credential hunt, so a
        // pair such as `address:password`, which redaction replaces as a secret, still shows its
        // address. A secret hunt, because a planted key looks like a secret and redaction would
        // hide it. A payment hunt, because a card number keeps its digits for the check. Each
        // cuts its excerpt as `core::hunt` says and redacts it at the level of the fetch.
        // A pivot on an email address is the fourth: the redactor masks an address, so the
        // address is read on the page before redaction and shown masked. Its other terms are read
        // on the redacted page.
        let keep_raw = matches!(
            a.mode,
            HuntMode::CredentialExposure | HuntMode::SecretLeak | HuntMode::PaymentFraud
        ) || plan.needs_raw();
        // The subject's own service is not a source about itself.
        let (own, listed): (Vec<_>, Vec<_>) = sources
            .hosts
            .iter()
            .partition(|(_, s)| plan.is_own(&s.address));
        let skipped_own = own.len();
        let reading = Reading {
            fetch,
            plan: &plan,
            now,
            sealed: a.sealed,
        };
        let mut lines = SourceLines::new(&self.audit, self.mode, fetch.budget_snapshot());
        // What each source gave, in source order.
        let mut read: Vec<Option<SourceRead>> = listed.iter().map(|_| None).collect();
        let mut running: Vec<(usize, ReadSlot<'_>, Pin<Box<_>>)> = Vec::new();
        // Sources before `started` have started. `ended` is set when the engagement ended, and
        // `out_of_time` when the call has too little left for another source.
        let (mut started, mut ended, mut out_of_time) = (0usize, false, false);
        let latest_start = end - MIN_SOURCE_TIME;
        // Sources before this one started when the reads began.
        let (reads_began, mut had_whole_call) = (Instant::now(), 0usize);
        loop {
            // The window starts at the first source with no audit line. A source that is slow
            // holds it, so a server that is killed loses the lines of this many at most for each
            // running hunt.
            while !ended && !out_of_time && started < lines.next + READS_AT_ONCE {
                let Some((_, src)) = listed.get(started) else {
                    break;
                };
                let host = src.address.host();
                if Instant::now() > latest_start {
                    out_of_time = true;
                    break;
                }
                // With a read in flight this never waits: the reads must go on being polled.
                // Without one it may wait for other hunts, but not past the last start.
                let slot = self.slot(fetch, host, running.is_empty());
                let Ok(slot) = timeout_at(latest_start, slot).await else {
                    out_of_time = true;
                    break;
                };
                let Some(slot) = slot? else {
                    break;
                };
                // The engagement may end while the hunt runs (ENG-01): the window is checked
                // before every source, so a long hunt cannot outlive it.
                if !matches!(e.check(self.audit.now_ms() / 1000), Validity::Active { .. }) {
                    ended = true;
                    break;
                }
                let url = format!("http://{}/", src.address.host());
                let within = end.saturating_duration_since(Instant::now());
                if reads_began.elapsed() <= WHOLE_CALL_SLACK {
                    had_whole_call = started + 1;
                }
                let get = async move {
                    fetch
                        .fetch_for_hunt_spending(&url, now, redact, keep_raw, Some(within))
                        .await
                };
                running.push((started, slot, Box::pin(get)));
                started += 1;
            }
            if running.is_empty() {
                break;
            }
            let (i, got) = first_done(&mut running).await;
            let (got, spend) = got?;
            let Some((_, src)) = listed.get(i) else {
                continue;
            };
            let (one, mut facts) = self.judge(&reading, src, got);
            facts.hunt = fact;
            lines.add(i, facts, spend);
            if let Some(slot) = read.get_mut(i) {
                *slot = Some(one);
            }
        }
        drop(lines);
        // Put together in source order, so the order the pages arrived in changes nothing.
        let mut coverage = HuntCoverage::new(federation::Coverage::default());
        let mut pages: Vec<PageHit> = Vec::new();
        let mut lookalikes: Vec<Lookalike> = Vec::new();
        // How each source ended, in order.
        let mut source_facts: Vec<(HostHash, SourceFact)> = Vec::new();
        let mut warnings = BTreeSet::<String>::new();
        if a.mode == HuntMode::SourceHealth && !plan.pins_listed() {
            warnings.insert(WARN_NO_PINS.to_owned());
        }
        // Sources that did not start, and below those that the call deadline cut.
        let mut left_out = listed.len() - started;
        // Cut sources that had the whole call: they give up their place in front.
        let mut passed: Vec<usize> = Vec::new();
        let mut cut = out_of_time;
        if ended {
            warnings.insert(WARN_EXPIRED_MID_HUNT.to_owned());
        }
        // Positions whose source got an answer, and positions that need no request. `dialed` is
        // true when a request left this server, `held_back` when a source needs a person or has
        // an open breaker.
        let mut answered: Vec<usize> = Vec::new();
        let mut dialed = false;
        let mut held_back = false;
        let own: Vec<usize> = own.iter().map(|(p, _)| *p).collect();
        let has_listed = !listed.is_empty();
        let mut tagged_sources = 0usize;
        for (i, ((position, src), one)) in listed.iter().zip(read).enumerate() {
            let Some(one) = one else {
                continue;
            };
            let host = src.address.host();
            if plan.is_lookalike(&src.address) {
                lookalikes.push(Lookalike {
                    host: host.to_owned(),
                    host_hash: one.host_hash,
                    tags: src.tags.clone(),
                    grade: grade_of(fetch, host, src.labels.len()),
                });
            }
            if fetch.is_denylisted(host) {
                tagged_sources += 1;
            }
            dialed |= one.dialed;
            warnings.extend(one.warnings);
            if one.reason == Some(REASON_CALL_DEADLINE) {
                // Not read, and that says nothing about the source: it counts as not tried.
                cut = true;
                left_out += 1;
                // One that was never requested keeps its place.
                if i < had_whole_call && one.dialed {
                    passed.push(*position);
                }
                continue;
            }
            if batch::got_answer(one.status, one.reason) {
                answered.push(*position);
            }
            if let Some(r) = one.reason.filter(|r| r.starts_with("budget_")) {
                warnings.insert(r.to_owned());
            }
            held_back |= one.status == Some(Status::ApprovalRequired)
                || one.reason == Some("host_breaker_open");
            coverage.record(SourceKind::Site, Some(one.host_hash), one.outcome);
            source_facts.push((one.host_hash, one.source_fact));
            pages.extend(one.hit);
        }
        // Sources that this call did not read: outside its batch, after the engagement ended, or
        // cut by the call deadline. Earlier batches count here too, so a call that read one batch
        // is never a clean one.
        if cut {
            warnings.insert(WARN_CALL_DEADLINE.to_owned());
        }
        coverage.set_not_tried(sources.total - sources.hosts.len() + left_out);
        if let Some(f) = fact {
            for (host_hash, sf) in &source_facts {
                self.audit.hunt_source(self.mode, *host_hash, f, *sf);
            }
        }

        // 7. Findings.
        let ids = (grading_id(e.id()), grading_id(subject.id()));
        let (Some(eng_id), Some(subj_id)) = ids else {
            return Err(McpError::internal_error("an id has no finding form", None));
        };
        let assessment = assessment_of(a.mode, &subj_id, &pages, &self.mirror_groups);
        let mut findings: Vec<(Finding, usize)> = Vec::new();
        for p in &pages {
            for m in &p.analysis.matches {
                let excerpt = Redacted {
                    text: if a.sealed {
                        String::new()
                    } else {
                        m.excerpt.clone()
                    },
                    report: p.redaction,
                };
                findings.push((
                    Finding::new(NewFinding {
                        engagement_id: eng_id.clone(),
                        mode: a.mode,
                        subject_id: subj_id.clone(),
                        host: p.host_hash,
                        grade: p.grade.clone(),
                        tags: tags_of(&p.tags, a.sealed),
                        matched: MatchInfo {
                            kind: match_kind(m.matcher),
                            matcher: Reason::new(m.code.unwrap_or_else(|| m.matcher.code())),
                            confidence: grade_confidence(m.confidence),
                            reasons: m
                                .reasons
                                .iter()
                                .map(|r| Reason::new(r.code()))
                                .chain(m.signals.iter().map(|s| Reason::new(s)))
                                .collect(),
                        },
                        excerpt: &excerpt,
                        first_seen: now_ms,
                        content_hash: p.content,
                        match_offset: u64::try_from(m.offset).unwrap_or(u64::MAX),
                        assessment: assessment.clone(),
                        tlp: e.tlp(),
                        occurrences: Some(u32::try_from(m.occurrences).unwrap_or(u32::MAX)),
                        excerpt_withheld: m.excerpt_withheld,
                        excerpt_suspicious: m.excerpt_suspicious,
                        redirected: p.redirected.clone(),
                        term_label: m.term_label,
                    }),
                    m.occurrences.max(1),
                ));
            }
        }
        for l in &lookalikes {
            let report = onion_researcher_core::redact::redact(
                "",
                onion_researcher_core::redact::Level::Standard,
                &[] as &[&str],
            );
            findings.push((
                Finding::new(NewFinding {
                    engagement_id: eng_id.clone(),
                    mode: a.mode,
                    subject_id: subj_id.clone(),
                    host: l.host_hash,
                    grade: l.grade.clone(),
                    tags: tags_of(&l.tags, a.sealed),
                    matched: MatchInfo {
                        kind: MatchKind::Fuzzy,
                        matcher: Reason::new(LOOKALIKE_MATCHER),
                        confidence: GradeConfidence::Medium,
                        reasons: vec![Reason::new(LOOKALIKE_REASON)],
                    },
                    excerpt: &report,
                    first_seen: now_ms,
                    content_hash: Digest::sha256(l.host.as_bytes()),
                    match_offset: 0,
                    assessment: None,
                    tlp: e.tlp(),
                    occurrences: None,
                    excerpt_withheld: false,
                    excerpt_suspicious: false,
                    redirected: None,
                    term_label: None,
                }),
                1,
            ));
        }
        // The real number of matches, before the per-page cap, the merge of equal excerpts and
        // the cap on the result. What the result lists stands for `shown` of them.
        let total: usize = pages.iter().map(|p| p.analysis.total).sum::<usize>() + lookalikes.len();
        findings.truncate(MAX_FINDINGS);
        if let Some(f) = fact {
            for (finding, _) in findings.iter().take(MAX_FINDING_LINES) {
                self.audit
                    .hunt_finding(self.mode, finding.host(), f, finding.audit_fact());
            }
        }
        let shown: usize = findings.iter().map(|(_, n)| n).sum();
        let dropped = total.saturating_sub(shown);

        let outcome = coverage.outcome(total);
        let flagged: Vec<&PageHit> = pages
            .iter()
            .filter(|p| p.analysis.injection.flagged())
            .collect();
        let regions: usize = pages.iter().map(|p| p.analysis.injection.regions).sum();
        let l = left();
        let mut value = Map::new();
        value.insert("outcome".into(), json!(outcome.code()));
        value.insert("mode".into(), json!(a.mode.code()));
        value.insert("intent".into(), json!(intent.code()));
        value.insert("engagement_id".into(), json!(e.id()));
        value.insert("subject_id".into(), json!(subject.id()));
        value.insert("subject_origin".into(), json!(origin.code()));
        value.insert(
            "output".into(),
            json!(if a.sealed { "sealed" } else { "text" }),
        );
        value.insert("tlp".into(), json!(e.tlp().code()));
        // Page text in a finding (the excerpt) leaves between untrusted markers with a fresh
        // nonce, one block per excerpt and one nonce for the call. Sealed output has no text.
        let nonce = random_hex(16)
            .map_err(|_| McpError::internal_error("the random source is not available", None))?;
        // In `tag` mode a finding from a listed host says so. The set holds keyed hashes only.
        let tagged_hashes: std::collections::HashSet<String> = pages
            .iter()
            .filter(|p| p.denylisted)
            .map(|p| p.host_hash.to_hex())
            .chain(
                lookalikes
                    .iter()
                    .filter(|l| fetch.is_denylisted(&l.host))
                    .map(|l| l.host_hash.to_hex()),
            )
            .collect();
        let mut listed = Vec::with_capacity(findings.len());
        for (f, _) in &findings {
            // Sealed findings hold no excerpt and no tags, so the framed form leaves them empty.
            let line = f.to_json_framed(&nonce).map_err(|_| {
                McpError::internal_error("a finding excerpt could not be shown", None)
            })?;
            if let Ok(mut v) = serde_json::from_str::<Value>(&line) {
                if tagged_hashes.contains(&f.host().to_hex()) {
                    v["source"]["denylisted"] = json!(true);
                }
                listed.push(v);
            }
        }
        note_returned_findings(&self.session, &listed);
        value.insert("findings".into(), Value::Array(listed));
        // Nothing below can fail, so the position moves only for a result that is returned.
        // The own services count as answered with the others. When there were sources to
        // request and none got an answer, the whole call was stopped and they stay in front.
        if !answered.is_empty() || !has_listed {
            answered.extend(&own);
        }
        // In the order of the batch, the own services in their places.
        let answered: Vec<usize> = sources
            .hosts
            .iter()
            .map(|(p, _)| *p)
            .filter(|p| answered.contains(p))
            .collect();
        let ended = held.end(&answered, &passed, sources.total);
        let place = |p: Option<&usize>| p.map_or(0, |p| p + 1);
        let mut batch = json!({
            "first": place(answered.first()),
            "last": place(answered.last()),
            "total": sources.total,
            "left": ended.left,
            "started_over": started_over && ended.moved,
        });
        let budget_used = ["budget_requests", "budget_bytes"]
            .iter()
            .any(|w| warnings.contains(*w));
        // Nothing was read, and the same hunt once more can still read what the deadline left.
        let reads_on = reads_on(cut, &warnings);
        let retry = reads_on && outcome == HuntOutcome::CouldNotLook;
        let detail = if warnings.contains("budget_new_hosts") {
            Some(NEW_HOSTS_USED)
        } else if retry {
            Some(CALL_DEADLINE_NOTHING_READ)
        } else if reads_on {
            Some(CALL_DEADLINE_REACHED)
        } else if dialed {
            None
        } else if sources.total == 0 {
            Some(NONE_IN_CATALOG)
        } else if budget_used {
            Some(NONE_DIALED_BUDGET)
        } else if warnings.contains(WARN_EXPIRED_MID_HUNT) {
            Some(NONE_DIALED_ENDED)
        } else if held_back {
            Some(NONE_DIALED_HELD_BACK)
        } else {
            Some(NONE_DIALED)
        };
        if let Some(d) = detail {
            batch["detail"] = json!(d);
        }
        value.insert("batch".into(), batch);
        // True only when every listed source was tried, read, and read in full. A failed, cut
        // or untried source makes it false, and then an empty result is `partly_read`.
        value.insert("complete".into(), json!(coverage.is_whole()));
        value.insert("findings_total".into(), json!(total));
        value.insert("findings_dropped".into(), json!(dropped));
        value.insert(
            "coverage".into(),
            serde_json::from_str(&coverage.to_json(total)).unwrap_or(Value::Null),
        );
        value.insert(
            "pages".into(),
            json!({
                "read": pages.len(),
                "incomplete": coverage.parser_warnings(),
                "flagged": flagged.len(),
                "regions_withheld": regions,
                "sources_not_tried": coverage.not_tried(),
                "own_skipped": skipped_own,
            }),
        );
        if fetch.denylist_mode() == DenylistMode::Tag {
            value.insert("denylisted_sources".into(), json!(tagged_sources));
        }
        value.insert(
            "injection".into(),
            Value::Array(
                flagged
                    .iter()
                    .map(|p| {
                        json!({
                            "host": p.host_hash.to_hex(),
                            "verdict": p.analysis.injection.verdict.name(),
                            "signals": p.analysis.injection.labels,
                            "regions_withheld": p.analysis.injection.regions,
                            "scan_truncated": p.analysis.injection.truncated,
                        })
                    })
                    .collect(),
            ),
        );
        if coverage.tried() == 0 && coverage.not_tried() == 0 {
            warnings.insert(WARN_NO_SOURCES.to_owned());
        }
        value.insert(
            "warnings".into(),
            Value::Array(warnings.iter().map(|w| json!(w)).collect()),
        );
        value.insert("budget".into(), budget_json(l));
        let could_not_look = outcome == HuntOutcome::CouldNotLook;
        if could_not_look {
            // The reason decides the step: without it, `could_not_look` is `stop`.
            let reason = retry.then_some(REASON_CALL_DEADLINE);
            if let Some(r) = reason {
                value.insert("reason".into(), json!(r));
            }
            value.insert(
                "next_step".into(),
                json!(next_step::for_result(Some("could_not_look"), reason).code()),
            );
        }
        let result = if could_not_look {
            CallToolResult::structured_error(Value::Object(value))
        } else {
            CallToolResult::structured(Value::Object(value))
        };
        let facts = Facts {
            budget: Some(l),
            hunt: fact.map(|mut f| {
                f.result = Some(HuntResultFact {
                    outcome: Reason::new(outcome.code()),
                    sources_tried: coverage.tried(),
                    sources_answered: coverage.answered(),
                    sources_not_tried: coverage.not_tried(),
                    pages_incomplete: coverage.parser_warnings(),
                    findings: total,
                    findings_listed: findings.len().min(MAX_FINDING_LINES),
                    pages_flagged: flagged.len(),
                    regions_withheld: regions,
                    complete: coverage.is_whole(),
                    warnings: CodeList::new(warnings.iter().map(|w| warning_reason(w))),
                });
                f
            }),
            ..Facts::default()
        };
        Ok((result, facts))
    }

    /// A place to read `host`. A source is read beside others only when the budget covers the
    /// worst case of each. `may_wait` is for a call with no read of its own in flight: it waits
    /// for a place, and when the budget is too tight for company, until no hunt reads. `None`
    /// means not yet.
    async fn slot<'a>(
        &'a self,
        fetch: &FetchTool,
        host: &str,
        may_wait: bool,
    ) -> Result<Option<ReadSlot<'a>>, McpError> {
        let closed = |_| McpError::internal_error("the read slots are closed", None);
        let mut permit = match self.reads.try_acquire() {
            Ok(p) => p,
            Err(_) if !may_wait => return Ok(None),
            Err(_) => self.reads.acquire().await.map_err(closed)?,
        };
        let beside = {
            let reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
            let mut hosts: Vec<&str> = reading.iter().map(String::as_str).collect();
            hosts.push(host);
            hosts.len() == 1 || fits(&fetch.budget_snapshot(), &hosts)
        };
        if !beside {
            drop(permit);
            if !may_wait {
                return Ok(None);
            }
            // Every permit: every read in flight has ended.
            let all = u32::try_from(READS_AT_ONCE).unwrap_or(u32::MAX);
            permit = self.reads.acquire_many(all).await.map_err(closed)?;
        }
        self.reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(host.to_owned());
        Ok(Some(ReadSlot {
            reading: &self.reading,
            host: host.to_owned(),
            _permit: permit,
        }))
    }

    /// Reads one page as soon as it arrives. The text ends here: what is kept is the outcome, the
    /// matches and the facts for the audit trail.
    fn judge(&self, r: &Reading<'_>, src: &HostMatch, got: HuntFetch) -> (SourceRead, Facts) {
        let fetch = r.fetch;
        let host = src.address.host();
        let host_hash = self.audit.host_hash(host);
        let grade = grade_of(fetch, host, src.labels.len());
        let facts = got.facts;
        let status = facts.status;
        let reason = facts.reason;
        let dialed = facts.attempts.is_some_and(|n| n > 0);
        let one = |outcome, source_fact, hit| SourceRead {
            status,
            reason,
            dialed,
            warnings: got.warnings,
            host_hash,
            outcome,
            source_fact,
            hit,
        };
        let failed = |why| {
            (
                SourceOutcome::Failed(why),
                source_fact(&grade, src.labels.len(), SourceEnd::Failed(why)),
            )
        };
        let Some(page) = got.page else {
            let why = match (status, reason) {
                (Some(Status::RefusedPolicy), Some(r)) if r.starts_with("budget_") => {
                    FailReason::Budget
                }
                (Some(s), _) => FailReason::Status(s),
                (None, _) => FailReason::Status(Status::HttpError),
            };
            let (outcome, sf) = failed(why);
            return (one(outcome, sf, None), facts);
        };
        // What the matcher reads. Three modes read the text before redaction. A pivot reads the
        // redacted page, and the page before redaction too when it lists an email address.
        let (read, raw) = if r.plan.needs_raw() {
            (page.text.as_str(), page.unredacted.as_deref())
        } else {
            (page.unredacted.as_deref().unwrap_or(&page.text), None)
        };
        let text = cut_at_boundary(read, matcher::MAX_PAGE_BYTES);
        let raw_text = raw.map(|r| cut_at_boundary(r, matcher::MAX_PAGE_BYTES));
        let raw_cut = raw
            .zip(raw_text)
            .is_some_and(|(whole, kept)| kept.len() < whole.len());
        let Ok(analysis) = r.plan.read_with_raw(
            text,
            raw_text,
            &PageContext {
                level: page.level,
                now: Some(r.now),
                links: page.links.clone(),
            },
        ) else {
            let (outcome, sf) = failed(FailReason::ParserDegraded);
            return (one(outcome, sf, None), facts);
        };
        let cut = page.truncated || text.len() < read.len() || raw_cut || !analysis.complete;
        let outcome = SourceOutcome::Answered {
            parser_warnings: u32::from(cut),
        };
        let sf = source_fact(
            &grade,
            src.labels.len(),
            SourceEnd::Read {
                cut,
                analysis: &analysis,
            },
        );
        // The page may have come from another host than the listed one. The finding names the
        // host that served it, and grades it as it stands: it is not what the catalog listed.
        let served = page
            .final_host
            .as_deref()
            .filter(|h| *h != host)
            .and_then(|h| OnionAddress::parse(h).ok());
        let denylisted = fetch.is_denylisted(host)
            || served
                .as_ref()
                .is_some_and(|a| fetch.is_denylisted(a.host()));
        let (hit_hash, hit_grade, hit_tags, redirected) = match served {
            Some(addr) => {
                let known = self.catalogs.lookup_many(&[addr.host()]);
                let m = known.get(addr.host());
                (
                    self.audit.host_hash(addr.host()),
                    grade_of(fetch, addr.host(), m.map_or(0, |m| m.labels.len())),
                    m.map(|m| m.tags.clone()).unwrap_or_default(),
                    Some(Redirected {
                        from: host_hash,
                        // Sealed output has hashes and codes only.
                        final_host: (!r.sealed).then_some(addr),
                    }),
                )
            }
            None => (host_hash, grade, src.tags.clone(), None),
        };
        let hit = PageHit {
            denylisted,
            host_hash: hit_hash,
            content: page.content,
            redaction: page.redaction,
            tags: hit_tags,
            grade: if denylisted {
                hit_grade.mark_denylisted()
            } else {
                hit_grade
            },
            fingerprint: Fingerprint::of(cut_at_boundary(&page.text, matcher::MAX_PAGE_BYTES)),
            redirected,
            analysis,
        };
        (one(outcome, sf, Some(hit)), facts)
    }

    /// The hunt fact of the audit trail. `None` when an id is outside the label alphabet, which
    /// the parser rules out.
    fn fact(
        &self,
        e: &Engagement,
        mode: HuntMode,
        subject: &Subject,
        origin: Origin,
        run: u32,
        result: Option<HuntResultFact>,
    ) -> Option<HuntFact> {
        Some(HuntFact {
            mode: Reason::new(mode.code()),
            engagement: Label::new(e.id())?,
            engagement_sha256: e.file_hash(),
            subject: Label::new(subject.id())?,
            run,
            declared: origin == Origin::AgentDeclared,
            // No person is asked before a run, so every run is tagged (control ENG-07).
            person_run: mode == HuntMode::PersonExposure,
            result,
        })
    }

    /// The `subject_declared` line of a subject that this call made (control ENG-07), before any
    /// hunt line of it. A repeat of a declare made nothing, so it writes nothing. The ids passed
    /// the engagement parser or the server's own id rule, so a label that does not fit cannot
    /// happen. If it did, the line is left out and the report flags the subject, which has hunt
    /// lines and no record.
    fn write_declared(&self, r: &Resolved) {
        let Some(rec) = &r.record else {
            return;
        };
        let note_mac = match &rec.note_mac {
            None => None,
            Some(hex) => match NoteMac::from_hex(hex) {
                Some(m) => Some(m),
                None => return,
            },
        };
        let (Some(subject), Some(parent)) = (Label::new(r.subject.id()), Label::new(&rec.parent))
        else {
            return;
        };
        self.audit.subject_declared(
            self.mode,
            DeclaredFact {
                subject,
                parent,
                kind: Reason::new(r.subject.kind().code()),
                depth: rec.depth,
                values: rec.values,
                why: Reason::new(rec.why.code()),
                finding_ref: Reason::new(rec.finding_ref.code()),
                note_mac,
            },
            |session, seq| self.session.seal_copy(&r.subject, session, seq),
        );
    }

    fn refuse(
        &self,
        reason: &'static str,
        left: Left,
        fact: Option<HuntFact>,
    ) -> (CallToolResult, Facts) {
        refusal_result(Status::RefusedScope, reason, left, fact, None)
    }
}

/// The place of one read in flight. Dropping it frees the place, also when the call is dropped.
struct ReadSlot<'a> {
    reading: &'a Mutex<Vec<String>>,
    host: String,
    _permit: SemaphorePermit<'a>,
}

impl Drop for ReadSlot<'_> {
    fn drop(&mut self) {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = reading.iter().position(|h| *h == self.host) {
            reading.swap_remove(i);
        }
    }
}

/// What every page of one call is read with.
struct Reading<'a> {
    fetch: &'a FetchTool,
    plan: &'a Plan,
    now: u64,
    sealed: bool,
}

/// What one source gave. It holds no page text.
struct SourceRead {
    status: Option<Status>,
    reason: Option<&'static str>,
    /// A request left this server.
    dialed: bool,
    warnings: Vec<String>,
    /// The listed host.
    host_hash: HostHash,
    outcome: SourceOutcome,
    source_fact: SourceFact,
    hit: Option<PageHit>,
}

/// The audit line of each source, written in source order: a line waits for the sources before
/// its own. A call that is dropped first (cancelled, or the session ended) writes the lines of
/// the reads that had ended, so no finished request is missing from the trail.
struct SourceLines<'a> {
    audit: &'a AuditLog,
    mode: Mode,
    /// The budget as it was at the start of the reads, plus what each written line took. So a
    /// line shows the same numbers whatever else was in flight when it was written.
    spent: Tracker,
    waiting: BTreeMap<usize, (Facts, Option<Spend>)>,
    next: usize,
}

impl<'a> SourceLines<'a> {
    fn new(audit: &'a AuditLog, mode: Mode, spent: Tracker) -> Self {
        SourceLines {
            audit,
            mode,
            spent,
            waiting: BTreeMap::new(),
            next: 0,
        }
    }

    fn add(&mut self, source: usize, facts: Facts, spend: Option<Spend>) {
        self.waiting.insert(source, (facts, spend));
        while let Some((facts, spend)) = self.waiting.remove(&self.next) {
            self.write(facts, spend);
            self.next += 1;
        }
    }

    fn write(&mut self, mut facts: Facts, spend: Option<Spend>) {
        if let Some(s) = spend
            && self.spent.reserve(&s.host, 0).is_ok()
        {
            for hop in &s.hops {
                // Counted by the real budget, so it fits here too.
                let _ = self.spent.reserve_host(hop);
            }
            self.spent.settle(s.extra_requests, 0, s.bytes);
        }
        facts.budget = Some(self.spent.left());
        self.audit.call(AuditTool::Hunt, self.mode, facts);
    }
}

impl Drop for SourceLines<'_> {
    fn drop(&mut self) {
        for (facts, spend) in std::mem::take(&mut self.waiting).into_values() {
            self.write(facts, spend);
        }
    }
}

/// True when the budget covers the worst case of each of `hosts` at once (every try of every
/// redirect hop, a new host for each hop, and a whole page) and [`SPARE_REQUESTS`] requests
/// beside them. Then the budget refuses no source of the hunt, and not up to two other calls
/// beside it, because a source is in flight.
/// With no new host left a hop cannot take one, so hosts that were reached before fit too.
fn fits(budget: &Tracker, hosts: &[&str]) -> bool {
    let left = budget.left();
    let count = u32::try_from(hosts.len()).unwrap_or(u32::MAX);
    let hops = u32::from(MAX_REDIRECTS) + 1;
    let dials = hops * u32::from(MAX_ATTEMPTS);
    let page = u64::try_from(Limits::default().max_decompressed).unwrap_or(u64::MAX);
    left.requests >= count.saturating_mul(dials).saturating_add(SPARE_REQUESTS)
        && left.bytes >= u64::from(count.saturating_add(SPARE_REQUESTS)).saturating_mul(page)
        && (left.new_hosts >= count.saturating_mul(hops).saturating_add(SPARE_REQUESTS)
            || (left.new_hosts == 0 && hosts.iter().all(|h| budget.check(h).is_ok())))
}

/// Waits until one of the reads ends and takes it out, which frees its place. The reads are
/// polled here, in the task of the call: nothing is spawned, so a call that is dropped drops
/// them with it. Reads that are not polled yet are polled first in source order.
async fn first_done<F: Future>(
    running: &mut Vec<(usize, ReadSlot<'_>, Pin<Box<F>>)>,
) -> (usize, F::Output) {
    std::future::poll_fn(|cx| {
        for i in 0..running.len() {
            if let Some((_, _, read)) = running.get_mut(i)
                && let Poll::Ready(out) = read.as_mut().poll(cx)
            {
                let (source, _, _) = running.remove(i);
                return Poll::Ready((source, out));
            }
        }
        Poll::Pending
    })
    .await
}

fn refusal_result(
    status: Status,
    reason: &'static str,
    left: Left,
    fact: Option<HuntFact>,
    detail: Option<&'static str>,
) -> (CallToolResult, Facts) {
    let value = json!({
        "status": status.code(),
        "detail": detail
            .or_else(|| next_step::reason_detail(reason))
            .unwrap_or_else(|| status.detail()),
        "retryable": status.retryable(),
        "reason": reason,
        "next_step": next_step::for_status_reason(status, Some(reason)).code(),
        "budget": budget_json(left),
    });
    let facts = Facts {
        status: Some(status),
        reason: Some(reason),
        budget: Some(left),
        hunt: fact,
        ..Facts::default()
    };
    (CallToolResult::structured_error(value), facts)
}

fn budget_json(l: Left) -> Value {
    json!({
        "requests_left": l.requests,
        "new_hosts_left": l.new_hosts,
        "bytes_left": l.bytes,
    })
}

/// The grade of a source from what the server measured: the address parsed (and is pinned when
/// the operator listed it) and what the catalogs say. Nothing else was measured, so most
/// sources grade `E` (plan 13.2). `labels` is how many catalogs list the host. The age of a
/// listing is unknown (the import time is the start of the session), so no listing is graded as
/// an old one.
fn grade_of(fetch: &FetchTool, host: &str, labels: usize) -> SourceGrade {
    let grade = grade_facts(fetch, host, labels);
    // In `tag` mode a listed host is read, and its grade says it is untrusted.
    if fetch.is_denylisted(host) {
        grade.mark_denylisted()
    } else {
        grade
    }
}

fn grade_facts(fetch: &FetchTool, host: &str, labels: usize) -> SourceGrade {
    grading::grade_source(&SourceFacts {
        address: if fetch.is_listed(host) {
            AddressLevel::PinnedMatch
        } else {
            AddressLevel::SelfConsistent
        },
        // The catalogs were asked. A host that none lists (a redirect target) says so.
        catalogs: Some(CatalogFacts {
            listed_by: u32::try_from(labels).unwrap_or(u32::MAX),
            oldest_age_days: 0,
            consistent: true,
        }),
        ..SourceFacts::default()
    })
}

/// How a source ended, for its audit line.
enum SourceEnd<'a> {
    Failed(FailReason),
    Read {
        cut: bool,
        analysis: &'a PageAnalysis,
    },
}

/// The audit fact of one source: the grade as computed, and how the read ended.
fn source_fact(grade: &SourceGrade, catalogs: usize, end: SourceEnd<'_>) -> SourceFact {
    let (answered, failure, incomplete, injection, regions_withheld) = match end {
        SourceEnd::Failed(why) => (false, Some(Reason::new(why.code())), false, None, 0),
        SourceEnd::Read { cut, analysis } => (
            true,
            None,
            cut,
            Some(Reason::new(analysis.injection.verdict.name())),
            analysis.injection.regions,
        ),
    };
    SourceFact {
        answered,
        failure,
        incomplete,
        reliability: Reason::new(grade.reliability.lower_code()),
        grade_confidence: Reason::new(grade.confidence.code()),
        grade_reasons: CodeList::new(grade.reasons.iter().map(|r| Reason::new(r.code()))),
        catalogs,
        injection,
        regions_withheld,
    }
}

/// `batch.detail` when `max_new_hosts` stopped a source.
const NEW_HOSTS_USED: &str = "max_new_hosts is used up, so some hosts were not requested. The \
    operator can raise max_new_hosts, which does not approve an unlisted host.";

/// The call deadline cut the batch, and a later call can still read what it left: no session
/// budget and no end of the engagement is in the way.
fn reads_on(cut: bool, warnings: &BTreeSet<String>) -> bool {
    cut && !warnings
        .iter()
        .any(|w| w.starts_with("budget_") || w == WARN_EXPIRED_MID_HUNT)
}

/// `batch.detail` when the call deadline cut the batch before any source was read, and the
/// `next_step` is `wait_and_retry`.
const CALL_DEADLINE_NOTHING_READ: &str = "The call deadline was reached before any source was \
    read. Those it cut or did not start count as not tried, not as failed. Run the same hunt once \
    more. If that also says wait_and_retry, stop and report it.";

/// `batch.detail` when the call deadline cut the batch.
const CALL_DEADLINE_REACHED: &str = "The call deadline was reached. Sources it cut or did not \
    start count as not tried, not as failed, and a later call reads them. One slower than \
    budget.hunt.deadline_secs stays in left.";

// `batch.detail` of a call that dialed nothing.
const NONE_IN_CATALOG: &str = "No source was dialed: no catalog source fits this mode.";
const NONE_DIALED_BUDGET: &str =
    "No source was dialed. A session budget stopped some. See warnings.";
const NONE_DIALED_ENDED: &str = "No source was dialed. The engagement ended.";
const NONE_DIALED_HELD_BACK: &str = "No source was dialed. Some need approval in policy.toml or \
    have an open host breaker. See coverage.failures.";
const NONE_DIALED: &str = "No source was dialed: each was stopped before a request or is the \
    subject's own. See coverage.failures.";

/// Warning codes that a hunt result can carry. A code outside this list is written as
/// `other_warning`, because an audit reason must be a compiled-in string.
const KNOWN_WARNINGS: [&str; 13] = [
    WARN_CALL_DEADLINE,
    "budget_requests",
    "budget_new_hosts",
    "budget_bytes",
    "sanitizer_limit",
    "redact_floor_applied",
    "denylist_untrusted",
    "denylist_stale",
    "denylist_clock_skew",
    "denylisted_host",
    WARN_EXPIRED_MID_HUNT,
    WARN_NO_SOURCES,
    WARN_NO_PINS,
];

fn warning_reason(w: &str) -> Reason {
    KNOWN_WARNINGS
        .iter()
        .find(|k| **k == w)
        .map_or(Reason::new("other_warning"), |k| Reason::new(k))
}

fn tags_of(tags: &[String], sealed: bool) -> Vec<Tag> {
    if sealed {
        return Vec::new();
    }
    tags.iter().filter_map(|t| Tag::new(t)).collect()
}

/// The claim assessment of a leak, breach or sale claim (plan 13.3), for modes that look for
/// one. One claim per hunt: the subject appears in leak material, and the evidence is every page
/// that matched. Checks the server cannot run stay `not_run`, so the result is at most
/// `unverified` and says which checks are missing. Pages on hosts that a mirror check of this
/// session proved to be signed mirrors of each other are one source (plan 13.4), and the claim
/// then lists the reason `signed_mirrors_counted_once`.
fn assessment_of(
    mode: HuntMode,
    subject: &grading::Id,
    pages: &[PageHit],
    groups: &MirrorGroups,
) -> Option<claims::Assessment> {
    let kind = match mode {
        HuntMode::LeakSiteWatch | HuntMode::SupplierWatch => claims::Kind::Leak,
        HuntMode::CredentialExposure => claims::Kind::Breach,
        // A planted value on a page is the honeytoken check of plan 13.3.
        HuntMode::SecretLeak => claims::Kind::Leak,
        _ => return None,
    };
    // A source on the abuse denylist is untrusted and never counts as a confirmation.
    let hits: Vec<&PageHit> = pages
        .iter()
        .filter(|p| !p.denylisted)
        .filter(|p| {
            p.analysis
                .matches
                .iter()
                .any(|m| m.confidence >= Confidence::Medium)
        })
        .collect();
    if hits.is_empty() {
        return None;
    }
    let sources: Vec<Source> = hits
        .iter()
        .map(|p| {
            let mut s = Source::new(p.host_hash, p.content);
            s.text.clone_from(&p.fingerprint);
            // Signed mirrors that a check of this session proved count as one source (plan
            // 13.4). The group comes from the server's own record, never from the page.
            s.mirror_group = groups.group_of(p.host_hash);
            s
        })
        .collect();
    let strong = hits.iter().any(|p| {
        p.analysis
            .matches
            .iter()
            .any(|m| m.confidence == Confidence::High)
    });
    let claim = Claim {
        subject: subject.clone(),
        kind,
        evidence: hits.iter().map(|p| p.content).collect(),
    };
    let observed = Observed {
        subject_match: if strong {
            CheckState::Passed
        } else {
            CheckState::NotRun
        },
        // An exact match of a planted value is a honeytoken hit, and only this mode plants one.
        honeytoken: if mode == HuntMode::SecretLeak && strong {
            CheckState::Passed
        } else {
            CheckState::NotRun
        },
        ..Observed::default()
    };
    Some(claims::assess(&claim, &sources, observed))
}

/// `s` cut to at most `max` bytes, at a character boundary.
fn cut_at_boundary(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(v: Value) -> JsonObject {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_call_reads_on_only_when_nothing_else_stops_the_next_one() {
        for (cut, warnings, want) in [
            (true, &["call_deadline_reached"][..], true),
            (true, &["call_deadline_reached", "denylisted_host"], true),
            (false, &[], false),
            (true, &["budget_requests"], false),
            (true, &["budget_bytes"], false),
            (true, &["budget_new_hosts"], false),
            (true, &["engagement_expired_mid_hunt"], false),
        ] {
            let set = warnings.iter().map(|w| (*w).to_owned()).collect();
            assert_eq!(reads_on(cut, &set), want, "{cut} {warnings:?}");
        }
    }

    #[test]
    fn arguments_take_ids_and_codes_only() {
        let ok = parse_args(Some(&args(json!({
            "mode": "brand_exposure", "subject_id": "org-main"
        }))))
        .unwrap();
        assert_eq!(ok.mode, HuntMode::BrandExposure);
        assert!(!ok.sealed && ok.intent.is_none());
        let sealed = parse_args(Some(&args(json!({
            "mode": "clone_hunt", "subject_id": "own-onion_1", "output": "sealed",
            "intent": "lookalikes"
        }))))
        .unwrap();
        assert!(sealed.sealed && sealed.intent == Some(Intent::Lookalikes));
        // "text" is a value of its own, and it is the same as leaving the field out.
        let text = parse_args(Some(&args(json!({
            "mode": "brand_exposure", "subject_id": "org-main", "output": "text"
        }))))
        .unwrap();
        assert!(!text.sealed);
        // A declare: closed keys, codes and plain strings.
        let d = parse_args(Some(&args(json!({
            "mode": "brand_exposure", "subject_id": "org-main",
            "declare": {
                "kind": "organization", "values": ["Quartz Zebra Widgets"], "why": "same_entity",
                "finding_id": "0123456789abcdef0123456789abcdef", "note": "a lead"
            }
        }))))
        .unwrap()
        .declare
        .unwrap();
        assert_eq!(d.kind, SubjectKind::Organization);
        assert_eq!(d.values, ["Quartz Zebra Widgets"]);
        assert_eq!(d.why, DeclareWhy::SameEntity);
        assert!(d.finding_id.is_some() && d.note.as_deref() == Some("a lead"));
        let bare = parse_args(Some(&args(json!({
            "mode": "brand_exposure", "subject_id": "org-main",
            "declare": { "kind": "brand", "values": ["Marigold"], "why": "other" }
        }))))
        .unwrap()
        .declare
        .unwrap();
        assert!(bare.finding_id.is_none() && bare.note.is_none());
    }

    // Known-false: every shape that carries free text, or something else, is refused.
    #[test]
    fn free_text_and_extra_keys_are_refused() {
        for bad in [
            json!({ "mode": "brand_exposure" }),
            json!({ "subject_id": "org-main" }),
            json!({ "mode": "brand_exposure", "subject_id": "Jane Doe" }),
            json!({ "mode": "brand_exposure", "subject_id": "x.onion/path" }),
            json!({ "mode": "brand_exposure", "subject_id": "" }),
            json!({ "mode": "brand_exposure", "subject_id": "a".repeat(65) }),
            json!({ "mode": "brand_exposure", "subject_id": 7 }),
            json!({ "mode": "nope", "subject_id": "org-main" }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "intent": "free text" }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "output": "raw" }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "subject": "Example Corp" }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "terms": ["x"] }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "name": "x" }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "url": "http://x.onion/" }),
        ] {
            assert!(parse_args(Some(&args(bad.clone()))).is_err(), "{bad}");
        }
        // The declare is closed too, and its messages repeat no value.
        let good = json!({ "kind": "organization", "values": ["Zq Marker"], "why": "same_entity" });
        let with = |k: &str, v: Value| {
            let mut d = good.clone();
            d[k] = v;
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "declare": d })
        };
        for bad in [
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "declare": "Zq Marker" }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "declare": ["Zq Marker"] }),
            json!({ "mode": "brand_exposure", "subject_id": "org-main", "declare": {} }),
            with("url", json!("http://x.onion/")),
            with("Zq Marker", json!(1)),
            with("kind", json!("Zq Marker")),
            with("why", json!("Zq Marker")),
            with("values", json!([])),
            with("values", json!("Zq Marker")),
            with("values", json!([1])),
            with(
                "values",
                json!((0..11).map(|i| format!("Zq {i}")).collect::<Vec<_>>()),
            ),
            with("finding_id", json!("Zq Marker")),
            with("finding_id", json!("A".repeat(32))),
            with("note", json!("Zq Marker".repeat(30))),
        ] {
            let m = parse_args(Some(&args(bad.clone())))
                .err()
                .unwrap_or_else(|| panic!("accepted: {bad}"));
            assert!(!m.contains("Zq"), "{m}");
        }
        // 200 characters of note pass, and 200 multi-byte characters too.
        assert!(parse_args(Some(&args(with("note", json!("\u{e9}".repeat(200)))))).is_ok());
        assert!(parse_args(Some(&args(with("note", json!("n".repeat(201)))))).is_err());
        assert!(parse_args(None).is_err());
    }

    /// The ids of a result reach the finding set, so a declare that names one is `this_session`
    /// (control ENG-07, design (c)). Known-false: an id that no result held is `unknown`.
    #[test]
    fn the_finding_ids_of_a_result_reach_the_finding_set() {
        use crate::session_scope::{FindingRef, SessionKeys};
        use onion_researcher_core::engagement::{NoteKey, SubjectKey};
        const FILE: &str = r#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["brand_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#;
        let e = Engagement::parse(FILE.as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
        let session = SessionState::new(SessionKeys {
            subject: SubjectKey::stable([7; 32]),
            note: NoteKey::per_start([9; 32]),
            seal: None,
        });
        let seen = "0123456789abcdef0123456789abcdef";
        let other = "fedcba9876543210fedcba9876543210";
        note_returned_findings(
            &session,
            &[
                json!({ "id": seen }),
                json!({ "no_id": 1 }),
                json!({ "id": 5 }),
            ],
        );
        let parent = e.subjects()[0].id().to_owned();
        let declare = |finding: &str, name: &str| {
            let values = [name.to_owned()];
            let r = session
                .declare(
                    &e,
                    &DeclareInput {
                        now: 1_800_000_000,
                        mode: HuntMode::BrandExposure,
                        intent: Intent::Mentions,
                        parent: &parent,
                        kind: SubjectKind::Brand,
                        why: DeclareWhy::RelatedEntity,
                        values: &values,
                        finding_id: Some(finding),
                        note: None,
                    },
                )
                .unwrap();
            session.provenance(r.subject.id()).unwrap().finding_ref
        };
        assert_eq!(declare(seen, "Quartz Zebra"), FindingRef::ThisSession);
        assert_eq!(declare(other, "Marigold Zebra"), FindingRef::Unknown);
    }

    /// Sources are read side by side only when the budget holds the worst case of each.
    #[test]
    fn reads_overlap_only_when_the_budget_covers_the_worst_case_of_each() {
        use onion_researcher_core::policy::SessionBudget;
        const PAGE: u64 = 5 * 1024 * 1024;
        let tracker = |requests, hosts, bytes| {
            Tracker::new(SessionBudget {
                max_requests: requests,
                max_new_hosts: hosts,
                max_bytes: bytes,
                max_search_queries: 0,
                max_approval_prompts: 0,
            })
        };
        let two = ["a.onion", "b.onion"];
        // Two sources: 24 dials, 8 new hosts and two whole pages, and two more requests of one
        // dial, one new host and one page each.
        for (requests, hosts, bytes, want) in [
            (26, 10, 4 * PAGE, true),
            (25, 10, 4 * PAGE, false),
            (26, 9, 4 * PAGE, false),
            (26, 10, 4 * PAGE - 1, false),
            // No new host at all, and neither was reached before.
            (26, 0, 4 * PAGE, false),
        ] {
            let got = fits(&tracker(requests, hosts, bytes), &two);
            assert_eq!(got, want, "{requests} {hosts} {bytes}");
        }
        // With no new host left, only hosts reached before fit together.
        let mut used = tracker(100, 2, 4 * PAGE);
        for h in two {
            used.reserve_host(h).unwrap();
        }
        assert!(fits(&used, &two));
        assert!(!fits(&used, &["a.onion", "c.onion"]));
    }

    #[test]
    fn grading_ids_are_lower_case_without_dots() {
        assert_eq!(grading_id("Eng.2027-A").unwrap().as_str(), "eng_2027-a");
        assert_eq!(grading_id("org-main").unwrap().as_str(), "org-main");
        assert!(grading_id("").is_none());
    }

    #[test]
    fn the_cut_never_splits_a_character() {
        let s = "ab\u{e9}cd";
        assert_eq!(cut_at_boundary(s, 3), "ab");
        assert_eq!(cut_at_boundary(s, 4), "ab\u{e9}");
        assert_eq!(cut_at_boundary(s, 100), s);
        // A string of exactly the limit is returned whole, and one byte over is cut.
        assert_eq!(cut_at_boundary("abcd", 4), "abcd");
        assert_eq!(cut_at_boundary("abcde", 4), "abcd");
        assert_eq!(cut_at_boundary("abc", 0), "");
    }
}
