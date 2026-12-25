//! `onion_monitor_findings` and the overdue warning of `onion_status`. Plan 12, task P5-6,
//! controls MON-03 and MON-06.
//!
//! The `watch` service writes the encrypted run log of an engagement. This file reads it, in the
//! `mcp` process, through [`StateReader`]: it opens files for reading only, takes no lock and
//! creates nothing (invariant 10). The `mcp` container mounts the state volume read-only, so a
//! write would fail in any case. The tool names no writer type (`source_rules`).
//!
//! # Where the inputs are
//!
//! | Input | Where | If it is missing |
//! |---|---|---|
//! | state folder | `ONION_STATE_DIR`, default `/state` (the read-only volume of `compose.yaml`) | `state_dir_missing` |
//! | root key | `ONION_STATE_KEY_FILE`, default `state.key` in the config folder (read-only) | `state_key_file_missing` |
//! | timing of the monitors | `monitors.toml` in the config folder, read once at start | no warning, no list |
//!
//! `compose.yaml` gives the secret `state_key` to `watch` only. The `mcp` service has no secret.
//! An operator who wants the findings through MCP keeps the one key file in the config folder,
//! which `mcp` already mounts read-only (see the operator guide).
//!
//! # What a call does
//!
//! 1. The arguments are ids, small integers and nothing else. Anything else is an invalid
//!    argument with a fixed message.
//! 2. The engagement file is loaded, `engagement_id` is its id, and its window is open now.
//!    Otherwise the call is `refused_scope` with a fixed reason. A log of another engagement is
//!    never read.
//! 3. The log is read and checked in full (`core::state`): every record, the chain and the key.
//!    A missing or unreadable key, a wrong key, a changed bit, a record cut, moved or removed in
//!    the middle, a link in place of a file and a payload that is not ours each give a fixed code
//!    and no data. Nothing is skipped. The read has no anchor (`StateReader::read` gets `None`),
//!    so three kinds of damage are not seen: a cut at a record boundary (the newest records
//!    removed), a deleted log and a roll back to an older valid copy. They read as fewer runs or
//!    none (`docs/limits.md`, "State").
//! 4. `core::monitor_view` builds the runs. The result is rendered, passes the output sanitizer,
//!    and is parsed back. A value the sanitizer changes would show as a different result, and a
//!    test holds that none does.
//!
//! The records hold no page text (`core::runlog`), so the result has none: an item is its keyed
//! hash and the names of the fields that changed. Nothing here is a model instruction: every
//! string is an id, a code or a hex hash.
//!
//! # What goes to the log
//!
//! One audit line per call, with the tool code and, for a refusal, the reason code. No
//! engagement id, monitor id, hash or count (invariant 20).

use std::path::{Path, PathBuf};

use std::collections::HashSet;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::Digest;
use onion_researcher_core::coverage::HuntOutcome;
use onion_researcher_core::engagement::{Engagement, Validity};
use onion_researcher_core::grading::Id;
use onion_researcher_core::monitor::Event;
use onion_researcher_core::monitor::source_hash;
use onion_researcher_core::monitor_history::{self, At, Counts, History, MAX_ENTRIES};
use onion_researcher_core::monitor_view::{
    self, DEFAULT_EVENTS, DEFAULT_RUNS, Findings, MAX_EVENTS, MAX_EVENTS_OFFSET, MAX_RUNS, Query,
    RunView, Since, SourceView, Timing, hex,
};
use onion_researcher_core::monitors_file::{self, MonitorsFile};
use onion_researcher_core::next_step;
use onion_researcher_core::policy::DenylistMode;
use onion_researcher_core::runlog::{self, Record};
use onion_researcher_core::sanitize;
use onion_researcher_core::state::EngagementKeys;
use onion_researcher_core::status::Status;
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use serde_json::{Value, json};

use crate::audit::Facts;
use crate::catalogs::{ReadFail, read_capped};
use crate::denylist::Snapshot;
use crate::engagement::EngagementState;
use crate::state_store::{StateReader, StoreError, load_root_key};
use crate::watch::{STATE_DIR_ENV, STATE_KEY_FILE_ENV};

pub const KIND: &str = "onion_monitor_findings";
/// The state volume as `compose.yaml` mounts it.
pub const DEFAULT_STATE_DIR: &str = "/state";
/// The key file in the config folder, when `ONION_STATE_KEY_FILE` is not set.
pub const DEFAULT_KEY_FILE: &str = "state.key";

/// `ONION_STATE_KEY_FILE`, else `state.key` in the config folder.
pub fn key_file_from_env(config_dir: &Path) -> PathBuf {
    match std::env::var_os(STATE_KEY_FILE_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => config_dir.join(DEFAULT_KEY_FILE),
    }
}
const MONITORS_FILE: &str = "monitors.toml";

pub const ERR_NO_ENGAGEMENT: &str = "no_engagement";
pub const ERR_ENGAGEMENT_INVALID: &str = "engagement_invalid";
pub const ERR_UNKNOWN_ENGAGEMENT: &str = "unknown_engagement";
pub const ERR_NOT_STARTED: &str = "engagement_not_started";
pub const ERR_EXPIRED: &str = "engagement_expired";
pub const ERR_NOT_MONITORABLE: &str = "engagement_not_monitorable";
pub const ERR_STATE_DIR: &str = "state_dir_missing";
pub const ERR_KEY_FILE: &str = "state_key_file_missing";
/// The key file exists and this process may not read it.
pub const ERR_KEY_UNREADABLE: &str = "state_key_file_unreadable";
/// The warning code of an overdue monitor.
pub const WARN_OVERDUE: &str = "monitor_overdue";

/// What `onion_status` and the tool know about `monitors.toml`.
enum Monitors {
    Absent,
    Invalid(&'static str),
    Loaded(Box<MonitorsFile>),
}

/// Reads the run log of the engagement, read only. See the module docs.
pub struct MonitorReader {
    state_dir: PathBuf,
    key_file: PathBuf,
    monitors: Monitors,
    /// SHA-256 of the bytes of `monitors.toml`, for the start event. A file that does not parse
    /// still has one.
    file_hash: Option<Digest>,
}

impl MonitorReader {
    /// A reader with no state and no monitors, for a server that is built without them.
    pub fn none() -> Self {
        MonitorReader {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            key_file: PathBuf::from(DEFAULT_KEY_FILE),
            monitors: Monitors::Absent,
            file_hash: None,
        }
    }

    /// The hash of `monitors.toml` as it was read at start. `None`: no readable file.
    pub fn file_hash(&self) -> Option<Digest> {
        self.file_hash
    }

    /// The folder of the watcher state this reader opens.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// The file that holds the root key of the state.
    pub fn key_file(&self) -> &Path {
        &self.key_file
    }

    /// Reads `monitors.toml` from `config_dir` once. `state_dir` and `key_file` are not opened
    /// until a call needs them.
    pub fn load(config_dir: &Path, state_dir: PathBuf, key_file: PathBuf) -> Self {
        let mut file_hash = None;
        let monitors = match read_capped(
            &config_dir.join(MONITORS_FILE),
            monitors_file::MAX_FILE_BYTES,
        ) {
            Err(ReadFail::Missing) => Monitors::Absent,
            Err(ReadFail::TooLarge) => Monitors::Invalid("monitors_too_large"),
            Err(ReadFail::Other) => Monitors::Invalid("monitors_unreadable"),
            Ok(bytes) => {
                file_hash = Some(Digest::sha256(&bytes));
                match MonitorsFile::parse(&bytes) {
                    Ok(f) => Monitors::Loaded(Box::new(f)),
                    Err(e) => Monitors::Invalid(e.code()),
                }
            }
        };
        MonitorReader {
            state_dir,
            key_file,
            monitors,
            file_hash,
        }
    }

    /// The reader of the shipped binary: `ONION_STATE_DIR` and `ONION_STATE_KEY_FILE`, with the
    /// defaults of the module docs.
    pub fn from_env(config_dir: &Path) -> Self {
        let state_dir = match std::env::var_os(STATE_DIR_ENV) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => PathBuf::from(DEFAULT_STATE_DIR),
        };
        Self::load(config_dir, state_dir, key_file_from_env(config_dir))
    }

    /// The listed sources of `monitors.toml` for engagement `id`, in `tag` mode: the hashes that
    /// name them in the run log, and whether the answer is incomplete. Nothing is listed in
    /// `block` mode or with no monitors file. When a source is listed and the keys cannot be
    /// read, the result says so with `denylist_tag_unknown`, so a missing tag is never silent.
    fn tagged_sources(&self, denylist: &Snapshot, id: &Id) -> SourceTags {
        let none = SourceTags::default();
        if denylist.mode() != DenylistMode::Tag {
            return none;
        }
        let Monitors::Loaded(file) = &self.monitors else {
            return none;
        };
        let listed: Vec<&OnionAddress> = file
            .monitors()
            .iter()
            .filter(|def| def.monitor().engagement() == id)
            .flat_map(|def| def.monitor().sources())
            .filter(|addr| denylist.tagged(addr))
            .collect();
        let keys = load_root_key(&self.key_file).ok().and_then(|root| {
            StateReader::new(&self.state_dir)
                .keys(&root, id)
                .ok()
                .flatten()
        });
        name_tagged(&listed, keys.as_ref())
    }

    /// The decoded run log of `id`, or the fixed code of what stopped it.
    fn records(&self, id: &Id) -> Result<Vec<Record>, &'static str> {
        match std::fs::metadata(&self.state_dir) {
            Ok(m) if m.is_dir() => {}
            _ => return Err(ERR_STATE_DIR),
        }
        let root = load_root_key(&self.key_file).map_err(|e| match e {
            StoreError::Io(std::io::ErrorKind::NotFound) => ERR_KEY_FILE,
            StoreError::Io(std::io::ErrorKind::PermissionDenied) => ERR_KEY_UNREADABLE,
            other => other.code(),
        })?;
        let (_, raw) = StateReader::new(&self.state_dir)
            .read(&root, id, None)
            .map_err(StoreError::code)?;
        raw.iter()
            .map(|r| runlog::decode(&r.payload).map_err(|e| e.code()))
            .collect()
    }

    // ------------------------------------------------------------ status

    /// The `monitors` object of `onion_status`. It never fails: a state that cannot be read is
    /// a state and a code, and gives no warning. Codes, ids, times and counts only.
    pub fn status_json(&self, engagement: &EngagementState, now: u64) -> Value {
        let say = |state: &str, reason: Option<&str>| json!({ "state": state, "reason": reason, "monitors": [], "warnings": [] });
        let Some(e) = engagement.engagement() else {
            return say("absent", Some(ERR_NO_ENGAGEMENT));
        };
        let file = match &self.monitors {
            Monitors::Absent => return say("absent", Some("no_monitors_file")),
            Monitors::Invalid(code) => return say("invalid", Some(code)),
            Monitors::Loaded(f) => f,
        };
        // Only the monitors of the engagement that is loaded. The watcher runs no others.
        let timings: Vec<Timing> = file
            .monitors()
            .iter()
            .filter(|d| d.monitor().engagement().as_str() == e.id())
            .map(|d| Timing {
                monitor: d.monitor().id().clone(),
                interval_secs: d.schedule().interval_secs(),
                jitter_secs: d.schedule().jitter_secs(),
            })
            .collect();
        if timings.is_empty() {
            return say("absent", Some("no_monitors"));
        }
        // Outside its window an engagement runs nothing, so nothing can be overdue.
        if !matches!(e.check(now), Validity::Active { .. }) {
            return say("absent", Some("engagement_not_active"));
        }
        let Some(id) = Id::new(e.id()) else {
            return say("unavailable", Some(ERR_NOT_MONITORABLE));
        };
        let records = match self.records(&id) {
            Ok(r) => r,
            Err(code) => return say("unavailable", Some(code)),
        };
        let health = monitor_view::health(&timings, &records, e.starts(), now);
        let warnings: Vec<Value> = health
            .iter()
            .filter_map(|h| {
                h.overdue_secs.map(|secs| {
                    json!({ "code": WARN_OVERDUE, "monitor": h.monitor.as_str(), "overdue_secs": secs })
                })
            })
            .collect();
        let list: Vec<Value> = health
            .iter()
            .map(|h| {
                json!({
                    "id": h.monitor.as_str(),
                    "last_run_at": h.last_run_at,
                    "due_by": h.due_by,
                    "overdue_secs": h.overdue_secs,
                })
            })
            .collect();
        json!({ "state": "ok", "reason": null, "monitors": list, "warnings": warnings })
    }

    // -------------------------------------------------------------- tool

    /// Runs one call. See the module docs for the order.
    pub fn call(
        &self,
        engagement: &EngagementState,
        denylist: &Snapshot,
        args: Option<&JsonObject>,
        now: u64,
    ) -> Result<(CallToolResult, Facts), McpError> {
        let a = parse_args(args).map_err(|m| McpError::invalid_params(m, None))?;
        let e = match scope(engagement, &a.engagement_id, now) {
            Ok(e) => e,
            Err(reason) => return Ok(refusal(reason)),
        };
        let Some(id) = Id::new(e.id()) else {
            return Ok(state_failure(ERR_NOT_MONITORABLE));
        };
        let records = match self.records(&id) {
            Ok(r) => r,
            Err(code) => return Ok(state_failure(code)),
        };
        let found = monitor_view::findings(
            &records,
            &Query {
                monitor: a.monitor.as_ref(),
                since: a.since,
                max_runs: a.max_runs,
                max_events: a.max_events,
                events_offset: a.events_offset,
            },
        );
        let mut value = render(e.id(), &a, &found);
        // With `history` 0 the result has neither key, so a default call answers as before.
        if a.history > 0 {
            value["history"] = json!(a.history);
            value["source_history"] = history_json(&monitor_history::source_history(
                &records,
                a.monitor.as_ref(),
                a.history,
            ));
        }
        // In `tag` mode a source on the abuse denylist says so, wherever it is named.
        apply_tags(&mut value, &self.tagged_sources(denylist, &id));
        let value = seal(&value)
            .ok_or_else(|| McpError::internal_error("the result could not be built", None))?;
        Ok((CallToolResult::structured(value), Facts::default()))
    }
}

// ---------------------------------------------------------------- arguments

struct Args {
    engagement_id: String,
    monitor: Option<Id>,
    since: Since,
    max_runs: usize,
    max_events: usize,
    events_offset: usize,
    /// Entries of the history of each source, 0 for no history section.
    history: usize,
}

/// Fixed messages only. A message never holds a key or a value of the request.
fn parse_args(args: Option<&JsonObject>) -> Result<Args, &'static str> {
    let args = args.ok_or("engagement_id is required")?;
    let (mut engagement_id, mut monitor, mut run, mut at) = (None, None, None, None);
    let (mut max_runs, mut max_events, mut events_offset) = (DEFAULT_RUNS, DEFAULT_EVENTS, 0);
    let mut history = 0;
    for (key, v) in args {
        match key.as_str() {
            "engagement_id" => {
                let s = v.as_str().ok_or("engagement_id must be a string")?;
                // The alphabet and length of an engagement id. It is only ever compared with
                // the id of the loaded file.
                let ok = !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
                if !ok {
                    return Err(
                        "engagement_id must be the id from the engagement file (letters, digits, '.', '_' and '-', at most 64 characters)",
                    );
                }
                engagement_id = Some(s.to_owned());
            }
            "monitor_id" => {
                monitor = Some(
                    v.as_str()
                        .and_then(Id::new)
                        .ok_or("monitor_id must be a monitor id (a-z, 0-9, '-' and '_', at most 64 characters)")?,
                );
            }
            "since_run" => {
                run = Some(
                    v.as_u64()
                        .ok_or("since_run must be a whole number, 0 or more")?,
                )
            }
            "since_at" => {
                at = Some(
                    v.as_u64()
                        .ok_or("since_at must be Unix seconds, 0 or more")?,
                )
            }
            "max_runs" => {
                max_runs =
                    bounded(v, MAX_RUNS).ok_or("max_runs must be a whole number from 1 to 50")?;
            }
            "max_events" => {
                max_events = bounded(v, MAX_EVENTS)
                    .ok_or("max_events must be a whole number from 1 to 500")?;
            }
            "events_offset" => {
                events_offset = v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n <= MAX_EVENTS_OFFSET)
                    .ok_or("events_offset must be a whole number from 0 to 100000")?;
            }
            "history" => {
                history = v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n <= MAX_ENTRIES)
                    .ok_or("history must be a whole number from 0 to 10")?;
            }
            _ => return Err("unknown argument"),
        }
    }
    let since = match (run, at) {
        (Some(_), Some(_)) => return Err("give since_run or since_at, not both"),
        (Some(n), None) => Since::Run(n),
        (None, Some(t)) => Since::At(t),
        (None, None) => Since::Beginning,
    };
    Ok(Args {
        engagement_id: engagement_id.ok_or("engagement_id is required")?,
        monitor,
        since,
        max_runs,
        max_events,
        events_offset,
        history,
    })
}

/// A whole number from 1 to `max`.
fn bounded(v: &Value, max: usize) -> Option<usize> {
    v.as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=max).contains(n))
}

// ------------------------------------------------------------------ scope

/// The loaded engagement, when the call may read its log.
fn scope<'a>(
    state: &'a EngagementState,
    requested: &str,
    now: u64,
) -> Result<&'a Engagement, &'static str> {
    let e = match state {
        EngagementState::Absent => return Err(ERR_NO_ENGAGEMENT),
        EngagementState::Invalid { .. } => return Err(ERR_ENGAGEMENT_INVALID),
        EngagementState::Loaded(e) => e,
    };
    if e.id() != requested {
        return Err(ERR_UNKNOWN_ENGAGEMENT);
    }
    match e.check(now) {
        Validity::NotStarted { .. } => Err(ERR_NOT_STARTED),
        Validity::Expired { .. } => Err(ERR_EXPIRED),
        Validity::Active { .. } => Ok(e),
    }
}

fn refusal(reason: &'static str) -> (CallToolResult, Facts) {
    let status = Status::RefusedScope;
    let value = json!({
        "kind": KIND,
        "status": status.code(),
        "reason": reason,
        "detail": next_step::reason_detail(reason).unwrap_or_else(|| status.detail()),
        "retryable": status.retryable(),
        "next_step": next_step::for_status_reason(status, Some(reason)).code(),
    });
    (
        CallToolResult::structured_error(value),
        Facts {
            status: Some(status),
            reason: Some(reason),
            ..Facts::default()
        },
    )
}

/// The log could not be read. The text is fixed for the code and holds no path.
fn state_failure(code: &'static str) -> (CallToolResult, Facts) {
    let detail = match code {
        ERR_STATE_DIR => "the state folder is not mounted here",
        ERR_KEY_FILE => "no state key file is readable by this server (see the operator guide)",
        ERR_KEY_UNREADABLE => "the state key file exists and this server may not read it",
        "state_authentication_failed" => {
            "a record failed its check: a wrong key, or the log was changed"
        }
        "state_broken_chain"
        | "state_out_of_sequence"
        | "state_malformed"
        | "state_bad_version" => "the log is damaged: a record is missing, moved or not valid",
        _ => "the monitor state cannot be read: see reason",
    };
    let value = json!({
        "kind": KIND,
        "status": "state_unavailable",
        "reason": code,
        "detail": detail,
        "retryable": false,
        "next_step": next_step::for_result(Some("state_unavailable"), Some(code)).code(),
    });
    (
        CallToolResult::structured_error(value),
        Facts {
            reason: Some(code),
            ..Facts::default()
        },
    )
}

// ----------------------------------------------------------------- output

fn render(engagement_id: &str, a: &Args, f: &Findings) -> Value {
    let (since_run, since_at) = match a.since {
        Since::Beginning => (None, None),
        Since::Run(n) => (Some(n), None),
        Since::At(t) => (None, Some(t)),
    };
    json!({
        "kind": KIND,
        "status": "ok",
        "next_step": next_step::for_result(Some("ok"), None).code(),
        "engagement_id": engagement_id,
        "monitor_id": a.monitor.as_ref().map(Id::as_str),
        "since_run": since_run,
        "since_at": since_at,
        "runs_in_log": f.runs_in_log,
        "runs_matching": f.runs_matching,
        "returned": f.runs.len(),
        "events_offset": a.events_offset,
        "next_since_run": f.next_since,
        "next_events_offset": f.next_events_offset,
        "more": f.more,
        "unattributed_updates": f.unattributed,
        "runs": f.runs.iter().map(run_json).collect::<Vec<_>>(),
    })
}

fn history_json(h: &History) -> Value {
    let at = |a: &Option<At>| a.map_or(Value::Null, |a| json!({ "run": a.run, "at": a.at }));
    let counts = |c: &Counts| {
        json!({
            "item_new": c.item_new,
            "item_changed": c.item_changed,
            "item_removed": c.item_removed,
            "source_down": c.source_down,
            "source_up": c.source_up,
            "parser_degraded": c.parser_degraded,
        })
    };
    let sources: Vec<Value> = h
        .sources
        .iter()
        .map(|s| {
            json!({
                "monitor_id": s.monitor.as_str(),
                "source": hex(&s.source),
                "runs_listed": s.runs_listed,
                "runs_read": s.runs_read,
                "first_seen": at(&s.first_seen),
                "last_seen": at(&s.last_seen),
                "totals": counts(&s.totals),
                "history_total": s.entries_total,
                "history": s.entries.iter().map(|e| {
                    let mut v = counts(&e.counts);
                    v["run"] = json!(e.at.run);
                    v["at"] = json!(e.at.at);
                    v
                }).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "sources_total": h.sources_total,
        "returned": sources.len(),
        "sources": sources,
    })
}

fn run_json(r: &RunView) -> Value {
    json!({
        "run": r.number,
        "monitor_id": r.monitor.as_str(),
        "at": r.at,
        "skipped_runs": r.skipped,
        "outcome": r.outcome.code(),
        "complete": r.complete,
        "coverage": {
            "tried": r.tried,
            "answered": r.answered,
            "failed": r.failed,
            "not_recorded": r.not_recorded,
            "parser_warnings": r.parser_warnings,
        },
        "events_total": r.events_total,
        "events_cut": r.events_cut,
        "events_skipped": r.events_skipped,
        "sources": r.sources.iter().map(source_json).collect::<Vec<_>>(),
    })
}

/// Which sources of one engagement are listed, named as the run log names them.
#[derive(Debug, Default, PartialEq, Eq)]
struct SourceTags {
    hashes: HashSet<String>,
    /// A source is listed and the keys to name it could not be read.
    unknown: bool,
}

/// `listed` hosts of one engagement named by `keys`. Without keys no name can be made, so a
/// listed source makes the answer `unknown` and an empty list stays plain.
fn name_tagged(listed: &[&OnionAddress], keys: Option<&EngagementKeys>) -> SourceTags {
    let Some(keys) = keys else {
        return SourceTags {
            hashes: HashSet::new(),
            unknown: !listed.is_empty(),
        };
    };
    SourceTags {
        hashes: listed
            .iter()
            .map(|addr| hex(&source_hash(keys, addr)))
            .collect(),
        unknown: false,
    }
}

/// Tags the sources of the result that are listed. When a source is listed and could not be
/// named, the result says `denylist_tag_unknown` instead. With no run there is no source to
/// leave untagged, so the marker is not set.
fn apply_tags(value: &mut Value, tags: &SourceTags) {
    if !tags.hashes.is_empty() {
        mark_tagged(value, &tags.hashes);
    }
    if tags.unknown && value["runs"].as_array().is_some_and(|r| !r.is_empty()) {
        value["denylist_tag_unknown"] = json!(true);
    }
}

/// Adds `denylisted: true` to every source of the result whose hash is in `tagged`.
fn mark_tagged(value: &mut Value, tagged: &HashSet<String>) {
    let mark = |sources: Option<&mut Vec<Value>>| {
        for s in sources.into_iter().flatten() {
            if s["source"].as_str().is_some_and(|h| tagged.contains(h)) {
                s["denylisted"] = json!(true);
            }
        }
    };
    if let Some(runs) = value["runs"].as_array_mut() {
        for r in runs {
            mark(r["sources"].as_array_mut());
        }
    }
    mark(value["source_history"]["sources"].as_array_mut());
}

fn source_json(s: &SourceView) -> Value {
    json!({
        "n": s.n,
        "source": hex(&s.source),
        "recorded": s.recorded,
        "read": s.read.is_some(),
        "parser_warnings": s.read,
        "failures": s.failures,
        "down": s.down,
        "degraded": s.degraded,
        "events_total": s.events_total,
        "events": s.events.iter().map(event_json).collect::<Vec<_>>(),
    })
}

fn event_json(e: &Event) -> Value {
    use onion_researcher_core::diff::Change;
    match e {
        Event::Item { change, .. } => match change {
            Change::New(item) => json!({
                "event": e.code(),
                "item": hex(&item.key),
                "fields": item.fields.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            }),
            Change::Changed { item, fields } => json!({
                "event": e.code(),
                "item": hex(&item.key),
                "changed": fields.iter().map(Id::as_str).collect::<Vec<_>>(),
            }),
            Change::Removed(key) => json!({ "event": e.code(), "item": hex(key) }),
        },
        Event::SourceDown { .. } | Event::SourceUp { .. } | Event::ParserDegraded { .. } => {
            json!({ "event": e.code() })
        }
    }
}

/// The last step: the whole result passes the output sanitizer, without the blob stage (an id
/// of 64 characters is a slug to it). Every value is an id, a code or a hash, so the text must
/// come back as it went in. `None` if it cannot be parsed again.
fn seal(value: &Value) -> Option<Value> {
    let text = serde_json::to_string(value).ok()?;
    let clean = sanitize::sanitize_without_blobs(&text).text;
    serde_json::from_str(&clean).ok()
}

/// A fixed word for the outcome, kept here so the schema and the code name the same set.
pub fn outcomes() -> [&'static str; 4] {
    HuntOutcome::ALL.map(HuntOutcome::code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: Value) -> JsonObject {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_listed_source_with_no_keys_is_unknown_and_never_silently_untagged() {
        use onion_researcher_core::state::{RootKey, Salt};
        const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        let a = OnionAddress::parse(A).unwrap();
        let id = Id::new("eng-1").unwrap();
        let keys = EngagementKeys::derive(
            &RootKey::from_bytes([7; 32]),
            &Salt::from_bytes([9; 32]),
            &id,
        )
        .unwrap();
        // (listed, keys, hashes named, unknown)
        let cases = [
            (vec![], None, 0, false),
            (vec![&a], None, 0, true),
            (vec![], Some(&keys), 0, false),
            (vec![&a], Some(&keys), 1, false),
        ];
        for (i, (listed, keys, n, unknown)) in cases.into_iter().enumerate() {
            let got = name_tagged(&listed, keys);
            assert_eq!((got.hashes.len(), got.unknown), (n, unknown), "case {i}");
        }
        // The name is the one the watcher writes.
        let got = name_tagged(&[&a], Some(&keys));
        assert!(got.hashes.contains(&hex(&source_hash(&keys, &a))));
    }

    #[test]
    fn the_unknown_marker_is_set_only_when_a_listed_source_could_not_be_named_and_runs_exist() {
        let runs = json!([{ "sources": [{ "source": "ab12" }] }]);
        let tagged = SourceTags {
            hashes: HashSet::from(["ab12".to_owned()]),
            unknown: false,
        };
        let unknown = SourceTags {
            hashes: HashSet::new(),
            unknown: true,
        };
        // (name, tags, result, marker set, source tagged)
        let cases = [
            (
                "unknown with runs",
                &unknown,
                json!({ "runs": runs }),
                true,
                false,
            ),
            (
                "unknown, no runs",
                &unknown,
                json!({ "runs": [] }),
                false,
                false,
            ),
            ("unknown, no runs key", &unknown, json!({}), false, false),
            ("named", &tagged, json!({ "runs": runs }), false, true),
            (
                "nothing listed",
                &SourceTags::default(),
                json!({ "runs": runs }),
                false,
                false,
            ),
        ];
        for (name, tags, mut value, marker, tag) in cases {
            apply_tags(&mut value, tags);
            assert_eq!(
                value.get("denylist_tag_unknown").is_some(),
                marker,
                "{name}"
            );
            let marked = value["runs"][0]["sources"][0].get("denylisted").is_some();
            assert_eq!(marked, tag, "{name}");
        }
    }

    #[test]
    fn arguments_are_ids_and_small_numbers() {
        let a = parse_args(Some(&args(json!({ "engagement_id": "Eng.2027-001" })))).unwrap();
        assert_eq!(a.engagement_id, "Eng.2027-001");
        assert!(matches!(a.since, Since::Beginning));
        assert_eq!((a.max_runs, a.max_events), (DEFAULT_RUNS, DEFAULT_EVENTS));
        assert_eq!((a.events_offset, a.history), (0, 0));
        for (v, want) in [(json!(0), 0), (json!(3), 3), (json!(10), 10)] {
            let a = parse_args(Some(&args(json!({ "engagement_id": "e", "history": v })))).unwrap();
            assert_eq!(a.history, want);
        }
        for (v, want) in [(json!(0), 0), (json!(7), 7), (json!(100_000), 100_000)] {
            let a = parse_args(Some(&args(
                json!({ "engagement_id": "e", "events_offset": v }),
            )))
            .unwrap();
            assert_eq!(a.events_offset, want);
        }
        let a = parse_args(Some(&args(json!({
            "engagement_id": "e", "monitor_id": "mon-1", "since_run": 4, "max_runs": 50, "max_events": 500
        }))))
        .unwrap();
        assert!(matches!(a.since, Since::Run(4)));
        assert_eq!(a.monitor.unwrap().as_str(), "mon-1");
        let a = parse_args(Some(&args(json!({ "engagement_id": "e", "since_at": 0 })))).unwrap();
        assert!(matches!(a.since, Since::At(0)));
    }

    #[test]
    fn the_seal_cleans_what_a_page_could_hide_and_keeps_ids_codes_and_hashes() {
        let clean = json!({ "a": "mon-1", "b": "item_new", "c": "ab12".repeat(8) });
        assert_eq!(seal(&clean), Some(clean.clone()));
        let hostile = json!({ "a": "mon\u{202e}-1\u{200b}", "b": "x\u{2066}y" });
        let sealed = seal(&hostile).unwrap();
        assert_ne!(sealed, hostile);
        let text = sealed.to_string();
        for c in ['\u{202e}', '\u{200b}', '\u{2066}'] {
            assert!(!text.contains(c), "{c:?} survived the seal");
        }
    }

    #[test]
    fn anything_else_is_refused_with_a_fixed_message() {
        let e = || json!("e");
        for bad in [
            json!({}),
            json!({ "engagement_id": 1 }),
            json!({ "engagement_id": "" }),
            json!({ "engagement_id": "a b" }),
            json!({ "engagement_id": "x".repeat(65) }),
            json!({ "engagement_id": "../x" }),
            json!({ "engagement_id": e(), "monitor_id": "Upper" }),
            json!({ "engagement_id": e(), "monitor_id": "a.b" }),
            json!({ "engagement_id": e(), "monitor_id": 3 }),
            json!({ "engagement_id": e(), "since_run": -1 }),
            json!({ "engagement_id": e(), "since_run": "1" }),
            json!({ "engagement_id": e(), "since_run": 1.5 }),
            json!({ "engagement_id": e(), "since_at": -1 }),
            json!({ "engagement_id": e(), "since_run": 1, "since_at": 2 }),
            json!({ "engagement_id": e(), "max_runs": 0 }),
            json!({ "engagement_id": e(), "max_runs": 51 }),
            json!({ "engagement_id": e(), "max_events": 0 }),
            json!({ "engagement_id": e(), "max_events": 501 }),
            json!({ "engagement_id": e(), "max_events": "5" }),
            json!({ "engagement_id": e(), "events_offset": -1 }),
            json!({ "engagement_id": e(), "events_offset": 100_001 }),
            json!({ "engagement_id": e(), "events_offset": "1" }),
            json!({ "engagement_id": e(), "events_offset": 1.5 }),
            json!({ "engagement_id": e(), "history": -1 }),
            json!({ "engagement_id": e(), "history": 11 }),
            json!({ "engagement_id": e(), "history": "3" }),
            json!({ "engagement_id": e(), "history": 1.5 }),
            json!({ "engagement_id": e(), "history": true }),
            json!({ "engagement_id": e(), "path": "/etc/passwd" }),
            json!({ "engagement_id": e(), "key": "00" }),
            json!({ "engagement_id": e(), "state_dir": "/state" }),
        ] {
            let r = parse_args(Some(&args(bad.clone())));
            let msg = r.err().unwrap_or_else(|| panic!("{bad} was accepted"));
            assert!(!msg.contains("etc") && !msg.contains("passwd"), "{msg}");
        }
        assert!(parse_args(None).is_err());
    }

    #[test]
    fn every_outcome_has_a_name_in_the_schema_set() {
        assert_eq!(
            outcomes(),
            ["results", "nothing_found", "partly_read", "could_not_look"]
        );
    }
}
