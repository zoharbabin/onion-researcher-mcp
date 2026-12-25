//! The STIX 2.1 form of a [`Report`] (plan 13.7, task P5-9, control LLM-09).
//!
//! The bundle is built from the same [`Report`] value as the Markdown and the JSON, so the three
//! cannot disagree: the lines the report does not use (a damaged trail) are not in the bundle, and
//! what the trail does not hold (page text, URL, address, term) is not either. Nothing here reads
//! a clock or a random source. The same trail gives the same bytes.
//!
//! # Objects
//!
//! | Object | Made from | Notes |
//! |---|---|---|
//! | `identity` | A fixed name | The tool. Fixed id and fixed times, so every bundle has the same one. |
//! | `marking-definition` | The TLP of the findings | The official TLP 2.0 objects, only the ones used. |
//! | `report` | The whole trail | Times are the first and last time of the trail. Carries the trust values. |
//! | `note` (trust) | `Integrity` | Says the trust value in words, with each problem. Always present. |
//! | `note` (limits) | The caps | Present when a cap cut the report or the bundle. Typed counts. |
//! | `grouping` | Hunt coverage | Sums over the hunts in the bundle. Context `unspecified`. |
//! | `note` (declared) | One subject the calling agent declared | Label `agent_declared`. Parent, depth, why, finding ref and the note MAC prefix, with the claims of the agent named as such. No value and no note text. |
//! | `note` (hunt) | One hunt | Its coverage and sources, its subject origin, and the labels `agent_declared` and `person_run` when they apply. |
//! | `note` (finding) | One finding | Grades, match, claim assessment, checks. |
//!
//! No `indicator` and no `observed-data`: the trail holds no pattern and no observable, and those
//! types would claim one. A finding is a note about a hunt. Every value the report holds that has
//! no STIX property is a custom property named `x_onion_*`. A list that is empty is left out,
//! because STIX 2.1 does not allow empty lists.
//!
//! # Ids
//!
//! `type--` and a version 5 UUID of a name in one fixed namespace ([`id`]). The name is built from
//! the chain head of the trail (or a fixed text when the trail has no head) and the session, run
//! and finding numbers. It never holds a random value or a time.
//!
//! # Markings
//!
//! A finding note has the TLP of its finding. Every other object except the identity has the most
//! restrictive TLP in the report, and at least `amber`, the default of an engagement file. The
//! TLP objects are the official ones (`marking-definition--94868c89-...` and so on), copied from
//! the OASIS examples, with `created` 2022-10-01.
//!
//! # Size
//!
//! The report caps (20 hunts, 30 findings and 30 sources per hunt) apply first. Then the bundle
//! is held to [`MAX_STIX_BYTES`]: whole hunts are kept from the newest back, the others are left
//! out, and the limits note says how many hunts and findings were left out.
//!
//! # Checks
//!
//! The text passes the output sanitizer last, then [`check_bundle`]. A bundle that fails the
//! check is never returned ([`StixError::Invalid`]).

mod check;
mod id;

pub use check::check_bundle;

use std::collections::{BTreeMap, BTreeSet};

use crate::grading::claims::CheckKind;
use crate::json::{self, Obj};
use crate::redact::Class;

use super::read::{Budget, FindingRow, SourceRow};
use super::render::{NOT_ANCHORED, describe, iso, origin_code, seal};
use super::{Anchor, DeclaredSubject, Hunt, Report};
use id::stix_id;

/// Most bytes of one bundle.
pub const MAX_STIX_BYTES: usize = 256 * 1024;
/// Most engagements the report object lists. The rest are counted in the limits note.
pub const MAX_STIX_ENGAGEMENTS: usize = 50;
/// The time of the identity object: the day the export was added. It is fixed so the identity is
/// the same object in every bundle.
const IDENTITY_TIME: &str = "2026-12-09T00:00:00.000Z";
const TOOL_NAME: &str = "onion-researcher-mcp";
/// `created` of the TLP 2.0 marking definitions, as in the OASIS examples.
const MARKING_CREATED: &str = "2022-10-01T00:00:00.000Z";
/// The extension definition of the TLP 2.0 markings.
const EXTENSION_ID: &str = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d";
/// 9999-12-31T23:59:59.999Z in Unix milliseconds. A STIX year has four digits.
const MAX_TIME_MS: u64 = 253_402_300_799_999;
/// Index of `amber` in [`MARKINGS`].
const AMBER: usize = 2;

/// `(engagement code, id, name, tlp_2_0 value)`, from the official TLP 2.0 marking definitions
/// of `oasis-open/cti-stix-common-objects`, in the order of [`crate::engagement::Tlp::ALL`], least
/// restrictive first.
const MARKINGS: [(&str, &str, &str, &str); 5] = [
    (
        "clear",
        "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        "TLP:CLEAR",
        "clear",
    ),
    (
        "green",
        "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        "TLP:GREEN",
        "green",
    ),
    (
        "amber",
        "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        "TLP:AMBER",
        "amber",
    ),
    (
        "amber_strict",
        "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
        "TLP:AMBER+STRICT",
        "amber+strict",
    ),
    (
        "red",
        "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
        "TLP:RED",
        "red",
    ),
];

/// Why a report has no STIX form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StixError {
    /// No line of the trail is used, so the trail gives no time to put on an object.
    NoTimes,
    /// A time of the trail is past the year 9999.
    TimeOutOfRange,
    /// The bundle is not fit to return. A bug or a cap, never shown as a bundle.
    Invalid(InvalidCause),
}

/// Why a bundle was not returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidCause {
    /// Over [`MAX_STIX_BYTES`] even with no hunt in it.
    TooBig,
    /// Not over the cap, but it failed [`check_bundle`].
    Check,
}

impl StixError {
    pub const fn code(self) -> &'static str {
        match self {
            StixError::NoTimes => "stix_no_usable_lines",
            StixError::TimeOutOfRange => "stix_time_out_of_range",
            StixError::Invalid(_) => "stix_invalid",
        }
    }

    /// A fixed sentence for the caller. It names the cause and holds no value of the trail.
    pub const fn detail(self) -> &'static str {
        match self {
            StixError::NoTimes => {
                "no line of the trail is used, so it has no time to put in a bundle"
            }
            StixError::TimeOutOfRange => "a time of the trail is past the year 9999",
            StixError::Invalid(InvalidCause::TooBig) => {
                "the bundle is over the size cap even with no hunt in it"
            }
            StixError::Invalid(InvalidCause::Check) => "the bundle failed its own structure check",
        }
    }
}

impl Report {
    /// The STIX 2.1 bundle of the report, as JSON.
    pub fn to_stix(&self) -> Result<String, StixError> {
        build(self)
    }
}

/// `2026-12-09T10:00:00.123Z`.
fn ts(ms: u64) -> String {
    format!("{}.{:03}Z", &iso(ms)[..19], ms % 1000)
}

fn tlp_index(code: &str) -> usize {
    // A code outside the set cannot come from the reader. If it did, the strictest applies.
    MARKINGS
        .iter()
        .position(|m| m.0 == code)
        .unwrap_or(MARKINGS.len() - 1)
}

fn s(o: &mut Obj<'_>, k: &str, v: &str) {
    json::push_string(o.key(k), v);
}

fn n(o: &mut Obj<'_>, k: &str, v: u64) {
    o.key(k).push_str(&v.to_string());
}

fn b(o: &mut Obj<'_>, k: &str, v: bool) {
    o.key(k).push_str(if v { "true" } else { "false" });
}

fn opt(o: &mut Obj<'_>, k: &str, v: Option<&str>) {
    if let Some(v) = v {
        s(o, k, v);
    }
}

/// A list of strings. An empty list is left out (STIX 2.1 has no empty lists).
fn list<'x>(o: &mut Obj<'_>, k: &str, items: impl IntoIterator<Item = &'x str>) {
    let v: Vec<&str> = items.into_iter().collect();
    if !v.is_empty() {
        json::push_strings(o.key(k), v);
    }
}

fn strings(o: &mut Obj<'_>, k: &str, items: &[String]) {
    list(o, k, items.iter().map(String::as_str));
}

fn budget(o: &mut Obj<'_>, k: &str, v: Option<Budget>) {
    if let Some(v) = v {
        let mut p = Obj::new(o.key(k));
        n(&mut p, "requests_left", v.requests);
        n(&mut p, "new_hosts_left", v.new_hosts);
        n(&mut p, "bytes_left", v.bytes);
        p.end();
    }
}

/// What every object but the identity and the markings starts with. Each object is a first
/// version, so `created` and `modified` are the same time (STIX 2.1, section 3.6: the first
/// version MUST have the same timestamp for both).
fn head(o: &mut Obj<'_>, kind: &str, id: &str, creator: &str, at: u64) {
    head_versioned(o, kind, id, creator, at, at);
}

/// The same, for an object whose content grows with the trail: `created` is its first time and
/// `modified` its last, so a bundle that holds more of the trail names a later version (STIX 2.1,
/// section 3.6: the same id and the same `modified` name one version).
fn head_versioned(
    o: &mut Obj<'_>,
    kind: &str,
    id: &str,
    creator: &str,
    created: u64,
    modified: u64,
) {
    s(o, "type", kind);
    s(o, "spec_version", "2.1");
    s(o, "id", id);
    s(o, "created_by_ref", creator);
    s(o, "created", &ts(created));
    s(o, "modified", &ts(modified));
}

fn identity(id: &str) -> String {
    let mut out = String::new();
    let mut o = Obj::new(&mut out);
    s(&mut o, "type", "identity");
    s(&mut o, "spec_version", "2.1");
    s(&mut o, "id", id);
    s(&mut o, "created", IDENTITY_TIME);
    s(&mut o, "modified", IDENTITY_TIME);
    s(&mut o, "name", TOOL_NAME);
    s(&mut o, "identity_class", "system");
    o.end();
    out
}

fn marking(idx: usize) -> String {
    let (_, id, name, value) = MARKINGS[idx];
    let mut out = String::new();
    let mut o = Obj::new(&mut out);
    s(&mut o, "type", "marking-definition");
    s(&mut o, "spec_version", "2.1");
    s(&mut o, "id", id);
    s(&mut o, "created", MARKING_CREATED);
    s(&mut o, "name", name);
    let mut ext = Obj::new(o.key("extensions"));
    let mut def = Obj::new(ext.key(EXTENSION_ID));
    s(&mut def, "extension_type", "property-extension");
    s(&mut def, "tlp_2_0", value);
    def.end();
    ext.end();
    o.end();
    out
}

/// What the builder shares between the objects.
struct Ctx<'a> {
    r: &'a Report,
    creator: String,
    report_id: String,
    /// Marking of the objects that are not findings.
    container: usize,
    from: u64,
    to: u64,
}

impl Ctx<'_> {
    fn mark(&self, o: &mut Obj<'_>, idx: usize) {
        json::push_strings(o.key("object_marking_refs"), [MARKINGS[idx].1]);
    }

    fn sdo<'o>(&self, out: &'o mut String, kind: &str, id: &str, at: u64) -> Obj<'o> {
        let mut o = Obj::new(out);
        head(&mut o, kind, id, &self.creator, at);
        o
    }
}

/// The text the bundle id and the ids of the trail-wide objects are made from. It holds the chain
/// head when there is one, and everything else that makes two reports differ: how the trail was
/// read and judged, where it came from, its time span and its totals. A trail with no head has no
/// other fingerprint.
fn trail_key(r: &Report) -> String {
    let i = &r.integrity;
    let codes: Vec<&str> = i.problems.iter().map(|p| p.code()).collect();
    let (start, end) = r.period.unwrap_or((0, 0));
    format!(
        "{}-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}",
        i.head.map_or_else(|| "nohead".to_owned(), |h| h.to_hex()),
        r.origin.code(),
        i.trust.code(),
        i.anchor.code(),
        i.lines_read,
        i.lines_used,
        codes.join("+"),
        start,
        end,
        r.sessions_total,
        r.hunts_total,
        r.findings_total,
        r.declared.total,
        r.declared.person_runs
    )
}

fn trust_note(c: &Ctx<'_>, id: &str) -> String {
    let i = &c.r.integrity;
    let mut text = format!(
        "Trust of the audit trail: {}. The chain head was compared with: {}.",
        i.trust.code(),
        i.anchor.code()
    );
    if i.anchor == Anchor::None {
        text.push_str(&format!(" {NOT_ANCHORED}."));
    }
    for p in &i.problems {
        text.push_str(&format!(
            " [{}] {}",
            p.code(),
            describe(p, i.lines_used, i.lines_read)
        ));
    }
    let mut out = String::new();
    let mut o = c.sdo(&mut out, "note", id, c.to);
    s(&mut o, "abstract", "Trust of the audit trail");
    s(&mut o, "content", &text);
    json::push_strings(o.key("object_refs"), [c.report_id.as_str()]);
    c.mark(&mut o, c.container);
    trust_props(&mut o, c.r);
    o.end();
    out
}

/// The values a reader needs to judge the trail, on the report and on the trust note.
fn trust_props(o: &mut Obj<'_>, r: &Report) {
    let i = &r.integrity;
    s(o, "x_onion_trust", i.trust.code());
    s(o, "x_onion_anchor", i.anchor.code());
    s(o, "x_onion_source", r.origin.code());
    opt(
        o,
        "x_onion_chain_head",
        i.head.map(|d| d.to_hex()).as_deref(),
    );
    n(o, "x_onion_lines_read", i.lines_read as u64);
    n(o, "x_onion_lines_used", i.lines_used as u64);
    b(o, "x_onion_session_ended", i.ended);
    list(o, "x_onion_problems", i.problems.iter().map(|p| p.code()));
}

/// A map of counts as an object, left out when empty.
fn counts<'x>(o: &mut Obj<'_>, k: &str, items: impl IntoIterator<Item = (&'x str, u64)>) {
    let items: Vec<(&str, u64)> = items.into_iter().collect();
    if items.is_empty() {
        return;
    }
    let mut m = Obj::new(o.key(k));
    for (name, v) in items {
        n(&mut m, name, v);
    }
    m.end();
}

fn report_obj(c: &Ctx<'_>, refs: &[String]) -> String {
    let r = c.r;
    let mut out = String::new();
    let mut o = c.sdo(&mut out, "report", &c.report_id, c.to);
    s(&mut o, "name", "Onion Researcher audit trail report");
    s(&mut o, "published", &ts(c.to));
    s(&mut o, "x_onion_period_start", &ts(c.from));
    json::push_strings(o.key("object_refs"), refs.iter().map(String::as_str));
    c.mark(&mut o, c.container);
    trust_props(&mut o, r);
    opt(&mut o, "x_onion_mode", r.mode);
    n(&mut o, "x_onion_sessions", r.sessions_total as u64);
    n(&mut o, "x_onion_hunts_total", r.hunts_total as u64);
    n(&mut o, "x_onion_findings_total", r.findings_total);
    counts(
        &mut o,
        "x_onion_severities",
        ["info", "low", "medium", "high"]
            .into_iter()
            .zip(r.severities),
    );
    counts(&mut o, "x_onion_calls", r.calls.iter().copied());
    if r.declared.tagged() {
        n(&mut o, "x_onion_declared_subjects", r.declared.total as u64);
        n(&mut o, "x_onion_person_runs", r.declared.person_runs);
        n(
            &mut o,
            "x_onion_person_runs_on_declared",
            r.declared.person_runs_declared,
        );
    }
    if let Some(cfg) = &r.config {
        let mut p = Obj::new(o.key("x_onion_config"));
        s(&mut p, "policy_sha256", &cfg.policy);
        s(&mut p, "manifest_sha256", &cfg.manifest);
        s(&mut p, "image_mcp", &cfg.image_mcp);
        s(&mut p, "image_arti", &cfg.image_arti);
        s(&mut p, "build_epoch", &cfg.build_epoch);
        s(&mut p, "engagement_sha256", &cfg.engagement);
        s(&mut p, "monitors_sha256", &cfg.monitors);
        s(&mut p, "catalogs_digest", &cfg.catalogs);
        p.end();
    }
    if !r.engagements.is_empty() {
        let out = o.key("x_onion_engagements");
        out.push('[');
        for (i, e) in r.engagements.iter().take(MAX_STIX_ENGAGEMENTS).enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut p = Obj::new(&mut *out);
            s(&mut p, "id", &e.id);
            s(&mut p, "sha256", &e.sha256);
            opt(&mut p, "purpose", e.purpose);
            strings(&mut p, "subjects", &e.subjects);
            n(&mut p, "subjects_not_listed", e.subjects_not_listed as u64);
            list(&mut p, "modes", e.modes.iter().copied());
            p.end();
        }
        out.push(']');
    }
    policy_props(&mut o, r);
    o.end();
    out
}

fn policy_props(o: &mut Obj<'_>, r: &Report) {
    let p = &r.policy;
    let mut m = Obj::new(o.key("x_onion_policy_events"));
    if !p.refusals.is_empty() {
        let out = m.key("refusals");
        out.push('[');
        for (i, ((tool, status, reason), count)) in p.refusals.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut x = Obj::new(&mut *out);
            s(&mut x, "tool", tool);
            s(&mut x, "status", status);
            s(&mut x, "reason", reason);
            n(&mut x, "count", *count);
            x.end();
        }
        out.push(']');
    }
    counts(
        &mut m,
        "decisions",
        p.decisions.iter().map(|(k, v)| (k.as_str(), *v)),
    );
    counts(
        &mut m,
        "staleness",
        p.staleness.iter().map(|(k, v)| (k.as_str(), *v)),
    );
    list(
        &mut m,
        "engines_enabled",
        p.engines_enabled.iter().map(String::as_str),
    );
    n(&mut m, "engines_not_listed", p.engines_not_listed as u64);
    n(&mut m, "breaker_changes", p.breaker_changes);
    counts(
        &mut m,
        "redacted_characters",
        Class::ALL.iter().map(|c| c.code()).zip(p.redactions),
    );
    n(&mut m, "pages_flagged", p.pages_flagged);
    n(&mut m, "regions_withheld", p.regions_withheld);
    m.end();
}

/// The objects of one hunt: the hunt note, then a note for each finding.
struct HuntBlock {
    /// The id of the hunt note, then the ids of its finding notes.
    ids: Vec<String>,
    objects: Vec<String>,
}

fn hunt_block(c: &Ctx<'_>, h: &Hunt) -> HuntBlock {
    let id = stix_id("note", &format!("hunt:{}:{}", h.session, h.run));
    let outcome = h.result.as_ref().map_or("none", |r| r.outcome);
    let mut text = format!(
        "Hunt {} run {} of subject {}, engagement {}: {}, outcome {}.",
        h.mode,
        h.run,
        h.subject,
        h.engagement,
        h.state.code(),
        outcome
    );
    if let Some(r) = &h.result {
        text.push_str(&format!(
            " Sources: {} tried, {} answered, {} not tried. Complete: {}.",
            r.sources_tried,
            r.sources_answered,
            r.sources_not_tried,
            if r.complete { "yes" } else { "no" }
        ));
    }
    if h.declared {
        text.push_str(" The subject was declared by the calling agent.");
    }
    if h.person_run {
        text.push_str(" Person run: nobody was asked before it.");
    }
    let mut out = String::new();
    let mut o = c.sdo(&mut out, "note", &id, h.last_ms);
    s(&mut o, "abstract", "Hunt");
    let labels = [
        h.declared.then_some("agent_declared"),
        h.person_run.then_some("person_run"),
    ];
    list(&mut o, "labels", labels.into_iter().flatten());
    s(&mut o, "x_onion_started_at", &ts(h.first_ms));
    s(&mut o, "content", &text);
    json::push_strings(o.key("object_refs"), [c.report_id.as_str()]);
    c.mark(&mut o, c.container);
    s(&mut o, "x_onion_session", &h.session);
    n(&mut o, "x_onion_run", h.run);
    s(&mut o, "x_onion_mode", h.mode);
    s(&mut o, "x_onion_engagement_id", &h.engagement);
    s(&mut o, "x_onion_engagement_sha256", &h.engagement_sha256);
    s(&mut o, "x_onion_subject_id", &h.subject);
    s(&mut o, "x_onion_subject_origin", origin_code(h.declared));
    if h.person_run {
        b(&mut o, "x_onion_person_run", true);
    }
    s(&mut o, "x_onion_state", h.state.code());
    if let Some(r) = &h.result {
        s(&mut o, "x_onion_outcome", r.outcome);
        b(&mut o, "x_onion_complete", r.complete);
        n(&mut o, "x_onion_sources_tried", r.sources_tried);
        n(&mut o, "x_onion_sources_answered", r.sources_answered);
        n(&mut o, "x_onion_sources_not_tried", r.sources_not_tried);
        n(&mut o, "x_onion_pages_incomplete", r.pages_incomplete);
        n(&mut o, "x_onion_findings_count", r.findings);
        n(&mut o, "x_onion_findings_in_trail", r.findings_listed);
        n(&mut o, "x_onion_pages_flagged", r.pages_flagged);
        n(&mut o, "x_onion_regions_withheld", r.regions_withheld);
        strings(&mut o, "x_onion_warnings", &r.warnings);
    }
    strings(&mut o, "x_onion_decisions", &h.decisions);
    if !h.refusals.is_empty() {
        let out = o.key("x_onion_refusals");
        out.push('[');
        for (i, x) in h.refusals.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut p = Obj::new(&mut *out);
            // An empty refusal would be an empty object, which STIX does not allow.
            s(&mut p, "status", x.status.unwrap_or("none"));
            s(&mut p, "reason", x.reason.as_deref().unwrap_or("none"));
            p.end();
        }
        out.push(']');
    }
    budget(&mut o, "x_onion_budget", h.budget);
    list(&mut o, "x_onion_notes", h.notes.iter().copied());
    n(
        &mut o,
        "x_onion_sources_not_listed",
        h.sources_not_listed as u64,
    );
    n(
        &mut o,
        "x_onion_findings_not_listed",
        h.findings_not_listed as u64,
    );
    if !h.sources.is_empty() {
        let out = o.key("x_onion_sources");
        out.push('[');
        for (i, src) in h.sources.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut p = Obj::new(&mut *out);
            s(&mut p, "host", &src.host);
            opt(&mut p, "fetch_status", src.fetch_status);
            opt(&mut p, "fetch_reason", src.fetch_reason.as_deref());
            if let Some(bytes) = src.fetch_bytes {
                n(&mut p, "fetch_bytes", bytes);
            }
            if let Some(d) = &src.detail {
                source_props(&mut p, d);
            }
            p.end();
        }
        out.push(']');
    }
    o.end();
    let hunt_note = out;

    let mut ids = vec![id.clone()];
    let mut objects = vec![hunt_note];
    for (i, f) in h.findings.iter().enumerate() {
        let (finding_id, note) = finding_note(c, h, &id, i, f);
        ids.push(finding_id);
        objects.push(note);
    }
    HuntBlock { ids, objects }
}

fn source_props(p: &mut Obj<'_>, d: &SourceRow) {
    b(p, "answered", d.answered);
    opt(p, "failure", d.failure.as_deref());
    b(p, "incomplete", d.incomplete);
    s(p, "reliability", &d.reliability.to_ascii_uppercase());
    s(p, "grade_inputs_known", d.grade_confidence);
    strings(p, "grade_reasons", &d.grade_reasons);
    n(p, "catalogs", d.catalogs);
    opt(p, "injection", d.injection);
    n(p, "regions_withheld", d.regions_withheld);
}

fn finding_note(
    c: &Ctx<'_>,
    h: &Hunt,
    hunt_id: &str,
    index: usize,
    f: &FindingRow,
) -> (String, String) {
    let id = stix_id(
        "note",
        &format!("finding:{}:{}:{index}:{}", h.session, h.run, f.id),
    );
    let verdict = f.verdict.unwrap_or("none");
    let text = format!(
        "Finding {} of hunt {} run {}: severity hint {}, {} match by {} ({} confidence), source grade {}, claim assessment {}. Next check: {}.",
        f.id,
        h.mode,
        h.run,
        f.severity,
        f.match_kind,
        f.matcher,
        f.match_confidence,
        f.reliability.to_ascii_uppercase(),
        verdict,
        f.next_check
    );
    let mut out = String::new();
    let mut o = c.sdo(&mut out, "note", &id, h.last_ms);
    s(&mut o, "abstract", "Finding");
    s(&mut o, "content", &text);
    json::push_strings(o.key("object_refs"), [hunt_id]);
    c.mark(&mut o, tlp_index(f.tlp));
    s(&mut o, "x_onion_finding_id", &f.id);
    opt(&mut o, "x_onion_host_hash", f.host.as_deref());
    s(&mut o, "x_onion_severity", f.severity);
    s(&mut o, "x_onion_tlp", f.tlp);
    s(&mut o, "x_onion_match_kind", f.match_kind);
    s(&mut o, "x_onion_matcher", &f.matcher);
    s(&mut o, "x_onion_match_confidence", f.match_confidence);
    s(
        &mut o,
        "x_onion_source_grade",
        &f.reliability.to_ascii_uppercase(),
    );
    s(
        &mut o,
        "x_onion_source_grade_inputs_known",
        f.grade_confidence,
    );
    if let Some(v) = f.verdict {
        s(&mut o, "x_onion_claim_verdict", v);
        opt(&mut o, "x_onion_claim_credibility", f.credibility);
        if let Some(k) = f.independent_sources {
            n(&mut o, "x_onion_independent_sources", k);
        }
        b(
            &mut o,
            "x_onion_honeytoken_confirmed",
            f.honeytoken_confirmed,
        );
        strings(&mut o, "x_onion_claim_reasons", &f.claim_reasons);
    }
    n(
        &mut o,
        "x_onion_checks_run_count",
        f.checks_ran.len() as u64,
    );
    list(&mut o, "x_onion_checks_run", f.checks_ran.iter().copied());
    list(
        &mut o,
        "x_onion_checks_not_run",
        CheckKind::ALL
            .iter()
            .map(|k| k.code())
            .filter(|code| !f.checks_ran.contains(code)),
    );
    s(&mut o, "x_onion_next_check", &f.next_check);
    if let Some(k) = f.occurrences {
        n(&mut o, "x_onion_occurrences", k);
    }
    b(&mut o, "x_onion_excerpt_withheld", f.excerpt_withheld);
    o.end();
    (id, out)
}

/// The note of one declared subject. The values and the note text are not in the trail, so they
/// are not here. The claims of the agent are named in the text and in `x_onion_agent_claims`.
fn declared_note(c: &Ctx<'_>, d: &DeclaredSubject) -> (String, String) {
    let id = stix_id("note", &format!("declared:{}:{}", d.session, d.id));
    let rec = d.record.as_ref();
    let text = match rec {
        Some(r) => format!(
            "Subject {} was declared by the calling agent in session {}: kind {}, parent {}, depth {}, {} value(s), why {}, finding ref {}, note MAC prefix {}. why, parent and finding ref are claims of the agent, which may have read scraped pages. The values and the note text are not stored, only the count of values. Hunts on this subject: {}.",
            d.id,
            d.session,
            r.kind,
            r.parent,
            r.depth,
            r.values
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            r.why,
            r.finding_ref,
            r.note_mac.as_deref().unwrap_or("none"),
            d.hunts
        ),
        None => format!(
            "Subject {} is tagged as declared by the calling agent in session {}, and the trail has no subject_declared line for it. Hunts on this subject: {}.",
            d.id, d.session, d.hunts
        ),
    };
    let mut out = String::new();
    let mut o = Obj::new(&mut out);
    // The counts of the note grow with each hunt on the subject. `modified` is the last line
    // that fed the note, as the hunt notes do with `last_ms`, so the same id never names two
    // contents under one `modified`.
    head_versioned(&mut o, "note", &id, &c.creator, d.first_ms, d.last_ms);
    s(&mut o, "abstract", "Agent-declared subject");
    s(&mut o, "content", &text);
    json::push_strings(o.key("object_refs"), [c.report_id.as_str()]);
    c.mark(&mut o, c.container);
    json::push_strings(o.key("labels"), ["agent_declared"]);
    s(&mut o, "x_onion_session", &d.session);
    s(&mut o, "x_onion_subject_id", &d.id);
    s(&mut o, "x_onion_subject_origin", "agent_declared");
    b(&mut o, "x_onion_recorded", rec.is_some());
    if let Some(r) = rec {
        s(&mut o, "x_onion_subject_kind", r.kind);
        s(&mut o, "x_onion_parent_id", &r.parent);
        n(&mut o, "x_onion_depth", u64::from(r.depth));
        if let Some(v) = r.values {
            n(&mut o, "x_onion_values", u64::from(v));
        }
        s(&mut o, "x_onion_why", r.why);
        s(&mut o, "x_onion_finding_ref", r.finding_ref);
        opt(&mut o, "x_onion_note_mac", r.note_mac.as_deref());
        json::push_strings(
            o.key("x_onion_agent_claims"),
            ["why", "parent_id", "finding_ref"],
        );
    }
    if let Some(at) = d.declared_at {
        s(&mut o, "x_onion_declared_at", &ts(at));
    }
    n(&mut o, "x_onion_hunts", d.hunts);
    n(&mut o, "x_onion_person_runs", d.person_runs);
    list(&mut o, "x_onion_notes", d.notes.iter().copied());
    o.end();
    (id, out)
}

fn grouping(c: &Ctx<'_>, id: &str, hunts: &[(&Hunt, &HuntBlock)]) -> String {
    let mut by_outcome: BTreeMap<&str, u64> = BTreeMap::new();
    let (mut tried, mut answered, mut not_tried, mut complete, mut unfinished) = (0, 0, 0, 0, 0);
    for (h, _) in hunts {
        match &h.result {
            Some(r) => {
                *by_outcome.entry(r.outcome).or_default() += 1;
                tried += r.sources_tried;
                answered += r.sources_answered;
                not_tried += r.sources_not_tried;
                complete += u64::from(r.complete);
            }
            None => unfinished += 1,
        }
    }
    let mut out = String::new();
    let mut o = c.sdo(&mut out, "grouping", id, c.to);
    s(&mut o, "name", "Coverage of the hunts in this bundle");
    s(&mut o, "context", "unspecified");
    json::push_strings(
        o.key("object_refs"),
        hunts
            .iter()
            .filter_map(|(_, b)| b.ids.first().map(String::as_str)),
    );
    c.mark(&mut o, c.container);
    counts(&mut o, "x_onion_hunts_by_outcome", by_outcome);
    n(&mut o, "x_onion_hunts_complete", complete);
    n(&mut o, "x_onion_hunts_without_result", unfinished);
    n(&mut o, "x_onion_sources_tried", tried);
    n(&mut o, "x_onion_sources_answered", answered);
    n(&mut o, "x_onion_sources_not_tried", not_tried);
    o.end();
    out
}

/// What the caps left out, in counts.
struct Cuts {
    hunts_not_listed: usize,
    findings_not_listed: usize,
    sources_not_listed: usize,
    engagements_not_listed: usize,
    declared_not_listed: usize,
    hunts_over_bytes: usize,
    findings_over_bytes: usize,
}

impl Cuts {
    fn any(&self) -> bool {
        self.hunts_not_listed
            + self.findings_not_listed
            + self.sources_not_listed
            + self.engagements_not_listed
            + self.declared_not_listed
            + self.hunts_over_bytes
            > 0
    }
}

fn limits_note(c: &Ctx<'_>, id: &str, cuts: &Cuts) -> String {
    let text = format!(
        "This bundle is not the whole trail. Hunts left out by the report cap: {}. Findings left out by the report cap: {}. Sources left out by the report cap: {}. Engagements left out by the engagement cap of {}: {}. Declared subjects left out by the report cap: {}. Hunts left out by the bundle size cap of {} bytes: {}, with {} findings.",
        cuts.hunts_not_listed,
        cuts.findings_not_listed,
        cuts.sources_not_listed,
        MAX_STIX_ENGAGEMENTS,
        cuts.engagements_not_listed,
        cuts.declared_not_listed,
        MAX_STIX_BYTES,
        cuts.hunts_over_bytes,
        cuts.findings_over_bytes
    );
    let mut out = String::new();
    let mut o = c.sdo(&mut out, "note", id, c.to);
    s(&mut o, "abstract", "Limits of this bundle");
    s(&mut o, "content", &text);
    json::push_strings(o.key("object_refs"), [c.report_id.as_str()]);
    c.mark(&mut o, c.container);
    let mut by = Vec::new();
    if cuts.hunts_not_listed + cuts.findings_not_listed + cuts.sources_not_listed > 0 {
        by.push("report_caps");
    }
    if cuts.engagements_not_listed > 0 {
        by.push("engagement_cap");
    }
    if cuts.declared_not_listed > 0 {
        by.push("declared_cap");
    }
    if cuts.hunts_over_bytes > 0 {
        by.push("bundle_byte_cap");
    }
    list(&mut o, "x_onion_cut_by", by);
    n(
        &mut o,
        "x_onion_hunts_not_listed",
        cuts.hunts_not_listed as u64,
    );
    n(
        &mut o,
        "x_onion_findings_not_listed",
        cuts.findings_not_listed as u64,
    );
    n(
        &mut o,
        "x_onion_sources_not_listed",
        cuts.sources_not_listed as u64,
    );
    n(
        &mut o,
        "x_onion_engagements_not_listed",
        cuts.engagements_not_listed as u64,
    );
    n(
        &mut o,
        "x_onion_declared_not_listed",
        cuts.declared_not_listed as u64,
    );
    n(&mut o, "x_onion_bundle_byte_cap", MAX_STIX_BYTES as u64);
    n(
        &mut o,
        "x_onion_hunts_over_byte_cap",
        cuts.hunts_over_bytes as u64,
    );
    n(
        &mut o,
        "x_onion_findings_over_byte_cap",
        cuts.findings_over_bytes as u64,
    );
    o.end();
    out
}

fn build(r: &Report) -> Result<String, StixError> {
    let (from, to) = r.period.ok_or(StixError::NoTimes)?;
    if to > MAX_TIME_MS {
        return Err(StixError::TimeOutOfRange);
    }
    let key = trail_key(r);
    let creator = stix_id("identity", "identity");
    let report_id = stix_id("report", &format!("report:{key}"));
    let finding_max = r
        .hunts
        .iter()
        .flat_map(|h| &h.findings)
        .map(|f| tlp_index(f.tlp))
        .max()
        .unwrap_or(0);
    let c = Ctx {
        r,
        creator,
        report_id,
        container: finding_max.max(AMBER),
        from,
        to,
    };

    let blocks: Vec<HuntBlock> = r.hunts.iter().map(|h| hunt_block(&c, h)).collect();
    // Whole hunts, newest first, as many as fit. The other objects are measured, not guessed: the
    // bundle is built again without the oldest hunt until it fits.
    let mut first_kept = 0;
    let mut text = bundle_text(&c, &key, &blocks, first_kept);
    while text.len() > MAX_STIX_BYTES && first_kept < blocks.len() {
        first_kept += 1;
        text = bundle_text(&c, &key, &blocks, first_kept);
    }

    let text = seal(&text);
    if text.len() > MAX_STIX_BYTES {
        return Err(StixError::Invalid(InvalidCause::TooBig));
    }
    if check_bundle(&text).is_err() {
        return Err(StixError::Invalid(InvalidCause::Check));
    }
    Ok(text)
}

/// The bundle without the hunts before `first_kept`, before the sanitizer pass.
fn bundle_text(c: &Ctx<'_>, key: &str, blocks: &[HuntBlock], first_kept: usize) -> String {
    let r = c.r;
    let kept: Vec<(&Hunt, &HuntBlock)> = r.hunts.iter().zip(blocks).skip(first_kept).collect();
    let left_out = r.hunts.iter().zip(blocks).take(first_kept);
    let cuts = Cuts {
        hunts_not_listed: r.hunts_not_listed,
        findings_not_listed: r.hunts.iter().map(|h| h.findings_not_listed).sum(),
        sources_not_listed: r.hunts.iter().map(|h| h.sources_not_listed).sum(),
        engagements_not_listed: r.engagements.len().saturating_sub(MAX_STIX_ENGAGEMENTS),
        declared_not_listed: r.declared.not_listed,
        hunts_over_bytes: first_kept,
        findings_over_bytes: left_out.map(|(h, _)| h.findings.len()).sum(),
    };

    let trust_id = stix_id("note", &format!("trust:{key}"));
    let limits_id = stix_id("note", &format!("limits:{key}"));
    let group_id = stix_id("grouping", &format!("coverage:{key}"));
    let mut refs = vec![trust_id.clone()];
    if cuts.any() {
        refs.push(limits_id.clone());
    }
    if !kept.is_empty() {
        refs.push(group_id.clone());
    }
    // The declared subjects stay when the size cap drops hunts: they are the part of the scope
    // that the operator did not write.
    let declared: Vec<(String, String)> = r
        .declared
        .subjects
        .iter()
        .map(|d| declared_note(c, d))
        .collect();
    refs.extend(declared.iter().map(|(id, _)| id.clone()));
    for (_, blk) in &kept {
        refs.extend(blk.ids.iter().cloned());
    }

    let mut used: BTreeSet<usize> = BTreeSet::new();
    used.insert(c.container);
    for (h, _) in &kept {
        used.extend(h.findings.iter().map(|f| tlp_index(f.tlp)));
    }

    let mut objects = vec![identity(&c.creator)];
    objects.extend(used.into_iter().map(marking));
    objects.push(report_obj(c, &refs));
    objects.push(trust_note(c, &trust_id));
    if cuts.any() {
        objects.push(limits_note(c, &limits_id, &cuts));
    }
    if !kept.is_empty() {
        objects.push(grouping(c, &group_id, &kept));
    }
    objects.extend(declared.into_iter().map(|(_, note)| note));
    for (_, blk) in &kept {
        objects.extend(blk.objects.iter().cloned());
    }

    let mut text = String::new();
    let mut o = Obj::new(&mut text);
    s(&mut o, "type", "bundle");
    s(&mut o, "id", &stix_id("bundle", &format!("bundle:{key}")));
    let arr = o.key("objects");
    arr.push('[');
    arr.push_str(&objects.join(","));
    arr.push(']');
    o.end();
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::Tlp;

    #[test]
    fn timestamps_have_three_decimals_and_a_z() {
        for (ms, want) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (1, "1970-01-01T00:00:00.001Z"),
            (1_000_000_001_123, "2001-09-09T01:46:41.123Z"),
            (MAX_TIME_MS, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(ts(ms), want);
        }
    }

    #[test]
    fn the_marking_table_follows_the_tlp_levels_least_restrictive_first() {
        let codes: Vec<&str> = MARKINGS.iter().map(|m| m.0).collect();
        let tlp: Vec<&str> = Tlp::ALL.iter().map(|t| t.code()).collect();
        assert_eq!(codes, tlp);
        assert_eq!(MARKINGS[AMBER].0, "amber");
        let unique: BTreeSet<&str> = MARKINGS.iter().map(|m| m.1).collect();
        assert_eq!(unique.len(), MARKINGS.len());
    }

    #[test]
    fn an_unknown_tlp_code_is_marked_as_the_strictest() {
        assert_eq!(tlp_index("clear"), 0);
        assert_eq!(tlp_index("red"), 4);
        assert_eq!(tlp_index("white"), 4);
    }
}
