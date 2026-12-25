//! Reads one audit line into a typed event, strictly.
//!
//! A line that passed the chain check may still come from a file the operator supplied, and
//! anyone who can write that file can write a whole chain. So nothing here trusts the text. A
//! value must be one of a fixed set (a kind, a tool, a status, a letter), or a code of the audit
//! alphabet (`a-z`, `0-9`, `_`, 1 to 40 characters), or lower case hex of a fixed width, or an id
//! of the label alphabet that does not look like an address ([`Label::new`]). Anything else makes
//! the whole line unreadable. Keys that this reader does not know are ignored and never shown.
//!
//! Values that come from a fixed set are returned as the compiled-in string of that set, not as
//! the text of the line.

use crate::audit::{Kind, Label, Tool};
use crate::engagement::{
    DeclareWhy, HuntMode, MAX_DECLARE_VALUES, MAX_DEPTH_LIMIT, NOTE_MAC_CHARS,
    SEAL_MAX_PLAIN_BYTES, SEALED_NONE, SEALED_TOO_LARGE, SubjectKind, Tlp,
};
use crate::grading::claims::CheckKind;
use crate::json::parse::{Value, parse};
use crate::redact::Class;
use crate::selfcheck::Item;
use crate::status::Status;

/// Longest line the reader accepts, in bytes. A real line is under 2 KiB.
pub const MAX_LINE_BYTES: usize = 8 * 1024;

/// A line the reader refuses.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Bad;

type R<T> = Result<T, Bad>;

const MODES: [&str; 3] = ["strict", "discover", "open"];
const SELF_STATES: [&str; 3] = ["pass", "fail", "pending"];
const DENYLIST_LEVELS: [&str; 5] = ["fresh", "warn", "untrusted", "clock_skew", "missing"];
const REDACT_LEVELS: [&str; 3] = ["strict", "standard", "off"];
const LEVELS3: [&str; 3] = ["low", "medium", "high"];
const SEVERITIES: [&str; 4] = ["info", "low", "medium", "high"];
const RELIABILITY: [&str; 5] = ["b", "c", "d", "e", "f"];
const CREDIBILITY: [&str; 5] = ["2", "3", "4", "5", "6"];
const INJECTION: [&str; 3] = ["clean", "suspicious", "hostile"];
const OUTCOMES: [&str; 4] = ["results", "nothing_found", "partly_read", "could_not_look"];
const VERDICTS: [&str; 4] = ["supported", "contradicted", "unverified", "unverifiable"];
const MATCH_KINDS: [&str; 4] = ["exact", "normalized", "word_boundary", "fuzzy"];
const FINDING_REFS: [&str; 3] = ["none", "this_session", "unknown"];
/// The only value of `origin` on a hunt line: an operator subject has no key.
const ORIGIN_DECLARED: &str = "agent_declared";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub requests: u64,
    pub new_hosts: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub policy: String,
    pub manifest: String,
    pub image_mcp: String,
    pub image_arti: String,
    pub build_epoch: String,
    pub engagement: String,
    /// `monitors.toml` hash, `absent`, or `not_recorded` for a trail from before the field.
    pub monitors: String,
    /// Catalogs digest, `absent`, or `not_recorded` for a trail from before the field.
    pub catalogs: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denylist {
    pub level: &'static str,
    pub entries: u64,
    pub fetched_at: Option<u64>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Redaction {
    pub level: &'static str,
    pub counts: [u64; Class::ALL.len()],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntResult {
    pub outcome: &'static str,
    pub sources_tried: u64,
    pub sources_answered: u64,
    pub sources_not_tried: u64,
    pub pages_incomplete: u64,
    pub findings: u64,
    pub findings_listed: u64,
    pub pages_flagged: u64,
    pub regions_withheld: u64,
    pub complete: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HuntRef {
    pub mode: &'static str,
    pub engagement: String,
    pub engagement_sha256: String,
    pub subject: String,
    pub run: u64,
    /// The line says `origin` `agent_declared`.
    pub declared: bool,
    /// The line says `person_run`.
    pub person_run: bool,
    pub result: Option<HuntResult>,
}

/// One `subject_declared` line, read. Ids, fixed codes, a depth and the note MAC prefix. The
/// values and the note text are not in the trail, so they are not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredRow {
    pub subject: String,
    pub parent: String,
    pub kind: &'static str,
    pub depth: u8,
    /// How many values the declare held. `None` for a line that has no count (an older line):
    /// the report says "unknown".
    pub values: Option<u8>,
    pub why: &'static str,
    pub finding_ref: &'static str,
    pub note_mac: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRow {
    pub answered: bool,
    pub failure: Option<String>,
    pub incomplete: bool,
    pub reliability: &'static str,
    pub grade_confidence: &'static str,
    pub grade_reasons: Vec<String>,
    pub catalogs: u64,
    pub injection: Option<&'static str>,
    pub regions_withheld: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRow {
    pub id: String,
    /// The keyed host hash of the event. Set by the caller, not read from the finding object.
    pub host: Option<String>,
    pub match_kind: &'static str,
    pub matcher: String,
    pub match_confidence: &'static str,
    pub reliability: &'static str,
    pub grade_confidence: &'static str,
    pub severity: &'static str,
    pub tlp: &'static str,
    pub next_check: String,
    pub verdict: Option<&'static str>,
    pub credibility: Option<&'static str>,
    pub independent_sources: Option<u64>,
    pub checks_ran: Vec<&'static str>,
    pub honeytoken_confirmed: bool,
    pub claim_reasons: Vec<String>,
    pub occurrences: Option<u64>,
    pub excerpt_withheld: bool,
}

/// One audit line, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ev {
    pub t: u64,
    pub session: String,
    pub kind: Kind,
    pub tool: Option<Tool>,
    pub mode: Option<&'static str>,
    pub host: Option<String>,
    pub status: Option<&'static str>,
    pub reason: Option<String>,
    pub bytes: Option<u64>,
    pub budget: Option<Budget>,
    pub config: Option<Config>,
    pub checks: Option<Vec<(&'static str, &'static str)>>,
    pub denylist: Option<Denylist>,
    pub redaction: Option<Redaction>,
    pub hunt: Option<HuntRef>,
    pub source: Option<SourceRow>,
    pub finding: Option<FindingRow>,
    /// Set on a line of kind `subject_declared`, and only read from such a line.
    pub declared: Option<DeclaredRow>,
}

/// The kind of a line that already passed the chain check, without reading the rest of it.
pub(super) fn kind_of(line: &str) -> Option<Kind> {
    let rest = line.split_once(",\"kind\":\"")?.1;
    let code = rest.split_once('"')?.0;
    Kind::ALL.into_iter().find(|k| k.code() == code)
}

/// Reads one line. `None` when any value is outside its set.
pub(super) fn read_line(line: &str) -> Option<Ev> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let v = parse(line)?;
    read(&v).ok()
}

fn read(v: &Value) -> R<Ev> {
    let kind = pick_kind(v.get("kind").ok_or(Bad)?)?;
    // A `declared` object on any other line is not read and not shown. A line of this kind
    // without one is a line that cannot be trusted to say which subject it is about.
    let declared = if kind == Kind::SubjectDeclared {
        Some(read_declared(v.get("declared").ok_or(Bad)?)?)
    } else {
        None
    };
    Ok(Ev {
        t: num(v.get("t").ok_or(Bad)?)?,
        session: hex(v.get("session").ok_or(Bad)?, 16)?,
        kind,
        tool: opt(v, "tool", pick_tool)?,
        mode: opt(v, "mode", |x| pick(x, &MODES))?,
        host: opt(v, "host", |x| hex(x, 16))?,
        status: opt(v, "status", pick_status)?,
        reason: opt(v, "reason", |x| code(x).map(str::to_owned))?,
        bytes: opt(v, "bytes", num)?,
        budget: opt(v, "budget", read_budget)?,
        config: opt(v, "config", read_config)?,
        checks: opt(v, "checks", read_checks)?,
        denylist: opt(v, "denylist", read_denylist)?,
        redaction: opt(v, "redaction", read_redaction)?,
        hunt: opt(v, "hunt", read_hunt)?,
        source: opt(v, "source", read_source)?,
        finding: opt(v, "finding", read_finding)?,
        declared,
    })
}

/// A key that may be absent. A key that is present must hold a good value.
fn opt<T>(v: &Value, key: &str, f: impl FnOnce(&Value) -> R<T>) -> R<Option<T>> {
    v.get(key).map(f).transpose()
}

fn num(v: &Value) -> R<u64> {
    v.num().ok_or(Bad)
}

fn flag(v: &Value) -> R<bool> {
    v.bool().ok_or(Bad)
}

fn text(v: &Value) -> R<&str> {
    v.str().ok_or(Bad)
}

/// One of `set`, returned as the compiled-in string.
fn pick(v: &Value, set: &[&'static str]) -> R<&'static str> {
    let s = text(v)?;
    set.iter().copied().find(|k| *k == s).ok_or(Bad)
}

/// A code of the audit alphabet.
fn code(v: &Value) -> R<&str> {
    let s = text(v)?;
    let ok = !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok { Ok(s) } else { Err(Bad) }
}

/// Lower case hex of exactly `n` characters.
fn hex(v: &Value, n: usize) -> R<String> {
    let s = text(v)?;
    let ok = s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if ok { Ok(s.to_owned()) } else { Err(Bad) }
}

/// An engagement or subject id. It must pass [`Label::new`], which also refuses an id that looks
/// like an onion address. The server writes ids with the same rule.
fn label(v: &Value) -> R<String> {
    let s = text(v)?;
    Label::new(s).ok_or(Bad)?;
    Ok(s.to_owned())
}

/// The opaque id of a subject: `s-` and ten lower case hex characters, as the server makes it.
/// A name-shaped id on a `subject_declared` line is not read.
fn subject_id(v: &Value) -> R<String> {
    let s = text(v)?;
    match s.strip_prefix("s-") {
        Some(h) if h.len() == 10 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => {
            Ok(s.to_owned())
        }
        _ => Err(Bad),
    }
}

fn pick_kind(v: &Value) -> R<Kind> {
    let s = text(v)?;
    Kind::ALL.into_iter().find(|k| k.code() == s).ok_or(Bad)
}

fn pick_tool(v: &Value) -> R<Tool> {
    let s = text(v)?;
    Tool::ALL.into_iter().find(|t| t.code() == s).ok_or(Bad)
}

fn pick_status(v: &Value) -> R<&'static str> {
    let s = text(v)?;
    Status::ALL
        .into_iter()
        .map(Status::code)
        .find(|c| *c == s)
        .ok_or(Bad)
}

fn pick_hunt_mode(v: &Value) -> R<&'static str> {
    let s = text(v)?;
    HuntMode::ALL
        .into_iter()
        .map(HuntMode::code)
        .find(|c| *c == s)
        .ok_or(Bad)
}

fn pick_tlp(v: &Value) -> R<&'static str> {
    let s = text(v)?;
    Tlp::ALL
        .into_iter()
        .map(Tlp::code)
        .find(|c| *c == s)
        .ok_or(Bad)
}

fn codes(v: &Value) -> R<Vec<String>> {
    v.arr()
        .ok_or(Bad)?
        .iter()
        .map(|x| code(x).map(str::to_owned))
        .collect()
}

fn read_budget(v: &Value) -> R<Budget> {
    Ok(Budget {
        requests: num(v.get("requests").ok_or(Bad)?)?,
        new_hosts: num(v.get("new_hosts").ok_or(Bad)?)?,
        bytes: num(v.get("bytes").ok_or(Bad)?)?,
    })
}

/// A digest in hex, or the word the writer uses for a value that is not set.
fn digest_or(v: &Value, word: &str) -> R<String> {
    let s = text(v)?;
    if s == word {
        Ok(s.to_owned())
    } else {
        hex(v, 64)
    }
}

fn read_config(v: &Value) -> R<Config> {
    let get = |k: &str| v.get(k).ok_or(Bad);
    let epoch = get("build_epoch")?;
    Ok(Config {
        policy: digest_or(get("policy")?, "absent")?,
        manifest: digest_or(get("manifest")?, "unknown")?,
        image_mcp: digest_or(get("image_mcp")?, "unknown")?,
        image_arti: digest_or(get("image_arti")?, "unknown")?,
        build_epoch: match epoch.num() {
            Some(n) => n.to_string(),
            None => pick(epoch, &["unknown"])?.to_owned(),
        },
        engagement: digest_or(get("engagement")?, "absent")?,
        monitors: later_digest(v, "monitors")?,
        catalogs: later_digest(v, "catalogs")?,
    })
}

/// A digest field that older servers did not write. A line without it says `not_recorded`: that is
/// not the same as `absent` (no file), so a report never claims a state it cannot show.
fn later_digest(v: &Value, key: &str) -> R<String> {
    match v.get(key) {
        Some(x) => digest_or(x, "absent"),
        None => Ok("not_recorded".to_owned()),
    }
}

fn read_checks(v: &Value) -> R<Vec<(&'static str, &'static str)>> {
    let mut out = Vec::new();
    for item in Item::ALL {
        if let Some(state) = v.get(item.code()) {
            out.push((item.code(), pick(state, &SELF_STATES)?));
        }
    }
    Ok(out)
}

fn read_denylist(v: &Value) -> R<Denylist> {
    let fetched = v.get("fetched_at").ok_or(Bad)?;
    let sha = v.get("sha256").ok_or(Bad)?;
    Ok(Denylist {
        level: pick(v.get("level").ok_or(Bad)?, &DENYLIST_LEVELS)?,
        entries: num(v.get("entries").ok_or(Bad)?)?,
        fetched_at: if matches!(fetched, Value::Null) {
            None
        } else {
            Some(num(fetched)?)
        },
        sha256: if matches!(sha, Value::Null) {
            None
        } else {
            Some(hex(sha, 64)?)
        },
    })
}

fn read_redaction(v: &Value) -> R<Redaction> {
    let mut counts = [0u64; Class::ALL.len()];
    for (slot, class) in counts.iter_mut().zip(Class::ALL) {
        *slot = num(v.get(class.code()).ok_or(Bad)?)?;
    }
    Ok(Redaction {
        level: pick(v.get("level").ok_or(Bad)?, &REDACT_LEVELS)?,
        counts,
    })
}

fn read_hunt(v: &Value) -> R<HuntRef> {
    let get = |k: &str| v.get(k).ok_or(Bad);
    let result = match v.get("outcome") {
        None => None,
        Some(outcome) => Some(HuntResult {
            outcome: pick(outcome, &OUTCOMES)?,
            sources_tried: num(get("sources_tried")?)?,
            sources_answered: num(get("sources_answered")?)?,
            sources_not_tried: num(get("sources_not_tried")?)?,
            pages_incomplete: num(get("pages_incomplete")?)?,
            findings: num(get("findings")?)?,
            findings_listed: num(get("findings_listed")?)?,
            pages_flagged: num(get("pages_flagged")?)?,
            regions_withheld: num(get("regions_withheld")?)?,
            complete: flag(get("complete")?)?,
            warnings: codes(get("warnings")?)?,
        }),
    };
    Ok(HuntRef {
        mode: pick_hunt_mode(get("mode")?)?,
        engagement: label(get("engagement")?)?,
        engagement_sha256: hex(get("engagement_sha256")?, 64)?,
        subject: label(get("subject")?)?,
        run: num(get("run")?)?,
        declared: opt(v, "origin", |x| pick(x, &[ORIGIN_DECLARED]))?.is_some(),
        person_run: opt(v, "person_run", flag)?.unwrap_or(false),
        result,
    })
}

fn read_declared(v: &Value) -> R<DeclaredRow> {
    let get = |k: &str| v.get(k).ok_or(Bad);
    let kind = text(get("kind")?)?;
    let why = text(get("why")?)?;
    let depth = num(get("depth")?)?;
    if !(1..=u64::from(MAX_DEPTH_LIMIT)).contains(&depth) {
        return Err(Bad);
    }
    Ok(DeclaredRow {
        subject: subject_id(get("subject")?)?,
        parent: subject_id(get("parent")?)?,
        kind: SubjectKind::DECLARABLE
            .into_iter()
            .map(SubjectKind::code)
            .find(|c| *c == kind)
            .ok_or(Bad)?,
        depth: u8::try_from(depth).map_err(|_| Bad)?,
        values: opt(v, "values", |x| {
            u8::try_from(num(x)?)
                .ok()
                .filter(|n| (1..=MAX_DECLARE_VALUES).contains(&usize::from(*n)))
                .ok_or(Bad)
        })?,
        why: DeclareWhy::ALL
            .into_iter()
            .map(DeclareWhy::code)
            .find(|c| *c == why)
            .ok_or(Bad)?,
        finding_ref: pick(get("finding_ref")?, &FINDING_REFS)?,
        note_mac: opt(v, "note_mac", |x| hex(x, NOTE_MAC_CHARS))?,
    })
    .and_then(|row| {
        // The sealed copy is never read into the row: no report shows it. A value of another
        // shape makes the line unreadable, as any other bad value does.
        opt(v, "sealed", sealed_shape)?;
        Ok(row)
    })
}

/// The `sealed` field of a declared subject: a code that says there is no copy, or lower case hex
/// of at most the longest token. Its content is not opened here.
fn sealed_shape(v: &Value) -> R<()> {
    let s = text(v)?;
    let max = 2 * (1 + 24 + SEAL_MAX_PLAIN_BYTES + 16);
    let hex_ok = !s.is_empty()
        && s.len() <= max
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if hex_ok || s == SEALED_NONE || s == SEALED_TOO_LARGE {
        Ok(())
    } else {
        Err(Bad)
    }
}

fn read_source(v: &Value) -> R<SourceRow> {
    let get = |k: &str| v.get(k).ok_or(Bad);
    Ok(SourceRow {
        answered: flag(get("answered")?)?,
        failure: opt(v, "failure", |x| code(x).map(str::to_owned))?,
        incomplete: flag(get("incomplete")?)?,
        reliability: pick(get("reliability")?, &RELIABILITY)?,
        grade_confidence: pick(get("grade_confidence")?, &LEVELS3)?,
        grade_reasons: codes(get("grade_reasons")?)?,
        catalogs: num(get("catalogs")?)?,
        injection: opt(v, "injection", |x| pick(x, &INJECTION))?,
        regions_withheld: num(get("regions_withheld")?)?,
    })
}

fn read_finding(v: &Value) -> R<FindingRow> {
    let get = |k: &str| v.get(k).ok_or(Bad);
    let ran = num(get("checks_ran")?)?;
    // Bits past the seventh check are not defined.
    if ran >= 1 << CheckKind::ALL.len() {
        return Err(Bad);
    }
    Ok(FindingRow {
        id: hex(get("id")?, 32)?,
        host: None,
        match_kind: pick(get("match_kind")?, &MATCH_KINDS)?,
        matcher: code(get("matcher")?)?.to_owned(),
        match_confidence: pick(get("match_confidence")?, &LEVELS3)?,
        reliability: pick(get("reliability")?, &RELIABILITY)?,
        grade_confidence: pick(get("grade_confidence")?, &LEVELS3)?,
        severity: pick(get("severity")?, &SEVERITIES)?,
        tlp: pick_tlp(get("tlp")?)?,
        next_check: code(get("next_check")?)?.to_owned(),
        verdict: opt(v, "verdict", |x| pick(x, &VERDICTS))?,
        credibility: opt(v, "credibility", |x| pick(x, &CREDIBILITY))?,
        independent_sources: opt(v, "independent_sources", num)?,
        checks_ran: CheckKind::ALL
            .iter()
            .enumerate()
            .filter(|(i, _)| ran & (1 << i) != 0)
            .map(|(_, k)| k.code())
            .collect(),
        honeytoken_confirmed: flag(get("honeytoken_confirmed")?)?,
        claim_reasons: codes(get("claim_reasons")?)?,
        occurrences: opt(v, "occurrences", num)?,
        excerpt_withheld: flag(get("excerpt_withheld")?)?,
    })
}
