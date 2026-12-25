//! Hash-chained audit events (plan §14).
//!
//! One JSON object per line. Each line carries the hash of the line before it:
//! `hash_n = SHA-256(hash_{n-1} || line_n)`, with 32 zero bytes before line 0.
//!
//! The event type holds no free text. Fields are enums, integers and
//! fixed-width hashes, so a URL, path, onion address or watch term has nowhere
//! to go. A host appears only as a keyed hash. Every string the serializer
//! writes comes from a closed set (a code, lowercase hex, or a [`Label`] of
//! `A-Z a-z 0-9 . _ -`), so it needs no JSON escaping.
//!
//! The chain proves order and integrity up to the last line. Editing or
//! dropping the last line leaves a valid chain with a different head. Compare
//! the head from [`verify`] with the head printed by `onion_status` or at the
//! end of the session.

use crate::budget::Left;
use crate::denylist;
use crate::policy::Mode;
use crate::redact::{self, RedactReport};
use crate::selfcheck::Results;
use crate::status::Status;
use hmac::{Hmac, KeyInit, Mac, digest::Key};
use sha2::{Digest as _, Sha256};

/// Why a log failed to verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyReason {
    /// The line does not start with `{"seq":N,"prev":"<64 hex>"` or has bad bytes.
    BadShape,
    /// The sequence number is not the next one: a line was removed or moved.
    BadSequence,
    /// The previous-hash field does not match the hash of the line before.
    PrevMismatch,
}

/// First line that failed. `line` counts from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyError {
    pub line: usize,
    pub reason: VerifyReason,
}

/// SHA-256 value, written as 64 lowercase hex characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest([u8; 32]);

impl Digest {
    /// The "previous hash" of line 0.
    pub const GENESIS: Digest = Digest([0; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Digest(bytes)
    }

    /// SHA-256 of `data`. Use it for content hashes and file hashes.
    pub fn sha256(data: &[u8]) -> Self {
        Digest(sha256_parts(&[data]))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Accepts exactly 64 lowercase hex characters.
    pub fn from_hex(s: &str) -> Option<Self> {
        hex_decode::<32>(s).map(Digest)
    }
}

/// Secret that keys host hashes. Read once per process, held in memory, never logged.
pub struct AuditKey([u8; 32]);

impl AuditKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        AuditKey(bytes)
    }
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditKey(..)")
    }
}

/// First 8 bytes of HMAC-SHA256(key, host), written as 16 hex characters.
/// Hashes match only under one key, so only inside one process run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostHash([u8; 8]);

impl HostHash {
    /// `host` must already be normalized (lowercase, no trailing dot).
    pub fn new(key: &AuditKey, host: &str) -> Self {
        let full = hmac_sha256(&key.0, host.as_bytes());
        let mut out = [0u8; 8];
        out.copy_from_slice(&full[..8]);
        HostHash(out)
    }

    /// The keyed hash of an engagement id. The input starts with a fixed label and a line feed,
    /// which no host name holds, so it is never the hash of a host.
    pub fn of_engagement(key: &AuditKey, id: &str) -> Self {
        HostHash::new(key, &format!("engagement\n{id}"))
    }

    /// The keyed hash of a set of hosts, for a group of signed mirrors. The members are sorted
    /// and repeats are dropped first, so the order of `members` does not matter. The input starts
    /// with a fixed label and holds fixed-width member hashes, so it can never equal the input
    /// of [`HostHash::new`] (a host name), and a group id is not the hash of any host.
    pub fn of_group(key: &AuditKey, members: &[HostHash]) -> Self {
        let mut sorted: Vec<[u8; 8]> = members.iter().map(|m| m.0).collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut input = b"mirror-group\n".to_vec();
        for m in sorted {
            input.extend_from_slice(&m);
        }
        let full = hmac_sha256(&key.0, &input);
        let mut out = [0u8; 8];
        out.copy_from_slice(&full[..8]);
        HostHash(out)
    }

    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }
}

/// Random session label, written as 16 hex characters. The caller draws the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionId([u8; 8]);

impl SessionId {
    pub const fn from_bytes(bytes: [u8; 8]) -> Self {
        SessionId(bytes)
    }

    /// The label as the `session` field of a line writes it: 16 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }
}

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Start of a session, with the config bindings.
    ConfigBound,
    ToolCall,
    PolicyDecision,
    Refusal,
    BudgetUse,
    BreakerChange,
    /// The build age crossed a limit (plan 18). The reason says which.
    Staleness,
    /// The startup self-check, or a change of the Tor canary (plan 18). The
    /// event carries the state of every item and a fixed reason.
    SelfCheck,
    /// A remote search engine is on in this session. The reason is the engine id. Written at
    /// start, once per engine, so the trail shows which engines could see queries.
    EngineEnabled,
    /// How one source of a hunt ended, with its grade. Written after the fetch line of the source.
    HuntSource,
    /// One finding of a hunt, as codes. No excerpt and no term.
    HuntFinding,
    /// An agent declared a subject in this session (control ENG-07). Ids, codes, a depth and the
    /// note MAC prefix. Never a value and never the note text.
    SubjectDeclared,
    SessionEnd,
}

impl Kind {
    /// Every kind, for readers of a trail.
    pub const ALL: [Kind; 13] = [
        Kind::ConfigBound,
        Kind::ToolCall,
        Kind::PolicyDecision,
        Kind::Refusal,
        Kind::BudgetUse,
        Kind::BreakerChange,
        Kind::Staleness,
        Kind::SelfCheck,
        Kind::EngineEnabled,
        Kind::HuntSource,
        Kind::HuntFinding,
        Kind::SubjectDeclared,
        Kind::SessionEnd,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Kind::ConfigBound => "config_bound",
            Kind::ToolCall => "tool_call",
            Kind::PolicyDecision => "policy_decision",
            Kind::Refusal => "refusal",
            Kind::BudgetUse => "budget_use",
            Kind::BreakerChange => "breaker_change",
            Kind::Staleness => "staleness",
            Kind::SelfCheck => "self_check",
            Kind::EngineEnabled => "engine_enabled",
            Kind::HuntSource => "hunt_source",
            Kind::HuntFinding => "hunt_finding",
            Kind::SubjectDeclared => "subject_declared",
            Kind::SessionEnd => "session_end",
        }
    }
}

/// Which tool a call belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Fetch,
    Verify,
    Status,
    Search,
    Hunt,
    Report,
    MonitorFindings,
}

impl Tool {
    /// Every tool, for readers of a trail.
    pub const ALL: [Tool; 7] = [
        Tool::Fetch,
        Tool::Verify,
        Tool::Status,
        Tool::Search,
        Tool::Hunt,
        Tool::Report,
        Tool::MonitorFindings,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Tool::Fetch => "onion_fetch",
            Tool::Verify => "onion_verify",
            Tool::Status => "onion_status",
            Tool::Search => "onion_search",
            Tool::Hunt => "onion_hunt",
            Tool::Report => "onion_report",
            Tool::MonitorFindings => "onion_monitor_findings",
        }
    }
}

fn mode_code(mode: Mode) -> &'static str {
    match mode {
        Mode::Strict => "strict",
        Mode::Discover => "discover",
        Mode::Open => "open",
    }
}

/// A fixed reason code such as `budget_requests`. Only a `&'static str` can be
/// wrapped, so text read at run time has no way in. The constructor also keeps
/// the closed alphabet the serializer relies on: a code that is not 1 to 40
/// characters of `a-z`, `0-9` and `_` is replaced by `invalid_reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason(&'static str);

impl Reason {
    pub const INVALID: Reason = Reason("invalid_reason");

    pub fn new(code: &'static str) -> Self {
        let ok = !code.is_empty()
            && code.len() <= 40
            && code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if ok { Reason(code) } else { Reason::INVALID }
    }

    pub const fn code(self) -> &'static str {
        self.0
    }
}

/// Hashes bound at session start. `None` means not set, for example a dev build
/// with no image digest. The line then says `"unknown"` (`"absent"` for a
/// policy file that does not exist), so a missing value is visible, not silent.
/// The image digests are values the operator supplies. The server cannot read them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigBinding {
    pub policy: Option<Digest>,
    pub manifest: Option<Digest>,
    pub image_mcp: Option<Digest>,
    pub image_arti: Option<Digest>,
    /// Unix seconds of the build, from the build argument.
    pub build_epoch: Option<u64>,
    /// SHA-256 of `engagement.toml`. `None` unless the file loaded: a missing, unreadable,
    /// oversized or invalid file is `None`, so `None` does not prove the file was not there.
    pub engagement: Option<Digest>,
    /// SHA-256 of `monitors.toml`. `None` when the file is missing, unreadable or over its size
    /// limit. A file read in full that does not parse still has a hash.
    pub monitors: Option<Digest>,
    /// One digest over `catalogs.toml` and the catalog files that loaded, in manifest order (see
    /// `server::catalogs`). `None` when the manifest is missing, unreadable or over its size
    /// limit, or the process loads no catalogs (`watch`). A manifest read in full that does not
    /// parse still counts.
    pub catalogs: Option<Digest>,
}

/// What the denylist snapshot looked like at start. Counts, a time and the hash of the whole file,
/// never a hash of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DenylistFact {
    /// `None`: no usable snapshot was loaded. The line says `missing`.
    pub level: Option<denylist::Level>,
    /// Different entries in the snapshot. 0 when none was loaded.
    pub entries: usize,
    /// Unix seconds the snapshot was fetched. `None` when none was loaded.
    pub fetched_at: Option<u64>,
    /// SHA-256 of the whole list file (not of an entry). `None` when none was loaded.
    pub sha256: Option<Digest>,
}

/// The redaction of one call: the level used and the count per class. No text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedactionFact {
    pub level: redact::Level,
    pub report: RedactReport,
}

/// Most engines one search line lists. More engines are asked, and the line lists the first ones.
pub const MAX_ENGINE_FACTS: usize = 8;

/// What happened to one engine in one search. Two fixed codes, no host and no text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineFact {
    /// The engine id, for example `vormweb`.
    pub engine: Reason,
    /// The outcome code, for example `ok` or `timeout`.
    pub outcome: Reason,
}

/// One search: the verdict, counts and what each engine did. No query text, no host, no title.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchFact {
    /// `results`, `nothing_found` or `could_not_look`.
    pub outcome: Reason,
    /// Results returned.
    pub results: usize,
    /// Results that came from a local catalog match.
    pub catalog_hits: usize,
    /// Hits dropped because their host is on the denylist.
    pub dropped_denylist: usize,
    pub engines: [Option<EngineFact>; MAX_ENGINE_FACTS],
}

/// Longest [`Label`], in bytes.
pub const MAX_LABEL_BYTES: usize = 64;

/// An engagement id or a subject id. A closed alphabet (`A-Z a-z 0-9 . _ -`, starting with a
/// letter or a number, 1 to 64 bytes), so it needs no JSON escaping and cannot carry a URL, a
/// path or an address. The engagement parser already holds both ids to this class. It is
/// operator data, never network text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Label {
    len: u8,
    bytes: [u8; MAX_LABEL_BYTES],
}

impl Label {
    /// `None` for an empty value, one over [`MAX_LABEL_BYTES`], one with another character, or
    /// one that looks like an onion address ([`looks_like_address`]).
    pub fn new(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let first_ok = b.first().is_some_and(u8::is_ascii_alphanumeric);
        let ok = first_ok
            && b.len() <= MAX_LABEL_BYTES
            && !looks_like_address(s)
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
        if !ok {
            return None;
        }
        let mut bytes = [0u8; MAX_LABEL_BYTES];
        bytes[..b.len()].copy_from_slice(b);
        Some(Label {
            len: u8::try_from(b.len()).ok()?,
            bytes,
        })
    }

    pub fn as_str(&self) -> &str {
        // The constructor allows ASCII only, so this never fails. An empty string is the
        // harmless answer if it somehow did.
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }
}

/// Longest run of base32 characters (`a-z`, `2-7`, any case) that an id may hold. A v3 onion
/// address is 56 of them.
const ADDRESS_RUN: usize = 50;

/// Whether an id looks like an onion address: a run of [`ADDRESS_RUN`] or more base32
/// characters, or `.onion` in any case. A word such as `onion-watch` is not an address. This is
/// the one rule for the ids the server writes to the trail, the ids the engagement loader
/// accepts and the ids the report reader accepts, so the three agree.
pub fn looks_like_address(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains(".onion") {
        return true;
    }
    let mut run = 0usize;
    for b in lower.bytes() {
        if b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b) {
            run += 1;
            if run >= ADDRESS_RUN {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

impl std::fmt::Debug for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Label({})", self.as_str())
    }
}

/// Most codes in a [`CodeList`].
pub const MAX_CODES: usize = 10;

/// A short list of fixed reason codes, such as the reasons of a grade. Codes past
/// [`MAX_CODES`] are dropped. Each one is a [`Reason`], so the closed alphabet holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeList([Option<Reason>; MAX_CODES]);

impl CodeList {
    pub const EMPTY: CodeList = CodeList([None; MAX_CODES]);

    pub fn new(codes: impl IntoIterator<Item = Reason>) -> Self {
        let mut out = [None; MAX_CODES];
        for (slot, code) in out.iter_mut().zip(codes) {
            *slot = Some(code);
        }
        CodeList(out)
    }

    pub fn iter(&self) -> impl Iterator<Item = Reason> + '_ {
        self.0.iter().flatten().copied()
    }
}

/// How a hunt ended, for its own audit line. Counts and fixed codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HuntResultFact {
    /// `results`, `nothing_found`, `partly_read` or `could_not_look`.
    pub outcome: Reason,
    /// Sources the hunt tried, and how many of them answered.
    pub sources_tried: usize,
    pub sources_answered: usize,
    /// Listed sources that were not tried: past the cap, or after the engagement ended.
    pub sources_not_tried: usize,
    /// Pages that were read and cut, or not scanned in full.
    pub pages_incomplete: usize,
    /// The matches found. `findings_listed` of them have a `hunt_finding` line.
    pub findings: usize,
    pub findings_listed: usize,
    /// Pages with an injection signal, and regions the scanner withheld.
    pub pages_flagged: usize,
    pub regions_withheld: usize,
    /// The `complete` field of the result: every listed source was tried and read in full.
    pub complete: bool,
    /// The warning codes of the result.
    pub warnings: CodeList,
}

/// What ties an event to a hunt: the engagement id and file hash, the hunt mode and the subject
/// id (plan 14). Never a term. `result` is set on the line of the hunt itself and left out on
/// the fetch lines inside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HuntFact {
    /// The hunt mode code, for example `brand_exposure`.
    pub mode: Reason,
    pub engagement: Label,
    pub engagement_sha256: Digest,
    pub subject: Label,
    /// The number of the call in this session, from 1. Every line of one call carries it, so a
    /// reader can tell two hunts apart even when their calls overlap.
    pub run: u32,
    /// The subject was declared by the agent in this session, not listed by the operator. The
    /// line then says `origin` `agent_declared` (control ENG-07).
    pub declared: bool,
    /// The run is a `person_exposure` run. The line then carries `person_run` (control ENG-07):
    /// no person is asked before a run, so every run is tagged instead.
    pub person_run: bool,
    pub result: Option<HuntResultFact>,
}

/// How one source of a hunt ended. The host is on the event. Codes and counts only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceFact {
    /// The page was fetched and read.
    pub answered: bool,
    /// Why it was not read: a status code, `parser_degraded` or `budget_exhausted`.
    pub failure: Option<Reason>,
    /// The page was read and cut, or not scanned in full.
    pub incomplete: bool,
    /// Reliability letter of the proposed source grade, lower case (`b` to `f`).
    pub reliability: Reason,
    /// `low`, `medium` or `high`: how many inputs of the grade were known.
    pub grade_confidence: Reason,
    /// The reason codes of the grade, in the order the grader gives them.
    pub grade_reasons: CodeList,
    /// Catalogs that list the host.
    pub catalogs: usize,
    /// The injection verdict of the page: `clean`, `suspicious` or `hostile`. `None` when the
    /// page was not read.
    pub injection: Option<Reason>,
    pub regions_withheld: usize,
}

/// One finding of a hunt, as the codes the result also holds. The host is on the event. No
/// excerpt, no matched term and no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FindingFact {
    /// The finding id: the first 16 bytes of a SHA-256.
    pub id: [u8; 16],
    pub match_kind: Reason,
    pub matcher: Reason,
    pub match_confidence: Reason,
    /// Reliability of the source, lower case, and how many inputs of its grade were known.
    pub reliability: Reason,
    pub grade_confidence: Reason,
    pub severity: Reason,
    pub tlp: Reason,
    pub next_check: Reason,
    /// The claim assessment, for leak and credential modes.
    pub verdict: Option<Reason>,
    pub credibility: Option<Reason>,
    pub independent_sources: Option<usize>,
    /// Bit `i` is set when the check at position `i` of the fixed check order ran.
    pub checks_ran: u8,
    pub honeytoken_confirmed: bool,
    pub claim_reasons: CodeList,
    /// How many matches of the page stand behind the finding. `None` for an address-only finding.
    pub occurrences: Option<usize>,
    /// The excerpt was replaced by a marker.
    pub excerpt_withheld: bool,
}

/// The first 8 bytes of the HMAC of a declared subject's note, under the key of its own
/// (`core::engagement::NoteKey`). It is the only trace of the note in the trail: the text cannot
/// be read from it, and it cannot be a subject id (another key and another input tag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteMac([u8; 8]);

impl NoteMac {
    /// Accepts exactly [`NOTE_MAC_HEX`] lower case hex characters.
    pub fn from_hex(s: &str) -> Option<Self> {
        hex_decode::<8>(s).map(NoteMac)
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }
}

/// One declared subject, as the line of kind `subject_declared` holds it (design (c) of
/// `plans/AGENT_DECLARED_SCOPE.md`). Ids, fixed codes, a depth and the note MAC. The values and
/// the note text have no field here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclaredFact {
    /// The opaque id of the new subject.
    pub subject: Label,
    /// The id of the subject the lead came from. The agent's claim: the server checked only that
    /// it was a known subject.
    pub parent: Label,
    /// The kind code, for example `organization`.
    pub kind: Reason,
    /// 1 to 5. An operator subject is depth 0.
    pub depth: u8,
    /// How many values the declare held (1 to 10). A count only: the values have no field here.
    pub values: u8,
    /// One of the six `why` codes. The agent's claim.
    pub why: Reason,
    /// `none`, `this_session` or `unknown`, as the server checked it.
    pub finding_ref: Reason,
    /// The MAC prefix of the sanitized note, or `None` when the declare had no note.
    pub note_mac: Option<NoteMac>,
}

/// The token of a sealed copy: lower case hex of whole bytes. The field is private and only
/// [`Sealed::copy`] builds one, so nothing but hex can reach the serializer (it does not escape).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedToken(String);

/// The `sealed` field of a `subject_declared` line (task P8-11): the encrypted copy of the values,
/// or the fixed code that says why there is none. It is not part of [`Event`], so an event holds
/// no variable text. The token is lower case hex made by `engagement::SealKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sealed {
    /// No stable state key, or no random bytes for the nonce: no copy. Written as `sealed_none`.
    None,
    /// The values did not fit the cap: no copy. Written as `sealed_too_large`.
    TooLarge,
    /// The token of a copy. Build it with [`Sealed::copy`].
    Copy(SealedToken),
}

impl Sealed {
    /// A copy from `token`. `None` unless it is lower case hex of whole bytes, so nothing else can
    /// reach a line.
    pub fn copy(token: String) -> Option<Self> {
        let ok = !token.is_empty()
            && token.len().is_multiple_of(2)
            && token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then_some(Sealed::Copy(SealedToken(token)))
    }

    fn text(&self) -> &str {
        match self {
            Sealed::None => crate::engagement::SEALED_NONE,
            Sealed::TooLarge => crate::engagement::SEALED_TOO_LARGE,
            Sealed::Copy(t) => &t.0,
        }
    }
}

/// One audit event, before it gets a sequence number and a previous hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    /// Unix time in milliseconds. The caller reads the clock.
    pub time_ms: u64,
    pub session: SessionId,
    pub kind: Kind,
    pub tool: Option<Tool>,
    /// The access mode in force.
    pub mode: Option<Mode>,
    pub host: Option<HostHash>,
    /// The engagement that a `retention_purged` line names. No other line has it.
    pub engagement_id: Option<HostHash>,
    pub status: Option<Status>,
    /// Why a request was refused or failed, or what crossed a limit.
    pub reason: Option<Reason>,
    pub bytes: Option<u64>,
    /// Dials the call made, retries and redirect hops included. It equals the requests the budget
    /// charged, except for a call that a breaker stopped before its first dial: the budget
    /// charged 1 and this is 0. The same holds for a fetch whose wait for the limiter hit the
    /// deadline before the first dial. 0 for a call refused before any dial.
    pub attempts: Option<u32>,
    /// Redirect hops the call followed. Only a fetch writes it.
    pub redirects: Option<u32>,
    pub content: Option<Digest>,
    /// What is left of the session budget after the event.
    pub budget: Option<Left>,
    pub config: Option<ConfigBinding>,
    /// The state of every self-check item.
    pub checks: Option<Results>,
    /// The denylist snapshot, on the start event.
    pub denylist: Option<DenylistFact>,
    /// What redaction removed in this call.
    pub redaction: Option<RedactionFact>,
    /// What a search did.
    pub search: Option<SearchFact>,
    /// The hunt this event belongs to.
    pub hunt: Option<HuntFact>,
    /// How one source of a hunt ended.
    pub source: Option<SourceFact>,
    /// One finding of a hunt.
    pub finding: Option<FindingFact>,
    /// The subject an agent declared. Only on a line of kind `subject_declared`.
    pub declared: Option<DeclaredFact>,
}

impl Event {
    /// An event with only the required fields. Set the rest with struct update syntax.
    pub const fn new(time_ms: u64, session: SessionId, kind: Kind) -> Self {
        Event {
            time_ms,
            session,
            kind,
            tool: None,
            mode: None,
            host: None,
            engagement_id: None,
            status: None,
            reason: None,
            bytes: None,
            attempts: None,
            redirects: None,
            content: None,
            budget: None,
            config: None,
            checks: None,
            denylist: None,
            redaction: None,
            search: None,
            hunt: None,
            source: None,
            finding: None,
            declared: None,
        }
    }
}

/// Builds the chain. Holds the next sequence number and the current head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain {
    next_seq: u64,
    head: Digest,
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

impl Chain {
    pub const fn new() -> Self {
        Chain {
            next_seq: 0,
            head: Digest::GENESIS,
        }
    }

    /// Hash of the last line, or [`Digest::GENESIS`] for an empty chain.
    pub const fn head(&self) -> Digest {
        self.head
    }

    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the line for `event`, with no trailing newline, and moves the head.
    pub fn append(&mut self, event: &Event) -> String {
        self.append_sealed(event, None)
    }

    /// [`Chain::append`] with the `sealed` field of a `subject_declared` line. The field is
    /// written only for an event that has a `declared` object.
    pub fn append_sealed(&mut self, event: &Event, sealed: Option<&Sealed>) -> String {
        let line = render(self.next_seq, &self.head, event, sealed);
        self.head = chain_hash(&self.head, &line);
        self.next_seq = self.next_seq.saturating_add(1);
        line
    }
}

/// How far a log holds: the lines before the first one that fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixCheck {
    /// Lines that pass, counted from the start.
    pub ok: usize,
    /// The head after those lines.
    pub head: Digest,
    /// The first line that fails, or `None` when every line passes.
    pub error: Option<VerifyError>,
}

/// Checks a log up to the first failure and says how far it held.
pub fn verify_prefix<'a, I>(lines: I) -> PrefixCheck
where
    I: IntoIterator<Item = &'a str>,
{
    let mut head = Digest::GENESIS;
    let mut expected_seq: u64 = 0;
    let mut ok = 0usize;
    for (i, line) in lines.into_iter().enumerate() {
        let fail = |reason| PrefixCheck {
            ok,
            head,
            error: Some(VerifyError {
                line: i + 1,
                reason,
            }),
        };
        let Some((seq, prev)) = parse_prefix(line) else {
            return fail(VerifyReason::BadShape);
        };
        if seq != expected_seq {
            return fail(VerifyReason::BadSequence);
        }
        if prev != head {
            return fail(VerifyReason::PrevMismatch);
        }
        head = chain_hash(&head, line);
        expected_seq = expected_seq.saturating_add(1);
        ok += 1;
    }
    PrefixCheck {
        ok,
        head,
        error: None,
    }
}

/// Checks a whole log. Returns the head, or the first line that fails.
/// An empty log is valid and has the genesis head.
pub fn verify<'a, I>(lines: I) -> Result<Digest, VerifyError>
where
    I: IntoIterator<Item = &'a str>,
{
    let check = verify_prefix(lines);
    match check.error {
        Some(e) => Err(e),
        None => Ok(check.head),
    }
}

fn render(seq: u64, prev: &Digest, ev: &Event, sealed: Option<&Sealed>) -> String {
    let mut s = String::with_capacity(256);
    s.push_str("{\"seq\":");
    s.push_str(&seq.to_string());
    s.push_str(",\"prev\":\"");
    s.push_str(&prev.to_hex());
    s.push_str("\",\"t\":");
    s.push_str(&ev.time_ms.to_string());
    s.push_str(",\"session\":\"");
    s.push_str(&hex_encode(&ev.session.0));
    s.push_str("\",\"kind\":\"");
    s.push_str(ev.kind.code());
    s.push('"');
    if let Some(tool) = ev.tool {
        push_str_field(&mut s, "tool", tool.code());
    }
    if let Some(mode) = ev.mode {
        push_str_field(&mut s, "mode", mode_code(mode));
    }
    if let Some(host) = ev.host {
        push_str_field(&mut s, "host", &hex_encode(&host.0));
    }
    if let Some(id) = ev.engagement_id {
        push_str_field(&mut s, "engagement_id", &hex_encode(&id.0));
    }
    if let Some(status) = ev.status {
        push_str_field(&mut s, "status", status.code());
    }
    if let Some(reason) = ev.reason {
        push_str_field(&mut s, "reason", reason.code());
    }
    if let Some(bytes) = ev.bytes {
        s.push_str(",\"bytes\":");
        s.push_str(&bytes.to_string());
    }
    if let Some(attempts) = ev.attempts {
        s.push_str(",\"attempts\":");
        s.push_str(&attempts.to_string());
    }
    if let Some(redirects) = ev.redirects {
        s.push_str(",\"redirects\":");
        s.push_str(&redirects.to_string());
    }
    if let Some(content) = ev.content {
        push_str_field(&mut s, "content", &content.to_hex());
    }
    if let Some(left) = ev.budget {
        s.push_str(",\"budget\":{\"requests\":");
        s.push_str(&left.requests.to_string());
        s.push_str(",\"new_hosts\":");
        s.push_str(&left.new_hosts.to_string());
        s.push_str(",\"bytes\":");
        s.push_str(&left.bytes.to_string());
        s.push('}');
    }
    if let Some(cfg) = ev.config {
        s.push_str(",\"config\":{");
        for (i, (name, value, none_word)) in [
            ("policy", cfg.policy, "absent"),
            ("manifest", cfg.manifest, "unknown"),
            ("image_mcp", cfg.image_mcp, "unknown"),
            ("image_arti", cfg.image_arti, "unknown"),
        ]
        .into_iter()
        .enumerate()
        {
            if i > 0 {
                s.push(',');
            }
            s.push('"');
            s.push_str(name);
            s.push_str("\":\"");
            match value {
                Some(d) => s.push_str(&d.to_hex()),
                None => s.push_str(none_word),
            }
            s.push('"');
        }
        s.push_str(",\"build_epoch\":");
        match cfg.build_epoch {
            Some(t) => s.push_str(&t.to_string()),
            None => s.push_str("\"unknown\""),
        }
        for (name, value) in [
            ("engagement", cfg.engagement),
            ("monitors", cfg.monitors),
            ("catalogs", cfg.catalogs),
        ] {
            push_str_field(
                &mut s,
                name,
                &value.map_or_else(|| "absent".to_owned(), |d| d.to_hex()),
            );
        }
        s.push('}');
    }
    if let Some(checks) = ev.checks {
        s.push_str(",\"checks\":{");
        for (i, (item, state)) in checks.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push('"');
            s.push_str(item.code());
            s.push_str("\":\"");
            s.push_str(state.code());
            s.push('"');
        }
        s.push('}');
    }
    if let Some(d) = ev.denylist {
        s.push_str(",\"denylist\":{\"level\":\"");
        s.push_str(d.level.map_or("missing", denylist::Level::as_str));
        s.push_str("\",\"entries\":");
        s.push_str(&d.entries.to_string());
        s.push_str(",\"fetched_at\":");
        match d.fetched_at {
            Some(t) => s.push_str(&t.to_string()),
            None => s.push_str("null"),
        }
        s.push_str(",\"sha256\":");
        match d.sha256 {
            Some(h) => {
                s.push('"');
                s.push_str(&h.to_hex());
                s.push('"');
            }
            None => s.push_str("null"),
        }
        s.push('}');
    }
    if let Some(r) = ev.redaction {
        s.push_str(",\"redaction\":{\"level\":\"");
        s.push_str(r.level.code());
        s.push('"');
        for class in redact::Class::ALL {
            s.push_str(",\"");
            s.push_str(class.code());
            s.push_str("\":");
            s.push_str(&r.report.count(class).to_string());
        }
        s.push('}');
    }
    if let Some(f) = ev.search {
        s.push_str(",\"search\":{\"outcome\":\"");
        s.push_str(f.outcome.code());
        s.push_str("\",\"results\":");
        s.push_str(&f.results.to_string());
        s.push_str(",\"catalog_hits\":");
        s.push_str(&f.catalog_hits.to_string());
        s.push_str(",\"dropped_denylist\":");
        s.push_str(&f.dropped_denylist.to_string());
        s.push_str(",\"engines\":{");
        for (i, e) in f.engines.iter().flatten().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push('"');
            s.push_str(e.engine.code());
            s.push_str("\":\"");
            s.push_str(e.outcome.code());
            s.push('"');
        }
        s.push_str("}}");
    }
    if let Some(h) = ev.hunt {
        s.push_str(",\"hunt\":{\"mode\":\"");
        s.push_str(h.mode.code());
        s.push_str("\",\"engagement\":\"");
        s.push_str(h.engagement.as_str());
        s.push_str("\",\"engagement_sha256\":\"");
        s.push_str(&h.engagement_sha256.to_hex());
        s.push_str("\",\"subject\":\"");
        s.push_str(h.subject.as_str());
        s.push_str("\",\"run\":");
        s.push_str(&h.run.to_string());
        if h.declared {
            s.push_str(",\"origin\":\"agent_declared\"");
        }
        if h.person_run {
            s.push_str(",\"person_run\":true");
        }
        if let Some(r) = h.result {
            s.push_str(",\"outcome\":\"");
            s.push_str(r.outcome.code());
            s.push_str("\",\"sources_tried\":");
            s.push_str(&r.sources_tried.to_string());
            s.push_str(",\"sources_answered\":");
            s.push_str(&r.sources_answered.to_string());
            s.push_str(",\"sources_not_tried\":");
            s.push_str(&r.sources_not_tried.to_string());
            s.push_str(",\"pages_incomplete\":");
            s.push_str(&r.pages_incomplete.to_string());
            s.push_str(",\"findings\":");
            s.push_str(&r.findings.to_string());
            s.push_str(",\"findings_listed\":");
            s.push_str(&r.findings_listed.to_string());
            s.push_str(",\"pages_flagged\":");
            s.push_str(&r.pages_flagged.to_string());
            s.push_str(",\"regions_withheld\":");
            s.push_str(&r.regions_withheld.to_string());
            s.push_str(",\"complete\":");
            push_bool(&mut s, r.complete);
            s.push_str(",\"warnings\":");
            push_codes(&mut s, &r.warnings);
        }
        s.push('}');
    }
    if let Some(f) = ev.source {
        s.push_str(",\"source\":{\"answered\":");
        push_bool(&mut s, f.answered);
        if let Some(why) = f.failure {
            push_str_field(&mut s, "failure", why.code());
        }
        s.push_str(",\"incomplete\":");
        push_bool(&mut s, f.incomplete);
        push_str_field(&mut s, "reliability", f.reliability.code());
        push_str_field(&mut s, "grade_confidence", f.grade_confidence.code());
        s.push_str(",\"grade_reasons\":");
        push_codes(&mut s, &f.grade_reasons);
        s.push_str(",\"catalogs\":");
        s.push_str(&f.catalogs.to_string());
        if let Some(v) = f.injection {
            push_str_field(&mut s, "injection", v.code());
        }
        s.push_str(",\"regions_withheld\":");
        s.push_str(&f.regions_withheld.to_string());
        s.push('}');
    }
    if let Some(f) = ev.finding {
        s.push_str(",\"finding\":{\"id\":\"");
        s.push_str(&hex_encode(&f.id));
        s.push('"');
        push_str_field(&mut s, "match_kind", f.match_kind.code());
        push_str_field(&mut s, "matcher", f.matcher.code());
        push_str_field(&mut s, "match_confidence", f.match_confidence.code());
        push_str_field(&mut s, "reliability", f.reliability.code());
        push_str_field(&mut s, "grade_confidence", f.grade_confidence.code());
        push_str_field(&mut s, "severity", f.severity.code());
        push_str_field(&mut s, "tlp", f.tlp.code());
        push_str_field(&mut s, "next_check", f.next_check.code());
        if let Some(v) = f.verdict {
            push_str_field(&mut s, "verdict", v.code());
        }
        if let Some(c) = f.credibility {
            push_str_field(&mut s, "credibility", c.code());
        }
        if let Some(n) = f.independent_sources {
            s.push_str(",\"independent_sources\":");
            s.push_str(&n.to_string());
        }
        s.push_str(",\"checks_ran\":");
        s.push_str(&f.checks_ran.to_string());
        s.push_str(",\"honeytoken_confirmed\":");
        push_bool(&mut s, f.honeytoken_confirmed);
        s.push_str(",\"claim_reasons\":");
        push_codes(&mut s, &f.claim_reasons);
        if let Some(n) = f.occurrences {
            s.push_str(",\"occurrences\":");
            s.push_str(&n.to_string());
        }
        s.push_str(",\"excerpt_withheld\":");
        push_bool(&mut s, f.excerpt_withheld);
        s.push('}');
    }
    if let Some(d) = ev.declared {
        s.push_str(",\"declared\":{\"subject\":\"");
        s.push_str(d.subject.as_str());
        s.push_str("\",\"parent\":\"");
        s.push_str(d.parent.as_str());
        s.push('"');
        push_str_field(&mut s, "kind", d.kind.code());
        s.push_str(",\"depth\":");
        s.push_str(&d.depth.to_string());
        s.push_str(",\"values\":");
        s.push_str(&d.values.to_string());
        push_str_field(&mut s, "why", d.why.code());
        push_str_field(&mut s, "finding_ref", d.finding_ref.code());
        if let Some(mac) = d.note_mac {
            push_str_field(&mut s, "note_mac", &mac.to_hex());
        }
        if let Some(sealed) = sealed {
            push_str_field(&mut s, "sealed", sealed.text());
        }
        s.push('}');
    }
    s.push('}');
    s
}

fn push_bool(s: &mut String, v: bool) {
    s.push_str(if v { "true" } else { "false" });
}

/// `["a","b"]`. Every code has the closed alphabet, so nothing needs escaping.
fn push_codes(s: &mut String, codes: &CodeList) {
    s.push('[');
    for (i, c) in codes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(c.code());
        s.push('"');
    }
    s.push(']');
}

fn push_str_field(s: &mut String, name: &str, value: &str) {
    s.push_str(",\"");
    s.push_str(name);
    s.push_str("\":\"");
    s.push_str(value);
    s.push('"');
}

/// Reads `{"seq":N,"prev":"<64 hex>"` from the start of a line. The rest of the
/// line is covered by the hash, so it needs no parsing here.
fn parse_prefix(line: &str) -> Option<(u64, Digest)> {
    if !line.bytes().all(|b| (0x20..0x7f).contains(&b)) || !line.ends_with('}') {
        return None;
    }
    let rest = line.strip_prefix("{\"seq\":")?;
    let (seq_text, rest) = rest.split_once(',')?;
    // No leading zeros: one text per number, so a line has one canonical form.
    if seq_text.is_empty()
        || !seq_text.bytes().all(|b| b.is_ascii_digit())
        || (seq_text.len() > 1 && seq_text.starts_with('0'))
    {
        return None;
    }
    let seq = seq_text.parse::<u64>().ok()?;
    let rest = rest.strip_prefix("\"prev\":\"")?;
    let hex = rest.get(..64)?;
    rest.get(64..)?.strip_prefix("\",")?;
    Some((seq, Digest::from_hex(hex)?))
}

fn chain_hash(prev: &Digest, line: &str) -> Digest {
    Digest(sha256_parts(&[&prev.0, line.as_bytes()]))
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(h.finalize().iter()) {
        *o = *b;
    }
    out
}

/// HMAC pads a short key with zeros up to the block size, so the 32-byte key
/// is placed in a 64-byte block. That gives the same MAC and a constructor
/// that cannot fail.
pub(crate) fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    // The padded key block is wiped on drop and passed by reference, so no unwiped copy of the
    // key is made here.
    let mut block = zeroize::Zeroizing::new([0u8; 64]);
    block[..32].copy_from_slice(key);
    let mut mac = <Hmac<Sha256> as KeyInit>::new(<&Key<Hmac<Sha256>>>::from(&*block));
    mac.update(data);
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(mac.finalize().into_bytes().iter()) {
        *o = *b;
    }
    out
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Any even number of lowercase hex characters, or `None`.
pub(crate) fn hex_decode_vec(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    pairs
        .iter()
        .map(|p| Some((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

/// Exactly `2 * N` lowercase hex characters, or `None`.
pub(crate) fn hex_decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        *o = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selfcheck::{Item, State};

    const KEY: AuditKey = AuditKey::from_bytes([7; 32]);
    const SESSION: SessionId = SessionId::from_bytes([0xab; 8]);

    fn sample_events() -> Vec<Event> {
        let host = HostHash::new(&KEY, "example.onion");
        vec![
            Event {
                config: Some(ConfigBinding {
                    policy: Some(Digest::sha256(b"policy")),
                    manifest: Some(Digest::sha256(b"manifest")),
                    image_mcp: None,
                    image_arti: None,
                    build_epoch: None,
                    engagement: None,
                    monitors: None,
                    catalogs: None,
                }),
                ..Event::new(1_000, SESSION, Kind::ConfigBound)
            },
            Event {
                tool: Some(Tool::Fetch),
                host: Some(host),
                status: Some(Status::Fetched),
                bytes: Some(18_234),
                content: Some(Digest::sha256(b"page")),
                ..Event::new(2_000, SESSION, Kind::ToolCall)
            },
            Event {
                tool: Some(Tool::Fetch),
                host: Some(host),
                status: Some(Status::RefusedPolicy),
                ..Event::new(3_000, SESSION, Kind::Refusal)
            },
            Event {
                bytes: Some(0),
                ..Event::new(4_000, SESSION, Kind::BudgetUse)
            },
            Event::new(5_000, SESSION, Kind::SessionEnd),
        ]
    }

    fn build(events: &[Event]) -> (Vec<String>, Digest) {
        let mut chain = Chain::new();
        let lines: Vec<String> = events.iter().map(|e| chain.append(e)).collect();
        (lines, chain.head())
    }

    fn check(lines: &[String]) -> Result<Digest, VerifyError> {
        verify(lines.iter().map(String::as_str))
    }

    fn err(line: usize, reason: VerifyReason) -> Result<Digest, VerifyError> {
        Err(VerifyError { line, reason })
    }

    // ---- primitives

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            Digest::sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_3() {
        // A 20-byte key and the same key zero-padded to 32 bytes give the same MAC.
        let mut key = [0u8; 32];
        key[..20].fill(0xaa);
        let mac = hmac_sha256(&key, &[0xdd; 50]);
        assert_eq!(
            hex_encode(&mac),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    #[test]
    fn hex_round_trip_and_rejects() {
        let d = Digest::sha256(b"x");
        assert_eq!(Digest::from_hex(&d.to_hex()), Some(d));
        assert_eq!(Digest::from_hex(&"A".repeat(64)), None, "uppercase");
        assert_eq!(Digest::from_hex(&"a".repeat(63)), None, "short");
        assert_eq!(Digest::from_hex(&"a".repeat(65)), None, "long");
        assert_eq!(Digest::from_hex(&"g".repeat(64)), None, "not hex");
        assert_eq!(Digest::from_hex(""), None);
    }

    #[test]
    fn host_hash_is_keyed_and_16_hex() {
        let a = HostHash::new(&KEY, "example.onion");
        let b = HostHash::new(&KEY, "example.onion");
        let c = HostHash::new(&KEY, "other.onion");
        let d = HostHash::new(&AuditKey::from_bytes([8; 32]), "example.onion");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d, "a different key must give a different hash");
        let hex = hex_encode(&a.0);
        assert_eq!(hex.len(), 16);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // Known-false: a group id does not depend on the order or repeats of its members, changes with
    // the member set and with the key, and is not the hash of any host.
    #[test]
    fn a_group_id_is_a_keyed_hash_of_the_sorted_member_set() {
        let h = |s: &str| HostHash::new(&KEY, s);
        let (a, b, c) = (h("a.onion"), h("b.onion"), h("c.onion"));
        let id = HostHash::of_group(&KEY, &[a, b, c]);
        assert_eq!(id, HostHash::of_group(&KEY, &[c, a, b, a]));
        assert_ne!(id, HostHash::of_group(&KEY, &[a, b]));
        assert_ne!(id, HostHash::of_group(&KEY, &[a, b, h("d.onion")]));
        assert_ne!(
            id,
            HostHash::of_group(&AuditKey::from_bytes([8; 32]), &[a, b, c])
        );
        for m in [a, b, c] {
            assert_ne!(id, m);
        }
        assert_eq!(id.to_hex().len(), 16);
    }

    #[test]
    fn reason_codes_keep_the_closed_alphabet() {
        assert_eq!(Reason::new("budget_requests").code(), "budget_requests");
        assert_eq!(Reason::new("a1_b2").code(), "a1_b2");
        // Known-false inputs: a quote, a space, upper case, a dot, empty, too long.
        let bad = [
            "a\"b",
            "has space",
            "Upper",
            "a.onion",
            "",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for b in bad {
            assert_eq!(Reason::new(b), Reason::INVALID, "{b:?}");
        }
        let edge = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(edge.len(), 40);
        assert_eq!(Reason::new(edge).code(), edge);
    }

    #[test]
    fn audit_key_debug_hides_the_key() {
        assert_eq!(format!("{KEY:?}"), "AuditKey(..)");
    }

    // ---- chain and verifier (AUD-01)

    #[test]
    fn chain_verifies_and_head_matches() {
        let (lines, head) = build(&sample_events());
        assert_eq!(lines.len(), 5);
        assert_eq!(check(&lines), Ok(head));
        assert_ne!(head, Digest::GENESIS);
    }

    #[test]
    fn chain_follows_the_hash_rule() {
        let (lines, head) = build(&sample_events());
        let mut h = Digest::GENESIS;
        for line in &lines {
            let mut input = h.as_bytes().to_vec();
            input.extend_from_slice(line.as_bytes());
            h = Digest::sha256(&input);
        }
        assert_eq!(h, head);
        assert!(lines[0].starts_with(&format!("{{\"seq\":0,\"prev\":\"{}\",", "0".repeat(64))));
    }

    #[test]
    fn empty_log_is_valid_with_genesis_head() {
        assert_eq!(verify(std::iter::empty()), Ok(Digest::GENESIS));
        assert_eq!(Chain::new().head(), Digest::GENESIS);
    }

    #[test]
    fn edited_line_is_detected_at_the_next_line() {
        let (mut lines, _) = build(&sample_events());
        lines[1] = lines[1].replace("\"bytes\":18234", "\"bytes\":18235");
        assert_ne!(lines[1], build(&sample_events()).0[1]);
        assert_eq!(check(&lines), err(3, VerifyReason::PrevMismatch));
    }

    #[test]
    fn edited_last_line_changes_the_head() {
        let (mut lines, head) = build(&sample_events());
        lines[4] = lines[4].replace("\"t\":5000", "\"t\":5001");
        let new_head = check(&lines);
        assert!(new_head.is_ok());
        assert_ne!(new_head, Ok(head), "the caller must compare the head");
    }

    #[test]
    fn removed_line_is_detected() {
        for gone in 0..4 {
            let (mut lines, _) = build(&sample_events());
            lines.remove(gone);
            assert_eq!(
                check(&lines),
                err(gone + 1, VerifyReason::BadSequence),
                "removed line {gone}"
            );
        }
    }

    #[test]
    fn reordered_lines_are_detected() {
        let (mut lines, _) = build(&sample_events());
        lines.swap(1, 2);
        assert_eq!(check(&lines), err(2, VerifyReason::BadSequence));
    }

    #[test]
    fn truncated_middle_is_detected() {
        let (mut lines, _) = build(&sample_events());
        lines.drain(1..3);
        assert_eq!(check(&lines), err(2, VerifyReason::BadSequence));
    }

    #[test]
    fn truncated_tail_changes_the_head() {
        let (mut lines, head) = build(&sample_events());
        lines.truncate(3);
        let new_head = check(&lines);
        assert!(new_head.is_ok());
        assert_ne!(new_head, Ok(head), "the caller must compare the head");
    }

    #[test]
    fn wrong_first_prev_hash_is_detected() {
        let (mut lines, _) = build(&sample_events());
        let forged = lines[0].replacen(&"0".repeat(64), &"1".repeat(64), 1);
        assert_ne!(forged, lines[0]);
        lines[0] = forged;
        assert_eq!(check(&lines), err(1, VerifyReason::PrevMismatch));
    }

    #[test]
    fn malformed_lines_are_rejected() {
        let (lines, _) = build(&sample_events());
        let good = &lines[0];
        let cases = [
            String::new(),
            "not json".to_string(),
            "{}".to_string(),
            good.replace("\"seq\"", "\"sec\""),
            good.replacen("\"seq\":0", "\"seq\":", 1),
            good.replacen("\"seq\":0", "\"seq\":-0", 1),
            // `u64::from_str` accepts a leading plus, so only the digit-only guard stops it.
            good.replacen("\"seq\":0", "\"seq\":+0", 1),
            good.replacen("\"seq\":0", "\"seq\":00000000000000000000000", 1),
            good.replace("\"prev\":\"0", "\"prev\":\"A"),
            good.trim_end_matches('}').to_string(),
            format!("{good}\n"),
            good.replace("\"t\":1000", "\"t\":1000\u{7f}"),
            good.replace("\"t\":1000", "\"t\":\u{e9}"),
        ];
        for (i, case) in cases.iter().enumerate() {
            assert_eq!(
                verify([case.as_str()]),
                err(1, VerifyReason::BadShape),
                "case {i}: {case:?}"
            );
        }
    }

    #[test]
    fn verifier_never_panics_on_mutated_lines() {
        // Seeded xorshift: a fixed run on the stable toolchain, no new crate.
        let (lines, _) = build(&sample_events());
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..3000 {
            let mut bytes = lines[usize::try_from(next() % 5).unwrap_or(0)]
                .clone()
                .into_bytes();
            for _ in 0..=(next() % 4) {
                let at = usize::try_from(next()).unwrap_or(0) % bytes.len();
                match next() % 3 {
                    0 => bytes[at] = u8::try_from(next() % 256).unwrap_or(0),
                    1 => {
                        bytes.remove(at);
                    }
                    _ => bytes.truncate(at),
                }
                if bytes.is_empty() {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let _ = verify([text.as_str()]);
        }
    }

    // ---- no content fields (DAT-03)

    /// Body of `pub struct <name> {` in this file, up to the closing brace.
    fn struct_body(name: &str) -> &'static str {
        let src = include_str!("audit.rs");
        let start = src
            .find(&format!("pub struct {name} {{"))
            .expect("struct present");
        let rest = &src[start..];
        &rest[..rest.find("\n}").expect("struct end")]
    }

    #[test]
    fn event_types_have_no_free_text_field() {
        // Every field type is on this list. A String, &str, Vec or Box<str> is not.
        let allowed = [
            "u64",
            "SessionId",
            "Kind",
            "Option<Tool>",
            "Option<Mode>",
            "Option<HostHash>",
            "Option<Status>",
            // Wraps a `&'static str` that passed the code alphabet check.
            "Option<Reason>",
            "Option<u64>",
            // A count of dials or of redirect hops.
            "Option<u32>",
            "Option<Digest>",
            "Option<Left>",
            "Option<ConfigBinding>",
            // An array of the `State` enum, one per self-check item (see the
            // `results_hold_only_enums` test in `selfcheck.rs`).
            "Option<Results>",
            // Three fixed-size structs of enums, counts and a time, checked below.
            "Option<DenylistFact>",
            "Option<RedactionFact>",
            // Counts, fixed codes and a fixed-size array of two fixed codes.
            "Option<SearchFact>",
            // Two ids of a closed alphabet (`Label`), two codes, a hash and counts.
            "Option<HuntFact>",
            "Option<HuntResultFact>",
            // Codes, counts, a flag and a fixed-size list of codes (`CodeList` is checked below).
            "Option<SourceFact>",
            "Option<FindingFact>",
            // Two ids (`Label`), three fixed codes, a depth and a fixed-size MAC prefix
            // (`NoteMac`, checked below). No value and no note text has a field.
            "Option<DeclaredFact>",
            "Option<NoteMac>",
            "Label",
            "u8",
            "[u8; MAX_LABEL_BYTES]",
            "Digest",
            "Reason",
            "[Option<EngineFact>; MAX_ENGINE_FACTS]",
            // Fields of those structs: an enum, a count, a counter array.
            "Option<denylist::Level>",
            "usize",
            "redact::Level",
            "RedactReport",
            "bool",
            "u32",
            "CodeList",
            "[u8; 16]",
            "[Option<Reason>; MAX_CODES]",
            "Option<usize>",
        ];
        for name in [
            "Event",
            "ConfigBinding",
            "DenylistFact",
            "RedactionFact",
            "SearchFact",
            "EngineFact",
            "HuntFact",
            "HuntResultFact",
            "SourceFact",
            "FindingFact",
            "DeclaredFact",
            "Label",
        ] {
            let mut fields = 0;
            for line in struct_body(name).lines().skip(1) {
                let line = line.trim();
                if line.starts_with("//") || line.is_empty() {
                    continue;
                }
                let (field, ty) = line
                    .trim_start_matches("pub ")
                    .split_once(':')
                    .expect("field line");
                let ty = ty.trim().trim_end_matches(',');
                assert!(
                    allowed.contains(&ty),
                    "field {name}.{} has type {ty}, which could hold text",
                    field.trim()
                );
                fields += 1;
            }
            assert!(fields > 0, "{name} has no fields");
        }
        // Newtypes hold fixed-size byte arrays.
        for (name, ty) in [
            ("Digest", "[u8; 32]"),
            ("HostHash", "[u8; 8]"),
            ("SessionId", "[u8; 8]"),
            ("NoteMac", "[u8; 8]"),
            ("CodeList", "[Option<Reason>; MAX_CODES]"),
        ] {
            let src = include_str!("audit.rs");
            assert!(src.contains(&format!("pub struct {name}({ty});")), "{name}");
        }
    }

    #[test]
    fn dial_counts_are_numbers_between_bytes_and_content_and_old_lines_have_none() {
        let host = HostHash::new(&KEY, "a.onion");
        let base = Event {
            tool: Some(Tool::Fetch),
            host: Some(host),
            status: Some(Status::Fetched),
            bytes: Some(10),
            content: Some(Digest::sha256(b"page")),
            ..Event::new(2_000, SESSION, Kind::ToolCall)
        };
        let counted = Event {
            attempts: Some(3),
            redirects: Some(1),
            ..base
        };
        let mut chain = Chain::new();
        let start = chain.append(&sample_events()[0]);
        let old = chain.append(&base);
        let new = chain.append(&counted);
        // A refusal says 0 and the field is still there.
        let refused = chain.append(&Event {
            attempts: Some(0),
            redirects: Some(0),
            ..base
        });
        assert!(!old.contains("attempts") && !old.contains("redirects"));
        assert!(new.contains("\"bytes\":10,\"attempts\":3,\"redirects\":1,\"content\":\""));
        assert!(refused.contains("\"attempts\":0,\"redirects\":0"));
        // Old and new lines chain and verify together.
        let lines = [start, old, new, refused];
        assert_eq!(verify(lines.iter().map(String::as_str)), Ok(chain.head()));
    }

    #[test]
    fn serialized_lines_use_a_closed_set_of_strings() {
        // Hostile input goes in as the host. Only its 16-hex hash may come out.
        let hostile = "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion/secret/path?q=term";
        let mut ev = sample_events()[1];
        ev.host = Some(HostHash::new(&KEY, hostile));
        ev.mode = Some(Mode::Discover);
        ev.reason = Some(Reason::new("budget_requests"));
        ev.budget = Some(Left {
            requests: 3,
            new_hosts: 2,
            bytes: 1_000,
        });
        let mut cfg_ev = sample_events()[0];
        cfg_ev.config = Some(ConfigBinding {
            policy: Some(Digest::sha256(b"a")),
            manifest: Some(Digest::sha256(b"b")),
            image_mcp: Some(Digest::sha256(b"c")),
            image_arti: Some(Digest::sha256(b"d")),
            build_epoch: Some(1_700_000_000),
            engagement: Some(Digest::sha256(b"e")),
            monitors: Some(Digest::sha256(b"m")),
            catalogs: Some(Digest::sha256(b"c")),
        });
        // Nothing set: every value falls back to a fixed word.
        let mut bare_ev = sample_events()[0];
        bare_ev.config = Some(ConfigBinding::default());
        // Every self-check item, in each state.
        let mut checks = Results::pending();
        checks.set(Item::NonRoot, State::Pass);
        checks.set(Item::NoDefaultRoute, State::Fail);
        let check_ev = Event {
            checks: Some(checks),
            reason: Some(Reason::new("startup")),
            ..Event::new(6_000, SESSION, Kind::SelfCheck)
        };
        let mut chain = Chain::new();
        let lines = [
            chain.append(&cfg_ev),
            chain.append(&ev),
            chain.append(&bare_ev),
            chain.append(&check_ev),
        ];
        assert!(lines[3].contains(
            "\"checks\":{\"non_root\":\"pass\",\"no_capabilities\":\"pending\",\
             \"no_new_privileges\":\"pending\",\"seccomp_filter\":\"pending\",\
             \"read_only_root\":\"pending\",\"no_default_route\":\"fail\",\
             \"socks_greeting\":\"pending\",\"tor_canary\":\"pending\",\
             \"policy_parses\":\"pending\"}}"
        ));
        assert!(lines[2].contains(
            "\"config\":{\"policy\":\"absent\",\"manifest\":\"unknown\",\
             \"image_mcp\":\"unknown\",\"image_arti\":\"unknown\",\"build_epoch\":\"unknown\",\
             \"engagement\":\"absent\",\"monitors\":\"absent\",\"catalogs\":\"absent\"}"
        ));
        assert!(lines[1].contains("\"mode\":\"discover\""));
        assert!(lines[1].contains("\"reason\":\"budget_requests\""));
        assert!(lines[1].contains("\"budget\":{\"requests\":3,\"new_hosts\":2,\"bytes\":1000}"));
        assert!(lines[0].contains(&format!(
            "\"build_epoch\":1700000000,\"engagement\":\"{}\",\"monitors\":\"{}\",\"catalogs\":\"{}\"}}",
            Digest::sha256(b"e").to_hex(),
            Digest::sha256(b"m").to_hex(),
            Digest::sha256(b"c").to_hex()
        )));

        let mut codes: Vec<&str> = vec![
            "seq",
            "prev",
            "t",
            "session",
            "kind",
            "tool",
            "mode",
            "host",
            "status",
            "reason",
            "bytes",
            "attempts",
            "redirects",
            "content",
            "budget",
            "requests",
            "new_hosts",
            "config",
            "policy",
            "manifest",
            "image_mcp",
            "image_arti",
            "build_epoch",
            "engagement",
            "monitors",
            "catalogs",
            "absent",
            "unknown",
            "budget_requests",
            "startup",
            "strict",
            "discover",
            "open",
        ];
        let kinds = [
            Kind::ConfigBound,
            Kind::ToolCall,
            Kind::PolicyDecision,
            Kind::Refusal,
            Kind::BudgetUse,
            Kind::BreakerChange,
            Kind::Staleness,
            Kind::SelfCheck,
            Kind::EngineEnabled,
            Kind::HuntSource,
            Kind::HuntFinding,
            Kind::SessionEnd,
        ];
        codes.extend(kinds.iter().map(|k| k.code()));
        codes.extend(["checks", "pass", "fail", "pending"]);
        codes.extend(Item::ALL.iter().map(|i| i.code()));
        codes.extend(
            [
                Tool::Fetch,
                Tool::Verify,
                Tool::Status,
                Tool::Search,
                Tool::Hunt,
            ]
            .iter()
            .map(|t| t.code()),
        );
        codes.extend(Status::ALL.iter().map(|s| s.code()));

        for line in &lines {
            for bad in ["http", ".onion", "secret", "path", "term"] {
                assert!(!line.contains(bad), "{bad} in {line}");
            }
            // Odd-numbered pieces between quotes are the string tokens.
            for token in line.split('"').skip(1).step_by(2) {
                let is_hex = (token.len() == 16 || token.len() == 64)
                    && token
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                assert!(
                    is_hex || codes.contains(&token),
                    "unexpected string {token:?}"
                );
            }
            // Outside the strings, only digits, structure and nothing else.
            let outside: String = line.split('"').step_by(2).collect::<String>();
            assert!(
                outside
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b"{}[],:".contains(&b)),
                "unexpected bytes outside strings: {outside:?}"
            );
        }
    }

    /// The denylist and redaction fields hold counts, a time and fixed words. Nothing from the list.
    #[test]
    fn denylist_and_redaction_fields_are_counts_and_fixed_words() {
        let start = |d: Option<DenylistFact>| Event {
            denylist: d,
            ..Event::new(1, SESSION, Kind::ConfigBound)
        };
        let mut chain = Chain::new();
        let mut line = |ev: Event| chain.append(&ev);
        let levels = [
            denylist::Level::Fresh,
            denylist::Level::Warn,
            denylist::Level::Untrusted,
            denylist::Level::ClockSkew,
        ];
        for level in levels {
            let l = line(start(Some(DenylistFact {
                level: Some(level),
                entries: 60_000,
                fetched_at: Some(1_700_000_000),
                sha256: Some(Digest::from_bytes([0xab; 32])),
            })));
            assert!(
                l.contains(&format!(
                    "\"denylist\":{{\"level\":\"{}\",\"entries\":60000,\"fetched_at\":1700000000,\"sha256\":\"{}\"}}",
                    level.as_str(),
                    "ab".repeat(32)
                )),
                "{l}"
            );
        }
        let l = line(start(Some(DenylistFact {
            level: None,
            entries: 0,
            fetched_at: None,
            sha256: None,
        })));
        assert!(
            l.contains(
                "\"denylist\":{\"level\":\"missing\",\"entries\":0,\"fetched_at\":null,\"sha256\":null}"
            ),
            "{l}"
        );
        assert!(!line(start(None)).contains("denylist"));

        let mut report = RedactReport::default();
        let text = "pw: hunter2 and jane@example.com";
        let out = redact::redact::<&str>(text, redact::Level::Standard, &[]);
        report.merge(&out.report);
        assert!(report.total() >= 2);
        let l = line(Event {
            redaction: Some(RedactionFact {
                level: redact::Level::Standard,
                report,
            }),
            ..Event::new(2, SESSION, Kind::ToolCall)
        });
        let want = format!(
            "\"redaction\":{{\"level\":\"standard\",\"secret\":{},\"card\":0,\"gov_id\":0,\"phone\":0,\"address\":0,\"email\":{},\"special\":0}}",
            report.count(redact::Class::Secret),
            report.count(redact::Class::Email)
        );
        assert!(l.contains(&want), "{l}\n{want}");
        // No text of the input reaches the line.
        for bad in ["hunter2", "jane", "example.com", "pw"] {
            assert!(!l.contains(bad), "{bad} in {l}");
        }
        let off = redact::OffPermit::from_policy(true).map(redact::Level::Off);
        let l = line(Event {
            redaction: off.map(|level| RedactionFact {
                level,
                report: RedactReport::default(),
            }),
            ..Event::new(3, SESSION, Kind::ToolCall)
        });
        assert!(l.contains("\"redaction\":{\"level\":\"off\","), "{l}");
    }

    #[test]
    fn every_kind_and_tool_code_is_unique_snake_case() {
        let kinds = [
            Kind::ConfigBound,
            Kind::ToolCall,
            Kind::PolicyDecision,
            Kind::Refusal,
            Kind::BudgetUse,
            Kind::BreakerChange,
            Kind::Staleness,
            Kind::SelfCheck,
            Kind::EngineEnabled,
            Kind::HuntSource,
            Kind::HuntFinding,
            Kind::SubjectDeclared,
            Kind::SessionEnd,
        ];
        assert_eq!(kinds, Kind::ALL);
        assert_eq!(
            [
                Tool::Fetch,
                Tool::Verify,
                Tool::Status,
                Tool::Search,
                Tool::Hunt,
                Tool::Report,
                Tool::MonitorFindings
            ],
            Tool::ALL
        );
        let mut seen = std::collections::HashSet::new();
        for c in kinds.iter().map(|k| k.code()).chain(
            [
                Tool::Fetch,
                Tool::Verify,
                Tool::Status,
                Tool::Search,
                Tool::Hunt,
                Tool::Report,
                Tool::MonitorFindings,
            ]
            .iter()
            .map(|t| t.code()),
        ) {
            assert!(
                c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{c}"
            );
            assert!(seen.insert(c), "duplicate {c}");
        }
        // Exhaustive: a new variant breaks the build here until the lists above change.
        for k in kinds {
            match k {
                Kind::ConfigBound
                | Kind::ToolCall
                | Kind::PolicyDecision
                | Kind::Refusal
                | Kind::BudgetUse
                | Kind::BreakerChange
                | Kind::Staleness
                | Kind::SelfCheck
                | Kind::EngineEnabled
                | Kind::HuntSource
                | Kind::HuntFinding
                | Kind::SubjectDeclared
                | Kind::SessionEnd => {}
            }
        }
        for t in [
            Tool::Fetch,
            Tool::Verify,
            Tool::Status,
            Tool::Search,
            Tool::Hunt,
            Tool::Report,
            Tool::MonitorFindings,
        ] {
            match t {
                Tool::Fetch
                | Tool::Verify
                | Tool::Status
                | Tool::Search
                | Tool::Hunt
                | Tool::Report
                | Tool::MonitorFindings => {}
            }
        }
    }

    // ---- source and finding lines (report input)

    fn source_fact() -> SourceFact {
        SourceFact {
            answered: true,
            failure: None,
            incomplete: false,
            reliability: Reason::new("c"),
            grade_confidence: Reason::new("medium"),
            grade_reasons: CodeList::new([
                Reason::new("address_self_consistent"),
                Reason::new("catalogs_listed_by_one"),
            ]),
            catalogs: 1,
            injection: Some(Reason::new("clean")),
            regions_withheld: 0,
        }
    }

    fn finding_fact() -> FindingFact {
        FindingFact {
            id: [0xab; 16],
            match_kind: Reason::new("exact"),
            matcher: Reason::new("exact"),
            match_confidence: Reason::new("high"),
            reliability: Reason::new("c"),
            grade_confidence: Reason::new("medium"),
            severity: Reason::new("high"),
            tlp: Reason::new("amber"),
            next_check: Reason::new("human_review"),
            verdict: Some(Reason::new("unverified")),
            credibility: Some(Reason::new("5")),
            independent_sources: Some(1),
            checks_ran: 0b0000_0010,
            honeytoken_confirmed: false,
            claim_reasons: CodeList::new([Reason::new("one_source")]),
            occurrences: Some(2),
            excerpt_withheld: true,
        }
    }

    #[test]
    fn a_source_line_and_a_finding_line_hold_codes_and_counts_only() {
        let host = HostHash::new(&KEY, "example.onion");
        let src = Event {
            tool: Some(Tool::Hunt),
            host: Some(host),
            hunt: Some(hunt_fact(None)),
            source: Some(source_fact()),
            ..Event::new(9_100, SESSION, Kind::HuntSource)
        };
        let fnd = Event {
            tool: Some(Tool::Hunt),
            host: Some(host),
            hunt: Some(hunt_fact(None)),
            finding: Some(finding_fact()),
            ..Event::new(9_101, SESSION, Kind::HuntFinding)
        };
        let mut chain = Chain::new();
        let a = chain.append(&src);
        let b = chain.append(&fnd);
        assert!(
            a.contains(
                "\"kind\":\"hunt_source\""
            ) && a.contains(
                "\"source\":{\"answered\":true,\"incomplete\":false,\"reliability\":\"c\",\"grade_confidence\":\"medium\",\"grade_reasons\":[\"address_self_consistent\",\"catalogs_listed_by_one\"],\"catalogs\":1,\"injection\":\"clean\",\"regions_withheld\":0}"
            ),
            "{a}"
        );
        assert!(
            b.contains("\"kind\":\"hunt_finding\"")
                && b.contains(&format!("\"finding\":{{\"id\":\"{}\"", "ab".repeat(16)))
                && b.contains("\"verdict\":\"unverified\",\"credibility\":\"5\",\"independent_sources\":1,\"checks_ran\":2,\"honeytoken_confirmed\":false,\"claim_reasons\":[\"one_source\"],\"occurrences\":2,\"excerpt_withheld\":true}"),
            "{b}"
        );
        assert!(verify([a.as_str(), b.as_str()]).is_ok());
    }

    #[test]
    fn a_code_list_keeps_ten_codes_and_drops_the_rest() {
        let many: Vec<Reason> = (0..MAX_CODES + 5).map(|_| Reason::new("a")).collect();
        assert_eq!(CodeList::new(many).iter().count(), MAX_CODES);
        assert_eq!(CodeList::EMPTY.iter().count(), 0);
        assert_eq!(CodeList::new([]).iter().count(), 0);
    }

    #[test]
    fn verify_prefix_says_how_far_the_log_holds() {
        let (mut lines, head) = build(&sample_events());
        let all = verify_prefix(lines.iter().map(String::as_str));
        assert_eq!((all.ok, all.head, all.error), (5, head, None));
        // A changed byte in line 3 shows at line 4. Lines 1 to 3 pass on their own.
        lines[2] = lines[2].replace("\"kind\":\"refusal\"", "\"kind\":\"tool_call\"");
        let cut = verify_prefix(lines.iter().map(String::as_str));
        assert_eq!(cut.ok, 3);
        assert_eq!(
            cut.error,
            Some(VerifyError {
                line: 4,
                reason: VerifyReason::PrevMismatch
            })
        );
        assert_eq!(
            verify(lines.iter().map(String::as_str)),
            Err(cut.error.unwrap())
        );
        let empty = verify_prefix(std::iter::empty());
        assert_eq!(
            (empty.ok, empty.head, empty.error),
            (0, Digest::GENESIS, None)
        );
    }

    // ---- search line

    fn engine_fact(engine: &'static str, outcome: &'static str) -> Option<EngineFact> {
        Some(EngineFact {
            engine: Reason::new(engine),
            outcome: Reason::new(outcome),
        })
    }

    fn search_event(engines: [Option<EngineFact>; MAX_ENGINE_FACTS]) -> Event {
        Event {
            tool: Some(Tool::Search),
            mode: Some(Mode::Discover),
            search: Some(SearchFact {
                outcome: Reason::new("results"),
                results: 4,
                catalog_hits: 1,
                dropped_denylist: 2,
                engines,
            }),
            ..Event::new(7_000, SESSION, Kind::ToolCall)
        }
    }

    #[test]
    fn a_search_line_holds_counts_and_engine_codes_only() {
        let mut engines = [None; MAX_ENGINE_FACTS];
        engines[0] = engine_fact("vormweb", "ok");
        engines[1] = engine_fact("torch", "timeout");
        let line = Chain::new().append(&search_event(engines));
        assert!(
            line.contains(concat!(
                "\"tool\":\"onion_search\",\"mode\":\"discover\",",
                "\"search\":{\"outcome\":\"results\",\"results\":4,\"catalog_hits\":1,",
                "\"dropped_denylist\":2,\"engines\":{\"vormweb\":\"ok\",\"torch\":\"timeout\"}}"
            )),
            "{line}"
        );
        assert!(verify([line.as_str()]).is_ok());
    }

    #[test]
    fn a_search_line_with_no_engine_has_an_empty_engine_object() {
        let line = Chain::new().append(&search_event([None; MAX_ENGINE_FACTS]));
        assert!(line.contains("\"engines\":{}}"), "{line}");
    }

    #[test]
    fn a_search_line_cannot_carry_text_in_an_engine_or_outcome_code() {
        // A code outside the closed alphabet is replaced, so a host or a term has no way in.
        let mut engines = [None; MAX_ENGINE_FACTS];
        engines[0] = engine_fact("abc.onion/path?q=term", "http://x");
        let line = Chain::new().append(&search_event(engines));
        for bad in [".onion", "path", "term", "http", "/"] {
            assert!(!line.contains(bad), "{bad} in {line}");
        }
        assert!(
            line.contains("\"invalid_reason\":\"invalid_reason\""),
            "{line}"
        );
    }

    #[test]
    fn the_engine_enabled_kind_writes_the_engine_id_as_the_reason() {
        let ev = Event {
            reason: Some(Reason::new("vormweb")),
            mode: Some(Mode::Open),
            ..Event::new(8_000, SESSION, Kind::EngineEnabled)
        };
        let line = Chain::new().append(&ev);
        assert!(
            line.contains("\"kind\":\"engine_enabled\",\"mode\":\"open\",\"reason\":\"vormweb\""),
            "{line}"
        );
    }

    // ---- hunt line

    fn hunt_fact(result: Option<HuntResultFact>) -> HuntFact {
        HuntFact {
            mode: Reason::new("brand_exposure"),
            engagement: Label::new("Eng-2027.001").unwrap(),
            engagement_sha256: Digest::sha256(b"engagement"),
            subject: Label::new("org-main").unwrap(),
            run: 7,
            declared: false,
            person_run: false,
            result,
        }
    }

    #[test]
    fn a_hunt_line_holds_ids_hashes_and_counts_only() {
        let result = HuntResultFact {
            outcome: Reason::new("nothing_found"),
            sources_tried: 4,
            sources_answered: 3,
            sources_not_tried: 5,
            pages_incomplete: 1,
            findings: 0,
            findings_listed: 0,
            pages_flagged: 1,
            regions_withheld: 2,
            complete: false,
            warnings: CodeList::new([Reason::new("no_sources"), Reason::new("w2")]),
        };
        let ev = Event {
            tool: Some(Tool::Hunt),
            mode: Some(Mode::Strict),
            hunt: Some(hunt_fact(Some(result))),
            ..Event::new(9_000, SESSION, Kind::ToolCall)
        };
        let line = Chain::new().append(&ev);
        let want = format!(
            "\"tool\":\"onion_hunt\",\"mode\":\"strict\",\"hunt\":{{\"mode\":\"brand_exposure\",\
             \"engagement\":\"Eng-2027.001\",\"engagement_sha256\":\"{}\",\"subject\":\"org-main\",\
             \"run\":7,\"outcome\":\"nothing_found\",\"sources_tried\":4,\"sources_answered\":3,\
             \"sources_not_tried\":5,\"pages_incomplete\":1,\"findings\":0,\"findings_listed\":0,\
             \"pages_flagged\":1,\"regions_withheld\":2,\"complete\":false,\
             \"warnings\":[\"no_sources\",\"w2\"]}}}}",
            Digest::sha256(b"engagement").to_hex()
        );
        assert!(line.contains(&want), "{line}");
        assert!(verify([line.as_str()]).is_ok());
        // A fetch line inside a hunt has the reference and no result.
        let inner = Event {
            tool: Some(Tool::Fetch),
            hunt: Some(hunt_fact(None)),
            ..Event::new(9_001, SESSION, Kind::ToolCall)
        };
        let line = Chain::new().append(&inner);
        assert!(
            line.contains("\"subject\":\"org-main\",\"run\":7}}"),
            "{line}"
        );
        assert!(!line.contains("outcome"), "{line}");
    }

    /// The two tags of P8-3 are fixed codes on the hunt object, and absent when they do not apply.
    #[test]
    fn a_hunt_line_tags_a_declared_subject_and_a_person_run_and_only_then() {
        let line = |declared: bool, person_run: bool| {
            let ev = Event {
                tool: Some(Tool::Hunt),
                mode: Some(Mode::Strict),
                hunt: Some(HuntFact {
                    declared,
                    person_run,
                    ..hunt_fact(None)
                }),
                ..Event::new(9_000, SESSION, Kind::ToolCall)
            };
            Chain::new().append(&ev)
        };
        assert!(line(true, false).contains("\"run\":7,\"origin\":\"agent_declared\"}"));
        assert!(line(false, true).contains("\"run\":7,\"person_run\":true}"));
        assert!(line(true, true).contains("\"origin\":\"agent_declared\",\"person_run\":true}"));
        // Known-false: an untagged line has neither key.
        let plain = line(false, false);
        assert!(
            !plain.contains("origin") && !plain.contains("person_run"),
            "{plain}"
        );
        assert!(verify([line(true, true).as_str()]).is_ok());
    }

    fn declared_fact(note: Option<NoteMac>) -> DeclaredFact {
        DeclaredFact {
            subject: Label::new("s-0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d").unwrap(),
            parent: Label::new("org-main").unwrap(),
            kind: Reason::new("organization"),
            depth: 2,
            values: 3,
            why: Reason::new("related_entity"),
            finding_ref: Reason::new("this_session"),
            note_mac: note,
        }
    }

    /// The line of a declared subject (control ENG-07): ids, three codes, a depth and the MAC
    /// prefix. The MAC key is absent when the declare had no note.
    #[test]
    fn a_subject_declared_line_holds_ids_codes_a_depth_and_a_mac_prefix_only() {
        let mac = NoteMac::from_hex("00ff00ff00ff00ff").unwrap();
        let line = |note| {
            Chain::new().append(&Event {
                tool: Some(Tool::Hunt),
                mode: Some(Mode::Strict),
                declared: Some(declared_fact(note)),
                ..Event::new(9_000, SESSION, Kind::SubjectDeclared)
            })
        };
        let with = line(Some(mac));
        assert!(
            with.contains(
                "\"kind\":\"subject_declared\",\"tool\":\"onion_hunt\",\"mode\":\"strict\",\
                 \"declared\":{\"subject\":\"s-0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d\",\"parent\":\"org-main\",\
                 \"kind\":\"organization\",\"depth\":2,\"values\":3,\"why\":\"related_entity\",\
                 \"finding_ref\":\"this_session\",\"note_mac\":\"00ff00ff00ff00ff\"}}"
            ),
            "{with}"
        );
        let without = line(None);
        assert!(!without.contains("note_mac"), "{without}");
        assert!(
            without.ends_with("\"finding_ref\":\"this_session\"}}"),
            "{without}"
        );
        for l in [&with, &without] {
            assert!(verify([l.as_str()]).is_ok());
        }
        // The declared object appears only when the event has it.
        let plain = Chain::new().append(&Event::new(1, SESSION, Kind::ToolCall));
        assert!(!plain.contains("declared"), "{plain}");
    }

    /// The `sealed` field (task P8-11) is written inside the declared object, only when the caller
    /// passes one, and only as hex or a fixed code. The event itself holds none of it.
    #[test]
    fn a_sealed_field_is_written_in_the_declared_object_and_only_as_hex_or_a_code() {
        let ev = Event {
            tool: Some(Tool::Hunt),
            declared: Some(declared_fact(None)),
            ..Event::new(9_000, SESSION, Kind::SubjectDeclared)
        };
        let line = |s: Option<&Sealed>| Chain::new().append_sealed(&ev, s);
        assert!(!line(None).contains("sealed"));
        assert!(
            line(Some(&Sealed::None))
                .ends_with("\"finding_ref\":\"this_session\",\"sealed\":\"sealed_none\"}}")
        );
        assert!(line(Some(&Sealed::TooLarge)).contains("\"sealed\":\"sealed_too_large\"}}"));
        let copy = Sealed::copy("00ff10".to_owned()).unwrap();
        let l = line(Some(&copy));
        assert!(l.ends_with("\"sealed\":\"00ff10\"}}"), "{l}");
        assert!(verify([l.as_str()]).is_ok());
        // Without a declared object there is nowhere to put it.
        let plain =
            Chain::new().append_sealed(&Event::new(1, SESSION, Kind::ToolCall), Some(&copy));
        assert!(!plain.contains("sealed"), "{plain}");
        // Known-false: anything that is not lower case hex of whole bytes is no copy.
        for bad in [
            "",
            "0",
            "ABCD",
            "zz",
            "ab\"cd",
            "a b c d",
            "sealed_none",
            "ab,cd",
            "ab\\cd",
            "ab\ncd",
            "ab\u{1b}cd",
            "ab\u{0}cd",
            "x\",\"forged\":\"Quartz Zebra",
            "ab\u{ff10}0",
        ] {
            assert_eq!(Sealed::copy(bad.to_owned()), None, "{bad:?}");
        }
    }

    /// Known-false: a MAC prefix that is not 16 lower case hex characters is not a `NoteMac`.
    #[test]
    fn a_note_mac_takes_exactly_sixteen_lower_case_hex_characters() {
        for bad in [
            "",
            "00ff00ff00ff00f",
            "00ff00ff00ff00ff0",
            "00FF00FF00FF00FF",
            "00ff00ff00ff00fg",
            "00ff 0ff00ff00ff",
            "the note text itself",
        ] {
            assert_eq!(NoteMac::from_hex(bad), None, "{bad}");
        }
        let mac = NoteMac::from_hex("0123456789abcdef").unwrap();
        assert_eq!(mac.to_hex(), "0123456789abcdef");
        // The MAC the note key gives has the same width.
        let key = crate::engagement::NoteKey::per_start([3; 32]);
        assert!(NoteMac::from_hex(&key.mac_prefix("any note")).is_some());
    }

    /// Known-false: a label with a URL, a path, a space, a quote or an address has no way in.
    #[test]
    fn a_label_refuses_anything_outside_its_alphabet() {
        for bad in [
            "",
            "-lead",
            ".lead",
            "_lead",
            "has space",
            "a/b",
            "a\"b",
            "a\\b",
            "http://x",
            "q?x=1",
            "caf\u{e9}",
            "a\nb",
            "a,b",
            "a:b",
            "x@y",
            &"a".repeat(MAX_LABEL_BYTES + 1),
            // An address-shaped id is refused: 50 base32 characters in a row, or `.onion`.
            "x.onion",
            "x.ONION",
            &"a".repeat(50),
            &"q2".repeat(25),
            &format!("{}-{}", "a".repeat(10), "b".repeat(50)),
        ] {
            assert!(Label::new(bad).is_none(), "{bad:?}");
        }
        for good in [
            "a",
            "Eng-2027.001",
            "org_main",
            "0abc",
            "onion-watch-2027",
            "own-onion",
            "my-ONION-site",
            &"a-".repeat(MAX_LABEL_BYTES / 2),
            &format!("{}1{}", "a".repeat(49), "a".repeat(14)),
        ] {
            assert_eq!(Label::new(good).unwrap().as_str(), good);
        }
    }
}
