//! The finding record (plan 11.2, task P4-6).
//!
//! One [`Finding`] is one match of a hunt, as data. It is built by server code from typed values.
//! There is no free text in it except the excerpt, and the excerpt passes the output sanitizer.
//!
//! | Field | Content |
//! |---|---|
//! | `id` | [`FindingId`]: SHA-256 of engagement id, mode, subject id, host hash, content hash and offset class, cut to 16 bytes |
//! | `mode`, `engagement_id`, `subject_id` | [`HuntMode`] and two [`Id`]s (character class and length checked only, so they are data, not instruction). The watch term is never in the record. |
//! | `source` | keyed host hash, [`SourceGrade`] with its reasons, catalog [`Tag`]s (sanitized free text limited to `a-z`, `0-9` and `-`, up to 8 of 32 characters, treated as data). After a redirect the host is the one that served the page, and `redirected_from` holds the keyed hash of the listed host and `final_host` the address that served it (left out in sealed output) |
//! | `match` | [`MatchInfo`]: kind, matcher code, [`Confidence`], reason codes. `secret_leak` adds `term`: `t1`, `t2` and so on, the place of the term in the subject's list, never the term |
//! | `excerpt` | [`Excerpt`]: at most 280 characters, sanitized, with `withheld`: true when the text is a marker and not page text. `injection`: `"suspicious"` when the window touches a suspicious cluster of the injection scan (page text, shown in its block with this tag). The key is absent otherwise, and never present with `withheld`: true |
//! | `occurrences` | how many matches of the page stand behind this finding (equal excerpt and matcher), at least 1. `null` for a finding that is no mention of a term (an address that looks like an own address) |
//! | `first_seen`, `content_hash` | milliseconds on the caller's clock, SHA-256 of the page text |
//! | `checks` | what was verified and what was not, from the claim assessment |
//! | `claim_assessment` | an [`Assessment`] or `null`: verdict, credibility, source counts (`ignored_sources` is the part of the input past the 1000-source cap), `plan_name`, `honeytoken_confirmed`, reasons |
//! | `tlp`, `suggested_severity`, `next_check` | handling and follow-up |
//!
//! # Duplicates
//!
//! The id ignores everything that changes between runs (time, grade, excerpt). Two matches of one
//! subject in one engagement, on one version of one page of one host, in one 4096-byte block of
//! that page (the offset class) have one id. A changed page has a new content hash and so a new id.
//! The same page on two hosts gives two ids: each host is a separate finding. The host hash is
//! keyed per run, so an id compares only inside one process run.
//!
//! # Excerpt
//!
//! [`Excerpt::new`] takes a [`Redacted`] value. This module does not redact: the caller did. It
//! sanitizes the text, cuts it to 280 characters, and sanitizes again until the cut text does not
//! change. A text that does not settle in a few rounds becomes `[excerpt withheld]`. The record
//! says whether redaction was off (`"redacted":false`). For a credential hunt the excerpt is a
//! masked address built from the page before redaction (in memory), so `"redacted":true` there
//! only says that redaction was not off.
//!
//! # Suggested severity
//!
//! A hint for a person, never a decision. The base comes from the mode. Three things lower it by
//! one step each, down to `info`: low match confidence, a source whose grade is known and
//! is `E`, and a lone mention (`occurrences` is 1: the page names the subject once). Nothing
//! raises it.
//!
//! A grade is known only when [`known_reliability`] says so: the reliability is not `F` and the
//! confidence is not `Low`. [`SourceGrade::unknown`], a source with nothing measured and a source
//! with fewer than three of six core inputs measured all count as unknown and lower nothing. An
//! unmeasured source must not look weak, or a real finding is triaged down.
//!
//! | Source grade | Steps lowered |
//! |---|---|
//! | `B`, `C`, `D` | 0 |
//! | `E`, confidence `Medium` or `High` | 1 |
//! | `E` with confidence `Low`, `F`, or none | 0 (unknown) |
//!
//! | Match confidence | Steps lowered |
//! |---|---|
//! | `High`, `Medium` | 0 |
//! | `Low` | 1 |
//!
//! | Base | Modes |
//! |---|---|
//! | `high` | `credential_exposure`, `leak_site_watch`, `secret_leak`, `access_broker_watch`, `payment_fraud` |
//! | `medium` | `supplier_watch`, `person_exposure`, `clone_hunt`, `vuln_chatter`, `own_onion_audit` |
//! | `low` | `brand_exposure`, `actor_profile`, `ioc_pivot`, `source_health` |
//!
//! # Next check
//!
//! | Assessment | `next_check` |
//! |---|---|
//! | none, `contradicted` or `unverifiable` | `human_review` |
//! | a check did not run | `run_<check>` for the first such check, in the order below |
//! | every check ran | `human_review` |
//!
//! Check order: `subject_match`, `recycled_content` (the two that `supported` needs besides two
//! sources), then `sample_structure`, `date_plausibility`, `honeytoken`, `actor_record`,
//! `clearnet_cross_check`. The cross-check is a handoff that this server never runs, so for now a
//! claim with every other check run ends at `run_clearnet_cross_check`.
//!
//! # JSON
//!
//! [`Finding::to_json_framed`] is the form that goes to a model: the same line, with the excerpt
//! text between untrusted markers (`frame`). [`Finding::to_json`] leaves the text bare, for a
//! record that stays on the server.
//!
//! [`Finding::to_json`] writes one line with a fixed key order and no white space. Every string is
//! escaped. Strings from the network are only the excerpt, which is sanitized, and the tags, which
//! are limited to `a-z`, `0-9` and `-`. Every other string is a fixed code, a hash, or an [`Id`]
//! (character class and length checked only).

use crate::address::OnionAddress;
use crate::audit::{CodeList, Digest, FindingFact, HostHash, Reason};
use crate::engagement::{HuntMode, Tlp};
use crate::frame::{self, FrameError, Source};
use crate::grading::claims::{Assessment, CheckKind, Checks, Verdict};
use crate::grading::{Confidence, Id, Reliability, SourceGrade};
use crate::json::{self, Obj};
use crate::redact::Redacted;
use crate::sanitize;

/// Most characters in an excerpt.
pub const MAX_EXCERPT_CHARS: usize = 280;
/// Most catalog tags on a finding.
pub const MAX_TAGS: usize = 8;
/// Longest tag, in characters.
pub const MAX_TAG_CHARS: usize = 32;
/// Most reason codes on a match.
pub const MAX_MATCH_REASONS: usize = 8;
/// Bytes in one offset class.
pub const OFFSET_CLASS_BYTES: u64 = 4096;
/// Sanitize and cut rounds before the excerpt is withheld.
const EXCERPT_ROUNDS: usize = 8;
/// Shown in place of an excerpt that does not settle.
pub const WITHHELD: &str = "[excerpt withheld]";

/// A page that was read at another host than the one the catalog lists: a redirect led there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirected {
    /// The keyed hash of the listed host, the one that answered with the redirect.
    pub from: HostHash,
    /// The host that served the page. A parsed address, so it holds no free text. `None` in
    /// sealed output, which has hashes only: the keyed hash of this host is the finding's `host`.
    pub final_host: Option<OnionAddress>,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    *Digest::sha256(data).as_bytes()
}

/// The severity a mode starts from, before the weak-input steps.
const fn base_severity(mode: HuntMode) -> Severity {
    match mode {
        HuntMode::CredentialExposure
        | HuntMode::LeakSiteWatch
        | HuntMode::SecretLeak
        | HuntMode::AccessBrokerWatch
        | HuntMode::PaymentFraud => Severity::High,
        HuntMode::SupplierWatch
        | HuntMode::PersonExposure
        | HuntMode::CloneHunt
        | HuntMode::VulnChatter
        | HuntMode::OwnOnionAudit => Severity::Medium,
        HuntMode::BrandExposure
        | HuntMode::ActorProfile
        | HuntMode::IocPivot
        | HuntMode::SourceHealth => Severity::Low,
    }
}

/// How a term matched (plan 11: exact, normalized, word-boundary, bounded fuzzy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    Exact,
    Normalized,
    WordBoundary,
    Fuzzy,
}

impl MatchKind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Normalized => "normalized",
            Self::WordBoundary => "word_boundary",
            Self::Fuzzy => "fuzzy",
        }
    }
}

/// How the match was made. Codes only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchInfo {
    pub kind: MatchKind,
    /// The matcher that made it, as a fixed code.
    pub matcher: Reason,
    pub confidence: Confidence,
    /// Why the confidence is what it is. Only the first [`MAX_MATCH_REASONS`] are kept.
    pub reasons: Vec<Reason>,
}

/// A catalog tag: 1 to [`MAX_TAG_CHARS`] characters of `a-z`, `0-9` and `-`. The text may come from
/// a catalog, so it is data. Only its character set and length are checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag(String);

impl Tag {
    pub fn new(s: &str) -> Option<Self> {
        let ok = !s.is_empty()
            && s.len() <= MAX_TAG_CHARS
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        ok.then(|| Tag(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A hint for a person, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    const fn lowered(self, steps: u8) -> Self {
        let level = (self as u8).saturating_sub(steps);
        match level {
            0 => Self::Info,
            1 => Self::Low,
            2 => Self::Medium,
            _ => Self::High,
        }
    }
}

/// The reliability to use for the severity hint, or `None` when the grade says nothing.
///
/// A grade says nothing when the reliability is `F` (nothing was measured, which includes
/// [`SourceGrade::unknown`]) or when the confidence is `Low` (fewer than three of the six core
/// inputs were measured). An unmeasured source must not look like a weak one, or a real finding
/// is triaged down.
pub const fn known_reliability(grade: &SourceGrade) -> Option<Reliability> {
    match (grade.reliability, grade.confidence) {
        (Reliability::F, _) | (_, Confidence::Low) => None,
        (r, _) => Some(r),
    }
}

/// The severity hint for a match. See the module docs for the table.
///
/// `source` is the reliability of a source whose grade is known (see [`known_reliability`]).
/// `None` and `F` both mean unknown and lower nothing.
pub const fn suggest_severity(
    mode: HuntMode,
    confidence: Confidence,
    source: Option<Reliability>,
) -> Severity {
    let weak_match = matches!(confidence, Confidence::Low) as u8;
    let weak_source = matches!(source, Some(Reliability::E)) as u8;
    base_severity(mode).lowered(weak_match + weak_source)
}

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextCheck {
    HumanReview,
    Run(CheckKind),
}

impl NextCheck {
    pub const fn code(self) -> &'static str {
        match self {
            Self::HumanReview => "human_review",
            Self::Run(CheckKind::SampleStructure) => "run_sample_structure",
            Self::Run(CheckKind::SubjectMatch) => "run_subject_match",
            Self::Run(CheckKind::DatePlausibility) => "run_date_plausibility",
            Self::Run(CheckKind::RecycledContent) => "run_recycled_content",
            Self::Run(CheckKind::Honeytoken) => "run_honeytoken",
            Self::Run(CheckKind::ActorRecord) => "run_actor_record",
            Self::Run(CheckKind::ClearnetCrossCheck) => "run_clearnet_cross_check",
        }
    }
}

/// The checks that `supported` needs come first, then the rest in the order of
/// [`CheckKind::ALL`].
const NEXT_CHECK_ORDER: [CheckKind; 7] = [
    CheckKind::SubjectMatch,
    CheckKind::RecycledContent,
    CheckKind::SampleStructure,
    CheckKind::DatePlausibility,
    CheckKind::Honeytoken,
    CheckKind::ActorRecord,
    CheckKind::ClearnetCrossCheck,
];

/// The next check for an assessment. See the module docs for the table.
pub fn next_check(assessment: Option<&Assessment>) -> NextCheck {
    match assessment {
        None => NextCheck::HumanReview,
        Some(a) if matches!(a.verdict, Verdict::Contradicted | Verdict::Unverifiable) => {
            NextCheck::HumanReview
        }
        Some(a) => NEXT_CHECK_ORDER
            .into_iter()
            .find(|&k| !a.checks.state(k).ran())
            .map_or(NextCheck::HumanReview, NextCheck::Run),
    }
}

/// A short excerpt of page text. It is sanitized, at most [`MAX_EXCERPT_CHARS`] characters, and
/// unchanged by another sanitizer pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    text: String,
    redacted: bool,
}

impl Excerpt {
    /// `redacted` is the caller's redaction result. This function does not redact.
    pub fn new(redacted: &Redacted) -> Self {
        let mut text = sanitize::sanitize(&redacted.text, sha256).text;
        for _ in 0..EXCERPT_ROUNDS {
            let cut: String = text.chars().take(MAX_EXCERPT_CHARS).collect();
            let again = sanitize::sanitize(&cut, sha256).text;
            if again == cut {
                return Self {
                    text: cut,
                    redacted: !redacted.report.off,
                };
            }
            text = again;
        }
        Self {
            text: WITHHELD.to_owned(),
            redacted: !redacted.report.off,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// False when redaction was off for this text.
    pub const fn redacted(&self) -> bool {
        self.redacted
    }
}

/// The id of a finding: 16 bytes, written as 32 hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FindingId([u8; 16]);

impl FindingId {
    /// See the module docs for what goes in. Every field is length-prefixed, so two different
    /// field splits cannot give one input.
    pub fn new(
        engagement: &Id,
        mode: HuntMode,
        subject: &Id,
        host: &HostHash,
        content: &Digest,
        match_offset: u64,
    ) -> Self {
        Self::with_term(engagement, mode, subject, host, content, match_offset, None)
    }

    /// [`FindingId::new`] for a match of one term of a list (`secret_leak`): two terms in one
    /// block of a page are two findings. Without a term the id is the same as [`FindingId::new`]
    /// gives.
    pub fn with_term(
        engagement: &Id,
        mode: HuntMode,
        subject: &Id,
        host: &HostHash,
        content: &Digest,
        match_offset: u64,
        term: Option<u16>,
    ) -> Self {
        let mut buf = b"onion-researcher/finding/v1".to_vec();
        let term_bytes = term.map(u16::to_be_bytes);
        let mut parts: Vec<&[u8]> = vec![
            engagement.as_str().as_bytes(),
            mode.code().as_bytes(),
            subject.as_str().as_bytes(),
            host.as_bytes(),
            content.as_bytes(),
        ];
        let class = (match_offset / OFFSET_CLASS_BYTES).to_be_bytes();
        parts.push(&class);
        if let Some(t) = &term_bytes {
            parts.push(t);
        }
        for part in parts {
            buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
            buf.extend_from_slice(part);
        }
        let full = Digest::sha256(&buf);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full.as_bytes()[..16]);
        Self(out)
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Everything [`Finding::new`] needs. The caller measured it.
#[derive(Debug, Clone)]
pub struct NewFinding<'a> {
    pub engagement_id: Id,
    pub mode: HuntMode,
    pub subject_id: Id,
    pub host: HostHash,
    pub grade: SourceGrade,
    /// Only the first [`MAX_TAGS`] are kept.
    pub tags: Vec<Tag>,
    pub matched: MatchInfo,
    pub excerpt: &'a Redacted,
    pub first_seen: u64,
    pub content_hash: Digest,
    /// Byte offset of the match in the page text.
    pub match_offset: u64,
    pub assessment: Option<Assessment>,
    pub tlp: Tlp,
    /// Matches of the page that this finding stands for (0 counts as 1), or `None` when the
    /// finding is not a mention of a term, so a lone one is not a weaker signal.
    pub occurrences: Option<u32>,
    /// The excerpt is a marker, not page text.
    pub excerpt_withheld: bool,
    /// The excerpt is page text that touches a suspicious cluster of the injection scan. The
    /// record carries the tag `suspicious`. Ignored when `excerpt_withheld` is set.
    pub excerpt_suspicious: bool,
    /// Set when the page came from another host than the listed one.
    pub redirected: Option<Redirected>,
    /// `secret_leak`: the place of the matched term in the subject's list, counted from 1. It
    /// names the term without repeating it.
    pub term_label: Option<u16>,
}

/// One match of a hunt. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    id: FindingId,
    mode: HuntMode,
    engagement_id: Id,
    subject_id: Id,
    host: HostHash,
    grade: SourceGrade,
    tags: Vec<Tag>,
    matched: MatchInfo,
    excerpt: Excerpt,
    first_seen: u64,
    content_hash: Digest,
    assessment: Option<Assessment>,
    tlp: Tlp,
    severity: Severity,
    next_check: NextCheck,
    occurrences: Option<u32>,
    excerpt_withheld: bool,
    excerpt_suspicious: bool,
    redirected: Option<Redirected>,
    term_label: Option<u16>,
}

impl Finding {
    pub fn new(input: NewFinding<'_>) -> Self {
        let NewFinding {
            engagement_id,
            mode,
            subject_id,
            host,
            grade,
            mut tags,
            mut matched,
            excerpt,
            first_seen,
            content_hash,
            match_offset,
            assessment,
            tlp,
            occurrences,
            excerpt_withheld,
            excerpt_suspicious,
            redirected,
            term_label,
        } = input;
        let occurrences = occurrences.map(|n| n.max(1));
        tags.truncate(MAX_TAGS);
        matched.reasons.truncate(MAX_MATCH_REASONS);
        Self {
            id: FindingId::with_term(
                &engagement_id,
                mode,
                &subject_id,
                &host,
                &content_hash,
                match_offset,
                term_label,
            ),
            severity: if mode == HuntMode::SourceHealth
                && matched.confidence == Confidence::High
                && matched.matcher.code() == crate::hunt::SEIZURE_BANNER
            {
                // A seizure notice is one fact on one page. A single mention is not a weak
                // signal, and the grade of the source (usually E: one catalog lists it) says
                // how far to trust the source's claims, not whether the notice is there.
                Severity::High
            } else {
                suggest_severity(mode, matched.confidence, known_reliability(&grade))
                    .lowered(u8::from(occurrences == Some(1)))
            },
            next_check: next_check(assessment.as_ref()),
            excerpt: Excerpt::new(excerpt),
            mode,
            engagement_id,
            subject_id,
            host,
            grade,
            tags,
            matched,
            first_seen,
            content_hash,
            assessment,
            tlp,
            occurrences,
            excerpt_withheld,
            // A marker is not page text, so it carries no tag.
            excerpt_suspicious: excerpt_suspicious && !excerpt_withheld,
            redirected,
            term_label,
        }
    }

    pub const fn id(&self) -> FindingId {
        self.id
    }

    pub const fn severity(&self) -> Severity {
        self.severity
    }

    pub const fn next_check(&self) -> NextCheck {
        self.next_check
    }

    pub fn excerpt(&self) -> &Excerpt {
        &self.excerpt
    }

    /// The keyed hash of the host that served the page.
    pub const fn host(&self) -> HostHash {
        self.host
    }

    /// The record as codes and counts for the audit trail. It holds no excerpt, tag, address or
    /// term: only values the finding already carries as codes.
    pub fn audit_fact(&self) -> FindingFact {
        let a = self.assessment.as_ref();
        let checks = self.checks();
        let checks_ran = CheckKind::ALL
            .iter()
            .enumerate()
            .filter(|(_, k)| checks.state(**k).ran())
            .fold(0u8, |bits, (i, _)| bits | (1 << i));
        FindingFact {
            id: self.id.0,
            match_kind: Reason::new(self.matched.kind.code()),
            matcher: self.matched.matcher,
            match_confidence: Reason::new(self.matched.confidence.code()),
            reliability: Reason::new(self.grade.reliability.lower_code()),
            grade_confidence: Reason::new(self.grade.confidence.code()),
            severity: Reason::new(self.severity.code()),
            tlp: Reason::new(self.tlp.code()),
            next_check: Reason::new(self.next_check.code()),
            verdict: a.map(|a| Reason::new(a.verdict.code())),
            credibility: a.map(|a| Reason::new(a.credibility.code())),
            independent_sources: a.map(|a| a.independence.count),
            checks_ran,
            honeytoken_confirmed: a.is_some_and(|a| a.honeytoken_confirmed),
            claim_reasons: CodeList::new(a.map(|a| a.reasons.clone()).unwrap_or_default()),
            occurrences: self
                .occurrences
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
            excerpt_withheld: self.excerpt_withheld,
        }
    }

    pub fn assessment(&self) -> Option<&Assessment> {
        self.assessment.as_ref()
    }

    /// What was verified and what was not. All seven checks are `not_run` without an assessment.
    pub fn checks(&self) -> Checks {
        self.assessment
            .as_ref()
            .map_or(Checks::none(), |a| a.checks)
    }

    /// One line of JSON with a fixed key order. See the module docs. The excerpt text stands as
    /// it is: for a record that leaves the server to a model, use [`Finding::to_json_framed`].
    pub fn to_json(&self) -> String {
        self.json(self.excerpt.as_str(), None)
    }

    /// [`Finding::to_json`] with the excerpt text between untrusted markers that carry `nonce`
    /// (`frame::frame`, the same block as `onion_fetch`). An empty excerpt and a marker the
    /// server wrote (`excerpt.withheld` is true) stay as they are: they hold no page text. The
    /// tags come from catalog files that may be public lists, so `source.tags` is one block
    /// (the tags, separated by a space), or an empty string when there are none.
    pub fn to_json_framed(&self, nonce: &str) -> Result<String, FrameError> {
        let tags = match self.tags.as_slice() {
            [] => {
                if !frame::is_valid_nonce(nonce) {
                    return Err(FrameError::InvalidNonce);
                }
                String::new()
            }
            some => {
                let list: Vec<&str> = some.iter().map(Tag::as_str).collect();
                frame::frame(&list.join(" "), nonce, Source::CatalogTags)?.into_string()
            }
        };
        if self.excerpt_withheld || self.excerpt.as_str().is_empty() {
            return Ok(self.json(self.excerpt.as_str(), Some(&tags)));
        }
        let framed = frame::frame(self.excerpt.as_str(), nonce, Source::Excerpt)?;
        Ok(self.json(&framed, Some(&tags)))
    }

    /// `tags` is `None` for the bare form (an array of words) and the text of the `tags` string
    /// of the framed form.
    fn json(&self, excerpt_text: &str, tags: Option<&str>) -> String {
        let mut s = String::with_capacity(1024);
        let mut o = Obj::new(&mut s);
        json::push_string(o.key("id"), &self.id.to_hex());
        json::push_string(o.key("mode"), self.mode.code());
        json::push_string(o.key("engagement_id"), self.engagement_id.as_str());
        json::push_string(o.key("subject_id"), self.subject_id.as_str());

        let mut src = Obj::new(o.key("source"));
        json::push_string(src.key("host"), &self.host.to_hex());
        let mut g = Obj::new(src.key("grade"));
        json::push_string(g.key("reliability"), self.grade.reliability.code());
        json::push_string(g.key("confidence"), self.grade.confidence.code());
        g.key("score").push_str(&self.grade.score.to_string());
        json::push_strings(
            g.key("reasons"),
            self.grade.reasons.iter().map(|r| r.code()),
        );
        g.end();
        match tags {
            Some(t) => json::push_string(src.key("tags"), t),
            None => json::push_strings(src.key("tags"), self.tags.iter().map(Tag::as_str)),
        }
        if let Some(r) = &self.redirected {
            json::push_string(src.key("redirected_from"), &r.from.to_hex());
            if let Some(host) = &r.final_host {
                json::push_string(src.key("final_host"), host.host());
            }
        }
        src.end();

        let mut m = Obj::new(o.key("match"));
        json::push_string(m.key("kind"), self.matched.kind.code());
        json::push_string(m.key("matcher"), self.matched.matcher.code());
        json::push_string(m.key("confidence"), self.matched.confidence.code());
        json::push_strings(
            m.key("reasons"),
            self.matched.reasons.iter().map(|r| r.code()),
        );
        if let Some(n) = self.term_label {
            json::push_string(m.key("term"), &format!("t{n}"));
        }
        m.end();

        let mut e = Obj::new(o.key("excerpt"));
        json::push_string(e.key("text"), excerpt_text);
        e.key("redacted").push_str(if self.excerpt.redacted() {
            "true"
        } else {
            "false"
        });
        e.key("withheld").push_str(if self.excerpt_withheld {
            "true"
        } else {
            "false"
        });
        // Left out when the scan did not touch the excerpt, so a clean record is unchanged.
        if self.excerpt_suspicious {
            json::push_string(e.key("injection"), "suspicious");
        }
        e.end();
        match self.occurrences {
            Some(n) => o.key("occurrences").push_str(&n.to_string()),
            None => o.key("occurrences").push_str("null"),
        }

        o.key("first_seen").push_str(&self.first_seen.to_string());
        json::push_string(o.key("content_hash"), &self.content_hash.to_hex());

        let checks = self.checks();
        let mut c = Obj::new(o.key("checks"));
        json::push_strings(c.key("verified"), checks.verified().map(CheckKind::code));
        json::push_strings(
            c.key("not_verified"),
            checks.not_verified().map(CheckKind::code),
        );
        c.end();

        match &self.assessment {
            None => o.key("claim_assessment").push_str("null"),
            Some(a) => {
                let mut x = Obj::new(o.key("claim_assessment"));
                json::push_string(x.key("verdict"), a.verdict.code());
                json::push_string(x.key("credibility"), a.credibility.code());
                x.key("supporting_sources")
                    .push_str(&a.supporting_sources.to_string());
                x.key("independent_sources")
                    .push_str(&a.independence.count.to_string());
                x.key("dangling_evidence")
                    .push_str(&a.dangling_evidence.to_string());
                x.key("ignored_sources")
                    .push_str(&a.independence.ignored.to_string());
                json::push_string(x.key("plan_name"), a.plan_name.code());
                x.key("honeytoken_confirmed")
                    .push_str(if a.honeytoken_confirmed {
                        "true"
                    } else {
                        "false"
                    });
                json::push_strings(
                    x.key("linked_by"),
                    a.independence.links.iter().map(|l| l.why.code()),
                );
                json::push_strings(x.key("reasons"), a.reasons.iter().map(|r| r.code()));
                x.end();
            }
        }
        json::push_string(o.key("tlp"), self.tlp.code());
        json::push_string(o.key("suggested_severity"), self.severity.code());
        json::push_string(o.key("next_check"), self.next_check.code());
        o.end();
        s
    }
}

#[cfg(test)]
mod tests;
