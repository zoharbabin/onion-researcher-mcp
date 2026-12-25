//! Claim assessment (plan 13.3, task P4-5).
//!
//! A claim is plain data: a subject id, a kind, and the content hashes of the evidence it cites.
//! [`assess`] turns it into a [`Verdict`] with the checks that ran and the checks that did not. It
//! reads no page and downloads no dump. The caller ran the checks and passes their results as
//! typed values.
//!
//! The result is evidence for a person. It is not a finding of fact.
//!
//! # Verdict
//!
//! The first matching row wins.
//!
//! | # | Condition | Verdict |
//! |---|---|---|
//! | 1 | The kind is [`Kind::Other`]: plan 13.3 names only leak, breach and sale claims | `unverifiable` |
//! | 2 | Any of sample structure, subject match, date plausibility or recycled content `Failed` | `contradicted` |
//! | 3 | At least 2 independent sources (see [`independence`]), subject match `Passed`, recycled content `Passed`, actor record not `Failed` | `supported` |
//! | 4 | Anything else | `unverified` |
//!
//! One source is never enough for `supported`, however many copies of it exist. That includes a
//! honeytoken hit: it is recorded, it names the claim `confirmed_by_honeytoken` (below), and the
//! verdict still needs two sources. Recycled content must have `Passed`: a claim that was not
//! compared with the old breaches could be an old breach posted again, so it stays `unverified`.
//! Every shortfall is listed in [`Assessment::reasons`].
//!
//! A source counts only when it is in the `sources` argument and its `content_hash` is cited by the
//! claim. A cited hash with no source is counted in [`Assessment::dangling_evidence`] and supports
//! nothing. Only the first 1000 supporting sources are read (see [`independence`]). When there
//! are more, `Assessment::independence.ignored` says how many and the reason `sources_ignored` is
//! listed. When signed mirrors were counted as one source, the reason `signed_mirrors_counted_once`
//! is listed, whatever the verdict. It is a note and not a shortfall.
//!
//! # Checks
//!
//! [`Checks`] always lists all seven checks of plan 13.3, in a fixed order. `Passed` and `Failed`
//! mean the check ran. `NotRun` means it did not. The list is built here from [`Observed`], and
//! there is no field for text, so a caller cannot claim a check ran by passing a string. The
//! clearnet cross-check is a handoff to another server and has no input here: it is always `NotRun`.
//!
//! | Check | `Passed` | `Failed` |
//! |---|---|---|
//! | `sample_structure` | sample records fit the claimed data type | they do not |
//! | `subject_match` | domains and names in the sample match the subject | they do not |
//! | `date_plausibility` | the claimed date fits the first-seen date and the page | it does not |
//! | `recycled_content` | the sample hashes are not in the user's set of old breaches | they are |
//! | `honeytoken` | a listed honeytoken is in the sample | looked, none there (not a hit, not a contradiction) |
//! | `actor_record` | earlier claims of the actor held up | they did not |
//! | `clearnet_cross_check` | never | never |
//!
//! # Credibility
//!
//! The base is [`grade_item`] over facts taken from the checks:
//!
//! | [`ItemFacts`] field | From |
//! |---|---|
//! | `independent_sources` | the count of independent supporting sources |
//! | `consistent` | `sample_structure`: `Passed` is `Yes`, `Failed` is `No`, `NotRun` is `Unknown` |
//! | `details_confirmed` | `subject_match` and `date_plausibility`: both `Passed` is `Yes`, any `Failed` is `No`, otherwise `Unknown` |
//! | `recycled` | `recycled_content`: `Failed` is `Yes`, `Passed` is `No`, `NotRun` is `Unknown` |
//! | `honeytoken_hit` | [`Assessment::honeytoken_confirmed`] (a real hit: `Failed` and `NotRun` are not) |
//!
//! The verdict then bounds the base. Credibility `1` does not exist.
//!
//! | Verdict | Credibility |
//! |---|---|
//! | `contradicted` | `5`, improbable, whatever the base |
//! | `unverifiable` | `6`, cannot be judged |
//! | `supported` | the base, and never worse than `3` |
//! | `unverified`, honeytoken hit | the base |
//! | `unverified`, no honeytoken hit | the base, and never better than `4` |
//!
//! # Plan names
//!
//! Plan 13.3 names four result levels. [`plan_name`] maps every verdict and check set to one of
//! them, so no input is left out:
//!
//! | Verdict | Honeytoken hit | [`PlanName`] |
//! |---|---|---|
//! | `supported` | yes | `confirmed_by_honeytoken` |
//! | `supported` | no | `corroborated` |
//! | `unverified` | yes | `confirmed_by_honeytoken` (a hit alone is enough, the verdict still needs two sources) |
//! | `unverified` | no, and sample structure, subject match or date plausibility `Passed` | `plausible` |
//! | `unverified` | no, and none of them `Passed` | `unsubstantiated` |
//! | `contradicted` | any | `unsubstantiated` |
//! | `unverifiable` | any | `unsubstantiated` |
//!
//! [`Assessment::honeytoken_confirmed`] is true exactly when the name is `confirmed_by_honeytoken`.

use std::collections::HashSet;

use super::independence::{self, Independence, Source};
use super::{Fact, Id, ItemFacts, grade_item};
use crate::audit::{Digest, Reason};

pub use super::Credibility;

/// The kind of a claim. Plan 13.3 covers leak, breach and sale claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Leak,
    Breach,
    Sale,
    /// Any other claim. It cannot be assessed.
    Other,
}

impl Kind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Leak => "leak",
            Self::Breach => "breach",
            Self::Sale => "sale",
            Self::Other => "other",
        }
    }
}

/// A claim. It holds no text from the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub subject: Id,
    pub kind: Kind,
    /// Content hashes of the sources the claim rests on.
    pub evidence: Vec<Digest>,
}

/// The outcome of an assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Supported,
    Contradicted,
    Unverified,
    Unverifiable,
}

impl Verdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Contradicted => "contradicted",
            Self::Unverified => "unverified",
            Self::Unverifiable => "unverifiable",
        }
    }
}

/// One check of plan 13.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    SampleStructure,
    SubjectMatch,
    DatePlausibility,
    RecycledContent,
    Honeytoken,
    ActorRecord,
    ClearnetCrossCheck,
}

impl CheckKind {
    /// Every check, in the fixed order of the output.
    pub const ALL: [CheckKind; 7] = [
        CheckKind::SampleStructure,
        CheckKind::SubjectMatch,
        CheckKind::DatePlausibility,
        CheckKind::RecycledContent,
        CheckKind::Honeytoken,
        CheckKind::ActorRecord,
        CheckKind::ClearnetCrossCheck,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::SampleStructure => "sample_structure",
            Self::SubjectMatch => "subject_match",
            Self::DatePlausibility => "date_plausibility",
            Self::RecycledContent => "recycled_content",
            Self::Honeytoken => "honeytoken",
            Self::ActorRecord => "actor_record",
            Self::ClearnetCrossCheck => "clearnet_cross_check",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// The result of one check. The default is `NotRun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckState {
    Passed,
    Failed,
    #[default]
    NotRun,
}

impl CheckState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::NotRun => "not_run",
        }
    }

    /// The check ran, with either result.
    pub const fn ran(self) -> bool {
        !matches!(self, Self::NotRun)
    }
}

/// What the caller measured. There is no field for the clearnet cross-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Observed {
    pub sample_structure: CheckState,
    pub subject_match: CheckState,
    pub date_plausibility: CheckState,
    pub recycled_content: CheckState,
    pub honeytoken: CheckState,
    pub actor_record: CheckState,
}

/// All seven checks, with the state of each. It can only be built from [`Observed`] or as
/// [`Checks::none`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checks([CheckState; 7]);

impl Checks {
    /// No check ran.
    pub const fn none() -> Self {
        Checks([CheckState::NotRun; 7])
    }

    pub fn state(&self, kind: CheckKind) -> CheckState {
        self.0.get(kind.index()).copied().unwrap_or_default()
    }

    /// Every check with its state, in the order of [`CheckKind::ALL`].
    pub fn iter(&self) -> impl Iterator<Item = (CheckKind, CheckState)> + '_ {
        CheckKind::ALL.into_iter().map(|k| (k, self.state(k)))
    }

    /// Checks that ran.
    pub fn verified(&self) -> impl Iterator<Item = CheckKind> + '_ {
        self.iter().filter(|(_, s)| s.ran()).map(|(k, _)| k)
    }

    /// Checks that did not run.
    pub fn not_verified(&self) -> impl Iterator<Item = CheckKind> + '_ {
        self.iter().filter(|(_, s)| !s.ran()).map(|(k, _)| k)
    }
}

impl From<Observed> for Checks {
    fn from(o: Observed) -> Self {
        Checks([
            o.sample_structure,
            o.subject_match,
            o.date_plausibility,
            o.recycled_content,
            o.honeytoken,
            o.actor_record,
            CheckState::NotRun,
        ])
    }
}

/// The four result levels of plan 13.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanName {
    Unsubstantiated,
    Plausible,
    Corroborated,
    ConfirmedByHoneytoken,
}

impl PlanName {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unsubstantiated => "unsubstantiated",
            Self::Plausible => "plausible",
            Self::Corroborated => "corroborated",
            Self::ConfirmedByHoneytoken => "confirmed_by_honeytoken",
        }
    }
}

/// The plan 13.3 name for a verdict and its checks. Total: see the module docs for the table.
pub fn plan_name(verdict: Verdict, checks: &Checks) -> PlanName {
    let hit = checks.state(CheckKind::Honeytoken) == CheckState::Passed;
    let content_passed = [
        CheckKind::SampleStructure,
        CheckKind::SubjectMatch,
        CheckKind::DatePlausibility,
    ]
    .into_iter()
    .any(|k| checks.state(k) == CheckState::Passed);
    match verdict {
        Verdict::Supported if hit => PlanName::ConfirmedByHoneytoken,
        Verdict::Supported => PlanName::Corroborated,
        Verdict::Unverified if hit => PlanName::ConfirmedByHoneytoken,
        Verdict::Unverified if content_passed => PlanName::Plausible,
        Verdict::Unverified | Verdict::Contradicted | Verdict::Unverifiable => {
            PlanName::Unsubstantiated
        }
    }
}

/// Bounds the base credibility by the verdict. See the module docs.
fn bound(verdict: Verdict, honeytoken: bool, base: Credibility) -> Credibility {
    match verdict {
        Verdict::Contradicted => Credibility::Five,
        Verdict::Unverifiable => Credibility::Six,
        Verdict::Supported => base.min(Credibility::Three),
        Verdict::Unverified if honeytoken => base,
        Verdict::Unverified => base.max(Credibility::Four),
    }
}

/// The assessment of one claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub verdict: Verdict,
    pub checks: Checks,
    pub credibility: Credibility,
    /// Sources that are in the input and cited by the claim.
    pub supporting_sources: usize,
    /// How many of them are independent. Positions in `independence.links` count within the
    /// supporting sources, in input order.
    pub independence: Independence,
    /// Cited hashes that no supplied source has.
    pub dangling_evidence: usize,
    /// A listed honeytoken is in the sample and the verdict is `supported` or `unverified`.
    pub honeytoken_confirmed: bool,
    pub plan_name: PlanName,
    /// Fixed codes, in table order. Every shortfall of an `unverified` verdict is listed.
    pub reasons: Vec<Reason>,
}

fn fact_of(s: CheckState, yes_when_passed: bool) -> Fact {
    match (s, yes_when_passed) {
        (CheckState::NotRun, _) => Fact::Unknown,
        (CheckState::Passed, true) | (CheckState::Failed, false) => Fact::Yes,
        (CheckState::Failed, true) | (CheckState::Passed, false) => Fact::No,
    }
}

/// Assesses `claim` against `sources` and the checks the caller ran. See the module docs.
pub fn assess(claim: &Claim, sources: &[Source], observed: Observed) -> Assessment {
    let checks = Checks::from(observed);
    let cited: HashSet<[u8; 32]> = claim.evidence.iter().map(|d| *d.as_bytes()).collect();
    let supporting: Vec<&Source> = sources
        .iter()
        .filter(|s| cited.contains(s.content_hash.as_bytes()))
        .collect();
    let have: HashSet<[u8; 32]> = supporting
        .iter()
        .map(|s| *s.content_hash.as_bytes())
        .collect();
    let dangling_evidence = cited.len() - have.len();
    let independence = independence::independent_among(supporting.iter().copied());

    let state = |k| checks.state(k);
    let failed: Vec<CheckKind> = [
        CheckKind::SampleStructure,
        CheckKind::SubjectMatch,
        CheckKind::DatePlausibility,
        CheckKind::RecycledContent,
    ]
    .into_iter()
    .filter(|&k| state(k) == CheckState::Failed)
    .collect();
    let two_sources = independence.count >= 2;
    let subject_ok = state(CheckKind::SubjectMatch) == CheckState::Passed;
    let not_recycled = state(CheckKind::RecycledContent) == CheckState::Passed;
    let actor_bad = state(CheckKind::ActorRecord) == CheckState::Failed;

    let mut reasons = Vec::new();
    let verdict = if claim.kind == Kind::Other {
        reasons.push(Reason::new("kind_not_assessable"));
        Verdict::Unverifiable
    } else if !failed.is_empty() {
        for k in &failed {
            reasons.push(match k {
                CheckKind::SampleStructure => Reason::new("sample_structure_failed"),
                CheckKind::SubjectMatch => Reason::new("subject_match_failed"),
                CheckKind::DatePlausibility => Reason::new("date_plausibility_failed"),
                _ => Reason::new("recycled_content_failed"),
            });
        }
        Verdict::Contradicted
    } else if two_sources && subject_ok && not_recycled && !actor_bad {
        reasons.push(Reason::new("two_independent_sources"));
        Verdict::Supported
    } else {
        if !two_sources {
            reasons.push(Reason::new("fewer_than_two_independent_sources"));
        }
        if !subject_ok {
            reasons.push(Reason::new("subject_match_not_passed"));
        }
        if !not_recycled {
            reasons.push(Reason::new("recycled_content_not_passed"));
        }
        if actor_bad {
            reasons.push(Reason::new("actor_record_failed"));
        }
        Verdict::Unverified
    };
    if dangling_evidence > 0 {
        reasons.push(Reason::new("evidence_not_supplied"));
    }
    if independence.ignored > 0 {
        reasons.push(Reason::new("sources_ignored"));
    }
    // Signed mirrors were put into one source. The caller sets `mirror_group` only for hosts that
    // the mirror check proved (`mirrors::groups`), so the reason is a fact and not a claim.
    if independence
        .links
        .iter()
        .any(|l| l.why == independence::Why::MirrorGroup)
    {
        reasons.push(Reason::new("signed_mirrors_counted_once"));
    }

    let name = plan_name(verdict, &checks);
    let honeytoken_confirmed = name == PlanName::ConfirmedByHoneytoken;
    let details = match (
        state(CheckKind::SubjectMatch),
        state(CheckKind::DatePlausibility),
    ) {
        (CheckState::Failed, _) | (_, CheckState::Failed) => Fact::No,
        (CheckState::Passed, CheckState::Passed) => Fact::Yes,
        _ => Fact::Unknown,
    };
    let base = grade_item(&ItemFacts {
        independent_sources: independence.count,
        consistent: fact_of(state(CheckKind::SampleStructure), true),
        details_confirmed: details,
        recycled: fact_of(state(CheckKind::RecycledContent), false),
        honeytoken_hit: honeytoken_confirmed,
    })
    .credibility;
    let credibility = bound(verdict, honeytoken_confirmed, base);

    Assessment {
        verdict,
        checks,
        credibility,
        supporting_sources: supporting.len(),
        independence,
        dangling_evidence,
        honeytoken_confirmed,
        plan_name: name,
        reasons,
    }
}

#[cfg(test)]
mod tests;
