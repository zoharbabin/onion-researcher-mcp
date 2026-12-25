//! Source and item grades (plan 13.2, task P4-5).
//!
//! A grade is a heuristic aid for a person. It is not proof that a site is honest or that a claim
//! is true, and it says nothing about who runs a site. Every grade comes with its reasons.
//!
//! The grade has two parts, in the style of the Admiralty system: reliability of the source
//! (`B` to `F`) and credibility of the item (`2` to `6`). The types cannot hold `A` or `1`: the
//! server never assigns them on its own (control VER-01). Only an analyst override in policy can.
//!
//! The functions are pure. They read typed facts the caller measured earlier. They take no text,
//! no clock and no network.
//!
//! # Unknown inputs
//!
//! A fact the caller did not measure is `Unknown`. An unknown input is scored as the worst known
//! value of that input, and it also lowers [`Confidence`]. Any cap that a bad known value sets
//! applies to an unknown value too. So nobody gains by making a check inconclusive: for every
//! input and every setting of the others, the grade with `Unknown` is never better than the grade
//! with any known value. The tests check this on a full grid. The one exception is
//! `AddressLevel::Invalid`: it is not a rating of a source but a refusal (the text is not an
//! address), so it ends the grade at `E` and takes no part in the rule. When no input is known at
//! all, the grade is `F` ("cannot be judged"), the worst grade.
//!
//! Until the phase 6 checks (OMG files, mirror consistency, uptime history) exist, most sources
//! have unknown inputs, so most sources are graded `E` or `F`. That is the intended result.
//!
//! # Reliability: [`grade_source`]
//!
//! | Input | Value | Points |
//! |---|---|---|
//! | Address | `Invalid` | Grade `E` at once, nothing else is read |
//! | | `Unverified` (unknown) | 0 |
//! | | `SelfConsistent` | +1 |
//! | | `PinnedMatch` | +2 |
//! | Catalogs | unknown (`None`) | -1 |
//! | | listed by 2 or more | +1 |
//! | | listed by 1, or by none | 0 |
//! | | listed, oldest listing at least 180 days | +1 |
//! | | listed, catalogs disagree on status | -1 |
//! | Signed canary, from an earlier check | `Yes` | +1 |
//! | | `No` or unknown | 0 |
//! | Uptime history | unknown, under 10 observations, under 30 days, or more up than observations | -1 |
//! | | at least 90% up | +1 |
//! | | 50% to under 90% up | 0 |
//! | | under 50% up | -1 |
//! | Mirrors agree | `Yes` | +1 |
//! | | `No` or unknown | -2, and the grade is at most `E` (clone signal) |
//! | Content stable | `Yes` | +1 |
//! | | `No` or unknown | -1 |
//! | Clearnet attestation (off by default) | `Present` | +1 |
//! | | `Absent`, `NotChecked` | 0 |
//!
//! | Score | Grade |
//! |---|---|
//! | 6 or more | `B` |
//! | 4 to 5 | `C` |
//! | 2 to 3 | `D` |
//! | 1 or less | `E` |
//! | no input known at all | `F`, "cannot be judged" |
//!
//! The best possible score is 9, so `B` needs most inputs known and positive. `E` means weak,
//! unknown or negative evidence. The reasons say which. `F` means there was nothing to judge from.
//!
//! [`Confidence`] counts the known inputs among address, catalogs, canary, uptime, mirrors and
//! content stability: 5 or 6 is `High`, 3 or 4 is `Medium`, fewer is `Low`. Attestation is
//! optional and never counts against confidence.
//!
//! # Credibility: [`grade_item`]
//!
//! | Input | Value | Points |
//! |---|---|---|
//! | Independent sources (see [`independence`]) | 2 or more | +2 |
//! | | fewer than 2 | 0 |
//! | Internally consistent | `Yes` | +1 |
//! | | `No` or unknown | -1 |
//! | Checkable details confirmed | `Yes` | +1 |
//! | | `No` or unknown | -1 |
//! | Recycled from older material | `No` | +1 |
//! | | `Yes` or unknown | -2, and the grade is at most `5` |
//! | Honeytoken hit | yes | +1 |
//!
//! | Score | Grade |
//! |---|---|
//! | 5 or more | `2` |
//! | 3 to 4 | `3` |
//! | 1 to 2 | `4` |
//! | 0 or less | `5` |
//! | no input known | `6`, "cannot be judged" |
//!
//! Without two independent sources the score stays at 4 or less, so credibility `2` always needs
//! corroboration by sources that are independent under the rule in [`independence`]. A claim's
//! credibility also follows its verdict: see [`claims`].
//!
//! Limits, by design: the thresholds are fixed by judgment, not fitted to data. A hostile site can
//! fake every positive input a catalog or a history can hold. Grades order evidence. They do not
//! measure truth.

pub mod claims;
pub mod independence;
#[cfg(test)]
mod tests;

/// Longest [`Id`], in characters.
pub const MAX_ID_CHARS: usize = 64;

/// A label for an engagement or a subject. The constructor checks the character class (`a-z`,
/// `0-9`, `-`, `_`; it starts with a letter or digit) and the length. It does not check a
/// vocabulary: any such string is accepted, so an `Id` is data and never an instruction. The
/// caller takes it from the engagement file, not from the network.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Id(String);

impl Id {
    /// `None` for an empty value, one over [`MAX_ID_CHARS`], or one with another character.
    pub fn new(s: &str) -> Option<Self> {
        let ok = !s.is_empty()
            && s.len() <= MAX_ID_CHARS
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            && !s.starts_with(['-', '_']);
        ok.then(|| Id(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A measured fact. `Unknown` means nobody measured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fact {
    Yes,
    No,
    #[default]
    Unknown,
}

/// How far the address was checked, from `onion_verify` (plan 13.1). `Attested` is not a level
/// here: it is the separate [`Attestation`] input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressLevel {
    Invalid,
    #[default]
    Unverified,
    SelfConsistent,
    PinnedMatch,
}

/// The clearnet attestation of plan 13.6. It is off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Attestation {
    #[default]
    NotChecked,
    Absent,
    Present,
}

/// What the user's catalogs say about the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogFacts {
    /// Catalogs that list the address.
    pub listed_by: u32,
    /// Age of the oldest listing, in days.
    pub oldest_age_days: u32,
    /// The catalogs that list it agree on its status.
    pub consistent: bool,
}

/// The local probe history of the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UptimeFacts {
    pub observations: u32,
    /// Observations that found the site up. A value over `observations` is cut to it.
    pub up: u32,
    /// Days from the first to the last observation.
    pub span_days: u32,
}

/// Everything [`grade_source`] reads. `Default` is a source nobody measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceFacts {
    pub address: AddressLevel,
    pub catalogs: Option<CatalogFacts>,
    /// A signed PGP canary was found by an earlier check.
    pub signed_canary: Fact,
    pub uptime: Option<UptimeFacts>,
    pub mirrors_agree: Fact,
    pub content_stable: Fact,
    pub attestation: Attestation,
}

/// Reliability of a source, best first. There is no `A`: see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reliability {
    B,
    C,
    D,
    E,
    /// Cannot be judged.
    F,
}

impl Reliability {
    pub const fn code(self) -> &'static str {
        match self {
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::E => "E",
            Self::F => "F",
        }
    }

    /// The letter in lower case, for an audit line (its codes are lower case).
    pub const fn lower_code(self) -> &'static str {
        match self {
            Self::B => "b",
            Self::C => "c",
            Self::D => "d",
            Self::E => "e",
            Self::F => "f",
        }
    }
}

/// Credibility of an item, best first. There is no `1`: see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Credibility {
    Two,
    Three,
    Four,
    Five,
    /// Cannot be judged.
    Six,
}

impl Credibility {
    pub const fn number(self) -> u8 {
        match self {
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
            Self::Five => 5,
            Self::Six => 6,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Two => "2",
            Self::Three => "3",
            Self::Four => "4",
            Self::Five => "5",
            Self::Six => "6",
        }
    }
}

/// How many of the inputs were known. Worst first, so `Low < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// One line of a grade: what an input said and what it added. The code is fixed text from this
/// module. The fields are private, so a caller cannot build one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GradeReason {
    code: &'static str,
    points: i8,
}

impl GradeReason {
    const fn new(code: &'static str, points: i8) -> Self {
        Self { code, points }
    }

    pub const fn code(self) -> &'static str {
        self.code
    }

    pub const fn points(self) -> i8 {
        self.points
    }
}

/// The proposed reliability of a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceGrade {
    pub reliability: Reliability,
    pub confidence: Confidence,
    pub score: i8,
    /// One entry per input, in a fixed order.
    pub reasons: Vec<GradeReason>,
}

/// The reason code of a source that is on the abuse denylist while the server tags and does not
/// block (owner decision, 2026-12-12).
pub const DENYLISTED_REASON: &str = "denylisted_host";

impl SourceGrade {
    /// An unknown source: `F`, nothing known. Use it when there are no facts at all.
    pub fn unknown() -> Self {
        grade_source(&SourceFacts::default())
    }

    /// Marks the source as listed on the abuse denylist: untrusted. The reliability is at most `E`
    /// whatever the facts say, the confidence is `Low`, and the reasons say why. A caller must not
    /// count such a source as an independent confirmation ([`SourceGrade::is_denylisted`]).
    #[must_use]
    pub fn mark_denylisted(mut self) -> Self {
        if self.is_denylisted() {
            return self;
        }
        self.reliability = self.reliability.max(Reliability::E);
        self.confidence = Confidence::Low;
        self.reasons.push(GradeReason::new(DENYLISTED_REASON, 0));
        self
    }

    /// True when [`SourceGrade::mark_denylisted`] was applied.
    pub fn is_denylisted(&self) -> bool {
        self.reasons.iter().any(|r| r.code() == DENYLISTED_REASON)
    }
}

/// Facts about one item, such as a claim. `Default` is an item nobody checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ItemFacts {
    /// From [`independence::independent_sources`].
    pub independent_sources: usize,
    pub consistent: Fact,
    pub details_confirmed: Fact,
    /// `Yes` means the item repeats older material.
    pub recycled: Fact,
    pub honeytoken_hit: bool,
}

/// The proposed credibility of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemGrade {
    pub credibility: Credibility,
    pub score: i8,
    pub reasons: Vec<GradeReason>,
}

const OLD_LISTING_DAYS: u32 = 180;
const MIN_UPTIME_OBSERVATIONS: u32 = 10;
const MIN_UPTIME_DAYS: u32 = 30;
const UPTIME_HIGH_PERCENT: u64 = 90;
const UPTIME_LOW_PERCENT: u64 = 50;

/// Collects points, reasons and how many inputs were known.
#[derive(Default)]
struct Tally {
    score: i8,
    reasons: Vec<GradeReason>,
    known: u8,
}

impl Tally {
    fn add(&mut self, code: &'static str, points: i8, known: bool) {
        self.score = self.score.saturating_add(points);
        self.reasons.push(GradeReason::new(code, points));
        self.known = self.known.saturating_add(u8::from(known));
    }

    /// A two-way fact. `Unknown` is scored as the worst known value, which is `no`.
    fn fact(&mut self, f: Fact, codes: [&'static str; 3], yes: i8, no: i8) {
        let [y, n, u] = codes;
        match f {
            Fact::Yes => self.add(y, yes, true),
            Fact::No => self.add(n, no, true),
            Fact::Unknown => self.add(u, no, false),
        }
    }
}

/// Proposes the reliability of a source from measured facts. See the module docs for the rules.
pub fn grade_source(f: &SourceFacts) -> SourceGrade {
    if f.address == AddressLevel::Invalid {
        return SourceGrade {
            reliability: Reliability::E,
            confidence: Confidence::High,
            score: 0,
            reasons: vec![GradeReason::new("address_invalid", 0)],
        };
    }
    let mut t = Tally::default();
    match f.address {
        AddressLevel::PinnedMatch => t.add("address_pinned_match", 2, true),
        AddressLevel::SelfConsistent => t.add("address_self_consistent", 1, true),
        AddressLevel::Unverified | AddressLevel::Invalid => t.add("address_unverified", 0, false),
    }
    match f.catalogs {
        None => t.add("catalogs_unknown", -1, false),
        Some(c) => {
            t.add(
                match c.listed_by {
                    0 => "catalogs_not_listed",
                    1 => "catalogs_listed_by_one",
                    _ => "catalogs_listed_by_several",
                },
                i8::from(c.listed_by >= 2),
                true,
            );
            if c.listed_by >= 1 && c.oldest_age_days >= OLD_LISTING_DAYS {
                t.add("catalogs_old_listing", 1, false);
            }
            if c.listed_by >= 1 && !c.consistent {
                t.add("catalogs_inconsistent", -1, false);
            }
        }
    }
    t.fact(
        f.signed_canary,
        ["canary_signed", "canary_not_found", "canary_unknown"],
        1,
        0,
    );
    match f.uptime {
        // More up than observations cannot be true. It is not rated.
        Some(u) if u.up > u.observations => t.add("uptime_inconsistent", -1, false),
        Some(u) if u.observations >= MIN_UPTIME_OBSERVATIONS && u.span_days >= MIN_UPTIME_DAYS => {
            let up = u64::from(u.up) * 100;
            let obs = u64::from(u.observations);
            if up >= UPTIME_HIGH_PERCENT * obs {
                t.add("uptime_high", 1, true);
            } else if up < UPTIME_LOW_PERCENT * obs {
                t.add("uptime_low", -1, true);
            } else {
                t.add("uptime_middling", 0, true);
            }
        }
        Some(_) => t.add("uptime_too_thin", -1, false),
        None => t.add("uptime_unknown", -1, false),
    }
    t.fact(
        f.mirrors_agree,
        ["mirrors_agree", "mirrors_disagree", "mirrors_unknown"],
        1,
        -2,
    );
    t.fact(
        f.content_stable,
        ["content_stable", "content_unstable", "content_unknown"],
        1,
        -1,
    );
    // The first six inputs set the confidence. Attestation is optional.
    let core_known = t.known;
    match f.attestation {
        Attestation::Present => t.add("attestation_present", 1, true),
        Attestation::Absent => t.add("attestation_absent", 0, true),
        Attestation::NotChecked => t.add("attestation_not_checked", 0, false),
    }
    let mut reliability = if t.known == 0 {
        Reliability::F
    } else {
        match t.score {
            6.. => Reliability::B,
            4..=5 => Reliability::C,
            2..=3 => Reliability::D,
            _ => Reliability::E,
        }
    };
    // The clone cap holds for a mirror check that did not run, so an inconclusive check gains
    // nothing.
    if f.mirrors_agree != Fact::Yes {
        reliability = reliability.max(Reliability::E);
    }
    let confidence = match core_known {
        5.. => Confidence::High,
        3..=4 => Confidence::Medium,
        _ => Confidence::Low,
    };
    SourceGrade {
        reliability,
        confidence,
        score: t.score,
        reasons: t.reasons,
    }
}

/// Proposes the credibility of an item from measured facts. See the module docs for the rules.
pub fn grade_item(f: &ItemFacts) -> ItemGrade {
    let mut t = Tally::default();
    if f.independent_sources >= 2 {
        t.add("independent_sources_two_or_more", 2, true);
    } else {
        t.add("independent_sources_fewer_than_two", 0, false);
    }
    t.fact(
        f.consistent,
        ["consistent", "inconsistent", "consistency_unknown"],
        1,
        -1,
    );
    t.fact(
        f.details_confirmed,
        [
            "details_confirmed",
            "details_not_confirmed",
            "details_unknown",
        ],
        1,
        -1,
    );
    match f.recycled {
        Fact::No => t.add("not_recycled", 1, true),
        Fact::Yes => t.add("recycled", -2, true),
        Fact::Unknown => t.add("recycled_unknown", -2, false),
    }
    if f.honeytoken_hit {
        t.add("honeytoken_hit", 1, true);
    }
    let mut credibility = if t.known == 0 {
        Credibility::Six
    } else {
        match t.score {
            5.. => Credibility::Two,
            3..=4 => Credibility::Three,
            1..=2 => Credibility::Four,
            _ => Credibility::Five,
        }
    };
    // An unknown recycled check keeps the cap, so an inconclusive check gains nothing.
    if f.recycled != Fact::No {
        credibility = credibility.max(Credibility::Five);
    }
    ItemGrade {
        credibility,
        score: t.score,
        reasons: t.reasons,
    }
}
