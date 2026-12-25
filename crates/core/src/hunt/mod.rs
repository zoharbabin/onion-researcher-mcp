//! What one hunt does with one page (plan 11, 9.5, 8.3). Pure: no I/O, no clock.
//!
//! The server reads pages and passes each page's sanitized and redacted text to a [`Plan`].
//! The plan holds the subject's terms and answers: which matches are findings, what excerpt each
//! may show, and what the injection scanner said. Each page is analysed alone, with no state from
//! another page, so one hostile page cannot change how the next is read.
//!
//! # Terms by mode
//!
//! | Mode | Subject terms used | Matcher kind |
//! |---|---|---|
//! | `brand_exposure`, `leak_site_watch`, `supplier_watch` | names, domains | name kinds by subject kind, `domain` |
//! | `credential_exposure` | domains only | `email_domain`: an address at the domain. A name alone is not a credential. |
//! | `clone_hunt` | names, domains, own onion addresses | name kinds, `domain`, `ioc` for an address |
//! | `person_exposure` | names, emails | `person_name`, `ioc`. A match counts only with an organization term of the engagement within [`COOCCURRENCE_BYTES`] (plan 11: "a listed person's name with the subject organization"). |
//! | `secret_leak` | the `values` of a honeytoken subject | `honeytoken`: exact bytes, case sensitive, at least 8 bytes, no white space. Read on the page before redaction, in memory only. |
//! | `payment_fraud` | the bin prefixes of an indicator subject | not the matcher: [`payment`] reads numbers. |
//! | `actor_profile` | the `handle` values of an indicator subject | `handle`: exact bytes in the same letter case, token boundary. A handle that is the local part of an address is not a hit. At least 3 characters. Each hit lists the kinds of identifier within [`COOCCURRENCE_BYTES`] as signals (see [`SIGNAL_WALLET_NEAR`]). The excerpt is the handle and nothing around it. A handle the sanitizer or the redactor would rewrite is refused. |
//! | `ioc_pivot` | the indicators of an indicator or own onion subject | not the matcher: [`pivot`] reads the page with `core::indicators` and compares normalized values. An email term is read on the page before redaction, and its excerpt is the masked address. |
//! | `access_broker_watch` | names and domains | name kinds by subject kind, `domain`. A match counts only with an access word and a sale word of a fixed list within [`COOCCURRENCE_BYTES`] (see [`ACCESS_PHRASES`]). |
//!
//! # Excerpts
//!
//! An excerpt is a window of the page that the matcher chose, at most 280 bytes. Six rules, in
//! this order:
//!
//! 1. A window that overlaps a hostile cluster of the injection scanner, or the part of the page
//!    that the scan did not reach (see [`injection::withheld_ranges`]), is replaced by
//!    [`injection::WITHHELD`], whole. Hostile text is never shown. The match itself still
//!    counts: a page cannot hide a finding by putting an injection phrase next to the subject.
//!    A window that touches only a suspicious cluster (see [`injection::flagged_ranges`]) goes
//!    through rules 2 to 6 and is shown with the tag `suspicious` ([`PageMatch::excerpt_suspicious`]).
//!    A page with only weak hints is listed in the injection summary and its text is shown.
//! 2. `credential_exposure` shows the masked address only (`j***@example.com`, or
//!    `***@example.com` at the `strict` level). The text around it, where a password would stand,
//!    is never in the excerpt (plan 8.3).
//! 3. `person_exposure` cuts the window at word edges, replaces every matched term and every
//!    part of the person's terms in it by [`TERM_MARKER`] (see [`scrub`]), and checks the result
//!    again. A window that is not clean after that is replaced by [`PERSON_WITHHELD`], whole
//!    ([`OutputRules::withhold_terms`]).
//! 4. `secret_leak` replaces every match of a term, and every case-insensitive copy of a term in
//!    the window, by [`TERM_MARKER`], redacts the result at the level of the call, and checks
//!    that no term is left. A window that fails the check is replaced by [`PERSON_WITHHELD`].
//!    The finding names the term by its place in the list (`t1`, `t2`), never by its text.
//! 5. `payment_fraud` cuts every number that starts with an owned prefix to the prefix, hides
//!    every other card number, redacts the result, and then shows every other digit as `#`
//!    ([`payment::excerpt`]). A window that cannot be grown to the edge of its digit runs is
//!    replaced by [`PERSON_WITHHELD`].
//! 6. Any other mode shows the window as it is.
//!
//! # Which text
//!
//! [`Plan::read`] reads the text it is given and cuts the excerpt from it. The server gives it
//! the sanitized and redacted page for every mode but three. A credential hunt gives it the
//! sanitized page before redaction, in memory, because redaction replaces a pair such as
//! `address:password` as a secret and the address is gone from the redacted text. Only the masked
//! address of rule 2 leaves. `secret_leak` and `payment_fraud` read the page before redaction for
//! the same reason (a planted key looks like a secret, and redaction would hide it, and a card
//! number must keep its digits for the check). Their excerpts are cut from that text, masked by
//! rules 4 and 5, and then redacted at [`PageContext::level`] before they leave.
//!
//! The sanitizer defangs a link in plain text (`http://user:pw@example.com/` reads
//! `hxxp://user:pw@example[.]com/`) and the matcher does not read `[.]`. A credential hunt reads
//! `[.]` as a dot, so an address in a link is found. Other modes do not: a defanged domain is a
//! known gap of the matcher.
//!
//! # Findings
//!
//! Matches of one page whose excerpt and matcher are the same are one [`PageMatch`] with a count
//! ([`PageMatch::occurrences`]). [`PageAnalysis::total`] is the number of matches before the cap
//! and before this merge. A `credential_exposure` page gives one [`PageMatch`] that counts every
//! match on the page.

use std::collections::HashMap;
use std::ops::Range;

use crate::address::OnionAddress;
use crate::engagement::{
    Engagement, HuntMode, IndicatorShape, Intent, Subject, SubjectKind, Term as EngTerm, TermField,
};
use crate::indicators;
use crate::injection::{self, Verdict};
use crate::matcher::{self, Confidence, Kind, Matcher, TermId, TermSet};
use crate::present::LinkFacts;
use crate::redact::{self, Level};

pub mod batch;
mod health;
pub use health::SEIZURE_BANNER;
mod payment;
mod pivot;
pub mod scrub;
mod signals;
use scrub::Scrubber;

/// Most matches kept per page, for every mode except `credential_exposure`. The rest are counted.
pub const MAX_MATCHES_PER_PAGE: usize = 5;
/// A person match needs an organization term this close, in bytes between the two spans.
pub const COOCCURRENCE_BYTES: usize = 400;
/// Shown in an excerpt in place of a matched term, when the mode withholds terms.
pub const TERM_MARKER: &str = "[term]";
/// Shown in place of a person excerpt that still holds a part of the person's terms after the
/// second pass, or that the pass could not check.
pub const PERSON_WITHHELD: &str = "[excerpt withheld]";
/// `payment_fraud`: the page holds a number of full card length that starts with an owned prefix.
pub const SIGNAL_FULL_LENGTH: &str = "full_length_number";
/// `payment_fraud`: the page holds an owned prefix after the word `bin`, and no number.
pub const SIGNAL_PREFIX_ONLY: &str = "prefix_only";
/// `vuln_chatter`: an exploit word stands near the match.
pub const SIGNAL_EXPLOIT_NEAR: &str = "exploit_term_near";
/// `vuln_chatter`: a sale word stands near the match.
pub const SIGNAL_SALE_NEAR: &str = "sale_term_near";
/// `vuln_chatter`: words of an exploit. Lower case, whole words.
pub const EXPLOIT_PHRASES: [&str; 14] = [
    "exploit",
    "exploits",
    "exploited",
    "exploiting",
    "0day",
    "0-day",
    "zero-day",
    "zero day",
    "poc",
    "proof of concept",
    "rce",
    "remote code execution",
    "weaponized",
    "shellcode",
];
/// `vuln_chatter` and `access_broker_watch`: words of a sale. Lower case, whole words.
pub const SALE_PHRASES: [&str; 8] = [
    "for sale", "selling", "wts", "wtb", "buy now", "buying", "price", "priced",
];
/// `access_broker_watch`: an access word stands near the match.
pub const SIGNAL_ACCESS_NEAR: &str = "access_term_near";
/// `access_broker_watch`: words of an access that is offered. Lower case, whole words. A bare
/// `access` is not on the list: it stands next to a name on too many ordinary pages.
pub const ACCESS_PHRASES: [&str; 14] = [
    "initial access",
    "network access",
    "corporate access",
    "remote access",
    "rdp",
    "rdp access",
    "vpn access",
    "citrix",
    "webshell",
    "domain admin",
    "admin access",
    "root access",
    "shell access",
    "foothold",
];
/// `actor_profile`: a wallet (Bitcoin, Monero or Ethereum) stands near the handle.
pub const SIGNAL_WALLET_NEAR: &str = "wallet_near";
/// `actor_profile`: a PGP fingerprint stands near the handle.
pub const SIGNAL_PGP_KEY_NEAR: &str = "pgp_key_near";
/// `actor_profile`: an onion address stands near the handle.
pub const SIGNAL_ONION_NEAR: &str = "onion_near";
/// `actor_profile`: an email address stands near the handle.
pub const SIGNAL_CONTACT_NEAR: &str = "contact_near";
/// Most sources one hunt call tries. A longer list is read in batches ([`batch`]).
pub const MAX_SOURCES: usize = 20;

/// The modes this build runs (tasks P4-3 and P5-9). The others are refused as not built.
pub const BUILT_MODES: [HuntMode; 13] = [
    HuntMode::BrandExposure,
    HuntMode::CredentialExposure,
    HuntMode::LeakSiteWatch,
    HuntMode::SupplierWatch,
    HuntMode::CloneHunt,
    HuntMode::PersonExposure,
    HuntMode::SecretLeak,
    HuntMode::PaymentFraud,
    HuntMode::VulnChatter,
    HuntMode::SourceHealth,
    HuntMode::AccessBrokerWatch,
    HuntMode::ActorProfile,
    HuntMode::IocPivot,
];

/// The catalog tags a mode reads its sources from. `None`: every catalog entry. A tag is a
/// lower case word the operator put in the catalog manifest `category` or in the file.
pub fn source_tags(mode: HuntMode) -> Option<&'static [&'static str]> {
    match mode {
        HuntMode::LeakSiteWatch | HuntMode::SupplierWatch => {
            Some(&["leak-site", "ransomware", "extortion"])
        }
        HuntMode::CredentialExposure => Some(&["forum", "leak", "leaks", "paste", "breach"]),
        // The sources do not depend on a term: `secret_leak` is a local match (privacy class
        // `Secret`), so no request may depend on the term.
        HuntMode::SecretLeak => Some(&[
            "forum",
            "leak",
            "leaks",
            "paste",
            "breach",
            "leak-site",
            "ransomware",
            "extortion",
        ]),
        HuntMode::PaymentFraud => Some(&["market", "markets", "carding", "forum", "shop"]),
        HuntMode::VulnChatter => Some(&[
            "forum",
            "market",
            "markets",
            "exploit",
            "exploits",
            "vulnerability",
        ]),
        HuntMode::AccessBrokerWatch => Some(&["forum", "market", "markets", "access", "broker"]),
        // Every catalog entry: a seizure or a stale canary on any source in use matters.
        _ => None,
    }
}

/// The one intent a mode runs. Every built mode has exactly one.
pub fn default_intent(mode: HuntMode) -> Option<Intent> {
    match mode.allowed_intents() {
        [one] => Some(*one),
        _ => None,
    }
}

/// The modes that `onion_status` lists for a subject: the modes the engagement lists, in the
/// canonical order of [`HuntMode::ALL`], that this build runs and that the scope check lets
/// through for the subject. It calls [`crate::engagement::check_request`] with the one intent of the mode, so it
/// has no rule of its own. It reads the kind, the shapes and the person basis, and returns codes
/// of modes, never a term. The later plan checks (`subject_has_no_matchable_term`,
/// `term_not_matchable`, `no_organization_subject`) are not applied.
pub fn modes_for_subject(engagement: &Engagement, subject: &Subject) -> Vec<HuntMode> {
    engagement
        .modes()
        .iter()
        .copied()
        .filter(|m| BUILT_MODES.contains(m))
        .filter(|m| {
            default_intent(*m)
                .is_some_and(|i| crate::engagement::check_request(*m, subject, i).is_ok())
        })
        .collect()
}

/// Why a plan could not be built. Fixed codes, no text from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// The mode is not one of [`BUILT_MODES`].
    ModeNotBuilt,
    /// The subject has no term this mode can match.
    NoTerms,
    /// The matcher refuses a term (too short, not a name, not a domain).
    TermNotMatchable,
    /// `person_exposure` needs an organization subject in the engagement.
    NoOrganization,
}

impl PlanError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ModeNotBuilt => "mode_not_built",
            Self::NoTerms => "subject_has_no_matchable_term",
            Self::TermNotMatchable => "term_not_matchable",
            Self::NoOrganization => "no_organization_subject",
        }
    }
}

/// The terms of one hunt, compiled once.
pub struct Plan {
    mode: HuntMode,
    /// `None` for `payment_fraud` (it reads numbers) and `source_health` (it reads pages).
    terms: Option<TermSet>,
    /// The organization terms a person match must stand next to.
    org: Option<TermSet>,
    own_onions: Vec<OnionAddress>,
    /// `person_exposure`: the parts of the person's terms, for the second pass over an excerpt.
    scrub: Option<Scrubber>,
    /// `secret_leak`: the terms, for the second pass over an excerpt.
    tokens: Option<scrub::TokenScrub>,
    /// `payment_fraud`: the prefixes the subject owns.
    prefixes: Option<payment::Prefixes>,
    /// `source_health`: the PGP fingerprints listed on the subject, normalized.
    pins: Vec<String>,
    /// `ioc_pivot`: the indicators of the subject.
    pivots: Option<pivot::Pivots>,
}

/// The text of one page that the injection scanner marked. Byte ranges of the page text.
struct Cuts {
    /// Hostile clusters and the part the scan did not reach. An excerpt that touches one is
    /// replaced by a marker.
    withheld: Vec<Range<usize>>,
    /// Every cluster that scores suspicious or more, and the unscanned part. A superset of
    /// `withheld`. An excerpt that touches only this is shown with its tag.
    flagged: Vec<Range<usize>>,
}

impl Cuts {
    fn hides(&self, window: &Range<usize>, span: &Range<usize>) -> bool {
        self.withheld
            .iter()
            .any(|w| overlaps(w, window) || overlaps(w, span))
    }

    fn touches(&self, window: &Range<usize>, span: &Range<usize>) -> bool {
        self.flagged
            .iter()
            .any(|w| overlaps(w, window) || overlaps(w, span))
    }
}

/// The injection scan of one page: the ranges to withhold or tag, and the summary.
fn injection_of(text: &str) -> (Cuts, InjectionSummary) {
    let scan = injection::scan(text);
    let cuts = Cuts {
        withheld: injection::withheld_ranges(text, &scan),
        flagged: injection::flagged_ranges(text, &scan),
    };
    let summary = InjectionSummary {
        verdict: scan.verdict,
        labels: scan.names(),
        regions: cuts.withheld.len(),
        truncated: scan.truncated_from.is_some(),
    };
    (cuts, summary)
}

/// An excerpt as the matcher cut it.
struct Cut {
    text: String,
    /// The text is a marker, not page text.
    withheld: bool,
    /// The window touches a suspicious cluster. The text is page text and carries the tag.
    suspicious: bool,
}

impl Cut {
    fn marker(text: &str) -> Cut {
        Cut {
            text: text.to_owned(),
            withheld: true,
            suspicious: false,
        }
    }

    fn page(text: String, suspicious: bool) -> Cut {
        Cut {
            text,
            withheld: false,
            suspicious,
        }
    }
}

/// Phrase hits of a page and the length of the first phrase list, see [`Plan::near_words`].
type NearWords = (Vec<(Range<usize>, usize)>, usize);

/// Merge key of two matches: excerpt, matcher, kind and term place.
type SeenKey = (
    String,
    &'static str,
    std::mem::Discriminant<Kind>,
    Option<u32>,
    bool,
);

/// What a page is read with besides its text.
#[derive(Debug, Clone)]
pub struct PageContext {
    /// The redaction level of the call. An excerpt cut from text before redaction (see the module
    /// docs) is redacted at this level before it leaves.
    pub level: Level,
    /// Unix seconds, from the caller's clock. `source_health` judges the age of a canary with it.
    /// `None`: the age is not judged.
    pub now: Option<u64>,
    /// What the links of the page hold, which the text does not. Only `ioc_pivot` reads it.
    pub links: LinkFacts,
}

impl Default for PageContext {
    fn default() -> Self {
        PageContext {
            level: Level::Standard,
            now: None,
            links: LinkFacts::default(),
        }
    }
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("mode", &self.mode)
            .field("terms", &self.terms.as_ref().map_or(0, TermSet::len))
            .finish_non_exhaustive()
    }
}

fn kind_of(mode: HuntMode, subject: SubjectKind, t: &EngTerm) -> Option<Kind> {
    match (t.field(), subject) {
        (TermField::Domain, _) if mode == HuntMode::CredentialExposure => Some(Kind::EmailDomain),
        // Credentials are looked for by the address domain. Nothing else counts.
        _ if mode == HuntMode::CredentialExposure => None,
        (TermField::Domain, _) => Some(Kind::Domain),
        (TermField::Name, SubjectKind::Organization | SubjectKind::Supplier) => {
            Some(Kind::Organization)
        }
        (TermField::Name, SubjectKind::Brand) => Some(Kind::Brand),
        (TermField::Name, SubjectKind::Product) => Some(Kind::Product),
        (TermField::Name, SubjectKind::Person) => Some(Kind::PersonName),
        (TermField::Value, SubjectKind::Honeytoken) if mode == HuntMode::SecretLeak => {
            Some(Kind::Honeytoken)
        }
        (TermField::Value, SubjectKind::Indicator) if mode == HuntMode::VulnChatter => {
            Some(Kind::Cve)
        }
        (TermField::Value, SubjectKind::Indicator) if mode == HuntMode::ActorProfile => {
            Some(Kind::Handle)
        }
        (TermField::Email, SubjectKind::Person) => Some(Kind::Ioc),
        (TermField::Onion, SubjectKind::OwnOnion) => Some(Kind::Ioc),
        _ => None,
    }
}

fn compile(
    mode: HuntMode,
    subject: &Subject,
    terms: &[EngTerm],
) -> Result<Option<TermSet>, PlanError> {
    let list: Vec<matcher::Term> = terms
        .iter()
        .filter_map(|t| kind_of(mode, subject.kind(), t).map(|kind| (kind, t.text().to_owned())))
        .enumerate()
        .map(|(i, (kind, text))| matcher::Term {
            id: TermId(u32::try_from(i).unwrap_or(u32::MAX)),
            kind,
            text,
        })
        .collect();
    if list.is_empty() {
        return Ok(None);
    }
    TermSet::compile(&list)
        .map(Some)
        .map_err(|_| PlanError::TermNotMatchable)
}

impl Plan {
    /// The plan for `mode` on `subject`. The caller has already run
    /// [`Engagement::authorize`], so the subject kind and the person basis are settled.
    pub fn new(
        mode: HuntMode,
        engagement: &Engagement,
        subject: &Subject,
    ) -> Result<Plan, PlanError> {
        if !BUILT_MODES.contains(&mode) {
            return Err(PlanError::ModeNotBuilt);
        }
        let prefixes = (mode == HuntMode::PaymentFraud)
            .then(|| {
                payment::Prefixes::new(
                    subject
                        .terms()
                        .iter()
                        .filter(|t| t.shape() == Some(IndicatorShape::BinPrefix))
                        .map(EngTerm::text),
                )
            })
            .map(|p| p.ok_or(PlanError::NoTerms))
            .transpose()?;
        let terms = if matches!(
            mode,
            HuntMode::PaymentFraud | HuntMode::SourceHealth | HuntMode::IocPivot
        ) {
            None
        } else {
            Some(compile(mode, subject, subject.terms())?.ok_or(PlanError::NoTerms)?)
        };
        let pins = if mode == HuntMode::SourceHealth {
            subject
                .terms()
                .iter()
                .filter(|t| t.shape() == Some(IndicatorShape::PgpFingerprint))
                .filter_map(|t| health::normalize_fingerprint(t.text()))
                .collect()
        } else {
            Vec::new()
        };
        let tokens = if mode == HuntMode::SecretLeak {
            // The sanitizer replaces a run of 64 or more letters and digits with a marker, so a
            // value like that is never on a page the hunt reads: it could never match.
            if subject
                .terms()
                .iter()
                .any(|t| crate::sanitize::sanitize(t.text(), |_| [0; 32]).text != t.text())
            {
                return Err(PlanError::TermNotMatchable);
            }
            Some(scrub::TokenScrub::new(
                subject.terms().iter().map(EngTerm::text),
            ))
        } else {
            None
        };
        // A hunt reads a page after the sanitizer and the redactor. A handle either of them would
        // rewrite (a token shape such as an AWS key id) could never be on that page, so the hunt
        // would say `nothing_found` for a value it cannot see. It is refused instead.
        if mode == HuntMode::ActorProfile && subject.terms().iter().any(|t| rewritten(t.text())) {
            return Err(PlanError::TermNotMatchable);
        }
        let org = if mode == HuntMode::PersonExposure {
            let mut list: Vec<matcher::Term> = Vec::new();
            for s in engagement
                .subjects()
                .iter()
                .filter(|s| s.kind() == SubjectKind::Organization)
            {
                for t in s.terms() {
                    let kind = match t.field() {
                        TermField::Name => Kind::Organization,
                        TermField::Domain => Kind::Domain,
                        _ => continue,
                    };
                    list.push(matcher::Term {
                        id: TermId(u32::try_from(list.len()).unwrap_or(u32::MAX)),
                        kind,
                        text: t.text().to_owned(),
                    });
                }
            }
            if list.is_empty() {
                return Err(PlanError::NoOrganization);
            }
            Some(TermSet::compile(&list).map_err(|_| PlanError::TermNotMatchable)?)
        } else {
            None
        };
        let pivots = if mode == HuntMode::IocPivot {
            // A term the sanitizer would change on a page (a run of 64 or more letters and
            // digits: a SHA-256 hash or a Monero address) or the redactor would change (a domain
            // label shaped like an access key id) could never be read, so it is refused. An email
            // term is read on the page before redaction, so the redactor does not count for it.
            if subject.terms().iter().any(|t| {
                sanitizer_rewrites(t.text())
                    || (t.shape() != Some(IndicatorShape::Email) && redactor_rewrites(t.text()))
            }) {
                return Err(PlanError::TermNotMatchable);
            }
            Some(
                pivot::Pivots::new(subject.terms().iter().map(EngTerm::text))
                    .ok_or(PlanError::TermNotMatchable)?,
            )
        } else {
            None
        };
        let mut own_onions: Vec<OnionAddress> = subject
            .terms()
            .iter()
            .filter(|t| t.field() == TermField::Onion)
            .filter_map(|t| OnionAddress::parse(t.text()).ok())
            .collect();
        // A pivot asks where else an address stands: the page of that address says nothing new.
        if let Some(p) = &pivots {
            own_onions.extend(p.onions());
        }
        let scrub = (mode == HuntMode::PersonExposure).then(|| {
            Scrubber::new(
                subject
                    .terms()
                    .iter()
                    .filter(|t| matches!(t.field(), TermField::Name | TermField::Email))
                    .map(EngTerm::text),
            )
        });
        Ok(Plan {
            mode,
            terms,
            org,
            own_onions,
            scrub,
            tokens,
            prefixes,
            pins,
            pivots,
        })
    }

    /// `ioc_pivot`: the subject lists an email address, which is read on the page before
    /// redaction. The caller then passes that text to [`Plan::read_with_raw`].
    pub fn needs_raw(&self) -> bool {
        self.pivots.as_ref().is_some_and(pivot::Pivots::has_email)
    }

    /// `source_health`: the subject lists at least one PGP fingerprint, so the key check runs.
    /// Without one the check has nothing to compare with, and the caller says so.
    pub fn pins_listed(&self) -> bool {
        !self.pins.is_empty()
    }

    pub fn mode(&self) -> HuntMode {
        self.mode
    }

    /// True when `host` is one of the subject's own onion addresses. A hunt does not read its own
    /// service as a source.
    pub fn is_own(&self, host: &OnionAddress) -> bool {
        self.own_onions.contains(host)
    }

    /// `clone_hunt`: the host shares a prefix or suffix with an own address that it is not.
    pub fn is_lookalike(&self, host: &OnionAddress) -> bool {
        self.mode == HuntMode::CloneHunt && host.lookalike_of(&self.own_onions).is_some()
    }

    /// [`Plan::read`] with the default context.
    pub fn analyze(&self, text: &str) -> Result<PageAnalysis, matcher::Error> {
        self.read(text, &PageContext::default())
    }

    /// Reads one page. `text` is sanitized, and redacted too except for the three modes named in
    /// the module docs (a pivot with an email term reads the raw page next to it, see
    /// [`Plan::read_with_raw`]). Fails only for a page over the matcher's size limit, which the caller
    /// reports as a source that was not read.
    pub fn read(&self, text: &str, ctx: &PageContext) -> Result<PageAnalysis, matcher::Error> {
        self.read_with_raw(text, None, ctx)
    }

    /// [`Plan::read`] with the sanitized page before redaction, for `ioc_pivot` with an email
    /// term (see [`Plan::needs_raw`]). Without it an email term is not read and the page counts
    /// as not read in full. Any other mode ignores `raw`.
    pub fn read_with_raw(
        &self,
        text: &str,
        raw: Option<&str>,
        ctx: &PageContext,
    ) -> Result<PageAnalysis, matcher::Error> {
        if self.mode == HuntMode::IocPivot {
            return self.read_pivot(text, raw, ctx);
        }
        let refanged;
        let text = if self.mode == HuntMode::CredentialExposure && text.contains("[.]") {
            refanged = text.replace("[.]", ".");
            refanged.as_str()
        } else if self.mode == HuntMode::PaymentFraud {
            // One text for the scan, the injection scan and the excerpts.
            refanged = payment::fold(text);
            refanged.as_str()
        } else {
            text
        };
        if text.len() > matcher::MAX_PAGE_BYTES {
            return Err(matcher::Error::PageTooLarge { bytes: text.len() });
        }
        let (cuts, injection) = injection_of(text);

        let (found, mut complete) = self.candidates(text, ctx)?;
        let mut kept: Vec<&matcher::Match> = found.iter().collect();
        if let Some(org) = &self.org {
            let org_found = org.scan(text)?;
            complete &= org_found.is_complete();
            let spans: Vec<&Range<usize>> = org_found.matches.iter().map(|m| &m.span).collect();
            kept.retain(|m| spans.iter().any(|o| gap(&m.span, o) <= COOCCURRENCE_BYTES));
        }
        // `vuln_chatter`: a CVE or a product counts only with an exploit word or a sale word near
        // it. `access_broker_watch`: a name or a domain counts only with an access word and a sale
        // word near it. The hits list the first word list, then the sale words.
        let near = self.near_words(text);
        if let Some((hits, split)) = &near {
            complete &= hits.len() < signals::MAX_HITS;
            kept.retain(|m| {
                let (first, sale) = near_flags(hits, &m.span, *split);
                if self.mode == HuntMode::AccessBrokerWatch {
                    first && sale
                } else {
                    first || sale
                }
            });
        }
        let total = kept.len();
        let credential = self.mode == HuntMode::CredentialExposure;
        // Strongest first, then page order. Then back to page order for the reader.
        kept.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then(a.matcher.cmp(&b.matcher))
                .then(a.span.start.cmp(&b.span.start))
        });

        let all_spans: Vec<Range<usize>> = found.iter().map(|m| m.span.clone()).collect();
        let mut matches: Vec<PageMatch> = Vec::new();
        let mut seen: HashMap<SeenKey, usize> = HashMap::new();
        for m in kept {
            if credential && !matches.is_empty() {
                break;
            }
            let Cut {
                text: excerpt,
                withheld: excerpt_withheld,
                suspicious: excerpt_suspicious,
            } = self.excerpt(text, m, &all_spans, &cuts, ctx);
            // Two terms of one secret are two findings, even when the excerpts read the same.
            // The same holds for two handles of one actor: the label says which alias matched.
            let label = matches!(self.mode, HuntMode::SecretLeak | HuntMode::ActorProfile)
                .then_some(m.term.0);
            let key = (
                excerpt.clone(),
                self.code_of(m),
                std::mem::discriminant(&m.kind),
                label,
                excerpt_suspicious,
            );
            if let Some(&i) = seen.get(&key) {
                if let Some(first) = matches.get_mut(i) {
                    first.occurrences += 1;
                }
            } else {
                seen.insert(key, matches.len());
                matches.push(PageMatch {
                    kind: m.kind,
                    matcher: m.matcher,
                    confidence: m.confidence,
                    reasons: m.reasons.clone(),
                    offset: m.span.start,
                    excerpt,
                    excerpt_withheld,
                    excerpt_suspicious,
                    occurrences: 1,
                    term_label: label
                        .and_then(|n| u16::try_from(n).ok())
                        .map(|n| n.saturating_add(1)),
                    signals: self.signals(text, m, near.as_ref()),
                    code: health::code_of(m.term.0).filter(|_| self.mode == HuntMode::SourceHealth),
                });
            }
        }
        if credential && let Some(only) = matches.first_mut() {
            // One masked sample, and the real number of matches behind it.
            only.occurrences = total;
        }
        // The groups that stand for the most matches stay when there are more than the cap.
        matches.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then(a.matcher.cmp(&b.matcher))
                .then(b.occurrences.cmp(&a.occurrences))
                .then(a.offset.cmp(&b.offset))
        });
        // The findings past the cap are counted in `total` and not listed. That is a cut page:
        // the coverage must say so, or a reader takes the list for everything on the page.
        complete &= matches.len() <= MAX_MATCHES_PER_PAGE;
        matches.truncate(MAX_MATCHES_PER_PAGE);
        matches.sort_by_key(|m| m.offset);
        Ok(PageAnalysis {
            matches,
            total,
            complete,
            injection,
        })
    }

    /// `ioc_pivot`: one finding for each listed indicator that stands on the page, in page order,
    /// at most [`MAX_MATCHES_PER_PAGE`] of them. `total` counts every occurrence.
    fn read_pivot(
        &self,
        text: &str,
        raw: Option<&str>,
        ctx: &PageContext,
    ) -> Result<PageAnalysis, matcher::Error> {
        for page in std::iter::once(text).chain(raw) {
            if page.len() > matcher::MAX_PAGE_BYTES {
                return Err(matcher::Error::PageTooLarge { bytes: page.len() });
            }
        }
        let (cuts, injection) = injection_of(text);
        let mut complete = true;
        let mut matches: Vec<PageMatch> = Vec::new();
        let mut total = 0;
        if let Some(pivots) = &self.pivots {
            let on_page = indicators::extract_indicators(text);
            complete &= !on_page.truncated;
            // The sanitizer replaced an onion link on this page. The address in it was not read.
            complete &= !(pivots.has_onion() && text.contains(crate::sanitize::ONION_PLACEHOLDER));
            // The targets of the links of the page (`href`, `src`, `action`, a meta refresh) are
            // read apart from the text. A target the extractor does not keep (`mailto:`, a
            // clearnet URL, `javascript:`, an over-long value) was not read, and any value of the
            // list can hide in it, so the page is not complete.
            complete &= !ctx.links.unread;
            let on_links = (!ctx.links.targets.is_empty())
                .then(|| indicators::extract_indicators(&ctx.links.targets.join("\n")));
            complete &= !on_links.as_ref().is_some_and(|f| f.truncated);
            let on_raw = (pivots.has_email())
                .then(|| raw.map(indicators::extract_indicators))
                .flatten();
            // An email term needs the page before redaction. Without it, nothing was checked.
            complete &= !pivots.has_email() || on_raw.as_ref().is_some_and(|f| !f.truncated);
            for p in pivots.items() {
                let email = p.kind == indicators::Kind::Email;
                let (page, found) = if email {
                    (raw, on_raw.as_ref())
                } else {
                    (Some(text), Some(&on_page))
                };
                let Some((page, hit)) = page
                    .zip(found)
                    .and_then(|(t, f)| pivot::find(f, p).map(|i| (t, i)))
                else {
                    // A value that stands only in the target of a link. The text of the page does
                    // not hold it, but the link does, and a link is a place it stands.
                    if let Some(hit) = on_links.as_ref().and_then(|f| pivot::find(f, p)) {
                        total += 1;
                        matches.push(pivot::link_match(p, hit, ctx.level == Level::Strict));
                    }
                    continue;
                };
                total += hit.count;
                let exact = page
                    .get(hit.first_offset..hit.first_offset + p.text.len())
                    .is_some_and(|w| w == p.text);
                let Cut {
                    text: excerpt,
                    withheld: excerpt_withheld,
                    suspicious: excerpt_suspicious,
                } = if email {
                    Cut::page(pivot::masked_email(hit, ctx.level == Level::Strict), false)
                } else {
                    self.pivot_excerpt(text, hit.first_offset, p.text.len(), &cuts)
                };
                matches.push(PageMatch {
                    kind: Kind::Ioc,
                    matcher: if exact {
                        Matcher::Exact
                    } else {
                        Matcher::Normalized
                    },
                    confidence: if exact {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    },
                    reasons: Vec::new(),
                    offset: hit.first_offset,
                    excerpt,
                    excerpt_withheld,
                    excerpt_suspicious,
                    occurrences: hit.count,
                    term_label: Some(p.label),
                    signals: vec![pivot::signal(p.kind)],
                    code: None,
                });
            }
        }
        matches.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then(a.offset.cmp(&b.offset))
        });
        // The findings past the cap are counted in `total` and not listed. That is a cut page:
        // the coverage must say so, or a reader takes the list for everything on the page.
        complete &= matches.len() <= MAX_MATCHES_PER_PAGE;
        matches.truncate(MAX_MATCHES_PER_PAGE);
        matches.sort_by_key(|m| m.offset);
        Ok(PageAnalysis {
            matches,
            total,
            complete,
            injection,
        })
    }

    /// The window around an indicator, or the withheld marker when it overlaps a hostile
    /// cluster. A window that touches a suspicious cluster is shown with its tag. The text is
    /// the redacted page.
    fn pivot_excerpt(&self, text: &str, offset: usize, len: usize, cuts: &Cuts) -> Cut {
        let mut end = (offset + len).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let window = matcher::excerpt_window(text, offset, end.max(offset));
        let span = offset..end;
        if cuts.hides(&window, &span) {
            return Cut::marker(injection::WITHHELD);
        }
        let suspicious = cuts.touches(&window, &span);
        match text.get(window) {
            Some(shown) => Cut::page(shown.to_owned(), suspicious),
            None => Cut::marker(injection::WITHHELD),
        }
    }

    /// Every match on the page, and whether no cap cut the scan.
    fn candidates(
        &self,
        text: &str,
        ctx: &PageContext,
    ) -> Result<(Vec<matcher::Match>, bool), matcher::Error> {
        if let Some(prefixes) = &self.prefixes {
            let (hits, complete) = payment::scan_capped(text, prefixes);
            let list = hits
                .into_iter()
                .map(|h| matcher::Match {
                    term: TermId(0),
                    kind: Kind::Ioc,
                    excerpt: matcher::excerpt_window(text, h.span.start, h.span.end),
                    span: h.span,
                    matcher: Matcher::Exact,
                    confidence: if h.full_length {
                        Confidence::High
                    } else {
                        Confidence::Low
                    },
                    reasons: Vec::new(),
                })
                .collect();
            return Ok((list, complete));
        }
        if self.mode == HuntMode::SourceHealth {
            let list = health::check(text, ctx.now, &self.pins)
                .into_iter()
                .map(|h| matcher::Match {
                    // The index of the check in `health::CODES`, not a term.
                    term: TermId(health::code_index(h.code)),
                    kind: Kind::Ioc,
                    excerpt: matcher::excerpt_window(text, h.span.start, h.span.end),
                    span: h.span,
                    matcher: Matcher::Exact,
                    confidence: h.confidence,
                    reasons: Vec::new(),
                })
                .collect();
            return Ok((list, true));
        }
        let Some(terms) = &self.terms else {
            return Ok((Vec::new(), true));
        };
        let found = terms.scan(text)?;
        let complete = found.is_complete();
        Ok((found.matches, complete))
    }

    /// The signal codes of one match: facts about it that are not a matcher reason.
    /// The matcher code of a finding: the matcher, or the check for `source_health`.
    fn code_of(&self, m: &matcher::Match) -> &'static str {
        match self.mode {
            HuntMode::SourceHealth => health::code_of(m.term.0).unwrap_or_else(|| m.matcher.code()),
            _ => m.matcher.code(),
        }
    }

    /// The fixed words near which a match counts, as `(hits, length of the first list)`. `None`
    /// for a mode that does not read words.
    fn near_words(&self, text: &str) -> Option<NearWords> {
        let (first, split): (&[&str], usize) = match self.mode {
            HuntMode::VulnChatter => (&EXPLOIT_PHRASES, EXPLOIT_PHRASES.len()),
            HuntMode::AccessBrokerWatch => (&ACCESS_PHRASES, ACCESS_PHRASES.len()),
            _ => return None,
        };
        let all: Vec<&str> = first.iter().chain(SALE_PHRASES.iter()).copied().collect();
        Some((signals::find(text, &all), split))
    }

    fn signals(
        &self,
        text: &str,
        m: &matcher::Match,
        near: Option<&NearWords>,
    ) -> Vec<&'static str> {
        if let Some((hits, split)) = near {
            let (first, sale) = near_flags(hits, &m.span, *split);
            let first_signal = if self.mode == HuntMode::AccessBrokerWatch {
                SIGNAL_ACCESS_NEAR
            } else {
                SIGNAL_EXPLOIT_NEAR
            };
            let mut out = Vec::new();
            if first {
                out.push(first_signal);
            }
            if sale {
                out.push(SIGNAL_SALE_NEAR);
            }
            return out;
        }
        if self.mode == HuntMode::ActorProfile {
            return identifiers_near(text, &m.span);
        }
        if self.mode == HuntMode::PaymentFraud {
            return vec![if m.confidence == Confidence::High {
                SIGNAL_FULL_LENGTH
            } else {
                SIGNAL_PREFIX_ONLY
            }];
        }
        Vec::new()
    }

    fn excerpt(
        &self,
        text: &str,
        m: &matcher::Match,
        all_spans: &[Range<usize>],
        cuts: &Cuts,
        ctx: &PageContext,
    ) -> Cut {
        // A hostile cluster hides the excerpt whole. A suspicious one only tags it: the mode
        // rules below still apply, so the text is as safe to show as it is without a scan.
        if cuts.hides(&m.excerpt, &m.span) {
            return Cut::marker(injection::WITHHELD);
        }
        let (text, withheld) = self.excerpt_text(text, m, all_spans, ctx);
        let suspicious = !withheld && cuts.touches(&m.excerpt, &m.span);
        Cut {
            text,
            withheld,
            suspicious,
        }
    }

    /// The excerpt of one match by the rules of its mode (rules 2 to 6 above).
    fn excerpt_text(
        &self,
        text: &str,
        m: &matcher::Match,
        all_spans: &[Range<usize>],
        ctx: &PageContext,
    ) -> (String, bool) {
        let window = m.excerpt.clone();
        let shown = match self.mode {
            HuntMode::CredentialExposure => {
                return (
                    masked_address(text, &m.span, ctx.level != Level::Strict)
                        .unwrap_or_else(|| MASKED_FALLBACK.to_owned()),
                    false,
                );
            }
            HuntMode::PersonExposure => self.person_excerpt(text, &window, &m.span, all_spans),
            HuntMode::SecretLeak => self.secret_excerpt(text, &window, all_spans, ctx),
            HuntMode::PaymentFraud => self.payment_excerpt(text, &window, ctx),
            // The handle as the page writes it, and nothing around it. The text near a handle is
            // where a name, a phone number or a street stands: the signals say which kinds of
            // identifier are near, and the operator can read the page.
            HuntMode::ActorProfile => {
                return match text.get(m.span.clone()) {
                    Some(handle) => (handle.to_owned(), false),
                    None => (injection::WITHHELD.to_owned(), true),
                };
            }
            _ => {
                return match text.get(window) {
                    Some(raw) => (raw.to_owned(), false),
                    None => (injection::WITHHELD.to_owned(), true),
                };
            }
        };
        match shown {
            Some(shown) => (shown, false),
            None => (PERSON_WITHHELD.to_owned(), true),
        }
    }

    /// The window of a secret match with every term replaced, redacted at the level of the call,
    /// or `None` when a term is still in it. The text is the page before redaction, so the
    /// window may hold other secrets: the redactor runs after the terms are gone. A copy of a
    /// term is found in any letter case and width, with its accents dropped, with look-alike
    /// letters read as their twins and with spaces, dashes or other separators inside it, and
    /// a piece of 4 or more characters of a term at either edge of the window is replaced too
    /// (see [`scrub::TokenScrub`]).
    fn secret_excerpt(
        &self,
        text: &str,
        window: &Range<usize>,
        all_spans: &[Range<usize>],
        ctx: &PageContext,
    ) -> Option<String> {
        let raw = text.get(window.clone())?;
        let mut ranges = clip(all_spans, window);
        ranges.extend(self.tokens.as_ref()?.find(raw));
        let shown = replace_ranges(raw, ranges)?;
        let shown = redact::redact(&shown, ctx.level, &[] as &[&str]).text;
        // No known input reaches this check: the marks of the redactor have letters in them, so
        // they do not join two pieces of a value. It stays for a later change of the redactor, and
        // mutation testing shows it as a surviving mutant for that reason.
        (!self.holds_secret(&shown)).then_some(shown)
    }

    /// `text` holds a term of the subject, in any of the forms of [`Plan::secret_excerpt`]. The
    /// last check of that function.
    fn holds_secret(&self, text: &str) -> bool {
        self.tokens.as_ref().is_none_or(|t| !t.is_clean(text))
    }

    /// The window of a card match as [`payment::excerpt`] shows it, or `None` when it cannot be
    /// shown. That function is the only way page text of this mode leaves: it grows the window,
    /// cuts every number to the owned prefix, redacts at the level of the call, and turns every
    /// other digit into `#`. The text is the folded page, see [`payment::fold`].
    fn payment_excerpt(
        &self,
        text: &str,
        window: &Range<usize>,
        ctx: &PageContext,
    ) -> Option<String> {
        payment::excerpt(text, window.clone(), self.prefixes.as_ref()?, ctx.level)
    }

    /// The window of a person match with every part of the person's terms replaced, or `None`
    /// when it cannot be shown clean. The window is cut at word edges first, so a name cannot
    /// stand in it as the stump of a word.
    fn person_excerpt(
        &self,
        text: &str,
        window: &Range<usize>,
        span: &Range<usize>,
        all_spans: &[Range<usize>],
    ) -> Option<String> {
        let scrub = self.scrub.as_ref()?;
        let cut = word_edges(text, window, span);
        let raw = text.get(cut.clone())?;
        let mut ranges = clip(all_spans, &cut);
        ranges.extend(scrub.find(raw));
        let shown = mask_addresses(&replace_ranges(raw, ranges)?);
        scrub.is_clean(&shown).then_some(shown)
    }
}

/// The sanitizer would change `term` on a page.
fn sanitizer_rewrites(term: &str) -> bool {
    crate::sanitize::sanitize(term, |_| [0; 32]).text != term
}

/// The redactor, at the strict level, would change `term` on a page. A page may write the term
/// in another letter case (a domain, a hash) and the redactor reads some shapes in capitals only,
/// so the lower and upper case forms are tried too.
fn redactor_rewrites(term: &str) -> bool {
    [term.to_owned(), term.to_uppercase(), term.to_lowercase()]
        .iter()
        .any(|t| redact::redact(t, Level::Strict, &[] as &[&str]).text != *t)
}

/// The sanitizer or the redactor would change `term` on a page.
fn rewritten(term: &str) -> bool {
    sanitizer_rewrites(term) || redactor_rewrites(term)
}

/// Shown in place of the whole of an address that has a term in its domain.
const ADDRESS_MARKER: &str = "[address]";

/// `shown` with every email address masked: no part of the local part stays (the redactor leaves
/// its first letter), and an address with a replaced term in its domain goes whole. A person
/// excerpt then never shows a letter of a mailbox that may be the person's. The domain of any
/// other address stays, because it says which site the page is about.
fn mask_addresses(shown: &str) -> String {
    let local_char =
        |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-' | '*');
    let domain_char = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-');
    let mut out = String::with_capacity(shown.len());
    let mut done = 0;
    let mut from = 0;
    while let Some(rel) = shown.get(from..).and_then(|t| t.find('@')) {
        let at = from + rel;
        from = at + 1;
        // Back over the local part, a marker counting as one unit.
        let mut start = at;
        while start > done {
            let head = shown.get(done..start).unwrap_or("");
            if head.ends_with(TERM_MARKER) {
                start -= TERM_MARKER.len();
            } else if let Some(c) = head.chars().next_back().filter(|c| local_char(*c)) {
                start -= c.len_utf8();
            } else {
                break;
            }
        }
        // Forward over the domain.
        let mut end = at + 1;
        let mut term_in_domain = false;
        loop {
            let tail = shown.get(end..).unwrap_or("");
            if tail.starts_with(TERM_MARKER) {
                end += TERM_MARKER.len();
                term_in_domain = true;
            } else if let Some(c) = tail.chars().next().filter(|c| domain_char(*c)) {
                end += c.len_utf8();
            } else {
                break;
            }
        }
        while end > at + 1
            && matches!(
                shown.get(..end).and_then(|t| t.chars().next_back()),
                Some('.' | '-')
            )
        {
            end -= 1;
        }
        if start == at || end == at + 1 {
            continue;
        }
        out.push_str(shown.get(done..start).unwrap_or(""));
        if term_in_domain {
            out.push_str(ADDRESS_MARKER);
        } else {
            out.push_str("***");
            out.push_str(shown.get(at..end).unwrap_or(""));
        }
        done = end;
        from = end;
    }
    out.push_str(shown.get(done..).unwrap_or(""));
    out
}

/// The parts of `spans` that stand in `window`, as offsets in the window. A span that sticks out
/// of the window is cut at its edge.
fn clip(spans: &[Range<usize>], window: &Range<usize>) -> Vec<Range<usize>> {
    spans
        .iter()
        .filter(|s| overlaps(s, window))
        .map(|s| s.start.max(window.start) - window.start..s.end.min(window.end) - window.start)
        .collect()
}

/// `window` moved in to the nearest word edge on each side, never past `span`.
fn word_edges(text: &str, window: &Range<usize>, span: &Range<usize>) -> Range<usize> {
    let mid_word = |at: usize| {
        let before = text.get(..at).and_then(|t| t.chars().next_back());
        let after = text.get(at..).and_then(|t| t.chars().next());
        matches!((before, after), (Some(b), Some(a)) if b.is_alphanumeric() && a.is_alphanumeric())
    };
    let mut start = window.start;
    while start < span.start && mid_word(start) {
        start += text
            .get(start..)
            .and_then(|t| t.chars().next())
            .map_or(1, char::len_utf8);
    }
    let mut end = window.end;
    while end > span.end && mid_word(end) {
        end -= text
            .get(..end)
            .and_then(|t| t.chars().next_back())
            .map_or(1, char::len_utf8);
    }
    start..end
}

/// Shown when a credential match has no address around it.
const MASKED_FALLBACK: &str = "[address at the domain]";

/// Bytes between two spans, 0 when they touch or overlap.
fn gap(a: &Range<usize>, b: &Range<usize>) -> usize {
    if a.end <= b.start {
        b.start - a.end
    } else {
        a.start.saturating_sub(b.end)
    }
}

/// Whether a word of the first list and a sale word stand within [`COOCCURRENCE_BYTES`] of
/// `span`. `hits` come from `signals::find` over a first list of `split` phrases, then
/// [`SALE_PHRASES`].
fn near_flags(hits: &[(Range<usize>, usize)], span: &Range<usize>, split: usize) -> (bool, bool) {
    let (mut first, mut sale) = (false, false);
    for (at, i) in hits {
        if gap(span, at) <= COOCCURRENCE_BYTES && !overlaps(span, at) {
            if *i < split {
                first = true;
            } else {
                sale = true;
            }
        }
    }
    (first, sale)
}

/// The signals for the kinds of identifier within [`COOCCURRENCE_BYTES`] of `span`, in a fixed
/// order. Only the kind is kept: no value of the page leaves through a signal. The window is cut
/// on character boundaries, so a value cut at its edge fails its checks and is not counted.
fn identifiers_near(text: &str, span: &Range<usize>) -> Vec<&'static str> {
    use crate::indicators::{Kind as K, extract_indicators};
    let mut start = span.start.saturating_sub(COOCCURRENCE_BYTES);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = (span.end + COOCCURRENCE_BYTES).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let window = text.get(start..end).unwrap_or("");
    let found = extract_indicators(window);
    let has = |kinds: &[K]| found.items.iter().any(|i| kinds.contains(&i.kind));
    let mut out = Vec::new();
    if has(&[K::Bitcoin, K::Monero, K::Ethereum]) {
        out.push(SIGNAL_WALLET_NEAR);
    }
    if has(&[K::PgpFingerprint]) {
        out.push(SIGNAL_PGP_KEY_NEAR);
    }
    if has(&[K::Onion]) {
        out.push(SIGNAL_ONION_NEAR);
    }
    // The page text is redacted before it is read, so an address stands there as `j***@host` or
    // as the email token, and the extractor no longer reads it.
    if has(&[K::Email]) || window.contains("***@") || window.contains(redact::Class::Email.token())
    {
        out.push(SIGNAL_CONTACT_NEAR);
    }
    out
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// `raw` with every range replaced by [`TERM_MARKER`]. Ranges are offsets in `raw`. Overlapping
/// and touching ranges make one marker. `None` when a range is not on character boundaries:
/// nothing partial can leave.
fn replace_ranges(raw: &str, mut ranges: Vec<Range<usize>>) -> Option<String> {
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    let mut out = String::with_capacity(raw.len());
    let mut at = 0;
    for r in merged {
        out.push_str(raw.get(at..r.start)?);
        out.push_str(TERM_MARKER);
        raw.get(r.start..r.end)?;
        at = r.end;
    }
    out.push_str(raw.get(at..)?);
    Some(out)
}

/// The address around a domain match, masked: first character of the local part, `***`, `@`,
/// then the domain. `None` when no `@` stands before the span.
///
/// The text may hold a password next to the address (`user@example.com:pw`, `user:pw@example.com`,
/// `http://user:pw@example.com/`). The host is read over `a-z`, `0-9`, `.` and `-` only, so a
/// `:` ends it. The first character is kept only when it starts the local part: when `:`, `/`,
/// `@` or any other character that is not white space or an opening mark stands in front of it
/// the local part may be a password, and nothing of it is shown. `keep_lead` is false at the
/// `strict` level, which shows no character of the local part at all.
fn masked_address(text: &str, span: &Range<usize>, keep_lead: bool) -> Option<String> {
    let head = text.get(..span.start)?;
    // A subdomain label may sit between the `@` and the span: walk back over host characters.
    let host_start = head
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .last()
        .map_or(span.start, |(i, _)| i);
    let before_host = head.get(..host_start)?;
    let local_part = before_host.strip_suffix('@')?;
    let local_start = local_part
        .char_indices()
        .rev()
        .take_while(|(_, c)| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-' | '*')
        })
        .last()
        .map_or(local_part.len(), |(i, _)| i);
    let first = local_part.get(local_start..)?.chars().next()?;
    let before_local = local_part.get(..local_start)?.chars().next_back();
    let tail = text.get(span.end..)?;
    let host_end = tail
        .char_indices()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .last()
        .map_or(0, |(i, c)| i + c.len_utf8());
    let host = text
        .get(host_start..span.end + host_end)?
        .trim_end_matches('.');
    // The first character is a sample of an address, and only when the address stands alone.
    let stands_alone = before_local.is_none_or(|c| c.is_whitespace() || "<([{\"',;".contains(c));
    let lead = if keep_lead && stands_alone && first.is_ascii_alphanumeric() {
        first.to_string()
    } else {
        String::new()
    };
    Some(format!("{lead}***@{host}"))
}

/// One match that is a finding, with the excerpt it may show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMatch {
    pub kind: Kind,
    pub matcher: Matcher,
    pub confidence: Confidence,
    pub reasons: Vec<matcher::Reason>,
    /// Byte offset of the match in the page text.
    pub offset: usize,
    /// Already cut and rule-checked. The finding record sanitizes and cuts it again.
    pub excerpt: String,
    /// The excerpt is a marker ([`injection::WITHHELD`] or [`PERSON_WITHHELD`]), not page text.
    pub excerpt_withheld: bool,
    /// The window of the excerpt touches a suspicious cluster of the injection scan, so the
    /// finding shows the excerpt with the tag `suspicious`. Never set with `excerpt_withheld`.
    pub excerpt_suspicious: bool,
    /// Matches of this page behind this one: the same excerpt and the same matcher. For a
    /// credential hunt, every match on the page.
    pub occurrences: usize,
    /// `secret_leak`: which term of the subject matched, counted from 1 in the order of the
    /// subject's `values`. Never the term.
    pub term_label: Option<u16>,
    /// Fixed codes for facts about the match, such as `full_length_number`. The finding lists
    /// them after the matcher reasons.
    pub signals: Vec<&'static str>,
    /// `source_health`: the check that fired (`seizure_banner`, `canary_stale`, `canary_undated`,
    /// `key_not_listed`). The finding shows it as its matcher code.
    pub code: Option<&'static str>,
}

/// What the injection scanner found on the page. Fixed labels and counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionSummary {
    pub verdict: Verdict,
    /// Distinct signal labels such as `override` or `role_marker:spaced`.
    pub labels: Vec<String>,
    /// Regions [`injection::withhold`] would replace.
    pub regions: usize,
    /// The scan stopped before the end of the page.
    pub truncated: bool,
}

impl InjectionSummary {
    /// The page held a signal of any weight.
    pub fn flagged(&self) -> bool {
        !self.labels.is_empty() || self.regions > 0
    }
}

/// The result for one page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageAnalysis {
    /// The findings of this page, in page order, at most [`MAX_MATCHES_PER_PAGE`] (one for
    /// `credential_exposure`).
    pub matches: Vec<PageMatch>,
    /// Matches on the page before the cap and before equal ones are merged.
    pub total: usize,
    /// No cap cut the scan. Only then does an empty list mean "not on this page".
    pub complete: bool,
    pub injection: InjectionSummary,
}

#[cfg(test)]
mod access_tests;
#[cfg(test)]
mod actor_tests;
#[cfg(test)]
mod cut_tests;
#[cfg(test)]
mod modes_tests;
#[cfg(test)]
mod pivot_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod health_modes_tests;
