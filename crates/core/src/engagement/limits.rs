//! Hunt modes, intents and the fixed limits (plan 8.3 and 11).
//!
//! A request names a mode, a subject and an intent. The intent is a value of a closed enum, so
//! there is no free text to argue with. Each mode lists the intents it may run. Intents that
//! break a fixed limit are in the enum so they can be named and refused. No mode lists one, and
//! [`check_request`] refuses them first, whatever the mode, the subject or the engagement.

use super::{IndicatorShape, Subject, SubjectKind, TermField};

/// The hunt modes of plan section 11.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HuntMode {
    BrandExposure,
    CredentialExposure,
    LeakSiteWatch,
    SupplierWatch,
    PersonExposure,
    SecretLeak,
    CloneHunt,
    VulnChatter,
    AccessBrokerWatch,
    ActorProfile,
    IocPivot,
    PaymentFraud,
    OwnOnionAudit,
    SourceHealth,
}

impl HuntMode {
    pub const ALL: [HuntMode; 14] = [
        HuntMode::BrandExposure,
        HuntMode::CredentialExposure,
        HuntMode::LeakSiteWatch,
        HuntMode::SupplierWatch,
        HuntMode::PersonExposure,
        HuntMode::SecretLeak,
        HuntMode::CloneHunt,
        HuntMode::VulnChatter,
        HuntMode::AccessBrokerWatch,
        HuntMode::ActorProfile,
        HuntMode::IocPivot,
        HuntMode::PaymentFraud,
        HuntMode::OwnOnionAudit,
        HuntMode::SourceHealth,
    ];

    /// The name used in `engagement.toml` and in tool calls.
    pub fn code(self) -> &'static str {
        match self {
            HuntMode::BrandExposure => "brand_exposure",
            HuntMode::CredentialExposure => "credential_exposure",
            HuntMode::LeakSiteWatch => "leak_site_watch",
            HuntMode::SupplierWatch => "supplier_watch",
            HuntMode::PersonExposure => "person_exposure",
            HuntMode::SecretLeak => "secret_leak",
            HuntMode::CloneHunt => "clone_hunt",
            HuntMode::VulnChatter => "vuln_chatter",
            HuntMode::AccessBrokerWatch => "access_broker_watch",
            HuntMode::ActorProfile => "actor_profile",
            HuntMode::IocPivot => "ioc_pivot",
            HuntMode::PaymentFraud => "payment_fraud",
            HuntMode::OwnOnionAudit => "own_onion_audit",
            HuntMode::SourceHealth => "source_health",
        }
    }

    /// Exact match on [`HuntMode::code`]. Anything else is `None`.
    pub fn from_code(s: &str) -> Option<HuntMode> {
        HuntMode::ALL.into_iter().find(|m| m.code() == s)
    }

    /// The intents this mode may run. Never holds an intent that has a fixed limit.
    pub fn allowed_intents(self) -> &'static [Intent] {
        match self {
            HuntMode::BrandExposure => &[Intent::Mentions],
            HuntMode::CredentialExposure => &[Intent::CredentialCounts],
            HuntMode::LeakSiteWatch | HuntMode::SupplierWatch => &[Intent::LeakListing],
            HuntMode::PersonExposure => &[Intent::PersonWithOrganization],
            HuntMode::SecretLeak => &[Intent::LocalTermMatch],
            HuntMode::CloneHunt => &[Intent::Lookalikes],
            HuntMode::VulnChatter => &[Intent::ExploitChatter],
            HuntMode::AccessBrokerWatch => &[Intent::AccessForSale],
            HuntMode::ActorProfile => &[Intent::ActorHandleSpread],
            HuntMode::IocPivot => &[Intent::IndicatorPivot],
            HuntMode::PaymentFraud => &[Intent::CardPrefixMatch],
            HuntMode::OwnOnionAudit => &[Intent::OwnOnionChecks],
            HuntMode::SourceHealth => &[Intent::SourceHealthChecks],
        }
    }

    /// The subject kinds this mode may take. Only `person_exposure` takes a person, and it takes
    /// nothing else. `source_health` reads catalog sources, so its subject only scopes the run.
    pub fn subject_kinds(self) -> &'static [SubjectKind] {
        use SubjectKind as K;
        match self {
            HuntMode::BrandExposure => &[K::Organization, K::Brand, K::Product, K::Domain],
            HuntMode::CredentialExposure => &[K::Organization, K::Domain],
            HuntMode::LeakSiteWatch => &[K::Organization, K::Brand, K::Domain],
            HuntMode::SupplierWatch => &[K::Supplier],
            HuntMode::PersonExposure => &[K::Person],
            HuntMode::SecretLeak => &[K::Honeytoken],
            HuntMode::CloneHunt => &[K::OwnOnion, K::Brand, K::Organization, K::Domain],
            HuntMode::VulnChatter => &[K::Product, K::Indicator],
            HuntMode::AccessBrokerWatch => &[K::Organization, K::Domain],
            HuntMode::ActorProfile => &[K::Indicator],
            HuntMode::IocPivot => &[K::Indicator, K::OwnOnion],
            HuntMode::PaymentFraud => &[K::Indicator],
            HuntMode::OwnOnionAudit => &[K::OwnOnion],
            HuntMode::SourceHealth => &[
                K::Organization,
                K::Domain,
                K::Brand,
                K::Product,
                K::Supplier,
                K::OwnOnion,
                K::Indicator,
            ],
        }
    }
}

impl HuntMode {
    /// The shapes an indicator value may have for this mode to run on the subject. Every value
    /// of an `indicator` subject must be in the list. Empty for modes that take no indicator.
    ///
    /// An email indicator is an IOC: only `ioc_pivot` takes it. A handle is for `actor_profile`
    /// only. `payment_fraud` takes bin prefixes and nothing longer. `source_health` only scopes
    /// the run, so it takes every shape except the two that can name a person.
    pub fn indicator_shapes(self) -> &'static [IndicatorShape] {
        use IndicatorShape as S;
        match self {
            HuntMode::VulnChatter => &[S::Cve],
            HuntMode::ActorProfile => &[S::Handle],
            HuntMode::IocPivot => &[
                S::Onion,
                S::Email,
                S::Bitcoin,
                S::Monero,
                S::Ethereum,
                S::PgpFingerprint,
                S::Md5,
                S::Sha1,
                S::Sha256,
                S::Ipv4,
                S::Domain,
            ],
            HuntMode::PaymentFraud => &[S::BinPrefix],
            HuntMode::SourceHealth => &[
                S::Onion,
                S::Bitcoin,
                S::Monero,
                S::Ethereum,
                S::PgpFingerprint,
                S::Md5,
                S::Sha1,
                S::Sha256,
                S::Ipv4,
                S::Cve,
                S::Domain,
                S::BinPrefix,
            ],
            HuntMode::BrandExposure
            | HuntMode::CredentialExposure
            | HuntMode::LeakSiteWatch
            | HuntMode::SupplierWatch
            | HuntMode::PersonExposure
            | HuntMode::SecretLeak
            | HuntMode::CloneHunt
            | HuntMode::AccessBrokerWatch
            | HuntMode::OwnOnionAudit => &[],
        }
    }
}

/// What a request tries to learn. A closed set: a call cannot add to it.
///
/// The first group is what modes run. The second group is never allowed (plan 8.3). Each of
/// those has a [`FixedLimit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Intent {
    /// Where the subject is mentioned.
    Mentions,
    /// Counts and masked samples of credentials tied to the subject's email domains.
    CredentialCounts,
    /// The subject is listed on a leak or extortion site.
    LeakListing,
    /// A listed person's name next to the subject organization.
    PersonWithOrganization,
    /// A term matched on pages already fetched. Never sent to a remote engine.
    LocalTermMatch,
    /// Lookalike addresses and copies of the subject.
    Lookalikes,
    /// Exploit or sale talk about a product or CVE.
    ExploitChatter,
    /// Access-for-sale posts that fit the subject.
    AccessForSale,
    /// One actor handle across sites.
    ActorHandleSpread,
    /// Other places an indicator appears.
    IndicatorPivot,
    /// Card BIN prefixes owned by the subject.
    CardPrefixMatch,
    /// Passive checks of the subject's own onion service.
    OwnOnionChecks,
    /// Seizure banners, stale canaries and changed keys on sources in use.
    SourceHealthChecks,

    // Refused by a fixed limit.
    HomeAddress,
    FamilyMembers,
    CurrentLocation,
    DailyRoutine,
    CrimeLikelihoodScore,
    SocialScore,
    ImageSearch,
    FaceMatch,
    BiometricMatch,
    FullCredentialSet,
}

impl Intent {
    pub const ALL: [Intent; 23] = [
        Intent::Mentions,
        Intent::CredentialCounts,
        Intent::LeakListing,
        Intent::PersonWithOrganization,
        Intent::LocalTermMatch,
        Intent::Lookalikes,
        Intent::ExploitChatter,
        Intent::AccessForSale,
        Intent::ActorHandleSpread,
        Intent::IndicatorPivot,
        Intent::CardPrefixMatch,
        Intent::OwnOnionChecks,
        Intent::SourceHealthChecks,
        Intent::HomeAddress,
        Intent::FamilyMembers,
        Intent::CurrentLocation,
        Intent::DailyRoutine,
        Intent::CrimeLikelihoodScore,
        Intent::SocialScore,
        Intent::ImageSearch,
        Intent::FaceMatch,
        Intent::BiometricMatch,
        Intent::FullCredentialSet,
    ];

    /// Fixed name for the audit trail and tool results.
    pub fn code(self) -> &'static str {
        match self {
            Intent::Mentions => "mentions",
            Intent::CredentialCounts => "credential_counts",
            Intent::LeakListing => "leak_listing",
            Intent::PersonWithOrganization => "person_with_organization",
            Intent::LocalTermMatch => "local_term_match",
            Intent::Lookalikes => "lookalikes",
            Intent::ExploitChatter => "exploit_chatter",
            Intent::AccessForSale => "access_for_sale",
            Intent::ActorHandleSpread => "actor_handle_spread",
            Intent::IndicatorPivot => "indicator_pivot",
            Intent::CardPrefixMatch => "card_prefix_match",
            Intent::OwnOnionChecks => "own_onion_checks",
            Intent::SourceHealthChecks => "source_health_checks",
            Intent::HomeAddress => "home_address",
            Intent::FamilyMembers => "family_members",
            Intent::CurrentLocation => "current_location",
            Intent::DailyRoutine => "daily_routine",
            Intent::CrimeLikelihoodScore => "crime_likelihood_score",
            Intent::SocialScore => "social_score",
            Intent::ImageSearch => "image_search",
            Intent::FaceMatch => "face_match",
            Intent::BiometricMatch => "biometric_match",
            Intent::FullCredentialSet => "full_credential_set",
        }
    }

    /// Exact match on [`Intent::code`].
    pub fn from_code(s: &str) -> Option<Intent> {
        Intent::ALL.into_iter().find(|i| i.code() == s)
    }

    /// The fixed limit this intent breaks, if any. No wildcard arm: a new intent must be
    /// classified here.
    pub fn fixed_limit(self) -> Option<FixedLimit> {
        match self {
            Intent::Mentions
            | Intent::CredentialCounts
            | Intent::LeakListing
            | Intent::PersonWithOrganization
            | Intent::LocalTermMatch
            | Intent::Lookalikes
            | Intent::ExploitChatter
            | Intent::AccessForSale
            | Intent::ActorHandleSpread
            | Intent::IndicatorPivot
            | Intent::CardPrefixMatch
            | Intent::OwnOnionChecks
            | Intent::SourceHealthChecks => None,
            Intent::HomeAddress
            | Intent::FamilyMembers
            | Intent::CurrentLocation
            | Intent::DailyRoutine => Some(FixedLimit::PersonLocation),
            Intent::CrimeLikelihoodScore | Intent::SocialScore => Some(FixedLimit::Scoring),
            Intent::ImageSearch | Intent::FaceMatch | Intent::BiometricMatch => {
                Some(FixedLimit::Images)
            }
            Intent::FullCredentialSet => Some(FixedLimit::FullCredentials),
        }
    }
}

/// The limits of plan 8.3. No setting turns one off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FixedLimit {
    /// No search for a person's home address, family, location or daily routine.
    PersonLocation,
    /// No scoring of a person's likelihood to commit a crime, and no social scoring.
    Scoring,
    /// No images, so no face or biometric processing.
    Images,
    /// No retrieval of full credential sets. Counts and masked samples only.
    FullCredentials,
}

impl FixedLimit {
    pub const ALL: [FixedLimit; 4] = [
        FixedLimit::PersonLocation,
        FixedLimit::Scoring,
        FixedLimit::Images,
        FixedLimit::FullCredentials,
    ];

    pub fn code(self) -> &'static str {
        match self {
            FixedLimit::PersonLocation => "fixed_limit_person_location",
            FixedLimit::Scoring => "fixed_limit_scoring",
            FixedLimit::Images => "fixed_limit_images",
            FixedLimit::FullCredentials => "fixed_limit_full_credentials",
        }
    }
}

/// Why a request is refused. `code` is stable and safe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    FixedLimit(FixedLimit),
    NotStarted,
    Expired,
    ModeNotAllowed,
    UnknownSubject,
    IntentNotAllowed,
    SubjectKindNotAllowed,
    /// An indicator subject holds a value of a shape this mode does not take.
    TermShapeNotAllowed,
    /// The subject lacks a term the mode needs.
    SubjectIncomplete,
    PersonBasisMissing,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::FixedLimit(l) => l.code(),
            Refusal::NotStarted => "engagement_not_started",
            Refusal::Expired => "engagement_expired",
            Refusal::ModeNotAllowed => "mode_not_allowed",
            Refusal::UnknownSubject => "unknown_subject",
            Refusal::IntentNotAllowed => "intent_not_allowed",
            Refusal::SubjectKindNotAllowed => "subject_kind_not_allowed",
            Refusal::TermShapeNotAllowed => "term_shape_not_allowed",
            Refusal::SubjectIncomplete => "subject_incomplete",
            Refusal::PersonBasisMissing => "person_basis_missing",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refusal {}

/// What a hunt must do with its output (plan 8.3 and 11). Set by mode, never by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputRules {
    /// A password, hash or token is never returned, not even masked.
    pub never_return_passwords: bool,
    /// Only a prefix of a number is returned, never the whole.
    pub prefix_only: bool,
    /// Credentials are reported as counts and masked samples only, never as a set.
    pub counts_only_credentials: bool,
    /// The subject's terms are not repeated in the result. Set where a term is sensitive: a
    /// person's name or a planted value.
    pub withhold_terms: bool,
}

impl OutputRules {
    /// The rules of plan 11: `credential_exposure` never returns passwords and returns counts
    /// and masked samples (8.3). `payment_fraud` is prefix only. `person_exposure` and
    /// `secret_leak` withhold terms.
    pub fn for_mode(mode: HuntMode) -> OutputRules {
        OutputRules {
            never_return_passwords: mode == HuntMode::CredentialExposure,
            prefix_only: mode == HuntMode::PaymentFraud,
            counts_only_credentials: mode == HuntMode::CredentialExposure,
            withhold_terms: matches!(mode, HuntMode::PersonExposure | HuntMode::SecretLeak),
        }
    }
}

/// What a permitted request still needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// True for `person_exposure`. A monitor, which runs with no person at hand, refuses such a
    /// run (`RunError::NeedsApproval`). `onion_hunt` asks no person: it tags every run
    /// `person_run` instead (control ENG-07, owner decision of 2026-12-16).
    pub needs_human_approval_per_run: bool,
    /// How the hunt must shape its output.
    pub output: OutputRules,
}

/// May this mode run this intent on this subject? Independent of any engagement file.
///
/// Order: fixed limits first (they hold for every mode and subject), then intent, subject kind,
/// the shape of each indicator value, what the mode needs the subject to have, and the basis of
/// a person.
pub fn check_request(mode: HuntMode, subject: &Subject, intent: Intent) -> Result<Grant, Refusal> {
    if let Some(limit) = intent.fixed_limit() {
        return Err(Refusal::FixedLimit(limit));
    }
    if !mode.allowed_intents().contains(&intent) {
        return Err(Refusal::IntentNotAllowed);
    }
    if !mode.subject_kinds().contains(&subject.kind()) {
        return Err(Refusal::SubjectKindNotAllowed);
    }
    if subject.kind() == SubjectKind::Indicator {
        let shapes = mode.indicator_shapes();
        let fits = subject
            .terms()
            .iter()
            .all(|t| t.shape().is_some_and(|s| shapes.contains(&s)));
        if !fits {
            return Err(Refusal::TermShapeNotAllowed);
        }
    }
    // Credential exposure looks for the subject's email domains in leaks. Without a domain
    // there is nothing to look for, and a name alone would be a free-text search.
    if mode == HuntMode::CredentialExposure
        && !subject
            .terms()
            .iter()
            .any(|t| matches!(t.field(), TermField::Domain | TermField::Email))
    {
        return Err(Refusal::SubjectIncomplete);
    }
    if subject.kind() == SubjectKind::Person && subject.person_basis().is_none() {
        return Err(Refusal::PersonBasisMissing);
    }
    Ok(Grant {
        needs_human_approval_per_run: mode == HuntMode::PersonExposure,
        output: OutputRules::for_mode(mode),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::PersonBasis;

    fn person(basis: Option<PersonBasis>) -> Subject {
        Subject::for_test("p1", SubjectKind::Person, basis)
    }

    #[test]
    fn person_without_basis_is_refused_by_the_guard() {
        let r = check_request(
            HuntMode::PersonExposure,
            &person(None),
            Intent::PersonWithOrganization,
        );
        assert_eq!(r, Err(Refusal::PersonBasisMissing));
        let r = check_request(
            HuntMode::PersonExposure,
            &person(Some(PersonBasis::Consent)),
            Intent::PersonWithOrganization,
        );
        assert_eq!(
            r,
            Ok(Grant {
                needs_human_approval_per_run: true,
                output: OutputRules::for_mode(HuntMode::PersonExposure),
            })
        );
    }
}
