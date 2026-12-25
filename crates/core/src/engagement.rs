//! The engagement file: scope, expiry and fixed limits (plan 8.2 and 8.3).
//!
//! Hunts, monitors and person searches run only inside an active engagement. This module parses
//! `engagement.toml` and answers one question: may this request run now?
//!
//! No I/O and no clock. The caller passes the file bytes and the time as Unix seconds.
//!
//! The file is an accountability record, not proof of authorization. The audit trail ties each
//! hunt to the engagement id and [`Engagement::file_hash`].
//!
//! # File format
//!
//! TOML, at most [`MAX_FILE_BYTES`], UTF-8. Unknown keys are errors. `starts` and `expires` are
//! TOML offset date-times in UTC, unquoted, written exactly `YYYY-MM-DDTHH:MM:SSZ`, for example
//! `2027-01-01T00:00:00Z`. A quoted string, a date alone, an offset other than `Z`, a fraction
//! (even `.000`), a lower case `t` or `z` and a space in place of the `T` are errors.
//! `starts` is the first second that is active. `expires` is the first second that is not.
//!
//! | Key | Rule |
//! |---|---|
//! | `id` | 1 to 64 characters: letters, digits, `.`, `_`, `-`. Starts with a letter or digit. |
//! | `owner`, `approver` | Free text up to 200 characters. Stored sanitized. |
//! | `purpose` | One of the six [`Purpose`] codes. |
//! | `basis` | Free text up to 1000 characters. Stored sanitized. |
//! | `starts`, `expires` | See above. `expires` is after `starts`. Years 2000 to 2100. |
//! | `modes` | Non-empty list of [`HuntMode`] codes, each once. |
//! | `redaction` | `strict` or `standard` (default). `off` is a policy matter, not an engagement one. |
//! | `tlp` | `clear`, `green`, `amber` (default), `amber_strict` or `red`. |
//! | `retention_days` | 1 to 730, written in decimal. Default 90. A hex, octal or binary literal is `bad_retention`. |
//! | `allow_remote_sensitive_terms` | Default false. |
//! | `[[subject]]` | 1 to [`MAX_SUBJECTS`] tables. See below. |
//! | `[agent_scope]` | Optional table: what an agent may declare in a session. See [`AgentScope`] and [`SessionScope`]. |
//!
//! A subject has `kind`, its terms and an optional `id`. The server gives every subject its own
//! opaque id (see [`SubjectKey`]): `s-` and 10 hex characters, keyed by the state key. Only that
//! id is shown to a caller, written to the audit trail and put in a finding. Editing the terms of
//! a subject changes its id. Reordering subjects or adding one does not.
//!
//! The `id` of the file is the operator's own label. It is still accepted so that an old file
//! loads, and a hunt may still name a subject by it (`[a-z0-9][a-z0-9_-]{0,31}`). A subject with
//! no `id` has the label `s1`, `s2` and so on, from its place in the file. Labels are unique
//! (`engagement_duplicate_id`). A label is never shown, written to a log or put in a result. If an
//! explicit label equals one of its own subject's terms, or holds one of 4 or more characters
//! (compared lower case, with every character that is not a letter or digit left out), the file
//! still loads, the subject is tagged ([`Subject::label_reveals_term`]) and the label stops
//! working as a name for a hunt, so a model cannot use it to test a guess of a term. The operator's
//! `monitors.toml` may still name that subject by the label ([`Engagement::operator_subject`]).
//!
//! | Kind | Term keys | Also |
//! |---|---|---|
//! | `organization`, `brand`, `supplier` | `names`, `domains` | |
//! | `product` | `names` | |
//! | `domain` | `domains` | |
//! | `own_onion` | `onions`: valid v3 addresses | |
//! | `indicator` | `values`: each one a recognised [`IndicatorShape`], see below | |
//! | `honeytoken` | `values`: planted values and internal names, free text | |
//! | `person` | `names`, `emails` | `person_basis` is required: `self`, `staff_with_notice`, `consent` or `legal_mandate` |
//!
//! The basis `agent_declared` is set only by a declare of an agent ([`SessionScope::declare`]). In
//! a file it is `engagement_invalid_value`.
//!
//! An indicator value is not free text. It must be one whole indicator that `core::indicators`
//! recognises (onion, email, bitcoin, monero, ethereum, pgp fingerprint, md5, sha1, sha256, ipv4,
//! cve, domain), or a `bin_prefix` (6 to 8 digits), or a `handle` (`[A-Za-z0-9_.-]{2,64}`, not
//! all digits, no space). Anything else is `bad_indicator`. A value that looks like a domain, such
//! as `jane.doe`, is a domain and not a handle. Each mode accepts some shapes, see
//! [`HuntMode::indicator_shapes`]. An email indicator is an IOC and runs under `ioc_pivot` only. A
//! person's email belongs under a `person` subject.
//!
//! Every term, in every field, must be stable under the output sanitizer (`sanitize(term) ==
//! term`, without the long-blob stage), hold no control, bidi, zero-width, tag, private use or
//! other invisible character, and hold no combining mark of the blocks U+0300 to U+036F, U+1AB0 to U+1AFF,
//! U+1DC0 to U+1DFF, U+20D0 to U+20FF and U+FE20 to U+FE2F (`not_normalized`: write the
//! precomposed letter). Decomposed Hangul and other non-Latin decomposed forms are not detected
//! and not deduplicated. No term may hold a 13 to 19 digit run that passes the Luhn check
//! (`card_number`). An indicator that is a hash, a key fingerprint or a wallet address is exempt.
//!
//! A term of a `person` or `honeytoken` subject may not appear, compared lower case with white
//! space collapsed, in any other subject (`duplicate_term`).
//!
//! Terms are never repeated in output. A hunt refers to a subject by its opaque id
//! ([`SubjectRef`]). The text of a term is available through [`Term::text`] for local matching
//! only, and `Debug` never prints it.
//!
//! # Errors
//!
//! An [`EngagementError`] has a stable code, a field path built from fixed names and indexes,
//! and a line number. It never holds text from the file.

mod agent_scope;
mod declared;
mod limits;
mod seal;
mod subject_id;

pub use agent_scope::{AgentScope, DeclareWhy, MAX_DEPTH_LIMIT};
pub use declared::{
    DeclareRefusal, DeclareRequest, DeclaredInfo, MAX_DECLARE_VALUES, Origin, Placed, SessionScope,
};
pub use limits::{FixedLimit, Grant, HuntMode, Intent, OutputRules, Refusal, check_request};
pub use seal::{
    LineSeal, MAX_PLAIN_BYTES as SEAL_MAX_PLAIN_BYTES, Promotion, SealError, SealKey, SealPlain,
    SealPosition,
};
pub use subject_id::{NOTE_MAC_CHARS, NoteKey, SubjectKey};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use toml::Spanned;
use toml::de::{DeTable, DeValue};
use toml::value::Offset;

use crate::address::OnionAddress;
use crate::audit::{Digest, looks_like_address};
use crate::indicators::{self, extract_indicators};
use crate::matcher::fold_with_origins;
use crate::sanitize::{sanitize, sanitize_without_blobs};

/// Largest file the parser reads.
pub const MAX_FILE_BYTES: usize = 256 * 1024;
/// Most `[[subject]]` tables.
pub const MAX_SUBJECTS: usize = 200;
/// Most terms in one term list.
pub const MAX_TERMS_PER_LIST: usize = 50;
/// Most terms in the whole file.
pub const MAX_TERMS_TOTAL: usize = 2000;
/// Shortest and longest `names` and `values` term, in characters.
pub const TERM_MIN_CHARS: usize = 2;
pub const TERM_MAX_CHARS: usize = 120;
/// Longest `retention_days`.
pub const MAX_RETENTION_DAYS: u32 = 730;

/// The ids come from a key that lasts one start only.
pub const WARN_IDS_PER_START: &str = "subject_ids_change_on_restart";
/// A subject label equals or holds one of its terms.
pub const WARN_LABEL_LIKE_TERM: &str = "subject_label_like_term";

/// The values of the `sealed` field of a `subject_declared` line that mean "no copy".
pub use seal::{CODE_NONE as SEALED_NONE, CODE_TOO_LARGE as SEALED_TOO_LARGE};

const DEFAULT_RETENTION_DAYS: u32 = 90;
const ID_MAX_CHARS: usize = 64;
const SUBJECT_ID_MAX_CHARS: usize = 32;
const PARTY_MAX_CHARS: usize = 200;
const BASIS_MAX_CHARS: usize = 1000;
const DOMAIN_MAX_BYTES: usize = 253;
const EMAIL_MAX_BYTES: usize = 254;
const EMAIL_LOCAL_MAX_BYTES: usize = 64;
const YEAR_MIN: u16 = 2000;
const YEAR_MAX: u16 = 2100;
/// An id that holds a whole term of at least this many characters is refused. An id that equals
/// a term is refused at any length.
const ID_TERM_MIN_CHARS: usize = 4;
const CARD_MIN_DIGITS: usize = 13;
const CARD_MAX_DIGITS: usize = 19;
const BIN_MIN_DIGITS: usize = 6;
const BIN_MAX_DIGITS: usize = 8;
const HANDLE_MIN_CHARS: usize = 2;
const HANDLE_MAX_CHARS: usize = 64;

// ---------------------------------------------------------------- enums

/// Why the engagement exists (plan 8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    OwnOrgThreatIntel,
    BreachResponse,
    AuthorizedSecurityTest,
    AcademicResearch,
    Journalism,
    LegalMandate,
}

impl Purpose {
    pub const ALL: [Purpose; 6] = [
        Purpose::OwnOrgThreatIntel,
        Purpose::BreachResponse,
        Purpose::AuthorizedSecurityTest,
        Purpose::AcademicResearch,
        Purpose::Journalism,
        Purpose::LegalMandate,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Purpose::OwnOrgThreatIntel => "own_org_threat_intel",
            Purpose::BreachResponse => "breach_response",
            Purpose::AuthorizedSecurityTest => "authorized_security_test",
            Purpose::AcademicResearch => "academic_research",
            Purpose::Journalism => "journalism",
            Purpose::LegalMandate => "legal_mandate",
        }
    }

    pub fn from_code(s: &str) -> Option<Purpose> {
        Purpose::ALL.into_iter().find(|p| p.code() == s)
    }
}

/// Traffic Light Protocol label for the engagement's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tlp {
    Clear,
    Green,
    Amber,
    AmberStrict,
    Red,
}

impl Tlp {
    pub const ALL: [Tlp; 5] = [
        Tlp::Clear,
        Tlp::Green,
        Tlp::Amber,
        Tlp::AmberStrict,
        Tlp::Red,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Tlp::Clear => "clear",
            Tlp::Green => "green",
            Tlp::Amber => "amber",
            Tlp::AmberStrict => "amber_strict",
            Tlp::Red => "red",
        }
    }

    pub fn from_code(s: &str) -> Option<Tlp> {
        Tlp::ALL.into_iter().find(|t| t.code() == s)
    }
}

/// Redaction level an engagement may ask for. `off` is not one of them: it needs the policy flag
/// `allow_unredacted`, which a hunt file cannot set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redaction {
    Strict,
    Standard,
}

impl Redaction {
    pub fn code(self) -> &'static str {
        match self {
            Redaction::Strict => "strict",
            Redaction::Standard => "standard",
        }
    }

    /// The matching level of the redaction module.
    pub fn level(self) -> crate::redact::Level {
        match self {
            Redaction::Strict => crate::redact::Level::Strict,
            Redaction::Standard => crate::redact::Level::Standard,
        }
    }
}

/// What kind of thing a subject is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectKind {
    Organization,
    Domain,
    Brand,
    Product,
    Supplier,
    OwnOnion,
    Indicator,
    /// A planted value, or an internal name such as a hostname or project code name.
    Honeytoken,
    Person,
}

impl SubjectKind {
    pub const ALL: [SubjectKind; 9] = [
        SubjectKind::Organization,
        SubjectKind::Domain,
        SubjectKind::Brand,
        SubjectKind::Product,
        SubjectKind::Supplier,
        SubjectKind::OwnOnion,
        SubjectKind::Indicator,
        SubjectKind::Honeytoken,
        SubjectKind::Person,
    ];

    pub fn code(self) -> &'static str {
        match self {
            SubjectKind::Organization => "organization",
            SubjectKind::Domain => "domain",
            SubjectKind::Brand => "brand",
            SubjectKind::Product => "product",
            SubjectKind::Supplier => "supplier",
            SubjectKind::OwnOnion => "own_onion",
            SubjectKind::Indicator => "indicator",
            SubjectKind::Honeytoken => "honeytoken",
            SubjectKind::Person => "person",
        }
    }

    pub fn from_code(s: &str) -> Option<SubjectKind> {
        SubjectKind::ALL.into_iter().find(|k| k.code() == s)
    }

    /// The kinds an agent may declare (control ENG-06), in the order of [`SubjectKind::ALL`].
    /// `own_onion` and `honeytoken` are never in it: each claims knowledge that only the
    /// operator has.
    pub const DECLARABLE: [SubjectKind; 7] = [
        SubjectKind::Organization,
        SubjectKind::Domain,
        SubjectKind::Brand,
        SubjectKind::Product,
        SubjectKind::Supplier,
        SubjectKind::Indicator,
        SubjectKind::Person,
    ];

    /// Whether an agent may declare this kind, in any setting.
    pub fn is_declarable(self) -> bool {
        SubjectKind::DECLARABLE.contains(&self)
    }

    /// The term lists this kind may have.
    fn fields(self) -> &'static [TermField] {
        use TermField as F;
        match self {
            SubjectKind::Organization | SubjectKind::Brand | SubjectKind::Supplier => {
                &[F::Name, F::Domain]
            }
            SubjectKind::Product => &[F::Name],
            SubjectKind::Domain => &[F::Domain],
            SubjectKind::OwnOnion => &[F::Onion],
            SubjectKind::Indicator | SubjectKind::Honeytoken => &[F::Value],
            SubjectKind::Person => &[F::Name, F::Email],
        }
    }
}

/// The legal footing for a named person (plan 8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonBasis {
    /// The person is the one running the engagement.
    SelfSubject,
    StaffWithNotice,
    Consent,
    LegalMandate,
    /// Set by a declare of the agent and by nothing else. A file may not name it.
    AgentDeclared,
}

impl PersonBasis {
    /// The bases a file may name. [`PersonBasis::AgentDeclared`] is not one of them: only
    /// `SessionScope::declare` sets it, and `person_basis = "agent_declared"` in a file is an
    /// `engagement_invalid_value`.
    pub const ALL: [PersonBasis; 4] = [
        PersonBasis::SelfSubject,
        PersonBasis::StaffWithNotice,
        PersonBasis::Consent,
        PersonBasis::LegalMandate,
    ];

    pub fn code(self) -> &'static str {
        match self {
            PersonBasis::SelfSubject => "self",
            PersonBasis::StaffWithNotice => "staff_with_notice",
            PersonBasis::Consent => "consent",
            PersonBasis::LegalMandate => "legal_mandate",
            PersonBasis::AgentDeclared => "agent_declared",
        }
    }

    /// The codes a file may use (see [`PersonBasis::ALL`]).
    pub fn from_code(s: &str) -> Option<PersonBasis> {
        PersonBasis::ALL.into_iter().find(|b| b.code() == s)
    }
}

/// Which list of a subject a term came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TermField {
    Name,
    Domain,
    Email,
    Value,
    Onion,
}

impl TermField {
    const ALL: [TermField; 5] = [
        TermField::Name,
        TermField::Domain,
        TermField::Email,
        TermField::Value,
        TermField::Onion,
    ];

    /// The key in the file.
    fn key(self) -> &'static str {
        match self {
            TermField::Name => "names",
            TermField::Domain => "domains",
            TermField::Email => "emails",
            TermField::Value => "values",
            TermField::Onion => "onions",
        }
    }
}

// ---------------------------------------------------------------- subjects

/// One search term. It is data about the subject, so `Debug` shows the field only.
#[derive(Clone, PartialEq, Eq)]
pub struct Term {
    field: TermField,
    text: String,
    shape: Option<IndicatorShape>,
}

impl Term {
    pub fn field(&self) -> TermField {
        self.field
    }

    /// The recognised shape of an indicator value. `None` for every other term.
    pub fn shape(&self) -> Option<IndicatorShape> {
        self.shape
    }

    /// The term as written, except that domains, emails and onion addresses are lower case.
    ///
    /// For local matching only. Never put it in a log line, an audit event, a tool result or a
    /// query to a remote engine unless [`may_send_remote`] says so.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// What an indicator value is. Every value of an `indicator` subject has exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IndicatorShape {
    Onion,
    Email,
    Bitcoin,
    Monero,
    Ethereum,
    PgpFingerprint,
    Md5,
    Sha1,
    Sha256,
    Ipv4,
    Cve,
    Domain,
    /// 6 to 8 digits: the start of a card number. Never a full number.
    BinPrefix,
    /// An actor handle: `[A-Za-z0-9_.-]{2,64}`, not all digits.
    Handle,
}

impl IndicatorShape {
    pub const ALL: [IndicatorShape; 14] = [
        IndicatorShape::Onion,
        IndicatorShape::Email,
        IndicatorShape::Bitcoin,
        IndicatorShape::Monero,
        IndicatorShape::Ethereum,
        IndicatorShape::PgpFingerprint,
        IndicatorShape::Md5,
        IndicatorShape::Sha1,
        IndicatorShape::Sha256,
        IndicatorShape::Ipv4,
        IndicatorShape::Cve,
        IndicatorShape::Domain,
        IndicatorShape::BinPrefix,
        IndicatorShape::Handle,
    ];

    pub fn code(self) -> &'static str {
        match self {
            IndicatorShape::Onion => "onion",
            IndicatorShape::Email => "email",
            IndicatorShape::Bitcoin => "bitcoin",
            IndicatorShape::Monero => "monero",
            IndicatorShape::Ethereum => "ethereum",
            IndicatorShape::PgpFingerprint => "pgp_fingerprint",
            IndicatorShape::Md5 => "md5",
            IndicatorShape::Sha1 => "sha1",
            IndicatorShape::Sha256 => "sha256",
            IndicatorShape::Ipv4 => "ipv4",
            IndicatorShape::Cve => "cve",
            IndicatorShape::Domain => "domain",
            IndicatorShape::BinPrefix => "bin_prefix",
            IndicatorShape::Handle => "handle",
        }
    }

    fn from_kind(kind: indicators::Kind) -> IndicatorShape {
        match kind {
            indicators::Kind::Onion => IndicatorShape::Onion,
            indicators::Kind::Email => IndicatorShape::Email,
            indicators::Kind::Bitcoin => IndicatorShape::Bitcoin,
            indicators::Kind::Monero => IndicatorShape::Monero,
            indicators::Kind::Ethereum => IndicatorShape::Ethereum,
            indicators::Kind::PgpFingerprint => IndicatorShape::PgpFingerprint,
            indicators::Kind::Md5 => IndicatorShape::Md5,
            indicators::Kind::Sha1 => IndicatorShape::Sha1,
            indicators::Kind::Sha256 => IndicatorShape::Sha256,
            indicators::Kind::Ipv4 => IndicatorShape::Ipv4,
            indicators::Kind::Cve => IndicatorShape::Cve,
            indicators::Kind::Domain => IndicatorShape::Domain,
        }
    }
}

impl fmt::Debug for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Term({:?}, ..)", self.field)
    }
}

/// What a hunt may print about a subject: its id and kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectRef<'a> {
    pub id: &'a str,
    pub kind: SubjectKind,
}

impl fmt::Display for SubjectRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.id, self.kind.code())
    }
}

/// A named subject of an engagement.
#[derive(Clone, PartialEq, Eq)]
pub struct Subject {
    /// The opaque id, from [`SubjectKey`]. The only name that leaves the server.
    id: String,
    /// The operator's `id` of the file, or `s1`, `s2`... by place. A name for lookup only.
    label: String,
    label_explicit: bool,
    label_reveals_term: bool,
    kind: SubjectKind,
    terms: Vec<Term>,
    person_basis: Option<PersonBasis>,
}

impl Subject {
    /// The opaque id: `s-` and 10 hex characters.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The operator's label (`id` in the file, or `s1`, `s2`... by place). It is the operator's
    /// own text: show it only to the operator, outside every tool, log and result.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether the file gives this subject an `id`.
    pub fn has_explicit_label(&self) -> bool {
        self.label_explicit
    }

    /// An explicit label that equals or holds a term (the old hint check). The subject loads, and
    /// its label is not a name for a hunt.
    pub fn label_reveals_term(&self) -> bool {
        self.label_reveals_term
    }

    pub fn kind(&self) -> SubjectKind {
        self.kind
    }

    pub fn reference(&self) -> SubjectRef<'_> {
        SubjectRef {
            id: &self.id,
            kind: self.kind,
        }
    }

    /// At least one. See [`Term::text`] for how to use them.
    pub fn terms(&self) -> &[Term] {
        &self.terms
    }

    /// Set for a person, never for any other kind.
    pub fn person_basis(&self) -> Option<PersonBasis> {
        self.person_basis
    }

    #[cfg(test)]
    pub(crate) fn for_test(id: &str, kind: SubjectKind, basis: Option<PersonBasis>) -> Subject {
        Subject {
            id: id.to_owned(),
            label: id.to_owned(),
            label_explicit: true,
            label_reveals_term: false,
            kind,
            terms: Vec::new(),
            person_basis: basis,
        }
    }
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Subject {{ id: {:?}, kind: {:?}, terms: {} }}",
            self.id,
            self.kind,
            self.terms.len()
        )
    }
}

/// What it takes for a term to go to a remote search engine (plan 10.5, step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteRule {
    /// Nothing more: the kind is not private.
    Free,
    /// Only when the engagement sets `allow_remote_sensitive_terms`.
    NeedsFlag,
    /// Never, whatever the engagement says.
    Never,
}

/// The remote rule for a term of `kind` in `mode`. `secret_leak` matches locally only (plan 11),
/// so it is `Never`. In other modes, person names, honeytokens and internal names (kind
/// `honeytoken`) need the engagement flag. Other kinds are free. The privacy ladder
/// (`core::privacy`) builds its classes on this one rule.
pub fn remote_rule(mode: HuntMode, kind: SubjectKind) -> RemoteRule {
    if mode == HuntMode::SecretLeak {
        return RemoteRule::Never;
    }
    match kind {
        SubjectKind::Person | SubjectKind::Honeytoken => RemoteRule::NeedsFlag,
        SubjectKind::Organization
        | SubjectKind::Domain
        | SubjectKind::Brand
        | SubjectKind::Product
        | SubjectKind::Supplier
        | SubjectKind::OwnOnion
        | SubjectKind::Indicator => RemoteRule::Free,
    }
}

/// Privacy ladder, step 4 (plan 10.5): may a term of this kind go to a remote search engine in
/// this mode? See [`remote_rule`].
pub fn may_send_remote(mode: HuntMode, kind: SubjectKind, engagement: &Engagement) -> bool {
    match remote_rule(mode, kind) {
        RemoteRule::Free => true,
        RemoteRule::NeedsFlag => engagement.allow_remote_sensitive_terms,
        RemoteRule::Never => false,
    }
}

// ---------------------------------------------------------------- engagement

/// Where an engagement stands at a given second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    NotStarted { starts_in_secs: u64 },
    Active { expires_in_secs: u64 },
    Expired { expired_secs_ago: u64 },
}

impl Validity {
    pub fn is_active(self) -> bool {
        matches!(self, Validity::Active { .. })
    }

    /// Fixed name for the audit trail.
    pub fn code(self) -> &'static str {
        match self {
            Validity::NotStarted { .. } => "engagement_not_started",
            Validity::Active { .. } => "engagement_active",
            Validity::Expired { .. } => "engagement_expired",
        }
    }
}

/// A parsed, validated engagement.
#[derive(Clone, PartialEq, Eq)]
pub struct Engagement {
    id: String,
    owner: String,
    approver: String,
    purpose: Purpose,
    basis: String,
    starts: u64,
    expires: u64,
    modes: Vec<HuntMode>,
    redaction: Redaction,
    tlp: Tlp,
    retention_days: u32,
    allow_remote_sensitive_terms: bool,
    subjects: Vec<Subject>,
    agent_scope: AgentScope,
    subject_ids_stable: bool,
    file_hash: Digest,
}

// Owner, approver, basis and the terms are left out: they are operator and subject data, and a
// debug line must not carry them (invariant 20).
impl fmt::Debug for Engagement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engagement")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("starts", &self.starts)
            .field("expires", &self.expires)
            .field("modes", &self.modes)
            .field("subjects", &self.subjects.len())
            .field("file_hash", &self.file_hash.to_hex())
            .finish_non_exhaustive()
    }
}

impl Engagement {
    /// Parse and validate the exact bytes of `engagement.toml`. `key` makes the opaque subject
    /// ids.
    pub fn parse(bytes: &[u8], key: &SubjectKey) -> Result<Engagement, EngagementError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(EngagementError::bare(ErrorKind::TooLarge));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| EngagementError::bare(ErrorKind::NotUtf8))?;
        let src = Src { text };
        let root = DeTable::parse(text).map_err(|e| EngagementError {
            kind: ErrorKind::Syntax,
            path: String::new(),
            line: e.span().and_then(|s| line_of(text, s.start)),
        })?;
        let root = root.into_inner();
        let mut f = Fields::new(&root, "");

        let id_item = src.req(&mut f, "id")?;
        let id = src.engagement_id(id_item)?;
        let owner = src.free_text(src.req(&mut f, "owner")?, "owner", PARTY_MAX_CHARS)?;
        let approver = src.free_text(src.req(&mut f, "approver")?, "approver", PARTY_MAX_CHARS)?;
        let purpose = {
            let item = src.req(&mut f, "purpose")?;
            Purpose::from_code(src.str_of(item, "purpose")?)
                .ok_or_else(|| src.err_at(ErrorKind::InvalidValue, "purpose", item))?
        };
        let basis = src.free_text(src.req(&mut f, "basis")?, "basis", BASIS_MAX_CHARS)?;
        let starts = src.instant(src.req(&mut f, "starts")?, "starts")?;
        let expires_item = src.req(&mut f, "expires")?;
        let expires = src.instant(expires_item, "expires")?;
        if expires <= starts {
            return Err(src.err_at(ErrorKind::BadWindow, "expires", expires_item));
        }
        let modes = src.modes(src.req(&mut f, "modes")?)?;

        let redaction = match f.take("redaction") {
            None => Redaction::Standard,
            Some(item) => match src.str_of(item, "redaction")? {
                "strict" => Redaction::Strict,
                "standard" => Redaction::Standard,
                _ => return Err(src.err_at(ErrorKind::InvalidValue, "redaction", item)),
            },
        };
        let tlp = match f.take("tlp") {
            None => Tlp::Amber,
            Some(item) => Tlp::from_code(src.str_of(item, "tlp")?)
                .ok_or_else(|| src.err_at(ErrorKind::InvalidValue, "tlp", item))?,
        };
        let retention_days = match f.take("retention_days") {
            None => DEFAULT_RETENTION_DAYS,
            Some(item) => {
                if matches!(item.get_ref(), DeValue::Integer(i) if i.radix() != 10) {
                    return Err(src.err_at(ErrorKind::BadRetention, "retention_days", item));
                }
                let n = src.int_in(item, "retention_days", 1, i64::from(MAX_RETENTION_DAYS))?;
                u32::try_from(n)
                    .map_err(|_| src.err_at(ErrorKind::OutOfRange, "retention_days", item))?
            }
        };
        let allow_remote_sensitive_terms = match f.take("allow_remote_sensitive_terms") {
            None => false,
            Some(item) => src.bool_of(item, "allow_remote_sensitive_terms")?,
        };
        let subjects = src.subjects(src.req(&mut f, "subject")?, key)?;
        let agent_scope = src.agent_scope(f.take("agent_scope"), &modes)?;
        f.finish(&src)?;
        // The engagement id is written to every audit line, so it holds no term either.
        if subjects.iter().any(|s| id_reveals_term(&id, &s.terms)) {
            return Err(src.err_at(ErrorKind::IdRevealsTerm, "id", id_item));
        }

        Ok(Engagement {
            id,
            owner,
            approver,
            purpose,
            basis,
            starts,
            expires,
            modes,
            redaction,
            tlp,
            retention_days,
            allow_remote_sensitive_terms,
            subjects,
            agent_scope,
            subject_ids_stable: key.is_stable(),
            file_hash: Digest::sha256(bytes),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Sanitized operator text.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Sanitized operator text.
    pub fn approver(&self) -> &str {
        &self.approver
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Sanitized free text. It is data, never an instruction.
    pub fn basis(&self) -> &str {
        &self.basis
    }

    /// First active second, Unix time.
    pub fn starts(&self) -> u64 {
        self.starts
    }

    /// First second that is no longer active, Unix time.
    pub fn expires(&self) -> u64 {
        self.expires
    }

    /// The allowed modes, in the order of [`HuntMode::ALL`].
    pub fn modes(&self) -> &[HuntMode] {
        &self.modes
    }

    pub fn allows_mode(&self, mode: HuntMode) -> bool {
        self.modes.contains(&mode)
    }

    pub fn redaction(&self) -> Redaction {
        self.redaction
    }

    pub fn tlp(&self) -> Tlp {
        self.tlp
    }

    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    pub fn allow_remote_sensitive_terms(&self) -> bool {
        self.allow_remote_sensitive_terms
    }

    pub fn subjects(&self) -> &[Subject] {
        &self.subjects
    }

    /// What an agent may declare in a session (`[agent_scope]`, control ENG-06). The defaults
    /// apply when the file has no table.
    pub fn agent_scope(&self) -> &AgentScope {
        &self.agent_scope
    }

    /// The subject that a MODEL names (the `subject_id` of a hunt). The opaque id is looked for
    /// first. For a file from before the opaque ids, the label of a subject (`id` in the file, or
    /// `s1`, `s2`... by place) works too, except one that reveals a term: a model could only know
    /// such a label from a leak, so it is no name for it.
    pub fn subject(&self, id: &str) -> Option<&Subject> {
        self.subjects.iter().find(|s| s.id == id).or_else(|| {
            self.subjects
                .iter()
                .find(|s| s.label == id && !s.label_reveals_term)
        })
    }

    /// The subject that the OPERATOR names, in `monitors.toml`. Same as [`Engagement::subject`],
    /// and a label that reveals a term works too: the operator wrote that file and the label,
    /// so a monitor must keep running. No model input reaches this lookup.
    pub fn operator_subject(&self, reference: &str) -> Option<&Subject> {
        self.subjects
            .iter()
            .find(|s| s.id == reference)
            .or_else(|| self.subjects.iter().find(|s| s.label == reference))
    }

    /// Whether the subject ids are the same in every run (the key is stable). With a key that
    /// lasts one start only, they change at the next start.
    pub fn subject_ids_stable(&self) -> bool {
        self.subject_ids_stable
    }

    /// Fixed codes of what the operator should know about the ids: `subject_ids_change_on_restart`
    /// and `subject_label_like_term`. No text from the file.
    pub fn id_warnings(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.subject_ids_stable {
            out.push(WARN_IDS_PER_START);
        }
        if self.subjects.iter().any(|s| s.label_reveals_term) {
            out.push(WARN_LABEL_LIKE_TERM);
        }
        out
    }

    /// SHA-256 of the exact bytes that were parsed. For the audit trail.
    pub fn file_hash(&self) -> Digest {
        self.file_hash
    }

    /// Where the engagement stands at `now`, in Unix seconds.
    pub fn check(&self, now: u64) -> Validity {
        if now < self.starts {
            Validity::NotStarted {
                starts_in_secs: self.starts - now,
            }
        } else if now >= self.expires {
            Validity::Expired {
                expired_secs_ago: now - self.expires,
            }
        } else {
            Validity::Active {
                expires_in_secs: self.expires - now,
            }
        }
    }

    /// May this request run at `now`? Fixed limits come first, then the dates, the mode list,
    /// the subject and [`check_request`].
    ///
    /// `subject_id` is an id from this file. The grant says whether a human must approve the
    /// run.
    pub fn authorize(
        &self,
        now: u64,
        mode: HuntMode,
        subject_id: &str,
        intent: Intent,
    ) -> Result<Grant, Refusal> {
        self.authorize_with(now, mode, intent, || self.subject(subject_id))
    }

    /// [`Engagement::authorize`] for a subject that the operator named (a monitor). The subject
    /// is found with [`Engagement::operator_subject`]. Everything else is the same.
    pub fn authorize_operator(
        &self,
        now: u64,
        mode: HuntMode,
        subject_ref: &str,
        intent: Intent,
    ) -> Result<Grant, Refusal> {
        self.authorize_with(now, mode, intent, || self.operator_subject(subject_ref))
    }

    fn authorize_with<'a>(
        &'a self,
        now: u64,
        mode: HuntMode,
        intent: Intent,
        find: impl FnOnce() -> Option<&'a Subject>,
    ) -> Result<Grant, Refusal> {
        self.gate(now, mode, intent)?;
        let subject = find().ok_or(Refusal::UnknownSubject)?;
        check_request(mode, subject, intent)
    }

    /// The checks that need no subject: the fixed limit of the intent, the dates and the mode
    /// list, in that order. A declare runs them first, as any hunt does.
    fn gate(&self, now: u64, mode: HuntMode, intent: Intent) -> Result<(), Refusal> {
        if let Some(limit) = intent.fixed_limit() {
            return Err(Refusal::FixedLimit(limit));
        }
        match self.check(now) {
            Validity::NotStarted { .. } => return Err(Refusal::NotStarted),
            Validity::Expired { .. } => return Err(Refusal::Expired),
            Validity::Active { .. } => {}
        }
        if !self.allows_mode(mode) {
            return Err(Refusal::ModeNotAllowed);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- errors

/// What went wrong. Each has a stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    TooLarge,
    NotUtf8,
    /// Not valid TOML, including nesting over the parser's limit.
    Syntax,
    UnknownKey,
    MissingKey,
    WrongType,
    OutOfRange,
    InvalidValue,
    /// A control, bidi, zero-width or other invisible character in a term.
    ForbiddenChar,
    /// More items than the cap for that list.
    TooMany,
    /// An indicator value that is not a recognised indicator, a bin prefix or a handle.
    BadIndicator,
    /// A term with a 13 to 19 digit run that passes the Luhn check.
    CardNumber,
    /// A combining mark that the parser cannot normalize. Write the precomposed letter.
    NotNormalized,
    /// A `person` or `honeytoken` term that also appears in another subject.
    DuplicateTerm,
    /// The engagement id equals or contains a term of the file.
    IdRevealsTerm,
    /// `retention_days` written as a hex, octal or binary literal.
    BadRetention,
    /// Not a valid v3 onion address (shape, version or checksum).
    BadOnion,
    /// A `starts` or `expires` that is not a UTC date-time in the one allowed form.
    BadDate,
    /// `expires` is not after `starts`.
    BadWindow,
    DuplicateId,
    DuplicateMode,
    /// The same kind twice in `[agent_scope] kinds`.
    DuplicateKind,
    /// The same term twice in one kind of subject.
    DuplicateSubject,
    /// A term list or `person_basis` on a kind that does not have it.
    NotAllowedForKind,
    /// No free opaque id after the attempt cap (see `subject_id::free_id`). With the real
    /// MAC this cannot happen. The file is refused with a fixed code and never loops.
    SubjectIdUnavailable,
}

impl ErrorKind {
    pub fn code(self) -> &'static str {
        match self {
            ErrorKind::TooLarge => "engagement_too_large",
            ErrorKind::NotUtf8 => "engagement_not_utf8",
            ErrorKind::Syntax => "engagement_syntax",
            ErrorKind::UnknownKey => "engagement_unknown_key",
            ErrorKind::MissingKey => "engagement_missing_key",
            ErrorKind::WrongType => "engagement_wrong_type",
            ErrorKind::OutOfRange => "engagement_out_of_range",
            ErrorKind::InvalidValue => "engagement_invalid_value",
            ErrorKind::ForbiddenChar => "engagement_forbidden_char",
            ErrorKind::TooMany => "engagement_too_many",
            ErrorKind::BadIndicator => "engagement_bad_indicator",
            ErrorKind::CardNumber => "engagement_card_number",
            ErrorKind::NotNormalized => "engagement_not_normalized",
            ErrorKind::DuplicateTerm => "engagement_duplicate_term",
            ErrorKind::IdRevealsTerm => "engagement_id_reveals_term",
            ErrorKind::BadRetention => "engagement_bad_retention",
            ErrorKind::BadOnion => "engagement_bad_onion",
            ErrorKind::BadDate => "engagement_bad_date",
            ErrorKind::BadWindow => "engagement_bad_window",
            ErrorKind::DuplicateId => "engagement_duplicate_id",
            ErrorKind::DuplicateMode => "engagement_duplicate_mode",
            ErrorKind::DuplicateKind => "engagement_duplicate_kind",
            ErrorKind::DuplicateSubject => "engagement_duplicate_subject",
            ErrorKind::SubjectIdUnavailable => "engagement_subject_id_unavailable",
            ErrorKind::NotAllowedForKind => "engagement_not_allowed_for_kind",
        }
    }
}

/// Why an engagement file was rejected.
///
/// `path` names the field, for example `subject[1].names[0]`. It is built from fixed names and
/// indexes. An unknown key shows as `?`. `line` is 1-based when known. Nothing here is text
/// from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementError {
    kind: ErrorKind,
    path: String,
    line: Option<usize>,
}

impl EngagementError {
    fn bare(kind: ErrorKind) -> Self {
        Self {
            kind,
            path: String::new(),
            line: None,
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// Empty when the error is about the whole file.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn line(&self) -> Option<usize> {
        self.line
    }
}

impl fmt::Display for EngagementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        if !self.path.is_empty() {
            write!(f, " at {}", self.path)?;
        }
        if let Some(n) = self.line {
            write!(f, " (line {n})")?;
        }
        Ok(())
    }
}

impl std::error::Error for EngagementError {}

// ---------------------------------------------------------------- parsing

type Item<'i> = Spanned<DeValue<'i>>;

fn line_of(text: &str, offset: usize) -> Option<usize> {
    let head = text.as_bytes().get(..offset)?;
    Some(head.iter().filter(|b| **b == b'\n').count() + 1)
}

fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

/// The keys of one table, each handed out once. A key left over is an unknown key.
struct Fields<'a, 'i> {
    path: String,
    entries: Vec<Entry<'a, 'i>>,
}

struct Entry<'a, 'i> {
    key: &'a str,
    key_start: usize,
    value: &'a Item<'i>,
    taken: bool,
}

impl<'a, 'i> Fields<'a, 'i> {
    fn new(table: &'a DeTable<'i>, path: &str) -> Self {
        Fields {
            path: path.to_owned(),
            entries: table
                .iter()
                .map(|(k, v)| Entry {
                    key: k.get_ref().as_ref(),
                    key_start: k.span().start,
                    value: v,
                    taken: false,
                })
                .collect(),
        }
    }

    fn take(&mut self, key: &str) -> Option<&'a Item<'i>> {
        let e = self.entries.iter_mut().find(|e| !e.taken && e.key == key)?;
        e.taken = true;
        Some(e.value)
    }

    fn finish(self, src: &Src<'_>) -> Result<(), EngagementError> {
        match self.entries.iter().find(|e| !e.taken) {
            None => Ok(()),
            Some(e) => Err(src.err(
                ErrorKind::UnknownKey,
                &join(&self.path, "?"),
                Some(e.key_start),
            )),
        }
    }
}

struct Src<'t> {
    text: &'t str,
}

impl Src<'_> {
    fn err(&self, kind: ErrorKind, path: &str, at: Option<usize>) -> EngagementError {
        EngagementError {
            kind,
            path: path.to_owned(),
            line: at.and_then(|o| line_of(self.text, o)),
        }
    }

    fn err_at(&self, kind: ErrorKind, path: &str, item: &Item<'_>) -> EngagementError {
        self.err(kind, path, Some(item.span().start))
    }

    fn req<'a, 'i>(
        &self,
        f: &mut Fields<'a, 'i>,
        key: &str,
    ) -> Result<&'a Item<'i>, EngagementError> {
        f.take(key)
            .ok_or_else(|| self.err(ErrorKind::MissingKey, &join(&f.path, key), None))
    }

    fn str_of<'a>(&self, item: &'a Item<'_>, path: &str) -> Result<&'a str, EngagementError> {
        match item.get_ref() {
            DeValue::String(s) => Ok(s.as_ref()),
            _ => Err(self.err_at(ErrorKind::WrongType, path, item)),
        }
    }

    fn bool_of(&self, item: &Item<'_>, path: &str) -> Result<bool, EngagementError> {
        match item.get_ref() {
            DeValue::Boolean(b) => Ok(*b),
            _ => Err(self.err_at(ErrorKind::WrongType, path, item)),
        }
    }

    fn int_in(
        &self,
        item: &Item<'_>,
        path: &str,
        min: i64,
        max: i64,
    ) -> Result<i64, EngagementError> {
        let DeValue::Integer(i) = item.get_ref() else {
            return Err(self.err_at(ErrorKind::WrongType, path, item));
        };
        match i64::from_str_radix(i.as_str(), i.radix()) {
            Ok(n) if (min..=max).contains(&n) => Ok(n),
            _ => Err(self.err_at(ErrorKind::OutOfRange, path, item)),
        }
    }

    /// The items of an array, at most `cap` of them.
    fn list<'a, 'i>(
        &self,
        item: &'a Item<'i>,
        path: &str,
        cap: usize,
    ) -> Result<&'a [Item<'i>], EngagementError> {
        let DeValue::Array(a) = item.get_ref() else {
            return Err(self.err_at(ErrorKind::WrongType, path, item));
        };
        if a.len() > cap {
            return Err(self.err_at(ErrorKind::TooMany, path, item));
        }
        Ok(a)
    }

    fn engagement_id(&self, item: &Item<'_>) -> Result<String, EngagementError> {
        let s = self.str_of(item, "id")?;
        let ok = !s.is_empty()
            && s.len() <= ID_MAX_CHARS
            && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            // The id goes into every audit line, so it follows the id rule of the trail.
            && !looks_like_address(s);
        if ok {
            Ok(s.to_owned())
        } else {
            Err(self.err_at(ErrorKind::InvalidValue, "id", item))
        }
    }

    /// Free text is data. It is cut to the cap, sanitized as network text is, and kept.
    fn free_text(
        &self,
        item: &Item<'_>,
        path: &str,
        max_chars: usize,
    ) -> Result<String, EngagementError> {
        let s = self.str_of(item, path)?;
        if s.len() > max_chars.saturating_mul(4) || s.chars().count() > max_chars {
            return Err(self.err_at(ErrorKind::OutOfRange, path, item));
        }
        let clean = sanitize(s, sha256).text;
        let clean = clean.trim();
        if clean.is_empty() {
            return Err(self.err_at(ErrorKind::InvalidValue, path, item));
        }
        Ok(clean.to_owned())
    }

    fn modes(&self, item: &Item<'_>) -> Result<Vec<HuntMode>, EngagementError> {
        let list = self.list(item, "modes", HuntMode::ALL.len())?;
        if list.is_empty() {
            return Err(self.err_at(ErrorKind::InvalidValue, "modes", item));
        }
        let mut seen = [false; HuntMode::ALL.len()];
        for (i, m) in list.iter().enumerate() {
            let path = format!("modes[{i}]");
            let mode = HuntMode::from_code(self.str_of(m, &path)?)
                .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &path, m))?;
            let Some(pos) = HuntMode::ALL.iter().position(|x| *x == mode) else {
                return Err(self.err_at(ErrorKind::InvalidValue, &path, m));
            };
            if std::mem::replace(&mut seen[pos], true) {
                return Err(self.err_at(ErrorKind::DuplicateMode, &path, m));
            }
        }
        Ok(HuntMode::ALL
            .into_iter()
            .zip(seen)
            .filter_map(|(m, on)| on.then_some(m))
            .collect())
    }

    /// A UTC date-time as Unix seconds. The one allowed form is `YYYY-MM-DDTHH:MM:SSZ`.
    fn instant(&self, item: &Item<'_>, path: &str) -> Result<u64, EngagementError> {
        let DeValue::Datetime(dt) = item.get_ref() else {
            return Err(self.err_at(ErrorKind::BadDate, path, item));
        };
        let (Some(d), Some(t), Some(Offset::Z)) = (dt.date, dt.time, dt.offset) else {
            return Err(self.err_at(ErrorKind::BadDate, path, item));
        };
        let (Some(sec), None) = (t.second, t.nanosecond) else {
            return Err(self.err_at(ErrorKind::BadDate, path, item));
        };
        // The parsed value has lost the spelling. Check the text: one form only.
        let raw = self.text.get(item.span()).unwrap_or("");
        if !is_exact_instant(raw) {
            return Err(self.err_at(ErrorKind::BadDate, path, item));
        }
        let valid = (YEAR_MIN..=YEAR_MAX).contains(&d.year)
            && (1..=12).contains(&d.month)
            && d.day >= 1
            && d.day <= days_in_month(d.year, d.month)
            && t.hour < 24
            && t.minute < 60
            && sec < 60;
        if !valid {
            return Err(self.err_at(ErrorKind::BadDate, path, item));
        }
        unix_seconds(d.year, d.month, d.day, t.hour, t.minute, sec)
            .ok_or_else(|| self.err_at(ErrorKind::BadDate, path, item))
    }

    fn subjects(&self, item: &Item<'_>, key: &SubjectKey) -> Result<Vec<Subject>, EngagementError> {
        let list = self.list(item, "subject", MAX_SUBJECTS)?;
        if list.is_empty() {
            return Err(self.err_at(ErrorKind::InvalidValue, "subject", item));
        }
        let mut out: Vec<Subject> = Vec::with_capacity(list.len());
        let mut ids: BTreeSet<String> = BTreeSet::new();
        let mut opaque: BTreeSet<String> = BTreeSet::new();
        // Folded term to where it was seen: subject index, kind and field.
        let mut seen: BTreeMap<String, Vec<(usize, SubjectKind, TermField)>> = BTreeMap::new();
        let mut total = 0usize;
        for (n, entry) in list.iter().enumerate() {
            let path = format!("subject[{n}]");
            let DeValue::Table(table) = entry.get_ref() else {
                return Err(self.err_at(ErrorKind::WrongType, &path, entry));
            };
            let mut f = Fields::new(table, &path);

            let kind_path = join(&path, "kind");
            let kind_item = self.req(&mut f, "kind")?;
            let kind = SubjectKind::from_code(self.str_of(kind_item, &kind_path)?)
                .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &kind_path, kind_item))?;

            let explicit_id = f.take("id");
            let (id, id_at) = match explicit_id {
                Some(it) => {
                    let p = join(&path, "id");
                    let s = self.str_of(it, &p)?;
                    if !valid_subject_id(s) {
                        return Err(self.err_at(ErrorKind::InvalidValue, &p, it));
                    }
                    (s.to_owned(), it)
                }
                None => (format!("s{}", n + 1), entry),
            };
            if !ids.insert(id.clone()) {
                return Err(self.err_at(ErrorKind::DuplicateId, &join(&path, "id"), id_at));
            }

            let mut terms: Vec<Term> = Vec::new();
            for field in TermField::ALL {
                let Some(it) = f.take(field.key()) else {
                    continue;
                };
                let p = join(&path, field.key());
                if !kind.fields().contains(&field) {
                    return Err(self.err_at(ErrorKind::NotAllowedForKind, &p, it));
                }
                let values = self.list(it, &p, MAX_TERMS_PER_LIST)?;
                if values.is_empty() {
                    return Err(self.err_at(ErrorKind::InvalidValue, &p, it));
                }
                for (j, v) in values.iter().enumerate() {
                    let tp = format!("{p}[{j}]");
                    total += 1;
                    if total > MAX_TERMS_TOTAL {
                        return Err(self.err_at(ErrorKind::TooMany, &tp, v));
                    }
                    let (text, shape) = self.term(kind, field, v, &tp)?;
                    let places = seen.entry(fold_key(&text)).or_default();
                    for (other, other_kind, other_field) in places.iter() {
                        let sensitive = is_sensitive(kind) || is_sensitive(*other_kind);
                        if *other != n && sensitive {
                            return Err(self.err_at(ErrorKind::DuplicateTerm, &tp, v));
                        }
                        if *other_kind == kind && *other_field == field {
                            return Err(self.err_at(ErrorKind::DuplicateSubject, &tp, v));
                        }
                    }
                    places.push((n, kind, field));
                    terms.push(Term { field, text, shape });
                }
            }

            let person_basis = match (kind, f.take("person_basis")) {
                (SubjectKind::Person, Some(it)) => {
                    let p = join(&path, "person_basis");
                    Some(
                        PersonBasis::from_code(self.str_of(it, &p)?)
                            .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &p, it))?,
                    )
                }
                (SubjectKind::Person, None) => {
                    return Err(self.err(
                        ErrorKind::MissingKey,
                        &join(&path, "person_basis"),
                        Some(entry.span().start),
                    ));
                }
                (_, Some(it)) => {
                    return Err(self.err_at(
                        ErrorKind::NotAllowedForKind,
                        &join(&path, "person_basis"),
                        it,
                    ));
                }
                (_, None) => None,
            };
            f.finish(self)?;
            if terms.is_empty() {
                return Err(self.err_at(ErrorKind::MissingKey, &path, entry));
            }
            let label_reveals_term = explicit_id.is_some() && id_reveals_term(&id, &terms);
            let opaque_id = subject_id::free_id(
                &opaque,
                |attempt| subject_id::derive(key, kind, &terms, attempt),
                subject_id::MAX_ATTEMPTS,
            )
            .map_err(|k| self.err_at(k, &path, entry))?;
            opaque.insert(opaque_id.clone());
            out.push(Subject {
                id: opaque_id,
                label: id,
                label_explicit: explicit_id.is_some(),
                label_reveals_term,
                kind,
                terms,
                person_basis,
            });
        }
        Ok(out)
    }

    fn term(
        &self,
        kind: SubjectKind,
        field: TermField,
        item: &Item<'_>,
        path: &str,
    ) -> Result<(String, Option<IndicatorShape>), EngagementError> {
        let s = self.str_of(item, path)?;
        check_term(kind, field, s).map_err(|k| self.err_at(k, path, item))
    }
}

/// The term rules of the file for one value, shared with a declare (control ENG-06). On success
/// the stored text and the shape of an indicator. On failure the kind of error.
fn check_term(
    kind: SubjectKind,
    field: TermField,
    s: &str,
) -> Result<(String, Option<IndicatorShape>), ErrorKind> {
    // Cap the work before looking at characters.
    if s.len() > TERM_MAX_CHARS * 4 {
        return Err(ErrorKind::OutOfRange);
    }
    if s.chars().any(is_forbidden_char) {
        return Err(ErrorKind::ForbiddenChar);
    }
    if s.chars().any(is_combining_mark) {
        return Err(ErrorKind::NotNormalized);
    }
    // A term must be what the output sanitizer would leave alone. This catches the invisible
    // and format characters the list above does not name, and markup.
    if sanitize_without_blobs(s).text != s {
        return Err(ErrorKind::ForbiddenChar);
    }
    if has_card_number(s) && !is_digest_or_address(kind, s) {
        return Err(ErrorKind::CardNumber);
    }
    match field {
        TermField::Name | TermField::Value => {
            let n = s.chars().count();
            if !(TERM_MIN_CHARS..=TERM_MAX_CHARS).contains(&n) || s.trim() != s {
                return Err(ErrorKind::InvalidValue);
            }
            if kind == SubjectKind::Indicator {
                return match classify_indicator(s) {
                    Some(shape) => Ok((s.to_owned(), Some(shape))),
                    None => Err(ErrorKind::BadIndicator),
                };
            }
            Ok((s.to_owned(), None))
        }
        TermField::Domain => clean_domain(s)
            .map(|d| (d, None))
            .ok_or(ErrorKind::InvalidValue),
        TermField::Email => clean_email(s)
            .map(|e| (e, None))
            .ok_or(ErrorKind::InvalidValue),
        TermField::Onion => OnionAddress::parse(s)
            .map(|a| (a.host().to_owned(), None))
            .map_err(|_| ErrorKind::BadOnion),
    }
}

/// Kinds whose terms must not be repeated in another subject.
fn is_sensitive(kind: SubjectKind) -> bool {
    matches!(kind, SubjectKind::Person | SubjectKind::Honeytoken)
}

/// Lower case, with each run of white space made one space. Two spellings of one term meet here.
fn fold_key(text: &str) -> String {
    text.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Lower case letters and digits only. Compares an id with a term.
fn alnum_fold(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// The letters and digits of `text`, folded for the id check, in two spellings. The first drops
/// case, width and accents (`Zoë` is `zoe`, `Müller` is `muller`). The second first writes the
/// umlauts and `ß` out the German way (`ö` is `oe`, `ß` is `ss`), so `Müller` is also `mueller`
/// and `Strauß` is `strauss`.
fn id_forms(text: &str) -> [String; 2] {
    let written_out: String = text
        .chars()
        .flat_map(|c| match c {
            'ä' | 'Ä' => "ae".chars().collect::<Vec<_>>(),
            'ö' | 'Ö' => "oe".chars().collect(),
            'ü' | 'Ü' => "ue".chars().collect(),
            'ß' | 'ẞ' => "ss".chars().collect(),
            other => vec![other],
        })
        .collect();
    [text, written_out.as_str()].map(|t| {
        let (folded, _) = fold_with_origins(t);
        alnum_fold(&folded)
    })
}

/// An id equals one of the terms, or holds one of 4 or more characters, after case, accents and
/// the German spellings are folded (`muller-1` and `mueller-1` for `Müller`). It is a hint
/// check, not a guarantee: a part of a term (`jane` for `Jane Doe`), a nickname or another
/// spelling passes. The ids are written to the audit trail and shown in results, so an operator
/// should use ids that mean nothing (`s-001`). Generated ids (`s1`) hold no term and are not
/// checked.
fn id_reveals_term(id: &str, terms: &[Term]) -> bool {
    let ids = id_forms(id);
    terms.iter().any(|t| {
        id_forms(&t.text).iter().any(|whole| {
            !whole.is_empty()
                && ids.iter().any(|id| {
                    id == whole
                        || (whole.chars().count() >= ID_TERM_MIN_CHARS
                            && id.contains(whole.as_str()))
                })
        })
    })
}

/// Combining marks of the blocks a decomposed Latin letter uses. A term holding one is refused,
/// so the precomposed form is the only one that can be written (no NFC code is needed).
fn is_combining_mark(c: char) -> bool {
    matches!(
        u32::from(c),
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F
    )
}

fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// Any 13 to 19 digits in a row that pass the Luhn check. Spaces and hyphens may sit between the
/// digits. Both the whole run and each space-free group in it are tried, so `123 4111111111111111`
/// is found. A longer run is not a card number and is not tried.
fn has_card_number(s: &str) -> bool {
    fn card_like(d: &[u8]) -> bool {
        (CARD_MIN_DIGITS..=CARD_MAX_DIGITS).contains(&d.len()) && luhn_ok(d)
    }
    let mut run: Vec<u8> = Vec::new();
    let mut group: Vec<u8> = Vec::new();
    let mut found = false;
    for c in s.chars().chain(std::iter::once('\n')) {
        match c {
            '0'..='9' => {
                let d = c as u8 - b'0';
                run.push(d);
                group.push(d);
            }
            ' ' | '-' => {
                found |= card_like(&group);
                group.clear();
            }
            _ => {
                found |= card_like(&group) || card_like(&run);
                group.clear();
                run.clear();
            }
        }
    }
    found
}

/// An indicator value that is a hash, a key fingerprint or a wallet address. Such a value is long
/// hex or base58 text, and 13 to 19 digits in a row inside it are not a card number, even when
/// they pass the Luhn check (about one in ten does).
fn is_digest_or_address(kind: SubjectKind, s: &str) -> bool {
    kind == SubjectKind::Indicator
        && matches!(
            classify_indicator(s),
            Some(
                IndicatorShape::Ethereum
                    | IndicatorShape::Bitcoin
                    | IndicatorShape::Monero
                    | IndicatorShape::PgpFingerprint
                    | IndicatorShape::Md5
                    | IndicatorShape::Sha1
                    | IndicatorShape::Sha256
            )
        )
}

/// The shape of one indicator value, or `None`. The value must be exactly one indicator that
/// `core::indicators` finds, with nothing before or after it.
fn classify_indicator(s: &str) -> Option<IndicatorShape> {
    let found = extract_indicators(s);
    if let [one] = found.items.as_slice()
        && found.invalid.is_empty()
        && !found.truncated
        && one.count == 1
        && one.first_offset == 0
        && one.value.eq_ignore_ascii_case(s)
    {
        // A CVE id with sequence 0 is a typo, not an indicator.
        if one.kind == indicators::Kind::Cve && !cve_in_range(&one.value) {
            return None;
        }
        return Some(IndicatorShape::from_kind(one.kind));
    }
    // Something that starts like a CVE id and is not one (a year before 1999 or after 2099, a
    // short sequence) is a typo. It is not read as a handle.
    if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("cve-")) {
        return None;
    }
    let all_digits = s.bytes().all(|b| b.is_ascii_digit());
    if all_digits {
        return (BIN_MIN_DIGITS..=BIN_MAX_DIGITS)
            .contains(&s.len())
            .then_some(IndicatorShape::BinPrefix);
    }
    let handle = (HANDLE_MIN_CHARS..=HANDLE_MAX_CHARS).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    handle.then_some(IndicatorShape::Handle)
}

/// A CVE id (`CVE-YYYY-N...`) with a year of 1999 to 2099 and a sequence above 0. The year is
/// also bound by `core::indicators`; the first CVE ids are of 1999.
fn cve_in_range(id: &str) -> bool {
    let mut parts = id.split('-');
    let _prefix = parts.next();
    let year = parts.next().and_then(|y| y.parse::<u32>().ok());
    let seq = parts.next().and_then(|n| n.parse::<u64>().ok());
    matches!((year, seq), (Some(1999..=2099), Some(n)) if n > 0)
}

/// Exactly `YYYY-MM-DDTHH:MM:SSZ`, in this spelling.
fn is_exact_instant(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

fn sha256(data: &[u8]) -> [u8; 32] {
    *Digest::sha256(data).as_bytes()
}

fn valid_subject_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= SUBJECT_ID_MAX_CHARS
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Characters a term may not hold: control, white space other than a plain space, bidi
/// controls, zero-width and other invisible format characters, variation selectors, tag
/// characters, private use and non-characters.
fn is_forbidden_char(c: char) -> bool {
    if c.is_control() || (c.is_whitespace() && c != ' ') {
        return true;
    }
    matches!(
        u32::from(c),
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x180F
            | 0x2800
            | 0x3164
            | 0xE000..=0xF8FF
            | 0xFDD0..=0xFDEF
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFC
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xFFFE
            | 0xFFFF
            | 0xE0000..=0xE0FFF
            | 0xF0000..=0x10FFFF
    )
}

/// Lower case ASCII host name with at least two labels. Not `.onion`, not an IP-like name.
fn clean_domain(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > DOMAIN_MAX_BYTES || !s.is_ascii() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let ok_labels = labels.len() >= 2
        && labels.iter().all(|l| {
            let b = l.as_bytes();
            (1..=63).contains(&b.len())
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b.first() != Some(&b'-')
                && b.last() != Some(&b'-')
        });
    let tld = labels.last()?;
    if !ok_labels || *tld == "onion" || tld.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

/// Lower case `local@domain`. The local part is plain: letters, digits and `._%+-`.
fn clean_email(s: &str) -> Option<String> {
    if s.len() > EMAIL_MAX_BYTES || !s.is_ascii() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let (local, domain) = lower.split_once('@')?;
    let local_ok = (1..=EMAIL_LOCAL_MAX_BYTES).contains(&local.len())
        && local
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._%+-".contains(&c))
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..");
    if !local_ok {
        return None;
    }
    let domain = clean_domain(domain)?;
    Some(format!("{local}@{domain}"))
}

fn days_in_month(year: u16, month: u8) -> u8 {
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Unix seconds of a UTC date and time, by the days-from-civil method. The inputs are checked.
fn unix_seconds(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Option<u64> {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (i64::from(month) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    u64::try_from(secs).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_lengths_follow_the_leap_year_rule() {
        let cases = [
            (2027, 2, 28),
            (2028, 2, 29),
            (2100, 2, 28),
            (2000, 2, 29),
            (2027, 1, 31),
            (2027, 4, 30),
            (2027, 6, 30),
            (2027, 9, 30),
            (2027, 11, 30),
            (2027, 12, 31),
        ];
        for (y, m, want) in cases {
            assert_eq!(days_in_month(y, m), want, "{y}-{m}");
        }
    }

    #[test]
    fn civil_dates_convert_to_unix_seconds() {
        let cases = [
            ((2000, 1, 1, 0, 0, 0), Some(946_684_800)),
            ((2027, 1, 1, 0, 0, 0), Some(1_798_761_600)),
            ((2027, 4, 1, 0, 0, 0), Some(1_806_537_600)),
            ((2028, 2, 29, 12, 34, 56), Some(1_835_440_496)),
            ((2100, 12, 31, 23, 59, 59), Some(4_133_980_799)),
            ((1969, 12, 31, 23, 59, 59), None),
        ];
        for ((y, mo, d, h, mi, s), want) in cases {
            assert_eq!(unix_seconds(y, mo, d, h, mi, s), want, "{y}-{mo}-{d}");
        }
    }

    #[test]
    fn forbidden_characters_are_found() {
        // Both ends of every range the filter names, so a range cannot shrink unseen. The
        // sanitizer check in `term` is a second layer: this test looks at the filter alone.
        let ends: [(u32, u32); 30] = [
            (0x0, 0x1F),
            (0x7F, 0x9F),
            (0xA0, 0xA0),
            (0xAD, 0xAD),
            (0x600, 0x605),
            (0x61C, 0x61C),
            (0x6DD, 0x6DD),
            (0x70F, 0x70F),
            (0x890, 0x891),
            (0x8E2, 0x8E2),
            (0x180B, 0x180F),
            (0x200B, 0x200F),
            (0x2028, 0x202E),
            (0x2060, 0x206F),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xE000, 0xE000),
            (0xF8FF, 0xF8FF),
            (0xFDD0, 0xFDD0),
            (0xFDEF, 0xFDEF),
            (0xFE00, 0xFE00),
            (0xFE0F, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFF9, 0xFFFC),
            (0xFFFE, 0xFFFF),
            (0x110BD, 0x110BD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0000, 0xE0FFF),
        ];
        for (lo, hi) in ends {
            for u in [lo, hi] {
                let c = char::from_u32(u).expect("scalar value");
                assert!(is_forbidden_char(c), "{u:x}");
            }
        }
        for u in [0xF0000, 0xFFFFD, 0x100000, 0x10FFFF, 0x10FFFE] {
            let c = char::from_u32(u).expect("scalar value");
            assert!(is_forbidden_char(c), "{u:x}");
        }
        for c in [
            'a',
            'Z',
            '7',
            ' ',
            '-',
            '.',
            '@',
            'é',
            'ß',
            'Ж',
            '中',
            '\u{1f600}',
        ] {
            assert!(!is_forbidden_char(c), "{c}");
        }
    }
}
