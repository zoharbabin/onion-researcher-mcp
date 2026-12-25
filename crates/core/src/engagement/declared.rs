//! Subjects an agent declares in a session (control ENG-06, design (b) and (d) of
//! `plans/AGENT_DECLARED_SCOPE.md`).
//!
//! [`SessionScope`] holds the declared subjects of one session. The operator subjects stay in
//! the [`Engagement`], so a monitor, which reads only the file, never sees a declared one. Pure
//! code: the caller passes the time and the key, and holds one lock around [`SessionScope::declare`].
//!
//! # `declare`
//!
//! One call checks and inserts, so two parallel declares cannot take the same last slot. It takes
//! `&mut self`, makes every check first and changes the set only at its last line, so a refusal
//! at any step leaves the set as it was. The checks run in this order:
//!
//! | # | Check | Refusal |
//! |---|---|---|
//! | 1 | Fixed limit of the intent, dates, mode listed (as for any hunt) | [`Refusal`] codes |
//! | 2 | `[agent_scope] enabled` | `agent_scope_off` |
//! | 3 | The parent is a known subject | `unknown_subject` |
//! | 4 | Kind declarable and in `kinds`. Mode in `modes`. | `kind_not_declarable`, `mode_not_declarable` |
//! | 5 | Depth of the parent plus 1 is within `max_depth` | `depth_exceeded` |
//! | 6 | Each value passes the term rules of the file (same code as the file) | `declared_bad_value`, `declared_bad_indicator`, `declared_card_number`, `declared_not_normalized` |
//! | 7 | No value is flagged by the outbound secret scanner (hash, fingerprint, wallet and onion values exempt) | `declared_secret` |
//! | 8 | The id equals an existing subject: that subject is returned, no slot is used | none |
//! | 9 | No term is shared with another subject (see below) | `declared_duplicate_term` |
//! | 10 | Room under `max_subjects` and `max_per_24h` | `agent_scope_full` |
//! | 11 | [`check_request`] on the new subject (kind fits mode, shapes, person basis) | [`Refusal`] codes |
//! | 12 | The caller's own check of the new subject, for [`SessionScope::declare_with`] only (the server builds the hunt plan: matchable terms, organization nearby) | the code the caller gives |
//!
//! Row 6 maps the file's errors: a forbidden or combining character, or text the sanitizer would
//! change, is `declared_not_normalized`. A value of 1 character or more than 120, an untrimmed
//! value, or a value that no list of the kind takes, is `declared_bad_value`.
//!
//! Duplicate terms follow the two rules of the file. A term of a `person` or `honeytoken` subject
//! may not appear in any other subject, in either direction (`DuplicateTerm`). The same term may
//! not appear twice in one kind and list (`DuplicateSubject`). Both give the one code
//! `declared_duplicate_term`: the agent needs no more detail, and a second code would say more
//! about the operator's subjects. A value repeated inside one declare is the same rule.
//!
//! A refusal holds no value (the refusal types have no payload) and no text from the caller.
//!
//! # What the caller still does
//!
//! `declare` does not run the hunt. After it returns, the caller runs
//! [`SessionScope::authorize`] on the id, as for any hunt. A repeat of a declare returns the
//! existing subject whatever the room, so `authorize` is the check that applies to it.

use std::collections::BTreeMap;

use super::agent_scope::DeclareWhy;
use super::{
    Engagement, ErrorKind, Grant, HuntMode, Intent, PersonBasis, Refusal, Subject, SubjectKey,
    SubjectKind, TERM_MAX_CHARS, TERM_MIN_CHARS, Term, TermField, check_request, check_term,
    clean_domain, fold_key, is_digest_or_address, is_sensitive, subject_id,
};
use crate::hunt::PlanError;
use crate::outbound;

/// Most values in one declare.
pub const MAX_DECLARE_VALUES: usize = 10;
/// The window of `max_per_24h`, in seconds.
const WINDOW_SECS: u64 = 24 * 60 * 60;

/// Where a subject came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Listed in `engagement.toml`.
    Engagement,
    /// Declared by the agent in this session.
    AgentDeclared,
}

impl Origin {
    pub fn code(self) -> &'static str {
        match self {
            Origin::Engagement => "engagement",
            Origin::AgentDeclared => "agent_declared",
        }
    }
}

/// What the server records about a declared subject. The values are not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredInfo {
    parent: String,
    depth: u8,
    why: DeclareWhy,
    at: u64,
}

impl DeclaredInfo {
    /// The opaque id of the subject the lead came from.
    pub fn parent(&self) -> &str {
        &self.parent
    }

    /// 1 to 5. An operator subject is depth 0.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The agent's own claim.
    pub fn why(&self) -> DeclareWhy {
        self.why
    }

    /// Unix seconds of the declare.
    pub fn declared_at(&self) -> u64 {
        self.at
    }
}

struct Entry {
    subject: Subject,
    info: DeclaredInfo,
}

/// One declare. `values` are the raw strings of the agent.
///
/// `kind` is already parsed: a code that is no [`SubjectKind`] at all is for the caller to
/// refuse, as it refuses other bad arguments.
pub struct DeclareRequest<'a, S> {
    /// Unix seconds.
    pub now: u64,
    pub mode: HuntMode,
    pub intent: Intent,
    /// `subject_id` of the call: the subject the lead came from.
    pub parent: &'a str,
    pub kind: SubjectKind,
    pub why: DeclareWhy,
    /// 1 to [`MAX_DECLARE_VALUES`] values.
    pub values: &'a [S],
}

/// The subject a declare ended on.
#[derive(Debug)]
pub struct Placed<'a> {
    pub subject: &'a Subject,
    /// `Engagement` when the values equal an operator subject.
    pub origin: Origin,
    /// True when this call made the subject and used a slot.
    pub created: bool,
}

/// Why a declare is refused. No variant holds a value, so no refusal can echo one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclareRefusal {
    /// A refusal that any hunt can get: fixed limit, dates, mode list, an unknown parent, and
    /// the checks of [`check_request`] on the new subject.
    Limits(Refusal),
    /// The hunt plan of the new subject cannot be built: no matchable term, or a person with no
    /// organization of the operator nearby. The caller's own check gives it (row 12).
    Plan(PlanError),
    AgentScopeOff,
    KindNotDeclarable,
    ModeNotDeclarable,
    DepthExceeded,
    BadValue,
    BadIndicator,
    CardNumber,
    NotNormalized,
    Secret,
    DuplicateTerm,
    ScopeFull,
}

impl DeclareRefusal {
    /// The eleven codes that a declare adds. `unknown_subject` and the others of [`Refusal`] are
    /// not new.
    pub const NEW: [DeclareRefusal; 11] = [
        DeclareRefusal::AgentScopeOff,
        DeclareRefusal::KindNotDeclarable,
        DeclareRefusal::ModeNotDeclarable,
        DeclareRefusal::DepthExceeded,
        DeclareRefusal::BadValue,
        DeclareRefusal::BadIndicator,
        DeclareRefusal::CardNumber,
        DeclareRefusal::NotNormalized,
        DeclareRefusal::Secret,
        DeclareRefusal::DuplicateTerm,
        DeclareRefusal::ScopeFull,
    ];

    /// The reason code of the tool result.
    pub fn code(self) -> &'static str {
        match self {
            DeclareRefusal::Limits(r) => r.code(),
            DeclareRefusal::Plan(e) => e.code(),
            DeclareRefusal::AgentScopeOff => "agent_scope_off",
            DeclareRefusal::KindNotDeclarable => "kind_not_declarable",
            DeclareRefusal::ModeNotDeclarable => "mode_not_declarable",
            DeclareRefusal::DepthExceeded => "depth_exceeded",
            DeclareRefusal::BadValue => "declared_bad_value",
            DeclareRefusal::BadIndicator => "declared_bad_indicator",
            DeclareRefusal::CardNumber => "declared_card_number",
            DeclareRefusal::NotNormalized => "declared_not_normalized",
            DeclareRefusal::Secret => "declared_secret",
            DeclareRefusal::DuplicateTerm => "declared_duplicate_term",
            DeclareRefusal::ScopeFull => "agent_scope_full",
        }
    }
}

impl std::fmt::Display for DeclareRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for DeclareRefusal {}

/// The declared subjects of one session.
#[derive(Default)]
pub struct SessionScope {
    declared: Vec<Entry>,
}

impl std::fmt::Debug for SessionScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionScope {{ declared: {} }}", self.declared.len())
    }
}

impl SessionScope {
    pub fn new() -> SessionScope {
        SessionScope::default()
    }

    /// How many subjects were declared in this session.
    pub fn len(&self) -> usize {
        self.declared.len()
    }

    pub fn is_empty(&self) -> bool {
        self.declared.is_empty()
    }

    /// The declared subjects, in the order they were declared.
    pub fn declared(&self) -> impl Iterator<Item = (&Subject, &DeclaredInfo)> {
        self.declared.iter().map(|e| (&e.subject, &e.info))
    }

    /// What was recorded when the subject with this opaque id was declared.
    pub fn info(&self, id: &str) -> Option<&DeclaredInfo> {
        self.entry(id).map(|e| &e.info)
    }

    fn entry(&self, id: &str) -> Option<&Entry> {
        self.declared.iter().find(|e| e.subject.id == id)
    }

    /// New declared subjects in the 24 hours before `now`. One declared at `t` counts while
    /// `now` is before `t + 24 hours`.
    fn recent(&self, now: u64) -> usize {
        self.declared
            .iter()
            .filter(|e| e.info.at.saturating_add(WINDOW_SECS) > now)
            .count()
    }

    /// How many more subjects a declare could add now: the smaller room of `max_subjects` and
    /// `max_per_24h`, and 0 when `[agent_scope] enabled` is false.
    pub fn declared_left(&self, engagement: &Engagement, now: u64) -> usize {
        let scope = engagement.agent_scope();
        if !scope.enabled() {
            return 0;
        }
        let total = (scope.max_subjects() as usize).saturating_sub(self.declared.len());
        let window = (scope.max_per_24h() as usize).saturating_sub(self.recent(now));
        total.min(window)
    }

    /// The subject that a MODEL names (the `subject_id` of a hunt), with where it came from. The
    /// opaque id of an operator subject is looked for first, then a declared id, then the label
    /// of an operator subject (as [`Engagement::subject`] does).
    pub fn subject<'a>(
        &'a self,
        engagement: &'a Engagement,
        id: &str,
    ) -> Option<(&'a Subject, Origin)> {
        let operator = engagement.subject(id);
        if let Some(s) = operator.filter(|s| s.id == id) {
            return Some((s, Origin::Engagement));
        }
        if let Some(e) = self.entry(id) {
            return Some((&e.subject, Origin::AgentDeclared));
        }
        operator.map(|s| (s, Origin::Engagement))
    }

    /// [`Engagement::authorize`] over the operator and the declared subjects. A declared subject
    /// also needs a mode of `[agent_scope] modes`. The dates are checked on every call, so a
    /// declared subject stops working with the engagement.
    pub fn authorize(
        &self,
        engagement: &Engagement,
        now: u64,
        mode: HuntMode,
        subject_id: &str,
        intent: Intent,
    ) -> Result<Grant, Refusal> {
        engagement.gate(now, mode, intent)?;
        let (subject, origin) = self
            .subject(engagement, subject_id)
            .ok_or(Refusal::UnknownSubject)?;
        if origin == Origin::AgentDeclared && !engagement.agent_scope().allows_mode(mode) {
            return Err(Refusal::ModeNotAllowed);
        }
        check_request(mode, subject, intent)
    }

    /// Check a declare and, if every check passes, add the subject. See the module text for
    /// the order. `key` must be the key that made the subject ids of `engagement`.
    pub fn declare<'a, S: AsRef<str>>(
        &'a mut self,
        engagement: &'a Engagement,
        key: &SubjectKey,
        req: &DeclareRequest<'_, S>,
    ) -> Result<Placed<'a>, DeclareRefusal> {
        self.declare_with(engagement, key, req, |_| Ok(()))
    }

    /// [`SessionScope::declare`] with one more check of the new subject, row 12 of the table.
    /// `check` runs only for a subject that is about to be added, after every other check, so a
    /// refusal from it leaves the set as it was and uses no slot. It never runs for a repeat of a
    /// declare: the caller checks that subject as it checks any other.
    pub fn declare_with<'a, S: AsRef<str>>(
        &'a mut self,
        engagement: &'a Engagement,
        key: &SubjectKey,
        req: &DeclareRequest<'_, S>,
        check: impl FnOnce(&Subject) -> Result<(), DeclareRefusal>,
    ) -> Result<Placed<'a>, DeclareRefusal> {
        let scope = engagement.agent_scope();
        engagement
            .gate(req.now, req.mode, req.intent)
            .map_err(DeclareRefusal::Limits)?;
        if !scope.enabled() {
            return Err(DeclareRefusal::AgentScopeOff);
        }
        let (parent_id, parent_depth) = {
            let (parent, origin) = self
                .subject(engagement, req.parent)
                .ok_or(DeclareRefusal::Limits(Refusal::UnknownSubject))?;
            let depth = match origin {
                Origin::Engagement => 0,
                Origin::AgentDeclared => self.entry(&parent.id).map_or(0, |e| e.info.depth),
            };
            (parent.id.clone(), depth)
        };
        if !req.kind.is_declarable() || !scope.allows_kind(req.kind) {
            return Err(DeclareRefusal::KindNotDeclarable);
        }
        if !scope.allows_mode(req.mode) {
            return Err(DeclareRefusal::ModeNotDeclarable);
        }
        let depth = parent_depth.saturating_add(1);
        if depth > scope.max_depth() {
            return Err(DeclareRefusal::DepthExceeded);
        }
        let terms = build_terms(req.kind, req.values)?;
        let (id, existing) = self.place(engagement, req.kind, &terms, |attempt| {
            subject_id::derive(key, req.kind, &terms, attempt)
        })?;
        if existing {
            return self
                .subject(engagement, &id)
                .map(|(subject, origin)| Placed {
                    subject,
                    origin,
                    created: false,
                })
                .ok_or(DeclareRefusal::ScopeFull);
        }
        if self.shares_a_term(engagement, req.kind, &terms) {
            return Err(DeclareRefusal::DuplicateTerm);
        }
        if self.declared_left(engagement, req.now) == 0 {
            return Err(DeclareRefusal::ScopeFull);
        }
        let subject = Subject {
            label: id.clone(),
            id,
            label_explicit: false,
            label_reveals_term: false,
            kind: req.kind,
            terms,
            person_basis: (req.kind == SubjectKind::Person).then_some(PersonBasis::AgentDeclared),
        };
        check_request(req.mode, &subject, req.intent).map_err(DeclareRefusal::Limits)?;
        check(&subject)?;
        // Every check has passed. Nothing above changed the set, and nothing below can fail.
        self.declared.push(Entry {
            subject,
            info: DeclaredInfo {
                parent: parent_id,
                depth,
                why: req.why,
                at: req.now,
            },
        });
        match self.declared.last() {
            Some(e) => Ok(Placed {
                subject: &e.subject,
                origin: Origin::AgentDeclared,
                created: true,
            }),
            None => Err(DeclareRefusal::ScopeFull),
        }
    }

    /// The id for the new terms and whether it names a subject that already exists with the same
    /// kind and terms. An id that an existing subject has with other terms (a 40-bit collision)
    /// takes the next attempt, as the loader does for the file.
    fn place(
        &self,
        engagement: &Engagement,
        kind: SubjectKind,
        terms: &[Term],
        make: impl Fn(u32) -> String,
    ) -> Result<(String, bool), DeclareRefusal> {
        for attempt in 0..subject_id::MAX_ATTEMPTS {
            let id = make(attempt);
            let found = engagement
                .subjects
                .iter()
                .chain(self.declared.iter().map(|e| &e.subject))
                .find(|s| s.id == id);
            match found {
                None => return Ok((id, false)),
                Some(s) if same_content(s, kind, terms) => return Ok((id, true)),
                Some(_) => {}
            }
        }
        // No free id after the cap: there is no room for a new subject.
        Err(DeclareRefusal::ScopeFull)
    }

    /// The duplicate-term rules of the file, against every operator and declared subject.
    fn shares_a_term(&self, engagement: &Engagement, kind: SubjectKind, terms: &[Term]) -> bool {
        // Folded term to the subjects that have it: kind and list.
        let mut theirs: BTreeMap<String, Vec<(SubjectKind, TermField)>> = BTreeMap::new();
        for s in engagement
            .subjects
            .iter()
            .chain(self.declared.iter().map(|e| &e.subject))
        {
            for t in &s.terms {
                theirs
                    .entry(fold_key(&t.text))
                    .or_default()
                    .push((s.kind, t.field));
            }
        }
        terms.iter().any(|t| {
            theirs.get(&fold_key(&t.text)).is_some_and(|places| {
                places.iter().any(|(other_kind, other_field)| {
                    is_sensitive(kind)
                        || is_sensitive(*other_kind)
                        || (*other_kind == kind && *other_field == t.field)
                })
            })
        })
    }
}

/// Same kind and same terms, as the id sees them: lower case, white space collapsed, any order.
fn same_content(subject: &Subject, kind: SubjectKind, terms: &[Term]) -> bool {
    let fold = |ts: &[Term]| {
        let mut v: Vec<(TermField, String)> =
            ts.iter().map(|t| (t.field, fold_key(&t.text))).collect();
        v.sort_unstable();
        v
    };
    subject.kind == kind && fold(&subject.terms) == fold(terms)
}

/// The list of the kind that takes this value, by its shape (design (b), "Values to term
/// lists"). `None` for a kind an agent cannot declare.
fn field_for(kind: SubjectKind, value: &str) -> Option<TermField> {
    match kind {
        SubjectKind::Organization | SubjectKind::Brand | SubjectKind::Supplier => {
            Some(if clean_domain(value).is_some() {
                TermField::Domain
            } else {
                TermField::Name
            })
        }
        SubjectKind::Product => Some(TermField::Name),
        SubjectKind::Domain => Some(TermField::Domain),
        SubjectKind::Indicator => Some(TermField::Value),
        SubjectKind::Person => Some(if value.contains('@') {
            TermField::Email
        } else {
            TermField::Name
        }),
        SubjectKind::OwnOnion | SubjectKind::Honeytoken => None,
    }
}

fn refusal_for(kind: ErrorKind) -> DeclareRefusal {
    match kind {
        ErrorKind::BadIndicator => DeclareRefusal::BadIndicator,
        ErrorKind::CardNumber => DeclareRefusal::CardNumber,
        ErrorKind::ForbiddenChar | ErrorKind::NotNormalized => DeclareRefusal::NotNormalized,
        _ => DeclareRefusal::BadValue,
    }
}

/// Rows 6 and 7 of the table: the term rules of the file for every value, then the secret
/// scanner for every value. A value repeated in one declare is a duplicate term.
fn build_terms<S: AsRef<str>>(
    kind: SubjectKind,
    values: &[S],
) -> Result<Vec<Term>, DeclareRefusal> {
    if values.is_empty() || values.len() > MAX_DECLARE_VALUES {
        return Err(DeclareRefusal::BadValue);
    }
    let mut terms: Vec<Term> = Vec::with_capacity(values.len());
    for v in values {
        let v = v.as_ref();
        // Cap the work before looking at characters, then the length of the schema.
        if v.len() > TERM_MAX_CHARS * 4
            || !(TERM_MIN_CHARS..=TERM_MAX_CHARS).contains(&v.chars().count())
        {
            return Err(DeclareRefusal::BadValue);
        }
        let field = field_for(kind, v).ok_or(DeclareRefusal::KindNotDeclarable)?;
        let (text, shape) = check_term(kind, field, v).map_err(refusal_for)?;
        terms.push(Term { field, text, shape });
    }
    for t in &terms {
        if !secret_exempt(kind, t) && outbound::scan_query(&t.text).is_err() {
            return Err(DeclareRefusal::Secret);
        }
    }
    let mut seen: Vec<(TermField, String)> = Vec::with_capacity(terms.len());
    for t in &terms {
        let key = (t.field, fold_key(&t.text));
        if seen.contains(&key) {
            return Err(DeclareRefusal::DuplicateTerm);
        }
        seen.push(key);
    }
    Ok(terms)
}

/// A hash, key fingerprint, wallet address or onion address is long and looks random on
/// purpose. The shape check of the file already proved what it is.
///
/// This is no proof that the value is a real service. The onion label is public (a 32-byte key, a
/// checksum and a version), so any 32 bytes can be made to pass as a valid v3 address with a
/// computed checksum. The sha256 and md5 exemption has the same bypass. It does no harm: a
/// declared term is matched and never dialed.
fn secret_exempt(kind: SubjectKind, term: &Term) -> bool {
    is_digest_or_address(kind, &term.text) || term.shape == Some(super::IndicatorShape::Onion)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["brand_exposure"]

[[subject]]
kind = "organization"
names = ["Example Corp"]
"#;

    fn term(text: &str) -> Term {
        Term {
            field: TermField::Name,
            text: text.to_owned(),
            shape: None,
        }
    }

    fn declared(id: &str, name: &str) -> Entry {
        let mut subject = Subject::for_test(id, SubjectKind::Organization, None);
        subject.terms = vec![term(name)];
        Entry {
            subject,
            info: DeclaredInfo {
                parent: "s-0000000000".to_owned(),
                depth: 1,
                why: DeclareWhy::Other,
                at: 0,
            },
        }
    }

    /// A 40-bit collision cannot be built from outside, so the attempts are driven by a `make`
    /// that gives chosen ids.
    #[test]
    fn an_id_that_another_subject_has_takes_the_next_attempt() {
        let e = Engagement::parse(FILE.as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
        let mut set = SessionScope::new();
        set.declared.push(declared("s-0000000001", "Alpha Org"));
        let make = |attempt: u32| format!("s-000000000{}", attempt + 1);
        let org = SubjectKind::Organization;

        // Other terms with a taken id: the next id, not the existing subject.
        let beta = [term("Beta Org")];
        assert_eq!(
            set.place(&e, org, &beta, make),
            Ok(("s-0000000002".to_owned(), false))
        );
        // The same terms (case and spacing do not count): the existing subject, at attempt 0.
        let alpha = [term("ALPHA   org")];
        assert_eq!(
            set.place(&e, org, &alpha, make),
            Ok(("s-0000000001".to_owned(), true))
        );
        // The same terms of another kind are another subject.
        assert_eq!(
            set.place(&e, SubjectKind::Brand, &alpha, make),
            Ok(("s-0000000002".to_owned(), false))
        );
        // Two taken ids in a row: the third.
        set.declared.push(declared("s-0000000002", "Gamma Org"));
        assert_eq!(
            set.place(&e, org, &beta, make),
            Ok(("s-0000000003".to_owned(), false))
        );
        // An operator subject holds an id too.
        let operator_id = e.subjects()[0].id.clone();
        assert_eq!(
            set.place(&e, org, &beta, |a| if a == 0 {
                operator_id.clone()
            } else {
                "s-00000000ff".to_owned()
            }),
            Ok(("s-00000000ff".to_owned(), false))
        );
        // No free id in the cap: no room, never a loop.
        assert_eq!(
            set.place(&e, org, &beta, |_| "s-0000000001".to_owned()),
            Err(DeclareRefusal::ScopeFull)
        );
    }
}
