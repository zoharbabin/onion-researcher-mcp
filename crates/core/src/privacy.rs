//! Query privacy ladder (plan 10.5, task P5-8).
//!
//! A search engine sees every query. This module says how far a search term may travel, and cuts
//! a term list down before it leaves. It reads no file and makes no request.
//!
//! # Destinations
//!
//! They are ordered by how much they expose the term, from the host outwards.
//!
//! | Destination | Meaning |
//! |---|---|
//! | [`Destination::Local`] | No request depends on the term. It is matched on pages and data the server already holds. |
//! | [`Destination::Catalog`] | The term may pick which catalog entries and hosts are visited. The term is in no request, but a host sees a visit that the term caused. |
//! | [`Destination::Remote`] | The term is in a request to a search engine. The operator reads it. |
//!
//! # Classes
//!
//! A class says how sensitive a term is. It comes from [`crate::engagement::remote_rule`], so the
//! rule of plan 10.5 step 4 has one home.
//!
//! | Class | Terms | Farthest destination |
//! |---|---|---|
//! | [`Class::Open`] | organization, brand, product, supplier, domain, own onion and indicator terms | `Remote` |
//! | [`Class::Sensitive`] | person names and emails, honeytokens and internal names | `Catalog`, or `Remote` when the engagement sets `allow_remote_sensitive_terms` |
//! | [`Class::Secret`] | every term in `secret_leak` mode | `Local`, whatever the engagement says |
//!
//! The more sensitive the class, the shorter the reach. An intent with a fixed limit (plan 8.3)
//! has no reach at all.
//!
//! # Cutting a term list
//!
//! [`plan_terms`] keeps the terms that may go to a destination and holds back the rest, each with
//! a typed reason ([`Held`]). A term goes to `Remote` only when it also passes the outbound
//! scanner ([`crate::outbound::scan_query`]) and does not contain another term of the engagement
//! that must stay nearer. When nothing is left, the caller has no query for that step and takes
//! the next one down the ladder.
//!
//! [`check_query`] does the same for a query that a person or a model typed: the query is refused
//! when it holds a protected term of the engagement (plan 9.3, last row). [`check_request_text`]
//! does it for the text of a request to a site: the path and query of a URL, or an argument. The
//! host is an onion address and is not a term, so the caller leaves it out.
//!
//! # Limits
//!
//! - A term is found in a query or another term by whole words, after lower case and with every
//!   mark that is not a letter or digit read as a space. A surname alone, an initial, a typo or a
//!   transliteration is not found.
//! - A query that holds no term of the engagement can still be about a person. This module
//!   cannot know it.
//! - In a free query, a honeytoken is protected like a `secret_leak` term, because that is the
//!   only mode that runs one. In a hunt, the mode decides.
//!
//! # Logs
//!
//! [`TermPlan::describe`] and [`QueryRefusal::code`] hold the mode, the subject id, the kind, the
//! class and counts, and never a term. A subject id cannot reveal a term (see
//! [`crate::engagement`]).

use crate::engagement::{
    Engagement, HuntMode, Intent, RemoteRule, Subject, SubjectKind, Term, TermField,
    may_send_remote, remote_rule,
};
use crate::json::{self, Obj};
use crate::matcher::{self, TermId, TermSet};
use crate::outbound;
use crate::sanitize;

/// Where a term may go. Ordered: `Local < Catalog < Remote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Destination {
    Local,
    Catalog,
    Remote,
}

impl Destination {
    pub const ALL: [Destination; 3] = [
        Destination::Local,
        Destination::Catalog,
        Destination::Remote,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Destination::Local => "local",
            Destination::Catalog => "catalog",
            Destination::Remote => "remote",
        }
    }
}

/// How sensitive a term is. Ordered: `Open < Sensitive < Secret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    Open,
    Sensitive,
    Secret,
}

impl Class {
    pub const fn code(self) -> &'static str {
        match self {
            Class::Open => "open",
            Class::Sensitive => "sensitive",
            Class::Secret => "secret",
        }
    }
}

/// The class of the terms of a subject of `kind` in `mode`.
pub fn class_of(mode: HuntMode, kind: SubjectKind) -> Class {
    match remote_rule(mode, kind) {
        RemoteRule::Free => Class::Open,
        RemoteRule::NeedsFlag => Class::Sensitive,
        RemoteRule::Never => Class::Secret,
    }
}

/// The farthest destination a term may reach, or `None` when the intent has a fixed limit and
/// the term may go nowhere. The engagement flag only matters for [`Class::Sensitive`].
pub fn reach(
    mode: HuntMode,
    intent: Intent,
    kind: SubjectKind,
    engagement: &Engagement,
) -> Option<Destination> {
    if intent.fixed_limit().is_some() {
        return None;
    }
    Some(reach_in_mode(mode, kind, engagement))
}

fn reach_in_mode(mode: HuntMode, kind: SubjectKind, engagement: &Engagement) -> Destination {
    if may_send_remote(mode, kind, engagement) {
        return Destination::Remote;
    }
    match class_of(mode, kind) {
        Class::Open => Destination::Remote,
        Class::Sensitive => Destination::Catalog,
        Class::Secret => Destination::Local,
    }
}

/// The nearest reach that any mode gives a term of this kind. A term in free text has no mode, so
/// the strictest mode that takes the kind decides.
fn kind_reach(kind: SubjectKind, engagement: &Engagement) -> Destination {
    HuntMode::ALL
        .into_iter()
        .filter(|m| m.subject_kinds().contains(&kind))
        .map(|m| reach_in_mode(m, kind, engagement))
        .min()
        .unwrap_or(Destination::Local)
}

/// Why a term was held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// The class of the term does not reach this destination.
    TooSensitive,
    /// The intent has a fixed limit.
    FixedLimit,
    /// The outbound scanner refused the term.
    Scanner(outbound::Refusal),
    /// The term holds another term of the engagement that must stay nearer.
    ContainsProtected,
}

impl Held {
    pub fn code(self) -> &'static str {
        match self {
            Held::TooSensitive => "too_sensitive",
            Held::FixedLimit => "fixed_limit",
            Held::Scanner(r) => r.code(),
            Held::ContainsProtected => "contains_protected",
        }
    }
}

/// What a call asks for: the engagement, the mode and intent of the hunt, and the subject.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub engagement: &'a Engagement,
    pub mode: HuntMode,
    pub intent: Intent,
    pub subject: &'a Subject,
}

/// What came of a request for one destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every term may go.
    All,
    /// Some terms may go. The rest were held back.
    Reduced,
    /// No term may go. The caller takes the next step of the ladder.
    Nothing,
}

impl Outcome {
    pub const fn code(self) -> &'static str {
        match self {
            Outcome::All => "all",
            Outcome::Reduced => "reduced",
            Outcome::Nothing => "nothing",
        }
    }
}

/// The terms that may go to `to`, and a reason for each that may not.
pub struct TermPlan<'a> {
    pub to: Destination,
    /// In the order of the subject.
    pub send: Vec<&'a Term>,
    pub held: Vec<Held>,
    mode: HuntMode,
    subject_id: String,
    kind: SubjectKind,
    reach: Option<Destination>,
}

impl TermPlan<'_> {
    pub fn outcome(&self) -> Outcome {
        if self.held.is_empty() {
            Outcome::All
        } else if self.send.is_empty() {
            Outcome::Nothing
        } else {
            Outcome::Reduced
        }
    }

    /// One line of JSON for the audit trail. It holds codes, the subject id and counts. It never
    /// holds a term.
    pub fn describe(&self) -> String {
        let mut s = String::with_capacity(256);
        let mut o = Obj::new(&mut s);
        json::push_string(o.key("mode"), self.mode.code());
        json::push_string(o.key("subject"), &self.subject_id);
        json::push_string(o.key("kind"), self.kind.code());
        json::push_string(o.key("class"), class_of(self.mode, self.kind).code());
        match self.reach {
            Some(r) => json::push_string(o.key("reach"), r.code()),
            None => json::push_string(o.key("reach"), "never"),
        }
        json::push_string(o.key("to"), self.to.code());
        json::push_string(o.key("outcome"), self.outcome().code());
        o.key("sent").push_str(&self.send.len().to_string());
        o.key("held").push_str(&self.held.len().to_string());
        let mut codes: Vec<&str> = self.held.iter().map(|h| h.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        json::push_strings(o.key("held_reasons"), codes);
        o.end();
        s
    }
}

/// Hangul and half-width fillers are letters to Unicode but draw nothing. As a separator they
/// are a gap, like the invisible marks that are not letters.
fn is_filler(c: char) -> bool {
    matches!(u32::from(c), 0x115f | 0x1160 | 0x3164 | 0xffa0)
}

/// Words of `text`: lower case, every mark that is not a letter or a digit is a gap. A pair of
/// spaces around the result lets a plain `contains` find whole words only.
fn words(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push(' ');
    let mut gap = true;
    for c in text.chars() {
        if c.is_alphanumeric() && !is_filler(c) {
            for l in c.to_lowercase() {
                out.push(l);
            }
            gap = false;
        } else if !gap {
            out.push(' ');
            gap = true;
        }
    }
    if !gap {
        out.push(' ');
    }
    out
}

/// The highest class among the terms of the engagement that sit nearer than `to` and appear in
/// `text`, leaving out the subject `skip`. `None` when no such term appears.
///
/// A term is found when any reader finds it. The word reader: lower case, every mark that is not
/// a letter or digit is a gap, whole words only. The hunt matcher ([`crate::matcher`]), so the
/// ladder holds at least what a hunt would find on a page: its folds (accents, fullwidth forms,
/// a short table of look-alike letters, white space), the name forms `Last First`, `Last, First`
/// and initials, and its boundary rules.
///
/// The readings, each with a test that shows what only it holds:
///
/// | Reading | Reader | Holds |
/// |---|---|---|
/// | sanitized text, marks deleted | word reader, matcher | a term that an invisible mark or a tag split (`Ja<ZWSP>ne`, `fal<b>con`) |
/// | raw text | word reader | a term inside something the sanitizer drops (`<jane example>`) |
/// | marks as spaces | matcher | a mark used as separator (`Jane<ZWSP>Example`) with folds and name forms |
/// | every non-letter, non-digit as a space | matcher | a joiner in swapped or folded order (`example\|jane`, `j.example`) |
/// | letters and digits run together, only when a mark is present | term words in order and reversed | a mark used both as separator and inside a word (`Jane<ZWSP>Exa<ZWSP>mple`). No folds, no word boundary. |
///
/// An invisible mark (see [`sanitize::is_hidden`]) can be a separator or sit inside a word, and a
/// reader cannot tell which. That is why the marks are read deleted, as spaces and run together.
fn protected_in(
    text: &str,
    to: Destination,
    engagement: &Engagement,
    declared: &[&Subject],
    skip: Option<&str>,
) -> Option<Class> {
    // The sanitizer keeps U+FE0F behind a non-ASCII letter, so every mark is deleted here first.
    let kept: String = text.chars().filter(|c| !sanitize::is_hidden(*c)).collect();
    let deleted = sanitize::sanitize_without_blobs(&kept).text;
    let hidden = kept.len() != text.len();
    let spaced =
        hidden.then(|| sanitize::sanitize_without_blobs(&sanitize::hidden_as_space(text)).text);
    let compact: Option<String> = hidden.then(|| {
        text.chars()
            .filter(|c| c.is_alphanumeric() && !sanitize::is_hidden(*c))
            .flat_map(char::to_lowercase)
            .collect()
    });
    // Every mark that is not a letter or digit as a space, so a visible joiner (`Example|Jane`,
    // `jose-garcia`, `j.example`) does not hide a swapped or folded name from the matcher.
    let punct: String = deleted
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    let punct = (punct != deleted).then_some(punct);
    // U+0001 never comes out of `words`, so a term cannot match across two readings.
    let hay = format!("{}\u{1}{}", words(&deleted), words(text));
    let mut found: Option<Class> = None;
    for subject in engagement.subjects().iter().chain(declared.iter().copied()) {
        if Some(subject.id()) == skip {
            continue;
        }
        let kind = subject.kind();
        let r = kind_reach(kind, engagement);
        if r >= to {
            continue;
        }
        let class = match r {
            Destination::Local => Class::Secret,
            _ => Class::Sensitive,
        };
        if found >= Some(class) {
            continue;
        }
        let hit = subject.terms().iter().any(|term| {
            let needle = words(term.text());
            (!needle.trim().is_empty() && hay.contains(&needle))
                || matcher_finds(kind, term, &deleted)
                || spaced
                    .as_deref()
                    .is_some_and(|t| matcher_finds(kind, term, t))
                || punct
                    .as_deref()
                    .is_some_and(|t| matcher_finds(kind, term, t))
                || compact
                    .as_deref()
                    .is_some_and(|c| compact_finds(&needle, c))
        });
        if hit {
            found = found.max(Some(class));
        }
    }
    found
}

/// True when the words of `needle` run together, in order or in reverse order, are in `compact`.
fn compact_finds(needle: &str, compact: &str) -> bool {
    let parts: Vec<&str> = needle.split_whitespace().collect();
    if parts.is_empty() {
        return false;
    }
    let forward: String = parts.iter().copied().collect();
    let reverse: String = parts.iter().rev().copied().collect();
    compact.contains(&forward) || compact.contains(&reverse)
}

/// The matcher kinds that read one term of a protected subject, most specific first. A person
/// name is a `PersonName` when it has a given and a family part. A honeytoken is read twice: as
/// exact bytes with no boundary, and as a name with folds and a boundary. Whatever else a
/// subject holds is read as a name.
fn matcher_kinds(subject: SubjectKind, term: &Term) -> Vec<matcher::Kind> {
    use matcher::Kind;
    match (subject, term.field()) {
        (SubjectKind::Person, TermField::Name) => vec![Kind::PersonName, Kind::Organization],
        (SubjectKind::Person, TermField::Email) => vec![Kind::Ioc, Kind::Organization],
        (SubjectKind::Honeytoken, _) => vec![Kind::Honeytoken, Kind::Organization],
        _ => vec![Kind::Organization],
    }
}

/// True when the hunt matcher finds `term` in `text`. A term the matcher cannot take (too short,
/// white space in a honeytoken, a single-word person name) is not found here: the word reader
/// still looks for it. A text the matcher cannot scan is read as a hit, so a failure never lets
/// a query through.
fn matcher_finds(subject: SubjectKind, term: &Term, text: &str) -> bool {
    matcher_kinds(subject, term).into_iter().any(|kind| {
        let one = matcher::Term {
            id: TermId(0),
            kind,
            text: term.text().to_owned(),
        };
        match TermSet::compile(&[one]) {
            Err(_) => false,
            Ok(set) => match set.scan(text) {
                Ok(found) => !found.matches.is_empty(),
                Err(_) => true,
            },
        }
    })
}

/// The terms of `req.subject` that may go to `to`.
///
/// A term goes when its class reaches `to` and, for `Remote`, the outbound scanner accepts it.
/// It is held back when it holds a term of another subject that must stay nearer (the strictest
/// mode that takes that subject's kind decides, as in [`check_query`]).
pub fn plan_terms<'a>(req: &Request<'a>, to: Destination) -> TermPlan<'a> {
    let r = reach(req.mode, req.intent, req.subject.kind(), req.engagement);
    let mut send = Vec::new();
    let mut held = Vec::new();
    for term in req.subject.terms() {
        let verdict = match r {
            None => Some(Held::FixedLimit),
            Some(max) if to > max => Some(Held::TooSensitive),
            Some(_) => {
                let scan = if to == Destination::Remote {
                    outbound::scan_query(term.text()).err().map(Held::Scanner)
                } else {
                    None
                };
                scan.or_else(|| {
                    protected_in(term.text(), to, req.engagement, &[], Some(req.subject.id()))
                        .map(|_| Held::ContainsProtected)
                })
            }
        };
        match verdict {
            Some(h) => held.push(h),
            None => send.push(term),
        }
    }
    TermPlan {
        to,
        send,
        held,
        mode: req.mode,
        subject_id: req.subject.id().to_owned(),
        kind: req.subject.kind(),
        reach: r,
    }
}

/// Why a typed query is refused. No variant holds text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryRefusal {
    /// The outbound scanner refused it.
    Scanner(outbound::Refusal),
    /// The query holds a term of the engagement that must stay nearer. The class is the highest
    /// one found. It is for the caller's decisions and tests: [`QueryRefusal::code`] is the same
    /// for every class, so a reply never says which kind of term matched.
    ProtectedTerm(Class),
}

/// The one code for a held term of any class (owner decision D2, 2026-12-12). Two codes would tell
/// a caller whether the term it hit is a person or a secret, which is a fact about the engagement.
pub const PROTECTED_TERM: &str = "protected_term";

impl QueryRefusal {
    pub fn code(self) -> &'static str {
        match self {
            QueryRefusal::Scanner(r) => r.code(),
            QueryRefusal::ProtectedTerm(_) => PROTECTED_TERM,
        }
    }
}

/// May this typed query go to `to`? A query for `Remote` goes through the outbound scanner first.
/// Then it is refused when it holds a term of the engagement whose reach is shorter than `to`.
pub fn check_query(
    query: &str,
    to: Destination,
    engagement: &Engagement,
) -> Result<(), QueryRefusal> {
    check_query_in(query, to, engagement, &[])
}

/// [`check_query`] with the subjects that an agent declared in this session (control ENG-06).
/// Their terms are protected like those of the file: a declared person name is held.
pub fn check_query_in(
    query: &str,
    to: Destination,
    engagement: &Engagement,
    declared: &[&Subject],
) -> Result<(), QueryRefusal> {
    if to == Destination::Remote {
        outbound::scan_query(query).map_err(QueryRefusal::Scanner)?;
    }
    match protected_in(query, to, engagement, declared, None) {
        Some(class) => Err(QueryRefusal::ProtectedTerm(class)),
        None => Ok(()),
    }
}

/// Most rounds of percent-decoding that [`check_request_text`] reads. A site decodes a path once
/// or, at most, twice. Text encoded more often than this is not read.
const MAX_DECODE_ROUNDS: usize = 3;

/// May this text go to a site? It is the path and query string of a URL.
/// The text is read as it is and after each round of percent-decoding (`jane%20example`,
/// `%6Aane`, `%E2%80%8B`, double encoding), so an escape cannot hide a term. Each reading is
/// judged as for a search query that goes to [`Destination::Remote`], with the same word reader
/// and matcher readings, so a term of the engagement that must stay nearer holds the text.
///
/// The outbound scanner is not run here: its length and entropy rules are for queries, and the
/// caller runs the scanner for URLs. The caller leaves the host out, because an onion address
/// is not a term.
pub fn check_request_text(text: &str, engagement: &Engagement) -> Result<(), QueryRefusal> {
    check_request_text_in(text, engagement, &[])
}

/// [`check_request_text`] with the subjects that an agent declared in this session.
pub fn check_request_text_in(
    text: &str,
    engagement: &Engagement,
    declared: &[&Subject],
) -> Result<(), QueryRefusal> {
    let mut current = text.to_owned();
    let mut found: Option<Class> = None;
    for _ in 0..=MAX_DECODE_ROUNDS {
        found = found.max(protected_in(
            &current,
            Destination::Remote,
            engagement,
            declared,
            None,
        ));
        let next = outbound::percent_decode(&current);
        if next == current {
            break;
        }
        current = next;
    }
    match found {
        Some(class) => Err(QueryRefusal::ProtectedTerm(class)),
        None => Ok(()),
    }
}
