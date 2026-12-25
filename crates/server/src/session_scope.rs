//! The subjects an agent declares in one session (control ENG-06, design (b) to (d) of
//! `plans/AGENT_DECLARED_SCOPE.md`).
//!
//! The set lives in `mcp` memory and nowhere else (invariant 10). `watch` never sees it: it reads
//! `engagement.toml` only. [`SessionState`] holds one lock around everything that a declare
//! changes: the room check and the insert of the core set, the provenance of the new subject, and
//! the bounded set of finding ids. Two parallel declares cannot take the same last slot.
//!
//! | Kept | Form |
//! |---|---|
//! | the declared subjects | the core [`SessionScope`]: terms in memory only, never printed |
//! | `finding_ref` | `none`, `this_session` or `unknown`, checked against the newest [`MAX_FINDING_IDS`] finding ids this server returned |
//! | the note | a MAC prefix under [`NoteKey`], never the text |
//!
//! A refusal changes nothing. No value of the agent is in any refusal, log line or audit line.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use onion_researcher_core::audit::Sealed;
use onion_researcher_core::engagement::{
    DeclareRefusal, DeclareRequest, DeclareWhy, DeclaredInfo, Engagement, Grant, HuntMode, Intent,
    NoteKey, Origin, Refusal, SealError, SealKey, SealPlain, SealPosition, SessionScope, Subject,
    SubjectKey, SubjectKind,
};
use onion_researcher_core::hunt::{Plan, modes_for_subject};
use onion_researcher_core::privacy::{self, Destination, QueryRefusal};
use onion_researcher_core::sanitize::sanitize_without_blobs;
use serde_json::{Value, json};

use crate::hex::random_array;
use crate::state_store::load_root_key;

/// Finding ids kept for `finding_ref`: the newest ones. An older id reads as `unknown`.
pub const MAX_FINDING_IDS: usize = 1000;
/// Longest note, in characters, after the sanitizer.
pub const MAX_NOTE_CHARS: usize = 200;

/// The keys of a session. With a readable state key they are stable: the same subject has the
/// same id and the same note MAC in every run, and the sealed copy of the values (P8-11) can be
/// opened later. Without one the subject and note keys are random for this start, and there is no
/// seal key: no copy is written.
pub struct SessionKeys {
    pub subject: SubjectKey,
    pub note: NoteKey,
    pub seal: Option<SealKey>,
}

impl SessionKeys {
    /// Reads the state key at `key_file`. `None` only if the system gives no random bytes.
    pub fn load(key_file: &Path) -> Option<SessionKeys> {
        if let Ok(root) = load_root_key(key_file)
            && let (Some(subject), Some(note), Some(seal)) = (
                SubjectKey::from_root(&root),
                NoteKey::from_root(&root),
                SealKey::from_root(&root),
            )
        {
            return Some(SessionKeys {
                subject,
                note,
                seal: Some(seal),
            });
        }
        Some(SessionKeys {
            subject: SubjectKey::per_start(random_array::<32>().ok()?),
            note: NoteKey::per_start(random_array::<32>().ok()?),
            seal: None,
        })
    }
}

/// Whether the finding that a declare names was returned by this server in this session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingRef {
    /// The declare names no finding.
    None,
    /// The id is in the bounded set of ids this server returned.
    ThisSession,
    /// The id is not in the set. Tagged, not refused.
    Unknown,
}

impl FindingRef {
    pub fn code(self) -> &'static str {
        match self {
            FindingRef::None => "none",
            FindingRef::ThisSession => "this_session",
            FindingRef::Unknown => "unknown",
        }
    }
}

/// What the server recorded about a declare, besides what the core set holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub finding_ref: FindingRef,
    /// The MAC prefix of the sanitized note. The note itself is not kept.
    pub note_mac: Option<String>,
}

/// One declare, as the tool parsed it. The values are the agent's raw strings.
pub struct DeclareInput<'a> {
    pub now: u64,
    pub mode: HuntMode,
    pub intent: Intent,
    /// The `subject_id` of the call.
    pub parent: &'a str,
    pub kind: SubjectKind,
    pub why: DeclareWhy,
    pub values: &'a [String],
    /// A 32 character lower case hex id, already checked for its shape.
    pub finding_id: Option<&'a str>,
    pub note: Option<&'a str>,
}

/// What the `subject_declared` audit line of a new subject says. Ids, codes, a depth and the note
/// MAC prefix: the values and the note text are not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredRecord {
    pub parent: String,
    pub depth: u8,
    /// How many values the declare held. A count only.
    pub values: u8,
    pub why: DeclareWhy,
    pub finding_ref: FindingRef,
    pub note_mac: Option<String>,
}

/// The subject a call ended on, as a copy that the caller may use with no lock held.
#[derive(Debug)]
pub struct Resolved {
    pub subject: Subject,
    pub origin: Origin,
    pub created: bool,
    /// Set when this call made the subject. A repeat of a declare returns `None`: its line was
    /// written the first time.
    pub record: Option<DeclaredRecord>,
}

#[derive(Default)]
struct Inner {
    scope: SessionScope,
    provenance: BTreeMap<String, Provenance>,
    /// Oldest first.
    findings: VecDeque<String>,
}

pub struct SessionState {
    keys: SessionKeys,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionState(..)")
    }
}

impl SessionState {
    pub fn new(keys: SessionKeys) -> SessionState {
        SessionState {
            keys,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// The `sealed` field for the `subject_declared` line of `subject`, written at chain position
    /// `seq` of session `session` (P8-11). Only with a stable key: otherwise [`Sealed::None`].
    /// The audit log calls this under its own lock, so `seq` is the position of the line.
    pub fn seal_copy(&self, subject: &Subject, session: &str, seq: u64) -> Sealed {
        let Some(key) = &self.keys.seal else {
            return Sealed::None;
        };
        let Ok(nonce) = random_array::<24>() else {
            return Sealed::None;
        };
        let at = SealPosition {
            session,
            subject: subject.id(),
            seq,
        };
        match key.seal(&at, &SealPlain::of(subject), nonce) {
            Ok(token) => Sealed::copy(token).unwrap_or(Sealed::None),
            Err(SealError::TooLarge) => Sealed::TooLarge,
            Err(_) => Sealed::None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks a declare and adds the subject, in one step under one lock. A repeat of a declare
    /// returns the existing subject and uses no slot.
    pub fn declare(
        &self,
        engagement: &Engagement,
        input: &DeclareInput<'_>,
    ) -> Result<Resolved, DeclareRefusal> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let req = DeclareRequest {
            now: input.now,
            mode: input.mode,
            intent: input.intent,
            parent: input.parent,
            kind: input.kind,
            why: input.why,
            values: input.values,
        };
        // The hunt plan of the new subject is part of the declare: a subject whose terms the mode
        // cannot match, or a person with no organization of the operator nearby, is refused
        // before it takes a slot.
        let placed = inner
            .scope
            .declare_with(engagement, &self.keys.subject, &req, |subject| {
                Plan::new(input.mode, engagement, subject)
                    .map(drop)
                    .map_err(DeclareRefusal::Plan)
            })?;
        let mut resolved = Resolved {
            subject: placed.subject.clone(),
            origin: placed.origin,
            created: placed.created,
            record: None,
        };
        if resolved.created {
            let finding_ref = match input.finding_id {
                None => FindingRef::None,
                Some(id) if inner.findings.iter().any(|f| f == id) => FindingRef::ThisSession,
                Some(_) => FindingRef::Unknown,
            };
            let note_mac = input
                .note
                .map(clean_note)
                .filter(|n| !n.is_empty())
                .map(|n| self.keys.note.mac_prefix(&n));
            resolved.record = inner
                .scope
                .info(resolved.subject.id())
                .map(|info| DeclaredRecord {
                    parent: info.parent().to_owned(),
                    depth: info.depth(),
                    values: u8::try_from(input.values.len()).unwrap_or(u8::MAX),
                    why: info.why(),
                    finding_ref,
                    note_mac: note_mac.clone(),
                });
            inner.provenance.insert(
                resolved.subject.id().to_owned(),
                Provenance {
                    finding_ref,
                    note_mac,
                },
            );
        }
        Ok(resolved)
    }

    /// The subject that a model names, with where it came from.
    pub fn find(&self, engagement: &Engagement, id: &str) -> Option<(Subject, Origin)> {
        let guard = self.lock();
        guard
            .scope
            .subject(engagement, id)
            .map(|(s, o)| (s.clone(), o))
    }

    /// [`SessionScope::authorize`], and a copy of the subject it found.
    pub fn resolve(
        &self,
        engagement: &Engagement,
        now: u64,
        mode: HuntMode,
        subject_id: &str,
        intent: Intent,
    ) -> Result<(Subject, Origin, Grant), Refusal> {
        let guard = self.lock();
        let grant = guard
            .scope
            .authorize(engagement, now, mode, subject_id, intent)?;
        let (subject, origin) = guard
            .scope
            .subject(engagement, subject_id)
            .ok_or(Refusal::UnknownSubject)?;
        Ok((subject.clone(), origin, grant))
    }

    /// Remembers the ids of findings this server returned. Only the newest
    /// [`MAX_FINDING_IDS`] stay, and an id that is already known keeps its place.
    pub fn note_findings<'a>(&self, ids: impl IntoIterator<Item = &'a str>) {
        let mut guard = self.lock();
        for id in ids {
            if guard.findings.iter().any(|f| f == id) {
                continue;
            }
            if guard.findings.len() >= MAX_FINDING_IDS {
                guard.findings.pop_front();
            }
            guard.findings.push_back(id.to_owned());
        }
    }

    /// What the server recorded when it made this declared subject.
    pub fn provenance(&self, id: &str) -> Option<Provenance> {
        self.lock().provenance.get(id).cloned()
    }

    /// How many more subjects a declare could add now (`onion_status` `declared_left`).
    pub fn declared_left(&self, engagement: &Engagement, now: u64) -> usize {
        self.lock().scope.declared_left(engagement, now)
    }

    /// Copies of the declared subjects, for the protected-term checks.
    fn declared_subjects(&self) -> Vec<Subject> {
        self.lock()
            .scope
            .declared()
            .map(|(s, _)| s.clone())
            .collect()
    }

    /// May this typed query go to `to`? As [`privacy::check_query`], with the terms that an agent
    /// declared in this session protected too (ENG-04).
    pub fn check_query(
        &self,
        query: &str,
        to: Destination,
        engagement: &Engagement,
    ) -> Result<(), QueryRefusal> {
        let declared = self.declared_subjects();
        let refs: Vec<&Subject> = declared.iter().collect();
        privacy::check_query_in(query, to, engagement, &refs)
    }

    /// May this path and query string go to a site? As [`privacy::check_request_text`], with the
    /// declared terms protected too.
    pub fn check_request_text(
        &self,
        text: &str,
        engagement: &Engagement,
    ) -> Result<(), QueryRefusal> {
        let declared = self.declared_subjects();
        let refs: Vec<&Subject> = declared.iter().collect();
        privacy::check_request_text_in(text, engagement, &refs)
    }

    /// The declared subjects as `{id, kind, modes, origin}`, in the order they were declared.
    pub fn status_entries(&self, engagement: &Engagement) -> Vec<Value> {
        let guard = self.lock();
        let scope = engagement.agent_scope();
        guard
            .scope
            .declared()
            .map(|(s, _): (&Subject, &DeclaredInfo)| {
                let modes: Vec<&str> = modes_for_subject(engagement, s)
                    .into_iter()
                    .filter(|m| scope.allows_mode(*m))
                    .map(HuntMode::code)
                    .collect();
                json!({
                    "id": s.id(),
                    "kind": s.kind().code(),
                    "modes": modes,
                    "origin": Origin::AgentDeclared.code(),
                })
            })
            .collect()
    }
}

/// The note as the server keeps it: through the output sanitizer, then at most
/// [`MAX_NOTE_CHARS`] characters.
fn clean_note(note: &str) -> String {
    sanitize_without_blobs(note)
        .text
        .chars()
        .take(MAX_NOTE_CHARS)
        .collect()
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

[agent_scope]
max_subjects = 3
max_per_24h = 3

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#;
    const NOW: u64 = 1_800_000_000;

    fn keys() -> SessionKeys {
        SessionKeys {
            subject: SubjectKey::stable([7; 32]),
            note: NoteKey::per_start([9; 32]),
            seal: None,
        }
    }

    fn engagement() -> Engagement {
        Engagement::parse(FILE.as_bytes(), &SubjectKey::stable([7; 32])).unwrap()
    }

    fn input<'a>(
        parent: &'a str,
        values: &'a [String],
        finding_id: Option<&'a str>,
        note: Option<&'a str>,
    ) -> DeclareInput<'a> {
        DeclareInput {
            now: NOW,
            mode: HuntMode::BrandExposure,
            intent: Intent::Mentions,
            parent,
            kind: SubjectKind::Brand,
            why: DeclareWhy::RelatedEntity,
            values,
            finding_id,
            note,
        }
    }

    fn values(v: &str) -> Vec<String> {
        vec![v.to_owned()]
    }

    #[test]
    fn the_finding_set_keeps_the_newest_thousand_and_nothing_more() {
        let s = SessionState::new(keys());
        let id = |i: usize| format!("{i:032x}");
        let all: Vec<String> = (0..MAX_FINDING_IDS + 5).map(id).collect();
        s.note_findings(all.iter().map(String::as_str));
        let e = engagement();
        let parent = e.subjects()[0].id().to_owned();
        let check = |n: usize| {
            let v = values(&format!("Quartz Zebra {n}"));
            let fid = id(n);
            let r = s
                .declare(&e, &input(&parent, &v, Some(&fid), None))
                .unwrap();
            s.provenance(r.subject.id()).unwrap().finding_ref
        };
        // The oldest five fell out, the newest is in.
        assert_eq!(check(0), FindingRef::Unknown);
        assert_eq!(check(5), FindingRef::ThisSession);
        assert_eq!(check(MAX_FINDING_IDS + 4), FindingRef::ThisSession);
        assert_eq!(s.lock().findings.len(), MAX_FINDING_IDS);
        // An id that is known keeps its place, so a repeat cannot push the others out.
        s.note_findings([id(MAX_FINDING_IDS + 4).as_str()]);
        assert_eq!(s.lock().findings.len(), MAX_FINDING_IDS);
        assert_eq!(
            s.lock().findings.front().map(String::as_str),
            Some(id(5).as_str())
        );
    }

    /// The modes of a declared subject are cut to the `[agent_scope]` modes (design (b)).
    /// Known-false: without that cut, a brand would list every mode its kind allows.
    #[test]
    fn status_lists_only_the_modes_that_the_agent_scope_allows() {
        let file = FILE
            .replace(
                r#"modes = ["brand_exposure"]"#,
                r#"modes = ["brand_exposure", "leak_site_watch", "clone_hunt"]"#,
            )
            .replace(
                "[agent_scope]\n",
                "[agent_scope]\nmodes = [\"brand_exposure\"]\n",
            );
        let e = Engagement::parse(file.as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
        let s = SessionState::new(keys());
        let parent = e.subjects()[0].id().to_owned();
        let v = values("Quartz Zebra");
        let r = s.declare(&e, &input(&parent, &v, None, None)).unwrap();
        // Precondition: the subject itself could run more than one mode.
        assert!(modes_for_subject(&e, &r.subject).len() > 1);
        let entries = s.status_entries(&e);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["modes"], json!(["brand_exposure"]));
    }

    #[test]
    fn provenance_holds_the_finding_ref_and_a_mac_and_never_the_note() {
        let s = SessionState::new(keys());
        let e = engagement();
        let parent = e.subjects()[0].id().to_owned();
        let v = values("Quartz Zebra");
        let r = s
            .declare(
                &e,
                &input(&parent, &v, None, Some("seen near the price list")),
            )
            .unwrap();
        let p = s.provenance(r.subject.id()).unwrap();
        assert_eq!(p.finding_ref, FindingRef::None);
        let mac = p.note_mac.clone().unwrap();
        assert_eq!(mac.len(), onion_researcher_core::engagement::NOTE_MAC_CHARS);
        assert!(!format!("{p:?}").contains("price list"));
        // The same note gives the same MAC, another note another one. No note gives none.
        let v2 = values("Quartz Zebra Two");
        let r2 = s
            .declare(
                &e,
                &input(&parent, &v2, None, Some("seen near the price list")),
            )
            .unwrap();
        assert_eq!(s.provenance(r2.subject.id()).unwrap().note_mac, Some(mac));
        let v3 = values("Quartz Zebra Three");
        let r3 = s
            .declare(&e, &input(&parent, &v3, None, Some("other")))
            .unwrap();
        assert_ne!(s.provenance(r3.subject.id()).unwrap().note_mac, p.note_mac);
        // A note that the sanitizer empties is no note.
        let s = SessionState::new(keys());
        let r = s
            .declare(&e, &input(&parent, &v, None, Some("\u{200b}\u{200b}")))
            .unwrap();
        assert_eq!(s.provenance(r.subject.id()).unwrap().note_mac, None);
    }

    #[test]
    fn a_note_longer_than_the_cap_is_cut_before_the_mac() {
        let long = "a".repeat(MAX_NOTE_CHARS + 50);
        assert_eq!(clean_note(&long).chars().count(), MAX_NOTE_CHARS);
        // The cut text and the full text give one MAC: only the first 200 characters count.
        let s = SessionState::new(keys());
        let e = engagement();
        let parent = e.subjects()[0].id().to_owned();
        let (v1, v2) = (values("Quartz Zebra"), values("Quartz Zebra Two"));
        let other = format!("{}{}", "a".repeat(MAX_NOTE_CHARS), "b".repeat(50));
        let a = s
            .declare(&e, &input(&parent, &v1, None, Some(&long)))
            .unwrap();
        let b = s
            .declare(&e, &input(&parent, &v2, None, Some(&other)))
            .unwrap();
        assert_eq!(
            s.provenance(a.subject.id()).unwrap().note_mac,
            s.provenance(b.subject.id()).unwrap().note_mac
        );
    }

    /// Real threads, one last slot: exactly one declare wins.
    #[test]
    fn parallel_declares_on_the_session_set_give_one_success_for_the_last_slot() {
        let s = SessionState::new(keys());
        let e = engagement();
        let parent = e.subjects()[0].id().to_owned();
        // Two of the three slots are taken.
        for n in ["One Zebra", "Two Zebra"] {
            s.declare(&e, &input(&parent, &values(n), None, None))
                .unwrap();
        }
        let results: Vec<Result<Resolved, DeclareRefusal>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|i| {
                    let (s, e, parent) = (&s, &e, &parent);
                    scope.spawn(move || {
                        let v = values(&format!("Racer Zebra {i}"));
                        s.declare(e, &input(parent, &v, None, None))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let won = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(won, 1);
        assert!(
            results
                .iter()
                .filter_map(|r| r.as_ref().err())
                .all(|r| *r == DeclareRefusal::ScopeFull)
        );
        assert_eq!(s.declared_left(&e, NOW), 0);
        assert_eq!(s.lock().scope.len(), 3);
        assert_eq!(s.lock().provenance.len(), 3);
    }

    #[test]
    fn the_status_entries_are_ids_and_codes_only() {
        let s = SessionState::new(keys());
        let e = engagement();
        let parent = e.subjects()[0].id().to_owned();
        let v = values("Quartz Zebra");
        let r = s.declare(&e, &input(&parent, &v, None, None)).unwrap();
        let entries = s.status_entries(&e);
        assert_eq!(
            entries,
            vec![json!({
                "id": r.subject.id(),
                "kind": "brand",
                "modes": ["brand_exposure"],
                "origin": "agent_declared"
            })]
        );
        assert!(!json!(entries).to_string().contains("Quartz"));
    }

    /// The seal follows the key and the cap (P8-11). A declared subject cannot reach the cap:
    /// a matchable term is at most 128 bytes, so ten fit. A subject of the file can, with many
    /// long names, and `seal_copy` takes any subject.
    #[test]
    fn the_sealed_copy_follows_the_key_and_the_cap() {
        use onion_researcher_core::state::RootKey;
        let sealing = || {
            SessionState::new(SessionKeys {
                seal: SealKey::from_root(&RootKey::from_bytes([4; 32])),
                ..keys()
            })
        };
        let names: Vec<String> = (0..40)
            .map(|n| format!("\"Zorblax{n:02} {}\"", ["quartz"; 14].join(" ")))
            .collect();
        let file = format!(
            "{FILE}\n[[subject]]\nid = \"big\"\nkind = \"brand\"\nnames = [{}]\n",
            names.join(", ")
        );
        let e = Engagement::parse(file.as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
        let small = e.subject("org-main").unwrap();
        let big = e.subject("big").unwrap();
        let session = "0011223344556677";
        assert!(matches!(
            sealing().seal_copy(small, session, 3),
            Sealed::Copy(_)
        ));
        assert_eq!(sealing().seal_copy(big, session, 3), Sealed::TooLarge);
        // No stable key, no copy.
        let none = SessionState::new(keys());
        assert_eq!(none.seal_copy(small, session, 3), Sealed::None);
        // A session label over 255 bytes is refused, not cut: no copy.
        let long = "a".repeat(256);
        assert_eq!(sealing().seal_copy(small, &long, 3), Sealed::None);
    }
}
