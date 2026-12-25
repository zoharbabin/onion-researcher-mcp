//! Opaque subject ids (owner decision of 2026-12-14, `plans/DECISIONS.md`).
//!
//! The server gives every subject an id of the form `s-` and 10 lower case hex characters. It
//! is the first 5 bytes of HMAC-SHA-256 over a fixed tag, the kind and the sorted, normalized
//! terms of the subject. The key is [`SubjectKey`].
//!
//! | Change | Effect on the id |
//! |---|---|
//! | Reorder subjects, add a subject, reorder the terms of a list | none |
//! | Add, remove or edit a term (case and white space do not count) | the id of that subject changes |
//! | Another key | every id changes |
//!
//! The terms are not in the id and cannot be read from it. The key is secret, so a caller who
//! guesses a term cannot confirm it by computing an id.

use std::collections::BTreeSet;
use std::fmt;

use zeroize::Zeroizing;

use super::{ErrorKind, SubjectKind, Term, fold_key};
use crate::audit::{hex_encode, hmac_sha256};
use crate::state::RootKey;

/// Fixed input prefix, so no other use of the key can make the same MAC.
const DOMAIN_TAG: &[u8] = b"onion-researcher/subject-id/v1\n";
/// HKDF label for the key taken from the state key.
const KEY_PURPOSE: &[u8] = b"onion-researcher/subject-id/key/v1";
/// Characters of hex in an id.
const HEX_CHARS: usize = 10;
/// Fixed input prefix of a note MAC. It differs from [`DOMAIN_TAG`], and the key differs too, so a
/// note MAC can never be a subject id.
const NOTE_TAG: &[u8] = b"onion-researcher/subject-note/v1\n";
/// HKDF label for the note key taken from the state key.
const NOTE_KEY_PURPOSE: &[u8] = b"onion-researcher/subject-note/key/v1";
/// Characters of hex that the server keeps of a note MAC.
pub const NOTE_MAC_CHARS: usize = 16;

/// The key of the subject ids. It has no `Debug` output and is wiped on drop.
///
/// A stable key gives the same ids in every run, in the `mcp` server and in `watch`. A key that
/// lasts only one start (random bytes) gives ids that differ per start.
pub struct SubjectKey {
    bytes: Zeroizing<[u8; 32]>,
    stable: bool,
}

impl SubjectKey {
    /// A key that is the same in every run, for example one taken from the state key.
    pub fn stable(bytes: [u8; 32]) -> Self {
        SubjectKey {
            bytes: Zeroizing::new(bytes),
            stable: true,
        }
    }

    /// A key that lives for one start of the server: the caller draws random bytes. Ids made
    /// with it change at the next start.
    pub fn per_start(bytes: [u8; 32]) -> Self {
        SubjectKey {
            bytes: Zeroizing::new(bytes),
            stable: false,
        }
    }

    /// A stable key derived from the state key. It is a separate key: the state key itself
    /// never keys a subject id. `None` only if the key derivation fails.
    pub fn from_root(root: &RootKey) -> Option<Self> {
        root.derive_purpose_key(KEY_PURPOSE)
            .ok()
            .map(|k| SubjectKey {
                bytes: k,
                stable: true,
            })
    }

    /// Whether ids made with this key are the same in every run.
    pub fn is_stable(&self) -> bool {
        self.stable
    }
}

impl fmt::Debug for SubjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubjectKey(..)")
    }
}

/// The key of the note MACs (design (c) of `plans/AGENT_DECLARED_SCOPE.md`). A key of its own,
/// derived with its own label, so no MAC made with it matches a subject id. It has no `Debug`
/// output and is wiped on drop.
///
/// With a state key the MACs are the same in every run. A per-start key (random bytes) gives MACs
/// that differ per start, as the subject ids do.
pub struct NoteKey {
    bytes: Zeroizing<[u8; 32]>,
    stable: bool,
}

impl NoteKey {
    /// A key that lasts one start of the server: the caller draws random bytes.
    pub fn per_start(bytes: [u8; 32]) -> Self {
        NoteKey {
            bytes: Zeroizing::new(bytes),
            stable: false,
        }
    }

    /// A stable key derived from the state key. `None` only if the key derivation fails.
    pub fn from_root(root: &RootKey) -> Option<Self> {
        root.derive_purpose_key(NOTE_KEY_PURPOSE)
            .ok()
            .map(|k| NoteKey {
                bytes: k,
                stable: true,
            })
    }

    /// Whether MACs made with this key are the same in every run.
    pub fn is_stable(&self) -> bool {
        self.stable
    }

    /// The first [`NOTE_MAC_CHARS`] hex characters of the HMAC-SHA-256 of `note`. The caller
    /// passes the sanitized, length-capped note. The note cannot be read from the MAC.
    pub fn mac_prefix(&self, note: &str) -> String {
        let mut input = NOTE_TAG.to_vec();
        input.extend_from_slice(note.as_bytes());
        let mac = hmac_sha256(&self.bytes, &input);
        hex_encode(&mac)[..NOTE_MAC_CHARS].to_owned()
    }
}

impl fmt::Debug for NoteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoteKey(..)")
    }
}

/// The id for `kind` and `terms`. `attempt` is 0 unless an earlier id of the same file was the
/// same (see [`free_id`]).
pub(super) fn derive(key: &SubjectKey, kind: SubjectKind, terms: &[Term], attempt: u32) -> String {
    // Normalized as the loader compares terms: lower case, white space collapsed. Sorted, so
    // the order of a list does not matter. Terms hold no control character, so the separators
    // 0x1e and 0x1f cannot appear in one.
    let mut parts: Vec<(&'static str, String)> = terms
        .iter()
        .map(|t| (t.field().key(), fold_key(t.text())))
        .collect();
    parts.sort_unstable();
    let mut input = DOMAIN_TAG.to_vec();
    input.extend_from_slice(kind.code().as_bytes());
    for (field, text) in &parts {
        input.push(0x1e);
        input.extend_from_slice(field.as_bytes());
        input.push(0x1f);
        input.extend_from_slice(text.as_bytes());
    }
    if attempt > 0 {
        input.push(0x1d);
        input.extend_from_slice(attempt.to_string().as_bytes());
    }
    let mac = hmac_sha256(&key.bytes, &input);
    format!("s-{}", &hex_encode(&mac)[..HEX_CHARS])
}

/// Most attempts of [`free_id`]. Real ids need one or two. A bound makes a broken `make` end in
/// a typed refusal and not in a loop of 2^32 turns.
pub(super) const MAX_ATTEMPTS: u32 = 1000;

/// The first id that `make` gives, from attempt 0 up to `max` (not included), that is not in
/// `taken`. Two subjects with the same terms are refused by the loader, so this only ever differs
/// from attempt 0 when two different subjects share 40 bits of MAC. The later subject of the file
/// then gets the next attempt, the same on every run. Past `max` attempts the result is
/// [`ErrorKind::SubjectIdUnavailable`]. The loader passes [`MAX_ATTEMPTS`]; `max` is a parameter so
/// that a test can drive the refusal.
pub(super) fn free_id(
    taken: &BTreeSet<String>,
    make: impl Fn(u32) -> String,
    max: u32,
) -> Result<String, ErrorKind> {
    (0..max)
        .map(make)
        .find(|id| !taken.contains(id))
        .ok_or(ErrorKind::SubjectIdUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::TermField;

    fn term(field: TermField, text: &str) -> Term {
        Term {
            field,
            text: text.to_owned(),
            shape: None,
        }
    }

    fn key(n: u8) -> SubjectKey {
        SubjectKey::stable([n; 32])
    }

    fn id(k: &SubjectKey, kind: SubjectKind, terms: &[Term]) -> String {
        derive(k, kind, terms, 0)
    }

    #[test]
    fn the_id_has_the_fixed_form_and_fits_the_old_id_alphabet() {
        let i = id(
            &key(1),
            SubjectKind::Brand,
            &[term(TermField::Name, "Quartz Zebra")],
        );
        assert_eq!(i.len(), 12);
        assert!(i.starts_with("s-"));
        assert!(
            i[2..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert!(super::super::valid_subject_id(&i));
    }

    #[test]
    fn the_same_input_and_key_give_the_same_id_and_another_input_or_key_does_not() {
        let t = [
            term(TermField::Name, "Quartz Zebra"),
            term(TermField::Domain, "quartz.example"),
        ];
        let a = id(&key(1), SubjectKind::Brand, &t);
        assert_eq!(a, id(&key(1), SubjectKind::Brand, &t));
        // Known-false: a key that is ignored would pass the first line and fail this one.
        assert_ne!(a, id(&key(2), SubjectKind::Brand, &t));
        // The kind counts.
        assert_ne!(a, id(&key(1), SubjectKind::Supplier, &t));
        // An edited, an added and a removed term each give another id.
        let edited = [
            term(TermField::Name, "Quartz Zebras"),
            term(TermField::Domain, "quartz.example"),
        ];
        assert_ne!(a, id(&key(1), SubjectKind::Brand, &edited));
        let mut added = t.to_vec();
        added.push(term(TermField::Name, "Zebra Quartz"));
        assert_ne!(a, id(&key(1), SubjectKind::Brand, &added));
        assert_ne!(a, id(&key(1), SubjectKind::Brand, &t[..1]));
        // The list a term is in counts.
        let moved = [
            term(TermField::Value, "Quartz Zebra"),
            term(TermField::Domain, "quartz.example"),
        ];
        assert_ne!(a, id(&key(1), SubjectKind::Brand, &moved));
    }

    #[test]
    fn the_order_of_terms_and_the_letter_case_and_spacing_do_not_matter() {
        let a = id(
            &key(1),
            SubjectKind::Brand,
            &[
                term(TermField::Name, "Quartz Zebra"),
                term(TermField::Name, "Acme Rocket"),
                term(TermField::Domain, "quartz.example"),
            ],
        );
        let b = id(
            &key(1),
            SubjectKind::Brand,
            &[
                term(TermField::Domain, "quartz.example"),
                term(TermField::Name, "acme   ROCKET"),
                term(TermField::Name, " quartz\tzebra "),
            ],
        );
        assert_eq!(a, b);
    }

    #[test]
    fn a_term_boundary_cannot_be_moved() {
        // "ab" + "c" must not equal "a" + "bc".
        let one = [term(TermField::Name, "ab"), term(TermField::Name, "c")];
        let two = [term(TermField::Name, "a"), term(TermField::Name, "bc")];
        assert_ne!(
            id(&key(1), SubjectKind::Brand, &one),
            id(&key(1), SubjectKind::Brand, &two)
        );
    }

    #[test]
    fn a_taken_id_gets_the_next_attempt_and_the_result_is_the_same_every_time() {
        let t = [term(TermField::Name, "Quartz Zebra")];
        let k = key(1);
        let free = |taken: &BTreeSet<String>| {
            free_id(
                taken,
                |n| derive(&k, SubjectKind::Brand, &t, n),
                MAX_ATTEMPTS,
            )
        };
        let first = derive(&k, SubjectKind::Brand, &t, 0);
        let mut taken = BTreeSet::new();
        assert_eq!(free(&taken), Ok(first.clone()));
        taken.insert(first.clone());
        let second = free(&taken).unwrap();
        assert_ne!(second, first);
        assert!(super::super::valid_subject_id(&second));
        assert_eq!(free(&taken), Ok(second.clone()));
        // Several in a row, with a closure that always gives the same id at attempt 0 and 1.
        taken.insert(second.clone());
        let fake = |n: u32| match n {
            0 => first.clone(),
            1 => second.clone(),
            n => format!("s-{n:010x}"),
        };
        assert_eq!(
            free_id(&taken, fake, MAX_ATTEMPTS),
            Ok("s-0000000002".to_owned())
        );
    }

    #[test]
    fn attempts_zero_one_and_two_give_three_different_ids() {
        let t = [term(TermField::Name, "Quartz Zebra")];
        let k = key(1);
        let ids: BTreeSet<String> = (0..3)
            .map(|n| derive(&k, SubjectKind::Brand, &t, n))
            .collect();
        assert_eq!(ids.len(), 3, "{ids:?}");
        // Known-false: the counter is part of the input, not a constant flag.
        assert_ne!(
            derive(&k, SubjectKind::Brand, &t, 1),
            derive(&k, SubjectKind::Brand, &t, 2)
        );
        assert!(ids.iter().all(|i| super::super::valid_subject_id(i)));
    }

    #[test]
    fn the_cap_is_a_thousand_attempts() {
        assert_eq!(MAX_ATTEMPTS, 1000);
    }

    #[test]
    fn a_stuck_make_ends_in_the_typed_refusal_and_the_loader_code_names_it() {
        // A `make` that always gives a taken id: no free id, so the refusal after the cap. A
        // regression that drops the cap would loop for 2^32 turns instead of ending here.
        let taken: BTreeSet<String> = ["s-0000000000".to_owned()].into();
        let calls = std::cell::Cell::new(0u32);
        let stuck = |_| {
            calls.set(calls.get() + 1);
            "s-0000000000".to_owned()
        };
        let err = free_id(&taken, stuck, MAX_ATTEMPTS).unwrap_err();
        assert_eq!(err, ErrorKind::SubjectIdUnavailable);
        assert_eq!(err.code(), "engagement_subject_id_unavailable");
        assert_eq!(calls.get(), MAX_ATTEMPTS);
        // The last attempt of the cap still counts, and the one after it does not.
        let at = |n_ok: u32| {
            move |n: u32| {
                if n == n_ok {
                    "s-1111111111".to_owned()
                } else {
                    "s-0000000000".to_owned()
                }
            }
        };
        assert_eq!(
            free_id(&taken, at(MAX_ATTEMPTS - 1), MAX_ATTEMPTS),
            Ok("s-1111111111".to_owned())
        );
        assert_eq!(
            free_id(&taken, at(MAX_ATTEMPTS), MAX_ATTEMPTS),
            Err(ErrorKind::SubjectIdUnavailable)
        );
        // No attempt at all is no id.
        assert_eq!(
            free_id(&taken, at(0), 0),
            Err(ErrorKind::SubjectIdUnavailable)
        );
    }

    #[test]
    fn the_key_has_no_debug_output_and_tells_if_it_is_stable() {
        assert_eq!(format!("{:?}", key(7)), "SubjectKey(..)");
        assert!(key(7).is_stable());
        assert!(!SubjectKey::per_start([7; 32]).is_stable());
    }

    #[test]
    fn a_key_from_the_state_key_is_stable_and_not_the_state_key() {
        let root = RootKey::from_bytes([5; 32]);
        let a = SubjectKey::from_root(&root).expect("derives");
        let b = SubjectKey::from_root(&RootKey::from_bytes([5; 32])).expect("derives");
        let c = SubjectKey::from_root(&RootKey::from_bytes([6; 32])).expect("derives");
        assert!(a.is_stable());
        assert_eq!(*a.bytes, *b.bytes);
        assert_ne!(*a.bytes, *c.bytes);
        assert_ne!(*a.bytes, [5; 32]);
    }

    #[test]
    fn a_note_mac_has_its_own_key_tag_and_length() {
        let root = RootKey::from_bytes([5; 32]);
        let a = NoteKey::from_root(&root).expect("derives");
        let b = NoteKey::from_root(&RootKey::from_bytes([5; 32])).expect("derives");
        let c = NoteKey::from_root(&RootKey::from_bytes([6; 32])).expect("derives");
        assert!(a.is_stable() && !NoteKey::per_start([5; 32]).is_stable());
        let m = a.mac_prefix("seen on a forum");
        assert_eq!(m.len(), NOTE_MAC_CHARS);
        assert!(m.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(m, b.mac_prefix("seen on a forum"));
        // Known-false: a key or a text that is ignored gives the same MAC.
        assert_ne!(m, c.mac_prefix("seen on a forum"));
        assert_ne!(m, a.mac_prefix("seen on a forum."));
        assert_ne!(
            *a.bytes,
            *SubjectKey::from_root(&root).expect("derives").bytes
        );
        assert_ne!(*a.bytes, [5; 32]);
        // The same bytes under the subject-id key and tag give another MAC: the label counts.
        let as_id_key = NoteKey::per_start(*SubjectKey::from_root(&root).expect("derives").bytes);
        assert_ne!(m, as_id_key.mac_prefix("seen on a forum"));
        assert_eq!(format!("{a:?}"), "NoteKey(..)");
    }
}
