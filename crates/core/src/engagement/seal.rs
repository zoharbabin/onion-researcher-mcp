//! The sealed copy of the values of a declared subject (task P8-11, owner answer Q4, control
//! ENG-07).
//!
//! The `subject_declared` audit line may carry one field, `sealed`: the kind and the terms of the
//! subject, encrypted. It is the one place where a declared value is written to a log line, and
//! only without a way to read it back without the state key. See `AGENTS.md`, invariant 20.
//!
//! | Point | Rule |
//! |---|---|
//! | Cipher | XChaCha20-Poly1305, a fresh random 24-byte nonce per line |
//! | Key | [`SealKey`]: HKDF from the state key with its own label, so it is not the store key, the subject-id key or the note key |
//! | Bound to | The session, the subject id and the chain position (`seq`) of the line, as associated data. A copy moved to another line, subject or session does not open. |
//! | Token | Lower case hex of `version (1) \|\| nonce (24) \|\| ciphertext and tag` |
//! | Size | At most [`MAX_PLAIN_BYTES`] of plaintext, so a line stays under the reader's line cap. A larger declare gets the code `sealed_too_large` and no copy. |
//! | No stable key | No copy. The line says `sealed_none`. A per-start key could not open it after a restart. |
//!
//! The values are agent text. They are never shown by a tool, a report or a STIX export. Only the
//! operator command `subjects promote` opens them, for a person at a terminal.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::{MAX_DECLARE_VALUES, Subject, SubjectKind, TermField};
use crate::audit::{hex_decode_vec, hex_encode};
use crate::json::parse::parse;
use crate::state::RootKey;

/// HKDF label of the seal key.
const KEY_PURPOSE: &[u8] = b"onion-researcher/subject-seal/key/v1";
/// Prefix of the associated data. It differs from every other use of a key of this program.
const AAD_TAG: &[u8] = b"onion-researcher/subject-seal/v1\n";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Most plaintext bytes. Ten terms of 120 characters in the widest encoding would be 4,800
/// bytes; real terms are far shorter. A line with the most this allows is about 6.5 KiB.
pub const MAX_PLAIN_BYTES: usize = 3000;
/// The `sealed` value of a line with no copy because there was no stable key.
pub const CODE_NONE: &str = "sealed_none";
/// The `sealed` value of a line with no copy because the plaintext was too large.
pub const CODE_TOO_LARGE: &str = "sealed_too_large";

/// Why a seal or an open failed. No variant holds a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The plaintext is over [`MAX_PLAIN_BYTES`].
    TooLarge,
    /// The line or the token is not in the form the server writes.
    Malformed,
    /// The key is wrong, a byte was changed, or the copy sits on another line, subject or session.
    Authentication,
}

impl SealError {
    pub fn code(self) -> &'static str {
        match self {
            SealError::TooLarge => "seal_too_large",
            SealError::Malformed => "seal_malformed",
            SealError::Authentication => "seal_authentication",
        }
    }
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SealError {}

/// Where a sealed copy sits. All three parts are in the associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealPosition<'a> {
    /// The session label of the line: 16 lower case hex characters.
    pub session: &'a str,
    /// The opaque id of the subject: `s-` and 10 hex characters.
    pub subject: &'a str,
    /// The sequence number of the line in its chain.
    pub seq: u64,
}

/// The kind and terms of one subject. The terms are agent text: `Debug` shows counts only.
#[derive(Clone, PartialEq, Eq)]
pub struct SealPlain {
    kind: SubjectKind,
    terms: Vec<(TermField, String)>,
}

impl SealPlain {
    /// The kind and terms of `subject`.
    pub fn of(subject: &Subject) -> Self {
        SealPlain {
            kind: subject.kind(),
            terms: subject
                .terms()
                .iter()
                .map(|t| (t.field(), t.text().to_owned()))
                .collect(),
        }
    }

    pub fn kind(&self) -> SubjectKind {
        self.kind
    }

    /// The terms in the order of the declare. Show them to the operator only.
    pub fn terms(&self) -> &[(TermField, String)] {
        &self.terms
    }

    fn encode(&self) -> Option<Vec<u8>> {
        let kind = self.kind.code().as_bytes();
        let mut out = vec![u8::try_from(kind.len()).ok()?];
        out.extend_from_slice(kind);
        out.push(u8::try_from(self.terms.len()).ok()?);
        for (field, text) in &self.terms {
            let idx = TermField::ALL.iter().position(|f| f == field)?;
            out.push(u8::try_from(idx).ok()?);
            out.extend_from_slice(&u16::try_from(text.len()).ok()?.to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        Some(out)
    }

    fn decode(mut b: &[u8]) -> Option<Self> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (head, rest) = b.split_at_checked(n)?;
            *b = rest;
            Some(head)
        }
        let n = usize::from(*take(&mut b, 1)?.first()?);
        let kind = std::str::from_utf8(take(&mut b, n)?).ok()?;
        let kind = SubjectKind::DECLARABLE
            .into_iter()
            .find(|k| k.code() == kind)?;
        let count = usize::from(*take(&mut b, 1)?.first()?);
        if !(1..=MAX_DECLARE_VALUES).contains(&count) {
            return None;
        }
        let mut terms = Vec::with_capacity(count);
        for _ in 0..count {
            let idx = usize::from(*take(&mut b, 1)?.first()?);
            let field = *TermField::ALL.get(idx)?;
            let len = take(&mut b, 2)?;
            let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
            let text = std::str::from_utf8(take(&mut b, len)?).ok()?;
            terms.push((field, text.to_owned()));
        }
        b.is_empty().then_some(SealPlain { kind, terms })
    }

    /// `[[subject]]` lines for `engagement.toml`. Written with the same terms in the same lists,
    /// the subject gets the same id. Every character that a terminal could act on is escaped.
    pub fn to_toml(&self) -> String {
        let mut out = String::from("[[subject]]\n");
        out.push_str(&format!("kind = \"{}\"\n", self.kind.code()));
        for field in TermField::ALL {
            let items: Vec<String> = self
                .terms
                .iter()
                .filter(|(f, _)| *f == field)
                .map(|(_, t)| toml_string(t))
                .collect();
            if !items.is_empty() {
                out.push_str(&format!("{} = [{}]\n", field.key(), items.join(", ")));
            }
        }
        if self.kind == SubjectKind::Person {
            out.push_str(
                "# A person needs person_basis (self, staff_with_notice, consent or legal_mandate). Set it yourself.\n",
            );
        }
        out
    }
}

impl fmt::Debug for SealPlain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SealPlain({}, {} terms)",
            self.kind.code(),
            self.terms.len()
        )
    }
}

/// A TOML basic string. Quote, backslash, controls, C1 controls, line and paragraph separators
/// and bidi controls become `\uXXXX`, so the text cannot move a cursor or flip a line.
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The key of the sealed copies. It exists only with a stable state key. It has no `Debug`
/// output and is wiped on drop.
pub struct SealKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl SealKey {
    /// A key derived from the state key. `None` only if the key derivation fails.
    pub fn from_root(root: &RootKey) -> Option<Self> {
        root.derive_purpose_key(KEY_PURPOSE)
            .ok()
            .map(|bytes| SealKey { bytes })
    }

    fn cipher(&self) -> Option<XChaCha20Poly1305> {
        XChaCha20Poly1305::new_from_slice(self.bytes.as_slice()).ok()
    }

    /// `None` when the session or subject is over 255 bytes: it is refused and not cut.
    fn aad(at: &SealPosition<'_>) -> Option<Vec<u8>> {
        let mut aad = Vec::with_capacity(AAD_TAG.len() + at.session.len() + at.subject.len() + 10);
        aad.extend_from_slice(AAD_TAG);
        aad.push(VERSION);
        for part in [at.session, at.subject] {
            aad.push(u8::try_from(part.len()).ok()?);
            aad.extend_from_slice(part.as_bytes());
        }
        aad.extend_from_slice(&at.seq.to_be_bytes());
        Some(aad)
    }

    /// The token for `plain` at `at`. The caller draws `nonce` from a random source.
    pub fn seal(
        &self,
        at: &SealPosition<'_>,
        plain: &SealPlain,
        nonce: [u8; NONCE_LEN],
    ) -> Result<String, SealError> {
        let bytes = Zeroizing::new(plain.encode().ok_or(SealError::Malformed)?);
        if bytes.len() > MAX_PLAIN_BYTES {
            return Err(SealError::TooLarge);
        }
        let xnonce = XNonce::try_from(nonce.as_slice()).map_err(|_| SealError::Malformed)?;
        let aad = Self::aad(at).ok_or(SealError::Malformed)?;
        let sealed = self
            .cipher()
            .ok_or(SealError::Malformed)?
            .encrypt(
                &xnonce,
                Payload {
                    msg: &bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::Authentication)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(hex_encode(&out))
    }

    /// Opens a token written at `at`. A wrong key, a changed byte and another position all give
    /// [`SealError::Authentication`]. A token that is not of the written form is
    /// [`SealError::Malformed`].
    pub fn open(&self, at: &SealPosition<'_>, token: &str) -> Result<SealPlain, SealError> {
        let raw = hex_decode_vec(token).ok_or(SealError::Malformed)?;
        let max = 1 + NONCE_LEN + MAX_PLAIN_BYTES + TAG_LEN;
        if raw.len() < 1 + NONCE_LEN + TAG_LEN || raw.len() > max || raw[0] != VERSION {
            return Err(SealError::Malformed);
        }
        let xnonce = XNonce::try_from(&raw[1..=NONCE_LEN]).map_err(|_| SealError::Malformed)?;
        let aad = Self::aad(at).ok_or(SealError::Malformed)?;
        let plain = self
            .cipher()
            .ok_or(SealError::Malformed)?
            .decrypt(
                &xnonce,
                Payload {
                    msg: &raw[1 + NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| SealError::Authentication)?;
        SealPlain::decode(&plain).ok_or(SealError::Malformed)
    }

    /// Opens the sealed copy of one audit line. The position comes from the line itself, so a
    /// copy that was moved to another line, subject or session does not open.
    pub fn open_line(&self, line: &str) -> Result<LineSeal, SealError> {
        let v = parse(line).ok_or(SealError::Malformed)?;
        if v.get("kind").and_then(|k| k.str()) != Some("subject_declared") {
            return Ok(LineSeal::Other);
        }
        let declared = v.get("declared").ok_or(SealError::Malformed)?;
        let Some(sealed) = declared.get("sealed") else {
            return Ok(LineSeal::NoField);
        };
        let token = sealed.str().ok_or(SealError::Malformed)?;
        if token == CODE_NONE {
            return Ok(LineSeal::None);
        }
        if token == CODE_TOO_LARGE {
            return Ok(LineSeal::TooLarge);
        }
        let session = v
            .get("session")
            .and_then(|s| s.str())
            .ok_or(SealError::Malformed)?;
        let subject = declared
            .get("subject")
            .and_then(|s| s.str())
            .ok_or(SealError::Malformed)?;
        let seq = v
            .get("seq")
            .and_then(|s| s.num())
            .ok_or(SealError::Malformed)?;
        let at = SealPosition {
            session,
            subject,
            seq,
        };
        let plain = self.open(&at, token)?;
        Ok(LineSeal::Opened(Promotion {
            subject: subject.to_owned(),
            session: session.to_owned(),
            seq,
            plain,
        }))
    }
}

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealKey(..)")
    }
}

/// What one audit line holds, as [`SealKey::open_line`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineSeal {
    /// A line of another kind.
    Other,
    /// A `subject_declared` line from before P8-11: no `sealed` field.
    NoField,
    /// `sealed_none`: no stable state key (or no random bytes) when it was written.
    None,
    /// `sealed_too_large`: the values did not fit the cap.
    TooLarge,
    /// A copy that opened.
    Opened(Promotion),
}

/// A subject read back from a `subject_declared` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Promotion {
    /// The opaque id on the line.
    pub subject: String,
    /// The session label on the line.
    pub session: String,
    /// The sequence number on the line.
    pub seq: u64,
    pub plain: SealPlain,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: &str = "0011223344556677";
    const SUBJECT: &str = "s-0a1b2c3d4e";

    fn key(n: u8) -> SealKey {
        SealKey::from_root(&RootKey::from_bytes([n; 32])).expect("derives")
    }

    fn plain(texts: &[(TermField, &str)]) -> SealPlain {
        SealPlain {
            kind: SubjectKind::Brand,
            terms: texts.iter().map(|(f, t)| (*f, (*t).to_owned())).collect(),
        }
    }

    fn at(seq: u64) -> SealPosition<'static> {
        SealPosition {
            session: SESSION,
            subject: SUBJECT,
            seq,
        }
    }

    fn sample() -> SealPlain {
        plain(&[
            (TermField::Name, "Quartz Zebra"),
            (TermField::Domain, "quartz.example"),
        ])
    }

    #[test]
    fn a_copy_opens_with_the_same_key_and_position() {
        let t = key(1).seal(&at(7), &sample(), [3; 24]).unwrap();
        assert!(t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(!t.contains("Quartz") && !t.to_lowercase().contains("zebra"));
        assert_eq!(key(1).open(&at(7), &t).unwrap(), sample());
    }

    // Known-false: each of these must fail to open.
    #[test]
    fn a_wrong_key_a_flipped_byte_and_a_moved_copy_are_typed_errors() {
        let t = key(1).seal(&at(7), &sample(), [3; 24]).unwrap();
        assert_eq!(key(2).open(&at(7), &t), Err(SealError::Authentication));
        // Every byte of the token counts: nonce, ciphertext and tag.
        for i in (2..t.len()).step_by(2) {
            let mut b = t.clone().into_bytes();
            b[i] = if b[i] == b'0' { b'1' } else { b'0' };
            let flipped = String::from_utf8(b).unwrap();
            assert_eq!(
                key(1).open(&at(7), &flipped),
                Err(SealError::Authentication),
                "byte at {i}"
            );
        }
        // The chain position, the subject and the session are bound.
        assert_eq!(key(1).open(&at(8), &t), Err(SealError::Authentication));
        let other_subject = SealPosition {
            subject: "s-ffffffffff",
            ..at(7)
        };
        assert_eq!(
            key(1).open(&other_subject, &t),
            Err(SealError::Authentication)
        );
        let other_session = SealPosition {
            session: "ffffffffffffffff",
            ..at(7)
        };
        assert_eq!(
            key(1).open(&other_session, &t),
            Err(SealError::Authentication)
        );
    }

    #[test]
    fn a_token_of_another_shape_is_malformed() {
        let k = key(1);
        let t = k.seal(&at(7), &sample(), [3; 24]).unwrap();
        for bad in [
            "",
            "zz",
            "0",
            "01",
            &t.to_uppercase(),
            &format!("02{}", &t[2..]),
            &"00".repeat(10_000),
        ] {
            assert_eq!(k.open(&at(7), bad), Err(SealError::Malformed), "{bad:.20}");
        }
        // A cut that leaves a well-formed token fails the tag.
        assert_eq!(
            k.open(&at(7), &t[..t.len() - 2]),
            Err(SealError::Authentication)
        );
    }

    #[test]
    fn a_plaintext_over_the_cap_is_refused_and_one_at_the_cap_seals() {
        let text = |n: usize| "a".repeat(n);
        // 1 + 5 (kind) + 1 + 3 per term + text.
        let at_cap = plain(&[(TermField::Name, &text(MAX_PLAIN_BYTES - 7 - 3))]);
        assert_eq!(at_cap.encode().unwrap().len(), MAX_PLAIN_BYTES);
        assert!(key(1).seal(&at(0), &at_cap, [0; 24]).is_ok());
        let over = plain(&[(TermField::Name, &text(MAX_PLAIN_BYTES - 7 - 2))]);
        assert_eq!(
            key(1).seal(&at(0), &over, [0; 24]),
            Err(SealError::TooLarge)
        );
        // The widest token stays under the line cap of the report reader.
        let t = key(1).seal(&at(0), &at_cap, [0; 24]).unwrap();
        assert!(t.len() + 600 < crate::report::MAX_LINE_BYTES);
    }

    #[test]
    fn the_key_is_not_the_state_key_and_the_types_hide_their_data() {
        let seal = key(5);
        assert_ne!(*seal.bytes, [5; 32]);
        assert_eq!(format!("{seal:?}"), "SealKey(..)");
        assert_eq!(format!("{:?}", sample()), "SealPlain(brand, 2 terms)");
    }

    #[test]
    fn the_toml_keeps_terms_in_their_lists_and_escapes_what_a_terminal_acts_on() {
        let p = plain(&[
            (TermField::Name, "Quartz \"Zebra\" \u{1b}[31m\u{202e}"),
            (TermField::Domain, "quartz.example"),
            (TermField::Name, "Back\\slash"),
        ]);
        let text = p.to_toml();
        assert_eq!(
            text,
            "[[subject]]\nkind = \"brand\"\nnames = [\"Quartz \\\"Zebra\\\" \\u001b[31m\\u202e\", \"Back\\\\slash\"]\ndomains = [\"quartz.example\"]\n"
        );
        assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
        let person = SealPlain {
            kind: SubjectKind::Person,
            terms: vec![(TermField::Email, "a@b.example".to_owned())],
        };
        assert!(person.to_toml().contains("person_basis"));
        assert!(!person.to_toml().contains("person_basis ="));
    }

    fn line(seq: u64, sealed: &str) -> String {
        format!(
            "{{\"seq\":{seq},\"prev\":\"{}\",\"t\":1,\"session\":\"{SESSION}\",\"kind\":\"subject_declared\",\"declared\":{{\"subject\":\"{SUBJECT}\",\"parent\":\"s-0000000000\",\"kind\":\"brand\",\"depth\":1,\"values\":2,\"why\":\"other\",\"finding_ref\":\"none\"{sealed}}}}}",
            "0".repeat(64)
        )
    }

    #[test]
    fn open_line_reads_the_position_from_the_line() {
        let k = key(1);
        let t = k.seal(&at(4), &sample(), [9; 24]).unwrap();
        let ok = line(4, &format!(",\"sealed\":\"{t}\""));
        let LineSeal::Opened(got) = k.open_line(&ok).unwrap() else {
            panic!("a copy opens");
        };
        assert_eq!((got.subject.as_str(), got.seq), (SUBJECT, 4));
        assert_eq!(got.plain, sample());
        // A moved line: same text, another seq.
        let moved = line(5, &format!(",\"sealed\":\"{t}\""));
        assert_eq!(k.open_line(&moved), Err(SealError::Authentication));
        // No copy: the two codes, an older line and another kind of line.
        for (none, want) in [
            (format!(",\"sealed\":\"{CODE_NONE}\""), LineSeal::None),
            (
                format!(",\"sealed\":\"{CODE_TOO_LARGE}\""),
                LineSeal::TooLarge,
            ),
            (String::new(), LineSeal::NoField),
        ] {
            assert_eq!(k.open_line(&line(4, &none)), Ok(want));
        }
        let other = ok.replace("subject_declared", "tool_call");
        assert_eq!(k.open_line(&other), Ok(LineSeal::Other));
        // A broken line, and a sealed field that is not a string.
        assert_eq!(k.open_line("{\"seq\":"), Err(SealError::Malformed));
        assert_eq!(
            k.open_line(&line(4, ",\"sealed\":7")),
            Err(SealError::Malformed)
        );
        assert_eq!(
            k.open_line(&line(4, ",\"sealed\":\"nothex\"")),
            Err(SealError::Malformed)
        );
    }

    #[test]
    fn a_session_or_subject_over_255_bytes_is_refused_and_not_cut() {
        let long = "a".repeat(256);
        let k = key(1);
        for bad in [
            SealPosition {
                session: &long,
                ..at(1)
            },
            SealPosition {
                subject: &long,
                ..at(1)
            },
        ] {
            assert_eq!(k.seal(&bad, &sample(), [0; 24]), Err(SealError::Malformed));
            let t = k.seal(&at(1), &sample(), [0; 24]).unwrap();
            assert_eq!(k.open(&bad, &t), Err(SealError::Malformed));
        }
        let edge = "a".repeat(255);
        let at_edge = SealPosition {
            session: &edge,
            ..at(1)
        };
        assert!(k.seal(&at_edge, &sample(), [0; 24]).is_ok());
    }

    #[test]
    fn a_decoded_plaintext_must_be_exact() {
        let good = sample().encode().unwrap();
        assert_eq!(SealPlain::decode(&good), Some(sample()));
        let mut long = good.clone();
        long.push(0);
        assert_eq!(SealPlain::decode(&long), None);
        assert_eq!(SealPlain::decode(&good[..good.len() - 1]), None);
        assert_eq!(SealPlain::decode(&[]), None);
        // Zero terms, and a kind an agent cannot declare.
        let mut zero = good.clone();
        zero[6] = 0;
        assert_eq!(SealPlain::decode(&zero[..7]), None);
        let own = SealPlain {
            kind: SubjectKind::OwnOnion,
            terms: sample().terms,
        };
        assert_eq!(SealPlain::decode(&own.encode().unwrap()), None);
    }
}
