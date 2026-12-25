//! The OMG checks of `onion_verify` (plan 13.1, task P6-1): the three files of the Onion Mirror
//! Guidelines, the signature on two of them, and what the signing key is worth.
//!
//! Pure code. The server fetches the three files with `GET`, and this module judges the bytes.
//! The clock is a parameter.
//!
//! # The guidelines
//!
//! Version alpha of <https://dark.fail/spec/omg.txt>, which says that a site serves these files
//! at each of its addresses:
//!
//! | File | Content |
//! |---|---|
//! | `/pgp.txt` | Armored public keys that may announce mirrors |
//! | `/mirrors.txt` | A cleartext signed list. A line that starts with `http://` or `https://` is an official mirror. A line that starts with `#` is a comment |
//! | `/canary.txt` | A cleartext signed message, renewed every 14 days. It holds the date as `YYYY-MM-DD`, the latest Bitcoin block hash, `I am in control of my PGP key.` and `I will update this canary within 14 days.` |
//!
//! # What the result proves, and what it does not
//!
//! A site that serves these files proves that whoever runs this onion address holds the private
//! half of the key it names, and that its signed mirror list names this address. That is
//! [`Level::SelfConsistent`]. A copy of the files of another site does not pass, because the
//! signed list does not name the copy's address.
//!
//! It does not prove who runs the site. An impostor can publish its own key and sign its own
//! list. Only a pin does that: a fingerprint the operator wrote into `policy.toml` from a source
//! other than this site. When the signing keys match the pins, and every signing key has a
//! verified self signature that says it is not revoked, not expired and may sign, the level is
//! [`Level::PinnedMatch`]. A first sight is `unpinned`, and the fingerprint is shown so the
//! operator can pin it. This module never pins.
//!
//! # What `pinned_match` does not prove
//!
//! - **Revocation is what the site shows.** The site serves `/pgp.txt`, so it can leave out a
//!   revocation of its own key, and a revocation published elsewhere (a keyserver) is not read.
//!   Designated revokers (RFC 9580 5.2.3.23) are not supported. A key that its owner revoked,
//!   and that the site still serves without the revocation, passes.
//! - **Replay.** The canary does not name the address, and the mirror list has no age. A host
//!   that once appeared in a signed list can replay that list together with a canary that the
//!   operator signed for any address, for up to 14 days after that canary's date. That can reach
//!   `pinned_match` for an address that is no longer the operator's. This is not prevented.
//! - **Pins pin keys, not hosts.** A pin says that this key signed. It does not say that this
//!   host is the only place the key is used.
//! - **No time proof.** The canary date is read from the signed text and compared with this
//!   clock. The block hash in it is only checked for its form.
//!
//! A key whose own statements could not be proven stops at `self_consistent`: a key with no
//! verified self signature, or one whose newest binding signature uses a hash this module does
//! not check (SHA-1). A revocation, a shorter life or a missing signing flag in such a signature
//! is still applied, because a weak hash must never hide them.
//!
//! `attested` is not a [`Level`]: it needs a statement on the HTTPS site of an organization
//! (plan 13.6), and that check is not built. Nothing here can reach it.
//!
//! What the canary does and does not show:
//!
//! - The date in the signed text, and the signature creation time, are both read. A date later
//!   than the signature date plus one day is a canary signed in advance. A date more than a day
//!   after `now` is from the future. A date 14 or more days before `now` is stale. The day of the
//!   month in UTC is the unit, so a site a time zone ahead of this clock still passes.
//! - The Bitcoin block hash is only checked for its form (64 hexadecimal digits). It is not
//!   checked against the chain, because that would need a clearnet request.
//! - A canary shows that someone holding the key signed on that date. It is not a statement
//!   about the site's state beyond the two sentences.
//!
//! # Network text
//!
//! The report holds codes, numbers, fingerprints that this module computes and onion addresses
//! that it parsed. It holds no line, word or sentence of any file. Text in the files that
//! reaches no field cannot reach a model.

use crate::address::OnionAddress;
use crate::openpgp::{self, Fingerprint, Key};
use crate::verify::Level;

/// Largest `/pgp.txt` read, in bytes.
pub const MAX_PGP_BYTES: usize = 128 * 1024;
/// Largest `/mirrors.txt` read.
pub const MAX_MIRRORS_BYTES: usize = 64 * 1024;
/// Largest `/canary.txt` read.
pub const MAX_CANARY_BYTES: usize = 16 * 1024;
/// Mirrors read from one list. The count of the lines read is kept.
pub const MAX_MIRRORS: usize = 100;
/// A canary this many days old or older is stale.
pub const CANARY_MAX_AGE_DAYS: i64 = 14;
/// The two sentences a canary must hold (guidelines, `/canary.txt`).
pub const PHRASE_CONTROL: &str = "I am in control of my PGP key.";
pub const PHRASE_UPDATE: &str = "I will update this canary within 14 days.";

/// What the server got for one file.
#[derive(Clone, Copy, Debug)]
pub enum Fetched<'a> {
    /// A 2xx answer. The body as the client read it, cut at its size cap.
    Body(&'a [u8]),
    /// The site answered, and the file is not there (404 or 410).
    Absent,
    /// The request failed or the answer is not a usable file. A fixed code.
    Failed(&'static str),
    /// The request was not made. A fixed code.
    NotTried(&'static str),
}

/// How one file ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The file was read.
    Read,
    /// The site has no such file.
    Absent,
    /// The request or the file failed. See the reason.
    Failed,
    /// No request was made.
    NotTried,
}

impl Status {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Absent => "absent",
            Self::Failed => "failed",
            Self::NotTried => "not_tried",
        }
    }
}

/// The signature of a signed file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    /// Nothing to check: the file was not read or no key was available.
    NotChecked(&'static str),
    /// One listed key made one valid signature over exactly the text that was read.
    Verified { signer: Fingerprint, created: u64 },
    /// The signature was checked and refused. A fixed code from [`openpgp::Error::code`].
    Refused(&'static str),
}

impl Signature {
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    const fn signer(&self) -> Option<Fingerprint> {
        match self {
            Self::Verified { signer, .. } => Some(*signer),
            _ => None,
        }
    }
}

/// What the key file says about one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFact {
    pub fingerprint: Fingerprint,
    pub algorithm: &'static str,
    pub bits: u32,
    pub created: u32,
    pub self_signed: bool,
    /// `ok`, `revoked`, `expired`, `cannot_sign` or `unverifiable_binding` (a newer signature
    /// of the key uses a hash that is not checked, so the key's own statements are not proven).
    pub state: &'static str,
    pub expires_at: Option<u64>,
}

/// `/pgp.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgpFile {
    pub status: Status,
    pub reason: Option<&'static str>,
    pub keys: Vec<KeyFact>,
    /// Armored public key blocks found.
    pub blocks: usize,
    /// Blocks that could not be read, and keys that were read and not kept.
    pub rejected: usize,
    /// More keys or blocks than the caps were not read.
    pub truncated: bool,
}

/// `/mirrors.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorsFile {
    pub status: Status,
    pub reason: Option<&'static str>,
    pub signature: Signature,
    /// The valid onion addresses of the signed list, up to [`MAX_MIRRORS`], without repeats.
    pub mirrors: Vec<String>,
    /// Lines that start with `http://` or `https://`, whether or not they are valid.
    pub entries: usize,
    /// Entries that are not a bare onion address: a port, a path, a clearnet host.
    pub invalid_entries: usize,
    /// The list names the address that was asked about.
    pub lists_this_address: bool,
    pub truncated: bool,
}

/// `/canary.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryFile {
    pub status: Status,
    pub reason: Option<&'static str>,
    pub signature: Signature,
    /// The date in the signed text, `YYYY-MM-DD`.
    pub date: Option<String>,
    /// Whole days from the date to `now`, at least 0.
    pub age_days: Option<i64>,
    /// Both sentences are present.
    pub phrases: bool,
    /// A 64 digit hexadecimal token is present. Not checked against the chain.
    pub block_hash_form: bool,
    /// Why the canary does not count as fresh, when the file and the signature are fine.
    pub problem: Option<&'static str>,
    /// Signed, dated, both sentences, not stale, not from the future, not signed in advance.
    pub fresh: bool,
}

/// How the signing keys compare with the pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    /// No signature was verified.
    NoSigner,
    /// The operator pinned nothing for this site. First sight.
    Unpinned,
    /// Every signing key is pinned.
    Pinned,
    /// Some signing keys are pinned and some are not.
    Partial,
    /// Pins exist and no signing key is among them.
    Mismatch,
}

impl Pin {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoSigner => "no_signer",
            Self::Unpinned => "unpinned",
            Self::Pinned => "pinned",
            Self::Partial => "partial",
            Self::Mismatch => "mismatch",
        }
    }
}

/// The keys that signed, and the pins they were compared with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Continuity {
    /// Each key that made a verified signature, once.
    pub signers: Vec<Fingerprint>,
    /// The number of pins the operator set for this site.
    pub pins: usize,
    pub pin: Pin,
}

/// Everything the check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub pgp: PgpFile,
    pub mirrors: MirrorsFile,
    pub canary: CanaryFile,
    pub key: Continuity,
    pub level: Level,
    /// The first condition that holds the level down, or the reason it was reached.
    pub level_reason: &'static str,
    /// Every file was read or answered as absent. When false, the check did not finish.
    pub complete: bool,
}

/// What the check judges.
pub struct Input<'a> {
    /// The address that was asked about.
    pub host: &'a OnionAddress,
    /// The pins of the operator for this address. Often empty.
    pub pins: &'a [Fingerprint],
    /// Unix seconds.
    pub now: u64,
    /// The address looks like another address on the allowlist
    /// (`verify::Verification::lookalike_of`). A lookalike never gets a level above
    /// `unverified`: a site made to be mistaken for another can sign whatever it likes.
    pub lookalike: bool,
    pub pgp: Fetched<'a>,
    pub mirrors: Fetched<'a>,
    pub canary: Fetched<'a>,
}

/// Judges the three files.
pub fn evaluate(i: &Input<'_>) -> Report {
    let (pgp, keys) = read_pgp(i.pgp, i.now);
    let mirrors = read_mirrors(i.mirrors, &keys, i.host, i.now);
    let canary = read_canary(i.canary, &keys, i.now);
    let key = continuity(&mirrors.signature, &canary.signature, i.pins);
    let (level, level_reason) = decide(&pgp, &mirrors, &canary, &key, i.lookalike);
    let done = |s: Status| matches!(s, Status::Read | Status::Absent);
    Report {
        complete: done(pgp.status) && done(mirrors.status) && done(canary.status),
        pgp,
        mirrors,
        canary,
        key,
        level,
        level_reason,
    }
}

/// The level, and the first condition that stops it from being higher. Never above what the
/// evidence shows: each step needs the one before it.
///
/// A key that differs from the operator's pins is named first: it is the most important thing
/// the caller can learn, and an earlier failure must not hide it.
fn decide(
    pgp: &PgpFile,
    mirrors: &MirrorsFile,
    canary: &CanaryFile,
    key: &Continuity,
    lookalike: bool,
) -> (Level, &'static str) {
    let low = |why| (Level::Unverified, why);
    match key.pin {
        Pin::Mismatch => return low("key_differs_from_pin"),
        // A signer the operator did not pin next to one that is pinned: a second, unknown key
        // signs for this site. That is a change, not a partial success.
        Pin::Partial => return low("signer_not_pinned"),
        Pin::NoSigner | Pin::Unpinned | Pin::Pinned => {}
    }
    if lookalike {
        return low("lookalike_address");
    }
    if !pgp
        .keys
        .iter()
        .any(|k| matches!(k.state, "ok" | "unverifiable_binding"))
    {
        return low("no_usable_key");
    }
    if !mirrors.signature.is_verified() {
        return low("mirrors_not_verified");
    }
    if !mirrors.lists_this_address {
        return low("address_not_listed");
    }
    if !canary.signature.is_verified() {
        return low("canary_not_verified");
    }
    if !canary.fresh {
        return low("canary_not_fresh");
    }
    match key.pin {
        Pin::Pinned => {
            // A pin names a key. It says nothing if the file's own statements about that key
            // (revoked, expired, may sign) could not be checked.
            let proven = key.signers.iter().all(|s| {
                pgp.keys
                    .iter()
                    .any(|k| k.fingerprint == *s && k.self_signed && k.state == "ok")
            });
            if proven {
                (Level::PinnedMatch, "signers_pinned")
            } else {
                (Level::SelfConsistent, "key_binding_unproven")
            }
        }
        _ => (Level::SelfConsistent, "no_pin"),
    }
}

fn continuity(m: &Signature, c: &Signature, pins: &[Fingerprint]) -> Continuity {
    let mut signers: Vec<Fingerprint> = Vec::new();
    for s in [m.signer(), c.signer()].into_iter().flatten() {
        if !signers.contains(&s) {
            signers.push(s);
        }
    }
    let pinned = signers.iter().filter(|s| pins.contains(s)).count();
    let pin = if signers.is_empty() {
        Pin::NoSigner
    } else if pins.is_empty() {
        Pin::Unpinned
    } else if pinned == signers.len() {
        Pin::Pinned
    } else if pinned == 0 {
        Pin::Mismatch
    } else {
        Pin::Partial
    };
    Continuity {
        signers,
        pins: pins.len(),
        pin,
    }
}

// ------------------------------------------------------------------------------- the files

/// The state of a fetch that gave no body.
fn no_body(f: Fetched<'_>) -> Option<(Status, Option<&'static str>)> {
    match f {
        Fetched::Body(_) => None,
        Fetched::Absent => Some((Status::Absent, None)),
        Fetched::Failed(r) => Some((Status::Failed, Some(r))),
        Fetched::NotTried(r) => Some((Status::NotTried, Some(r))),
    }
}

fn read_pgp(f: Fetched<'_>, now: u64) -> (PgpFile, Vec<Key>) {
    let mut out = PgpFile {
        status: Status::Read,
        reason: None,
        keys: Vec::new(),
        blocks: 0,
        rejected: 0,
        truncated: false,
    };
    let body = match f {
        Fetched::Body(b) if b.len() > MAX_PGP_BYTES => {
            out.status = Status::Failed;
            out.reason = Some("too_large");
            return (out, Vec::new());
        }
        Fetched::Body(b) => b,
        other => {
            let (s, r) = no_body(other).unwrap_or((Status::Failed, None));
            out.status = s;
            out.reason = r;
            return (out, Vec::new());
        }
    };
    // Notes outside the key blocks may hold any bytes. Only the blocks are read.
    let file = openpgp::read_keys(&String::from_utf8_lossy(body));
    out.blocks = file.blocks;
    out.rejected = file.rejected_blocks.len() + file.skipped_keys.len();
    out.truncated = file.truncated;
    out.keys = file
        .keys
        .iter()
        .map(|k| KeyFact {
            fingerprint: k.fingerprint,
            algorithm: k.algorithm(),
            bits: k.bits(),
            created: k.created,
            self_signed: k.self_signed,
            state: key_state(k, now),
            expires_at: k.expires_at,
        })
        .collect();
    (out, file.keys)
}

fn key_state(k: &Key, now: u64) -> &'static str {
    if k.revoked {
        "revoked"
    } else if k.expires_at.is_some_and(|e| e <= now) {
        "expired"
    } else if k.can_sign == Some(false) {
        "cannot_sign"
    } else if k.unverifiable_binding {
        "unverifiable_binding"
    } else {
        "ok"
    }
}

/// The signed text of a file, or why it is not one.
fn signed_text(
    f: Fetched<'_>,
    cap: usize,
    keys: &[Key],
    have_keys: bool,
    now: u64,
) -> Result<openpgp::Signed, (Status, Option<&'static str>, Signature)> {
    let body = match f {
        Fetched::Body(b) if b.len() > cap => {
            return Err((
                Status::Failed,
                Some("too_large"),
                Signature::NotChecked("not_read"),
            ));
        }
        Fetched::Body(b) => b,
        other => {
            let (s, r) = no_body(other).unwrap_or((Status::Failed, None));
            return Err((s, r, Signature::NotChecked("not_read")));
        }
    };
    if !have_keys {
        return Err((Status::Read, None, Signature::NotChecked("no_keys")));
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return Err((
            Status::Read,
            None,
            Signature::Refused(openpgp::Error::BadText.code()),
        ));
    };
    openpgp::verify_cleartext(text, keys, now)
        .map_err(|e| (Status::Read, None, Signature::Refused(e.code())))
}

fn read_mirrors(f: Fetched<'_>, keys: &[Key], host: &OnionAddress, now: u64) -> MirrorsFile {
    let mut out = MirrorsFile {
        status: Status::Read,
        reason: None,
        signature: Signature::NotChecked("not_read"),
        mirrors: Vec::new(),
        entries: 0,
        invalid_entries: 0,
        lists_this_address: false,
        truncated: false,
    };
    let signed = match signed_text(f, MAX_MIRRORS_BYTES, keys, !keys.is_empty(), now) {
        Ok(s) => s,
        Err((status, reason, signature)) => {
            out.status = status;
            out.reason = reason;
            out.signature = signature;
            return out;
        }
    };
    out.signature = Signature::Verified {
        signer: signed.signer,
        created: signed.created,
    };
    for line in signed.text.lines() {
        // `#` as the first character is a comment, and so is an empty line.
        let Some(rest) = line
            .strip_prefix("http://")
            .or_else(|| line.strip_prefix("https://"))
        else {
            continue;
        };
        out.entries += 1;
        // Scheme and domain only. One closing slash is allowed.
        let name = rest.strip_suffix('/').unwrap_or(rest);
        let Ok(addr) = OnionAddress::parse(name) else {
            out.invalid_entries += 1;
            continue;
        };
        if out.mirrors.iter().any(|m| m == addr.host()) {
            continue;
        }
        if out.mirrors.len() >= MAX_MIRRORS {
            out.truncated = true;
            continue;
        }
        out.mirrors.push(addr.host().to_owned());
    }
    out.lists_this_address = out.mirrors.iter().any(|m| m == host.host());
    out
}

fn read_canary(f: Fetched<'_>, keys: &[Key], now: u64) -> CanaryFile {
    let mut out = CanaryFile {
        status: Status::Read,
        reason: None,
        signature: Signature::NotChecked("not_read"),
        date: None,
        age_days: None,
        phrases: false,
        block_hash_form: false,
        problem: None,
        fresh: false,
    };
    let signed = match signed_text(f, MAX_CANARY_BYTES, keys, !keys.is_empty(), now) {
        Ok(s) => s,
        Err((status, reason, signature)) => {
            out.status = status;
            out.reason = reason;
            out.signature = signature;
            return out;
        }
    };
    out.signature = Signature::Verified {
        signer: signed.signer,
        created: signed.created,
    };
    let collapsed = signed.text.split_whitespace().collect::<Vec<_>>().join(" ");
    out.phrases = collapsed.contains(PHRASE_CONTROL) && collapsed.contains(PHRASE_UPDATE);
    out.block_hash_form = signed
        .text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()));
    let dates = find_dates(&signed.text);
    let date_day = match dates.as_slice() {
        [] => {
            out.problem = Some("canary_no_date");
            return out;
        }
        [one] => *one,
        _ => {
            out.problem = Some("canary_date_ambiguous");
            return out;
        }
    };
    out.date = Some(format_day(date_day));
    let today = i64::try_from(now / 86_400).unwrap_or(i64::MAX);
    let age = today.saturating_sub(date_day);
    out.age_days = Some(age.max(0));
    let signed_day = i64::try_from(signed.created / 86_400).unwrap_or(i64::MAX);
    out.problem = if !out.phrases {
        Some("canary_phrase_missing")
    } else if age < -1 {
        // More than a day ahead of this clock: a time zone does not explain it.
        Some("canary_in_future")
    } else if date_day > signed_day.saturating_add(1) {
        // The text names a day after the day it was signed: made in advance.
        Some("canary_presigned")
    } else if age >= CANARY_MAX_AGE_DAYS {
        Some("canary_stale")
    } else {
        None
    };
    out.fresh = out.problem.is_none();
    out
}

// ---------------------------------------------------------------------------------- dates

/// Every distinct `YYYY-MM-DD` date of the text, as days since 1970-01-01. A candidate has no
/// digit or hyphen next to it, a year of 2000 to 2100 and a real day of the month.
fn find_dates(text: &str) -> Vec<i64> {
    let b = text.as_bytes();
    let mut out: Vec<i64> = Vec::new();
    for start in 0..b.len().saturating_sub(9) {
        let Some(w) = b.get(start..start + 10) else {
            break;
        };
        let shape = w.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
        if !shape {
            continue;
        }
        let before = start.checked_sub(1).and_then(|i| b.get(i));
        let after = b.get(start + 10);
        if before.is_some_and(|c| c.is_ascii_digit() || *c == b'-')
            || after.is_some_and(|c| c.is_ascii_digit() || *c == b'-')
        {
            continue;
        }
        let num = |r: std::ops::Range<usize>| {
            w.get(r)
                .and_then(|s| std::str::from_utf8(s).ok())
                .and_then(|s| s.parse::<i64>().ok())
        };
        let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
            continue;
        };
        if !(2000..=2100).contains(&y) || !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m)
        {
            continue;
        }
        let day = days_from_civil(y, m, d);
        if !out.contains(&day) {
            out.push(day);
        }
    }
    out
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the civil date (proleptic Gregorian calendar).
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of [`days_from_civil`], as `YYYY-MM-DD`.
fn format_day(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests;
