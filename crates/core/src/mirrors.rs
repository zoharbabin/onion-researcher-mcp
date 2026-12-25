//! Mirror consistency and divergence (plan 13.1, task P6-2).
//!
//! Pure code. The server fetches the OMG files and the root page of each mirror and hands the
//! facts here. This module chooses which mirrors to fetch, compares what came back and gives a
//! verdict.
//!
//! # Which mirrors are fetched
//!
//! Only the mirrors of a signed list that passed the OMG check of the start address
//! ([`select`]): a verified signature, the list names the start address, a level of
//! `self_consistent` or `pinned_match`. The list is the site's own claim, so it only names
//! candidates. The server still applies the policy, the denylist, the approvals and the budget
//! to every mirror, as for any fetch. At most [`MAX_MIRRORS_CHECKED`] are fetched, in sorted
//! order, so the same list gives the same choice. A mirror of a mirror is never followed.
//!
//! # Consistency
//!
//! A mirror is consistent with the start address when all of these hold:
//!
//! | Rule | Reason code when it fails |
//! |---|---|
//! | `/pgp.txt`, `/mirrors.txt` and `/canary.txt` are served | `files_missing` |
//! | `/pgp.txt` holds a key | `no_key` |
//! | the list and the canary carry a verified signature | `signature_refused` |
//! | the signing keys are the same as those of the start address | `key_differs` |
//! | `/pgp.txt` lists the same keys | `key_set_differs` |
//! | the signed list is the same after canonicalization (the sorted set of valid onion addresses and the count of invalid entries, so order, comments and repeats do not count) | `list_differs`, with `list_newer_on_mirror` or `list_older_on_mirror` by the signature time |
//! | the list names the mirror itself | `mirror_not_in_own_list` |
//! | the canary is fresh | `canary_not_fresh` |
//! | the address does not look like another pinned address | `lookalike_address` |
//! | the root page can be read whole: not over its size cap, not cut by the extractor, and no compared kind at its indicator cap | `mirror_page_capped` |
//!
//! A file that could not be read (the request failed, a gate refused it, time ran out) is not a
//! finding: it makes the mirror `unknown` (`not_reached`). The verdict is:
//!
//! | Verdict | When |
//! |---|---|
//! | `inconsistent` | any mirror broke a rule above |
//! | `partial` | no rule was broken, and something was not checked: a mirror not reached, mirrors past the cap, a list cut at 100 entries, an entry that is not a bare onion address |
//! | `no_mirrors` | the signed list names no address but the start address |
//! | `consistent` | every listed mirror was fetched and passed |
//!
//! `consistent` shows that the mirrors that answered served the same key and the same signed list
//! as the start address. It does not show that they are run by one operator: a site that
//! controls one key and lists addresses it also runs passes, and so does a copy of all the files
//! of a site, if the list names the copy. A list that names an address the site does not control
//! is `inconsistent` (that address serves its own files) or `partial` (it did not answer).
//!
//! # Divergence
//!
//! The root page of each mirror is read in memory and its wallets (bitcoin, monero, ethereum)
//! and contacts (emails) are taken by [`crate::indicators`], which normalizes them (case of
//! bech32 and ethereum, `[at]` forms, whole tokens only), so a formatting difference is not a
//! difference. They are compared with the start address's page:
//!
//! | State | Meaning |
//! |---|---|
//! | `same` | both pages show values and the sets are equal |
//! | `differs` | both pages show values and the sets are not equal. A strong clone signal |
//! | `one_sided` | one page shows values and the other none. Weak: a page may hold a wallet only for some visitors |
//! | `no_data` | neither page shows a value |
//!
//! A page is not compared when it was not read, or when an indicator cap or the extractor cut it.
//! A mirror chooses its own page, so for a mirror a size over the cap, an extractor cut or a cap
//! on a compared kind is a finding (`mirror_page_capped`), not a gap: it cannot be used to skip
//! the comparison. A cap on another kind (hashes, domains) does not matter. A page that is not
//! read for another reason (an error status, a file that is not text) is a gap: the divergence
//! is then `inconclusive`, and a mirror can always choose that.
//! A site that gives each visitor a fresh deposit address shows `differs` for the same operator.
//! A clone that copies the wallets of the original shows `same`. This is a signal, not proof.
//!
//! # Level
//!
//! The check never raises a level. [`Report::level_cap`] is `unverified` when the verdict is
//! `inconsistent` or the divergence is `differs`, and `None` otherwise (a `partial` verdict
//! leaves the level as the OMG check set it).
//!
//! # Network text
//!
//! The report holds codes, counts, fingerprints and digests that this module computes, onion
//! addresses that were parsed, and wallet and email values that [`crate::indicators`] rebuilt
//! from validated ASCII. Emails are held in full for the comparison and shown masked. No line
//! of any page or file is in it.

use std::collections::{BTreeMap, BTreeSet};

use crate::address::OnionAddress;
use crate::audit::Digest;
use crate::indicators::{Indicators, Kind};
use crate::injection::{Scan, Verdict as Injection};
use crate::omg::{self, MirrorsFile, Signature, Status};
use crate::verify::Level;

/// Mirrors fetched in one call, at most. The start address is not counted.
pub const MAX_MIRRORS_CHECKED: usize = 4;
/// Values of one kind listed for one mirror. The count of the rest is kept.
pub const MAX_VALUES_SHOWN: usize = 10;
/// Injection signal names kept for one page.
const MAX_SIGNALS_SHOWN: usize = 8;

/// The wallet kinds that are compared.
const WALLET_KINDS: [Kind; 3] = [Kind::Bitcoin, Kind::Monero, Kind::Ethereum];
/// Every kind that is compared: the wallets and the emails.
const COMPARED_KINDS: [Kind; 4] = [Kind::Bitcoin, Kind::Monero, Kind::Ethereum, Kind::Email];

/// The reason code of a page that was not read because of its size. The server uses it for a root
/// page over its cap, and a mirror chooses the size of its own page.
pub const PAGE_TOO_LARGE: &str = "too_large";

/// Which mirrors to fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// No mirror is fetched. A fixed code says why.
    NotRun(&'static str),
    Run {
        /// Sorted, at most [`MAX_MIRRORS_CHECKED`], without the start address.
        selected: Vec<String>,
        /// The addresses of the signed list other than the start address.
        listed: usize,
    },
}

/// The mirrors to fetch for `start`, the OMG report of `host`.
pub fn select(host: &OnionAddress, start: &omg::Report) -> Selection {
    let signed = start.mirrors.signature.is_verified() && start.mirrors.lists_this_address;
    if !signed || start.level < Level::SelfConsistent {
        return Selection::NotRun("start_not_verified");
    }
    let mut others: Vec<String> = start
        .mirrors
        .mirrors
        .iter()
        .filter(|m| m.as_str() != host.host())
        .cloned()
        .collect();
    others.sort();
    others.dedup();
    let listed = others.len();
    others.truncate(MAX_MIRRORS_CHECKED);
    Selection::Run {
        selected: others,
        listed,
    }
}

/// What one page showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Page {
    /// The page was not read. A fixed code says why.
    NotRead(&'static str),
    Read(PageFacts),
}

/// The wallets, contacts and injection scan of one root page.
#[derive(Clone, PartialEq, Eq)]
pub struct PageFacts {
    wallets: BTreeSet<(Kind, String)>,
    /// Full email, then its masked form.
    contacts: BTreeMap<String, String>,
    /// A cut may have hidden a value that is compared: the extractor cut the page, or an
    /// indicator cap was reached by a compared kind (or by the whole result, which drops values
    /// of any kind). A cap reached by another kind (hashes, domains) does not set this.
    pub truncated: bool,
    pub injection: Injection,
    /// Fixed signal names, at most a few.
    pub injection_signals: Vec<String>,
}

/// Counts only: a full email is held for the comparison and never printed, also not by `{:?}`.
impl std::fmt::Debug for PageFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageFacts")
            .field("wallets", &self.wallets.len())
            .field("contacts", &self.contacts.len())
            .field("truncated", &self.truncated)
            .field("injection", &self.injection)
            .finish()
    }
}

/// An indicator cap may have dropped a wallet or an email. A kind that holds its full quota
/// may have lost more, and when the whole result is full the dropped values can be of any kind.
/// A cap reached by hashes or domains alone drops nothing that is compared.
fn hides_compared_values(ind: &Indicators) -> bool {
    ind.truncated
        && (ind.items.len() >= crate::indicators::MAX_TOTAL
            || COMPARED_KINDS
                .iter()
                .any(|k| ind.of_kind(*k).count() >= crate::indicators::MAX_PER_KIND))
}

impl PageFacts {
    pub fn new(ind: &Indicators, page_truncated: bool, scan: &Scan) -> Self {
        let wallets = ind
            .items
            .iter()
            .filter(|i| WALLET_KINDS.contains(&i.kind))
            .map(|i| (i.kind, i.value.clone()))
            .collect();
        let contacts = ind
            .of_kind(Kind::Email)
            .map(|i| (i.value.clone(), i.masked_value()))
            .collect();
        let mut signals = scan.names();
        signals.truncate(MAX_SIGNALS_SHOWN);
        Self {
            wallets,
            contacts,
            truncated: page_truncated || hides_compared_values(ind),
            injection: scan.verdict,
            injection_signals: signals,
        }
    }

    pub fn wallet_count(&self) -> usize {
        self.wallets.len()
    }

    pub fn contact_count(&self) -> usize {
        self.contacts.len()
    }
}

/// One mirror, as the server fetched it.
#[derive(Clone, Debug)]
pub struct Checked {
    pub host: String,
    /// The address looks like another pinned address (`verify::Verification::lookalike_of`).
    pub lookalike: bool,
    /// The three files, read as for the start address. A file that was not fetched is
    /// `NotTried`, so a mirror the policy refused is judged like any other.
    pub omg: omg::Report,
    pub page: Page,
}

/// What the call fetched.
pub struct Input<'a> {
    /// The OMG report of the start address, which passed [`select`].
    pub start: &'a omg::Report,
    pub start_page: &'a Page,
    /// The addresses of the signed list other than the start address, as [`select`] counted them.
    pub listed: usize,
    pub mirrors: &'a [Checked],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorVerdict {
    Consistent,
    /// A file could not be read. Nothing is claimed.
    Unknown,
    Inconsistent,
}

impl MirrorVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Consistent => "consistent",
            Self::Unknown => "unknown",
            Self::Inconsistent => "inconsistent",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Consistent,
    Inconsistent,
    Partial,
    NoMirrors,
}

impl Verdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Consistent => "consistent",
            Self::Inconsistent => "inconsistent",
            Self::Partial => "partial",
            Self::NoMirrors => "no_mirrors",
        }
    }
}

/// How the values of one class compare with the start address's page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    NoData,
    Same,
    OneSided,
    Differs,
}

impl State {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoData => "no_data",
            Self::Same => "same",
            Self::OneSided => "one_sided",
            Self::Differs => "differs",
        }
    }
}

/// The comparison of one class of values (wallets or contacts) on one mirror.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diff {
    pub state: State,
    /// Values on the mirror's page.
    pub here: usize,
    /// Values on the start address's page.
    pub on_start: usize,
    /// Values on both.
    pub common: usize,
    /// Values only on the mirror, in order. Wallets as `(kind, value)`. Emails masked.
    pub only_here: Vec<(&'static str, String)>,
    pub only_here_total: usize,
    pub only_on_start_total: usize,
}

/// A mirror's page against the start address's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compared {
    /// Not compared. A fixed code says why.
    Not(&'static str),
    Done {
        state: State,
        wallets: Diff,
        contacts: Diff,
    },
}

/// How the fetch of one file ended: its status and, when there is one, a fixed reason code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileState {
    pub status: Status,
    pub reason: Option<&'static str>,
}

impl FileState {
    const fn new(status: Status, reason: Option<&'static str>) -> Self {
        Self { status, reason }
    }
}

/// What was found for one mirror.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorResult {
    pub host: String,
    pub verdict: MirrorVerdict,
    /// Sorted fixed codes. Findings of `inconsistent`, or `not_reached` of `unknown`.
    pub reasons: Vec<&'static str>,
    pub pgp: FileState,
    pub mirrors: FileState,
    pub canary: FileState,
    /// Hex of the keys that signed, sorted.
    pub signers: Vec<String>,
    /// SHA-256 of the canonical list, when the list verified.
    pub list_digest: Option<String>,
    /// Signature time of the list.
    pub list_created: Option<u64>,
    pub canary_date: Option<String>,
    pub canary_fresh: bool,
    pub page: Result<PageFacts, &'static str>,
    pub divergence: Compared,
}

/// What the start address showed, for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartResult {
    pub signers: Vec<String>,
    pub list_digest: Option<String>,
    pub list_created: Option<u64>,
    pub page: Result<PageFacts, &'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Divergence {
    /// At least one mirror differs from the start address.
    Differs,
    /// Every mirror was compared and none differs or is one sided, and some value matched.
    Same,
    /// Every mirror was compared, and no page showed a wallet or a contact.
    NothingToCompare,
    /// Something was not compared, or one side showed values and the other none.
    Inconclusive,
}

impl Divergence {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Differs => "differs",
            Self::Same => "same",
            Self::NothingToCompare => "nothing_to_compare",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub verdict: Verdict,
    /// Sorted fixed codes that explain `verdict`: every finding of a mirror, and for `partial`
    /// what was not checked.
    pub reasons: Vec<&'static str>,
    pub divergence: Divergence,
    pub listed: usize,
    pub checked: usize,
    /// Addresses of the list that were not fetched because of the cap.
    pub not_selected: usize,
    /// Entries of the signed list that are not a bare onion address and were not fetched.
    pub unchecked_entries: usize,
    pub start: StartResult,
    pub mirrors: Vec<MirrorResult>,
    /// The highest level the summary may keep.
    pub level_cap: Option<Level>,
    /// The first reason for `level_cap`.
    pub level_reason: Option<&'static str>,
}

impl Report {
    /// The check reached a verdict about what it looked at. A `partial` verdict did not.
    pub const fn complete(&self) -> bool {
        !matches!(self.verdict, Verdict::Partial)
    }

    /// The level after the check: never above `level`.
    pub fn apply(&self, level: Level) -> Level {
        self.level_cap.map_or(level, |cap| cap.min(level))
    }
}

/// Judges the mirrors against the start address.
pub fn judge(i: &Input<'_>) -> Report {
    let start = start_facts(i.start, i.start_page);
    let mut results: Vec<MirrorResult> = i
        .mirrors
        .iter()
        .map(|m| judge_mirror(i.start, &start, m, i.start_page))
        .collect();
    results.sort_by(|a, b| a.host.cmp(&b.host));

    let checked = results.len();
    let not_selected = i.listed.saturating_sub(checked);
    let unchecked_entries = i.start.mirrors.invalid_entries;

    let mut reasons: BTreeSet<&'static str> = BTreeSet::new();
    let mut inconsistent = false;
    let mut unknown = false;
    for r in &results {
        inconsistent |= r.verdict == MirrorVerdict::Inconsistent;
        unknown |= r.verdict == MirrorVerdict::Unknown;
        reasons.extend(r.reasons.iter().copied());
    }
    let mut not_checked = unknown;
    for (flag, code) in [
        (not_selected > 0, "mirrors_not_selected"),
        (i.start.mirrors.truncated, "list_truncated"),
        (unchecked_entries > 0, "unchecked_entries"),
    ] {
        if flag {
            not_checked = true;
            reasons.insert(code);
        }
    }
    let verdict = if inconsistent {
        Verdict::Inconsistent
    } else if not_checked {
        Verdict::Partial
    } else if results.is_empty() {
        Verdict::NoMirrors
    } else {
        Verdict::Consistent
    };

    let divergence = divergence_of(&results);
    let (level_cap, level_reason) = if verdict == Verdict::Inconsistent {
        (Some(Level::Unverified), Some("mirrors_inconsistent"))
    } else if divergence == Divergence::Differs {
        (Some(Level::Unverified), Some("mirrors_diverge"))
    } else {
        (None, None)
    };
    Report {
        verdict,
        reasons: reasons.into_iter().collect(),
        divergence,
        listed: i.listed,
        checked,
        not_selected,
        unchecked_entries,
        start,
        mirrors: results,
        level_cap,
        level_reason,
    }
}

// ------------------------------------------------------------------------------ one file set

/// Sorted hex of the keys that made a verified signature.
fn signers_of(r: &omg::Report) -> Vec<String> {
    let mut v: Vec<String> = r.key.signers.iter().map(|s| s.to_hex()).collect();
    v.sort();
    v.dedup();
    v
}

/// Sorted hex of every key that `/pgp.txt` lists.
fn key_set_of(r: &omg::Report) -> Vec<String> {
    let mut v: Vec<String> = r.pgp.keys.iter().map(|k| k.fingerprint.to_hex()).collect();
    v.sort();
    v.dedup();
    v
}

/// The canonical form of a signed list: its valid onion addresses, sorted, and the number of
/// entries that are not one. Order, comments, blank lines, repeats and a closing slash do not
/// change it.
fn canonical_list(m: &MirrorsFile) -> Vec<u8> {
    let mut hosts: Vec<&str> = m.mirrors.iter().map(String::as_str).collect();
    hosts.sort_unstable();
    hosts.dedup();
    let mut out = String::new();
    for h in hosts {
        out.push_str(h);
        out.push('\n');
    }
    out.push_str(&format!("invalid={}\n", m.invalid_entries));
    out.into_bytes()
}

fn list_digest(m: &MirrorsFile) -> Option<String> {
    m.signature
        .is_verified()
        .then(|| Digest::sha256(&canonical_list(m)).to_hex())
}

const fn list_created(m: &MirrorsFile) -> Option<u64> {
    match m.signature {
        Signature::Verified { created, .. } => Some(created),
        _ => None,
    }
}

fn page_of(p: &Page) -> Result<PageFacts, &'static str> {
    match p {
        Page::Read(f) => Ok(f.clone()),
        Page::NotRead(why) => Err(why),
    }
}

fn start_facts(start: &omg::Report, page: &Page) -> StartResult {
    StartResult {
        signers: signers_of(start),
        list_digest: list_digest(&start.mirrors),
        list_created: list_created(&start.mirrors),
        page: page_of(page),
    }
}

fn judge_mirror(
    start_report: &omg::Report,
    start: &StartResult,
    m: &Checked,
    start_page: &Page,
) -> MirrorResult {
    let r = &m.omg;
    let mut bad: BTreeSet<&'static str> = BTreeSet::new();
    // Why the mirror could not be judged in full. Nothing here is a finding.
    let mut unknown: BTreeSet<&'static str> = BTreeSet::new();

    for status in [r.pgp.status, r.mirrors.status, r.canary.status] {
        match status {
            Status::Read => {}
            Status::Absent => {
                bad.insert("files_missing");
            }
            Status::Failed | Status::NotTried => {
                unknown.insert("not_reached");
            }
        }
    }
    if m.lookalike {
        bad.insert("lookalike_address");
    }
    // A mirror chooses its own page. A page that no reader can take whole (cut by a cap, or over
    // its size) may hold a wallet that is never seen, so it is a finding, not a gap.
    match &m.page {
        Page::Read(f) if f.truncated => {
            bad.insert("mirror_page_capped");
        }
        Page::NotRead(PAGE_TOO_LARGE) => {
            bad.insert("mirror_page_capped");
        }
        _ => {}
    }
    if r.pgp.status == Status::Read && r.pgp.keys.is_empty() {
        bad.insert("no_key");
    }
    let key_file_read = r.pgp.status == Status::Read && !r.pgp.keys.is_empty();
    for (status, sig) in [
        (r.mirrors.status, &r.mirrors.signature),
        (r.canary.status, &r.canary.signature),
    ] {
        if status == Status::Read && key_file_read && matches!(sig, Signature::Refused(_)) {
            bad.insert("signature_refused");
        }
    }

    let signers = signers_of(r);
    if r.mirrors.signature.is_verified() {
        if !r.mirrors.lists_this_address {
            bad.insert("mirror_not_in_own_list");
        }
        if r.mirrors.truncated || start_report.mirrors.truncated {
            // A list cut at 100 entries cannot be compared as a whole.
            unknown.insert("list_truncated");
        } else if list_digest(&r.mirrors) != start.list_digest {
            bad.insert("list_differs");
            match (list_created(&r.mirrors), start.list_created) {
                (Some(a), Some(b)) if a > b => {
                    bad.insert("list_newer_on_mirror");
                }
                (Some(a), Some(b)) if a < b => {
                    bad.insert("list_older_on_mirror");
                }
                _ => {}
            }
        }
    }
    if r.canary.signature.is_verified() && !r.canary.fresh {
        bad.insert("canary_not_fresh");
    }
    // A signer must be a signer of the start address. When both signatures verified, the sets
    // must be equal: a file signed by a key the start address does not use is a difference.
    let both = r.mirrors.signature.is_verified() && r.canary.signature.is_verified();
    let key_differs = if both {
        signers != start.signers
    } else {
        signers.iter().any(|s| !start.signers.contains(s))
    };
    if key_differs {
        bad.insert("key_differs");
    }
    if key_file_read && key_set_of(r) != key_set_of(start_report) {
        bad.insert("key_set_differs");
    }

    let verdict = if !bad.is_empty() {
        MirrorVerdict::Inconsistent
    } else if !unknown.is_empty() {
        MirrorVerdict::Unknown
    } else {
        MirrorVerdict::Consistent
    };
    // Findings first. A mirror with a finding also lists what it could not judge.
    let mut reasons: Vec<&'static str> = bad.into_iter().collect();
    reasons.extend(unknown);
    let page = page_of(&m.page);
    let divergence = compare_pages(start_page, &m.page);
    MirrorResult {
        host: m.host.clone(),
        verdict,
        reasons,
        pgp: FileState::new(r.pgp.status, r.pgp.reason),
        mirrors: FileState::new(r.mirrors.status, r.mirrors.reason),
        canary: FileState::new(r.canary.status, r.canary.reason),
        signers,
        list_digest: list_digest(&r.mirrors),
        list_created: list_created(&r.mirrors),
        canary_date: r.canary.date.clone(),
        canary_fresh: r.canary.fresh,
        page,
        divergence,
    }
}

// ------------------------------------------------------------------------------ divergence

fn compare_pages(start: &Page, here: &Page) -> Compared {
    let (s, h) = match (start, here) {
        (Page::NotRead(_), _) => return Compared::Not("start_page_not_read"),
        (_, Page::NotRead(why)) => return Compared::Not(why),
        (Page::Read(s), Page::Read(h)) => (s, h),
    };
    if s.truncated || h.truncated {
        return Compared::Not("indicators_truncated");
    }
    let wallets = diff(&s.wallets, &h.wallets, |(k, v)| (k.as_str(), v.clone()));
    let s_contacts: BTreeSet<&String> = s.contacts.keys().collect();
    let h_contacts: BTreeSet<&String> = h.contacts.keys().collect();
    let masked = |full: &&String| ("email", h.contacts.get(*full).cloned().unwrap_or_default());
    let contacts = diff(&s_contacts, &h_contacts, masked);
    Compared::Done {
        state: wallets.state.max(contacts.state),
        wallets,
        contacts,
    }
}

/// Compares two sets. `show` turns a value of the mirror's set into what the report lists.
fn diff<T: Ord>(
    start: &BTreeSet<T>,
    here: &BTreeSet<T>,
    show: impl Fn(&T) -> (&'static str, String),
) -> Diff {
    let common = start.intersection(here).count();
    let only_here_total = here.len() - common;
    let only_on_start_total = start.len() - common;
    let state = match (start.is_empty(), here.is_empty()) {
        (true, true) => State::NoData,
        (false, false) if only_here_total == 0 && only_on_start_total == 0 => State::Same,
        (false, false) => State::Differs,
        _ => State::OneSided,
    };
    Diff {
        state,
        here: here.len(),
        on_start: start.len(),
        common,
        only_here: here
            .difference(start)
            .take(MAX_VALUES_SHOWN)
            .map(&show)
            .collect(),
        only_here_total,
        only_on_start_total,
    }
}

fn divergence_of(results: &[MirrorResult]) -> Divergence {
    let mut states: Vec<Option<State>> = Vec::new();
    for r in results {
        states.push(match &r.divergence {
            Compared::Not(_) => None,
            Compared::Done { state, .. } => Some(*state),
        });
    }
    if states.contains(&Some(State::Differs)) {
        return Divergence::Differs;
    }
    if states.is_empty() || states.contains(&None) || states.contains(&Some(State::OneSided)) {
        return Divergence::Inconclusive;
    }
    if states.contains(&Some(State::Same)) {
        Divergence::Same
    } else {
        Divergence::NothingToCompare
    }
}

pub mod groups;

#[cfg(test)]
mod tests;
