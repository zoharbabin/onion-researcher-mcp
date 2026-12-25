//! `ioc_pivot`: where else an indicator of the subject stands (plan 11).
//!
//! The terms are indicators: onion addresses, emails, wallets, PGP fingerprints, hashes, IPv4
//! addresses and domains. They are not read with the name matcher. A page is read with
//! [`extract_indicators`], which checks checksums and reads the written forms of one value (a
//! fingerprint in groups of four, an address with `[at]`, an onion address in any letter case).
//! A hit is a value on the page that equals a listed value after both are normalized. No fuzzy
//! step and no partial value: a wallet with one character changed fails its checksum and is no
//! hit, and a domain is the whole domain only (a subdomain is another name).
//!
//! The page text is redacted before it is read, and the redactor masks an email address. So an
//! email term is read on the page before redaction, in memory, and its excerpt is the masked
//! address only. Every other term is read on the redacted page.

use crate::address::OnionAddress;
use crate::indicators::{Indicator, Indicators, Kind, extract_indicators};

/// One listed indicator.
pub(super) struct Pivot {
    /// The place of the value in the subject's list, counted from 1.
    pub label: u16,
    pub kind: Kind,
    /// Normalized, as `core::indicators` writes it.
    pub value: String,
    /// The value as the operator wrote it.
    pub text: String,
}

/// The indicators of one subject.
pub(super) struct Pivots {
    items: Vec<Pivot>,
}

impl Pivots {
    /// `None` when a term is not one indicator that `core::indicators` reads, which the engagement
    /// has checked already.
    pub(super) fn new<'a>(terms: impl Iterator<Item = &'a str>) -> Option<Pivots> {
        let mut items = Vec::new();
        for (i, text) in terms.enumerate() {
            let found = extract_indicators(text);
            let one = found.items.first()?;
            items.push(Pivot {
                label: u16::try_from(i).ok()?.saturating_add(1),
                kind: one.kind,
                value: one.value.clone(),
                text: text.to_owned(),
            });
        }
        (!items.is_empty()).then_some(Pivots { items })
    }

    pub(super) fn items(&self) -> &[Pivot] {
        &self.items
    }

    /// An email term needs the page before redaction.
    pub(super) fn has_email(&self) -> bool {
        self.items.iter().any(|p| p.kind == Kind::Email)
    }

    /// An onion term is listed. A link to an onion address does not reach the hunt, see
    /// [`crate::sanitize::ONION_PLACEHOLDER`].
    pub(super) fn has_onion(&self) -> bool {
        self.items.iter().any(|p| p.kind == Kind::Onion)
    }

    /// The listed onion addresses. A hunt does not read one of them as a source.
    pub(super) fn onions(&self) -> Vec<OnionAddress> {
        self.items
            .iter()
            .filter(|p| p.kind == Kind::Onion)
            .filter_map(|p| OnionAddress::parse(&p.text).ok())
            .collect()
    }
}

/// The page indicator that stands for `pivot`, if any.
pub(super) fn find<'a>(found: &'a Indicators, pivot: &Pivot) -> Option<&'a Indicator> {
    found.items.iter().find(|i| same(i, pivot))
}

/// 40 hex is a PGP fingerprint or a SHA-1 hash. The two are one value here.
fn same(i: &Indicator, p: &Pivot) -> bool {
    let hex40 = |k: Kind| matches!(k, Kind::PgpFingerprint | Kind::Sha1);
    if i.kind != p.kind && !(hex40(i.kind) && hex40(p.kind)) {
        return false;
    }
    match p.kind {
        // Base58 and Monero addresses are case sensitive.
        Kind::Bitcoin | Kind::Monero => i.value == p.value,
        _ => i.value.eq_ignore_ascii_case(&p.value),
    }
}

/// The fixed code of the kind, shown as a reason of the finding.
pub(super) fn signal(kind: Kind) -> &'static str {
    match kind {
        Kind::Onion => "ioc_onion",
        Kind::Email => "ioc_email",
        Kind::Bitcoin => "ioc_bitcoin",
        Kind::Monero => "ioc_monero",
        Kind::Ethereum => "ioc_ethereum",
        Kind::PgpFingerprint => "ioc_pgp_fingerprint",
        Kind::Md5 => "ioc_md5",
        Kind::Sha1 => "ioc_sha1",
        Kind::Sha256 => "ioc_sha256",
        Kind::Ipv4 => "ioc_ipv4",
        Kind::Cve => "ioc_cve",
        Kind::Domain => "ioc_domain",
    }
}

/// An email address as an excerpt: `j***@host`, or `***@host` when `strict`.
pub(super) fn masked_email(i: &Indicator, strict: bool) -> String {
    if !strict {
        return i.masked_value();
    }
    match i.value.split_once('@') {
        Some((_, domain)) => format!("***@{domain}"),
        None => String::from("[address]"),
    }
}

/// Shown in place of an excerpt for an address that stands only as the target of a link: a fixed
/// text, never text from the page.
const LINK_EXCERPT: &str = "[link target]";

/// The signal of a hit in a link target.
const SIGNAL_LINK_TARGET: &str = "ioc_link_target";

/// The finding for a value of the list that stands in the target of a link and nowhere in the
/// text. It is no exact match, so it is `normalized` with medium confidence. The excerpt is
/// fixed, except for an email address, which is shown masked like any other.
pub(super) fn link_match(p: &Pivot, hit: &Indicator, strict: bool) -> super::PageMatch {
    super::PageMatch {
        kind: crate::matcher::Kind::Ioc,
        matcher: crate::matcher::Matcher::Normalized,
        confidence: crate::matcher::Confidence::Medium,
        reasons: Vec::new(),
        offset: 0,
        excerpt: if p.kind == Kind::Email {
            masked_email(hit, strict)
        } else {
            LINK_EXCERPT.to_owned()
        },
        excerpt_withheld: false,
        excerpt_suspicious: false,
        occurrences: 1,
        term_label: Some(p.label),
        signals: vec![signal(p.kind), SIGNAL_LINK_TARGET],
        code: None,
    }
}
