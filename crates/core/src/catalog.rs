//! Catalog import: pure parsers for user-supplied catalog files (plan 10.3, task P3-6).
//!
//! A catalog is a list of candidate onion sites. This module turns file text into
//! [`CatalogEntry`] values and an [`ImportReport`]. It reads no file, no clock and no network.
//! The caller passes bytes, a source label, a license note and the import time in.
//!
//! A catalog never grants access. An entry is a candidate only: policy decides whether the
//! server may fetch it (plan 8.1). [`CatalogEntry`] has no allow flag, and a test pins its fields.
//!
//! # Formats
//!
//! | [`Format`] | Input | Read | Never read |
//! |---|---|---|---|
//! | `MarkdownTable` | deepdarkCTI-style tables, ragged rows | name and link cells, the `Status` column | every other column |
//! | `MasterCsv` | header `category,flaky,site_name,onion_url,onion_name,proof_url,comment` | `onion_url`, `site_name` (else `onion_name`), `category` | `flaky`, `proof_url`, `comment`, extra columns |
//! | `AddressList` | one address or URL per line, `#` starts a comment line | the line | |
//! | `TorProjectHtml` | `<li id="..."> ... <a href="http://<host>.onion/">` | the `id` of an `<li>` (name), the `href` of each `<a>` in it | comments, `<script>` and `<style>` content, text, every other attribute |
//!
//! A JSON groups list (ransomwatch `groups.json`) is not supported: `serde_json` is not a
//! dependency of this crate.
//!
//! ## Markdown tables
//!
//! A table is a run of lines that start with `|`. Its first line is the header. Header cells are
//! compared whole, ignoring case and `*`: the name column is the first of `name`, `group`,
//! `title`, `site`; the link column is the first of `link`, `url`, `onion`, `address`, `host`;
//! the status column is `status`. Without a link header the link is read from the name column,
//! or from the first column when there is no name column either. The link is found in the link
//! cell, else in the name cell. A cell holds `[NAME](url)`, a bare URL, or a bare `host.onion`,
//! optionally with text around it.
//!
//! The table fails closed on names. With no recognised name header (for example `Email`,
//! `Credentials`, `Market`) no cell is taken as a name: entries get no name, and the report counts
//! the table in `no_recognised_header`. The first column is never assumed to be a name. Status words (any case): `ONLINE`
//! and `VALID` are [`StatusHint::Online`], `OFFLINE` and `EXPIRED` are [`StatusHint::Offline`].
//! Anything else is [`StatusHint::Unknown`]. Rows may have fewer or more cells than the header.
//!
//! ## Accepted and refused addresses
//!
//! Only the host is stored. Scheme (`http` or `https`), port, path, query and fragment are
//! dropped. The report counts rows that lost a path, query, fragment or default port
//! (`url_parts_dropped`), and, apart from that, rows that lost a non-default port (`port_dropped`):
//! the site may live on a port that will not be fetched. Refused, one reason
//! per row (see [`Reason`]): clearnet hosts, other schemes, `user@host`, a bad port, subdomains,
//! v2 and wrong-length labels, bad base32, version or checksum.
//!
//! ## Names, tags, status
//!
//! A name passes the output sanitizer (it is network text). Then every onion-shaped token
//! (`<label>.onion`, any `*.onion`, also written `<label>[.]onion`) is replaced by
//! `[onion removed]`. Tabs and line breaks become spaces, whitespace is collapsed and the text is
//! cut at [`MAX_NAME_CHARS`]. A name with another control character is refused with its row. A
//! name that is empty after cleaning is dropped, and the report counts it.
//! Tags are lower case `a-z0-9-` words: the caller's category, plus the `category` column of a
//! CSV. Tags are free text. They are labels for people and never an input to policy. At most
//! [`MAX_TAGS`] per entry. Rows with the same address merge: first name kept, tags
//! joined, strongest status kept (`Online` over `Offline` over `Unknown`).
//!
//! ## Limits
//!
//! Input over [`MAX_INPUT_BYTES`], more than [`MAX_ENTRIES`] accepted rows (duplicates count), a
//! bad CSV header, a CSV with an unterminated quote (it would swallow the rest of the file),
//! non-UTF-8 input and bad caller strings refuse the whole import
//! ([`ImportError`]). Cells and lines over [`MAX_FIELD_BYTES`] refuse their row. Every parser is
//! one linear pass.
//!
//! The report holds counts only. It never holds rejected text or an address (invariant 20).
//! `Debug` for [`Catalog`] and [`CatalogEntry`] is written by hand: it shows counts, never
//! addresses or names.
//! Credential-like data in a column that is not read never reaches an entry or the report.
//!
//! # Provenance
//!
//! Every entry shares one [`Provenance`]: source label, format, SHA-256 of the input bytes, entry
//! count, import time and the caller's license note. deepdarkCTI is GPL-3.0: the user imports
//! it on their own machine, and this crate and the image never hold catalog data.

use core::fmt;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use crate::address::{AddressError, OnionAddress};
use crate::audit::Digest;
use crate::sanitize::{self, LIMIT_PLACEHOLDER, ONION_PLACEHOLDER};

mod csv;
mod html;
pub mod manifest;
mod markdown;
#[cfg(test)]
mod tests;

/// Largest accepted input, in bytes.
pub const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
/// Most accepted rows in one import (duplicates count). More refuses the whole import.
pub const MAX_ENTRIES: usize = 100_000;
/// Longest stored name, in characters.
pub const MAX_NAME_CHARS: usize = 120;
/// Most tags on one entry.
pub const MAX_TAGS: usize = 8;
/// Longest tag, in characters.
pub const MAX_TAG_CHARS: usize = 32;
/// Longest source label, in characters.
pub const MAX_LABEL_CHARS: usize = 128;
/// Longest license note, in characters.
pub const MAX_NOTE_CHARS: usize = 256;
/// Longest cell, CSV field, list line or URL that a parser reads, in bytes.
pub const MAX_FIELD_BYTES: usize = 2048;
/// Cells or fields per row that a parser looks at. The rest are skipped.
const MAX_COLUMNS: usize = 64;
const MAX_TAG_INPUT_BYTES: usize = 256;

/// The file format of a catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    MarkdownTable,
    MasterCsv,
    AddressList,
    TorProjectHtml,
}

impl Format {
    /// Fixed code, safe to log.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MarkdownTable => "markdown_table",
            Self::MasterCsv => "master_csv",
            Self::AddressList => "address_list",
            Self::TorProjectHtml => "torproject_html",
        }
    }
}

/// What the catalog says about a site. A hint from a file, never a measurement.
/// Ordered by strength: a known status beats `Unknown`, and `Online` beats `Offline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusHint {
    Unknown,
    Offline,
    Online,
}

impl StatusHint {
    fn from_cell(cell: &str) -> Self {
        let word = cell.trim().trim_matches(|c: char| !c.is_ascii_alphabetic());
        if word.eq_ignore_ascii_case("online") || word.eq_ignore_ascii_case("valid") {
            Self::Online
        } else if word.eq_ignore_ascii_case("offline") || word.eq_ignore_ascii_case("expired") {
            Self::Offline
        } else {
            Self::Unknown
        }
    }
}

/// Why one row was refused. Each reason has a fixed code, so the report is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The row has no address, URL or host.
    NoAddress,
    /// A scheme other than `http` or `https`.
    BadScheme,
    /// `@` in the authority: credentials, or a host trick.
    Userinfo,
    /// The port is empty, not decimal, 0, or above 65535.
    BadPort,
    /// A clearnet name, an IP literal, or a host that does not end in `.onion`.
    NotOnion,
    /// Labels in front of the 56-character label.
    Subdomain,
    /// A 16-character label: a retired v2 address.
    V2,
    /// A label that is neither 16 nor 56 characters.
    BadLength,
    /// Non-ASCII, punycode, percent escapes, backslash, bad base32 and similar.
    BadCharacters,
    /// The version byte or the checksum is wrong.
    BadChecksum,
    /// A control character in the name.
    NameControlChars,
    /// A cell, field, line or URL over [`MAX_FIELD_BYTES`].
    FieldTooLong,
}

impl Reason {
    /// Every reason, in report order.
    pub const ALL: [Reason; 12] = [
        Self::NoAddress,
        Self::BadScheme,
        Self::Userinfo,
        Self::BadPort,
        Self::NotOnion,
        Self::Subdomain,
        Self::V2,
        Self::BadLength,
        Self::BadCharacters,
        Self::BadChecksum,
        Self::NameControlChars,
        Self::FieldTooLong,
    ];

    /// Fixed code, safe to log.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoAddress => "no_address",
            Self::BadScheme => "bad_scheme",
            Self::Userinfo => "userinfo",
            Self::BadPort => "bad_port",
            Self::NotOnion => "not_onion",
            Self::Subdomain => "subdomain",
            Self::V2 => "v2_address",
            Self::BadLength => "bad_length",
            Self::BadCharacters => "bad_characters",
            Self::BadChecksum => "bad_checksum",
            Self::NameControlChars => "name_control_chars",
            Self::FieldTooLong => "field_too_long",
        }
    }

    fn from_address_error(e: AddressError) -> Self {
        match e {
            AddressError::Empty => Self::NoAddress,
            AddressError::Userinfo => Self::Userinfo,
            AddressError::NotOnion => Self::NotOnion,
            AddressError::Subdomain => Self::Subdomain,
            AddressError::V2 => Self::V2,
            AddressError::BadLength => Self::BadLength,
            AddressError::BadVersion | AddressError::BadChecksum => Self::BadChecksum,
            AddressError::NonAscii
            | AddressError::Idn
            | AddressError::PercentEncoded
            | AddressError::InvalidCharacter
            | AddressError::TrailingDot
            | AddressError::BadBase32 => Self::BadCharacters,
        }
    }
}

/// How many rows each [`Reason`] refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RejectCounts {
    counts: [usize; Reason::ALL.len()],
}

impl RejectCounts {
    pub fn get(&self, reason: Reason) -> usize {
        self.counts[reason as usize]
    }

    pub fn total(&self) -> usize {
        self.counts.iter().sum()
    }

    /// Every reason with its count, in [`Reason::ALL`] order. Zero counts included.
    pub fn iter(&self) -> impl Iterator<Item = (Reason, usize)> + '_ {
        Reason::ALL.iter().map(|&r| (r, self.get(r)))
    }

    fn add(&mut self, reason: Reason) {
        self.counts[reason as usize] += 1;
    }
}

/// What an import did. Counts only: no row text, no address (invariant 20).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Rows that were looked at: table data rows, CSV records, list lines, URLs in the HTML.
    pub rows_seen: usize,
    /// Rows that became an entry or merged into one.
    pub accepted: usize,
    /// Accepted rows whose address was already present.
    pub duplicates_merged: usize,
    /// Different entries in the result.
    pub entries: usize,
    /// Accepted rows that had a path, query, fragment or default port (80, or 443 for `https`).
    /// Only the host was kept.
    pub url_parts_dropped: usize,
    /// Accepted rows that had a non-default port. The site may live on a port that a fetch of
    /// the host alone will not reach. Only the host was kept.
    pub port_dropped: usize,
    /// Names the sanitizer changed, flagged or emptied, or that held an onion token.
    pub names_sanitized: usize,
    /// Names cut at [`MAX_NAME_CHARS`].
    pub names_truncated: usize,
    /// Non-empty names that were empty after cleaning (only markup, links or an onion token).
    pub names_dropped: usize,
    /// Onion-shaped tokens replaced by `[onion removed]` in names.
    pub onion_tokens_removed: usize,
    /// Markdown tables with no recognised name header. Their rows have no names.
    pub no_recognised_header: usize,
    /// Row tags that were invalid, or that did not fit under [`MAX_TAGS`].
    pub tags_dropped: usize,
    /// Refused rows, by reason.
    pub rejected: RejectCounts,
}

/// Where a catalog came from. One value is shared by every entry of an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    /// Caller-supplied name of the source.
    pub source_label: String,
    pub format: Format,
    /// SHA-256 of the input bytes exactly as given.
    pub fingerprint: Digest,
    /// Different entries in the import.
    pub entry_count: usize,
    /// Unix seconds, supplied by the caller.
    pub imported_at: u64,
    /// Caller-supplied license note, for example "GPL-3.0: user-side import only, never bundled".
    pub license_note: String,
}

/// A candidate site from a catalog.
///
/// A catalog entry never grants network permission. It has no allow, trust or approval field on
/// purpose: catalogs only supply candidates, and policy decides (plan 8.1). A test pins the field
/// list, so adding a field forces a review of this rule.
#[derive(Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub address: OnionAddress,
    /// Sanitized, at most [`MAX_NAME_CHARS`] characters.
    pub name: Option<String>,
    /// Sorted, lower case, at most [`MAX_TAGS`]. Free text from the file: a label for people, never
    /// an input to policy.
    pub tags: Vec<String>,
    pub source_kind: Format,
    pub status: StatusHint,
    pub provenance: Arc<Provenance>,
}

/// Counts only: no address, no name and no tag text.
impl fmt::Debug for CatalogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogEntry")
            .field("source_kind", &self.source_kind)
            .field("status", &self.status)
            .field("has_name", &self.name.is_some())
            .field("tag_count", &self.tags.len())
            .finish_non_exhaustive()
    }
}

/// The result of an import.
#[derive(Clone, PartialEq, Eq)]
pub struct Catalog {
    pub provenance: Arc<Provenance>,
    /// Different addresses, in order of first appearance.
    pub entries: Vec<CatalogEntry>,
    pub report: ImportReport,
}

/// Counts only: no address, no name and no tag text.
impl fmt::Debug for Catalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Catalog")
            .field("provenance", &self.provenance)
            .field("entry_count", &self.entries.len())
            .field("report", &self.report)
            .finish()
    }
}

/// What the caller supplies for an import.
#[derive(Debug, Clone, Copy)]
pub struct ImportRequest<'a> {
    pub format: Format,
    /// Name of the source. 1 to [`MAX_LABEL_CHARS`] characters, no control characters.
    pub source_label: &'a str,
    /// License note. 1 to [`MAX_NOTE_CHARS`] characters, no control characters.
    pub license_note: &'a str,
    /// The file's category, stored as a tag on every entry.
    pub category: Option<&'a str>,
    /// Unix seconds. The crate reads no clock.
    pub imported_at: u64,
}

/// Why a whole import was refused. Carries no input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    /// More than [`MAX_INPUT_BYTES`].
    TooLarge,
    /// The input is not UTF-8.
    NotUtf8,
    /// More than [`MAX_ENTRIES`] accepted rows.
    TooManyEntries,
    /// The source label is empty, too long, or has a control character.
    BadSourceLabel,
    /// The license note is empty, too long, or has a control character.
    BadLicenseNote,
    /// The category does not make a valid tag.
    BadCategory,
    /// The CSV has no header with an `onion_url` column.
    BadHeader,
    /// A CSV quote is never closed. The rest of the file would be one field, so the file is
    /// refused and the user fixes it.
    MalformedCsv,
}

impl ImportError {
    /// Fixed code, safe to log and to show.
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::NotUtf8 => "not_utf8",
            Self::TooManyEntries => "too_many_entries",
            Self::BadSourceLabel => "bad_source_label",
            Self::BadLicenseNote => "bad_license_note",
            Self::BadCategory => "bad_category",
            Self::BadHeader => "bad_header",
            Self::MalformedCsv => "malformed_csv",
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "catalog is larger than the limit",
            Self::NotUtf8 => "catalog is not UTF-8",
            Self::TooManyEntries => "catalog has more entries than the limit",
            Self::BadSourceLabel => "source label is not valid",
            Self::BadLicenseNote => "license note is not valid",
            Self::BadCategory => "category is not a valid tag",
            Self::BadHeader => "CSV header has no onion_url column",
            Self::MalformedCsv => "CSV has a quote that is never closed",
        })
    }
}

impl core::error::Error for ImportError {}

/// Most terms a query is cut to for catalog matching.
pub const MAX_QUERY_TERMS: usize = 8;
/// Shortest term, in characters, that takes part in catalog matching.
pub const MIN_TERM_CHARS: usize = 2;

/// The terms of a search query for a local catalog match: lower case words made of letters and
/// digits, at least [`MIN_TERM_CHARS`] long, at most [`MAX_QUERY_TERMS`]. Punctuation separates
/// words. There is no phrase, exclusion or `site:` syntax: `-word` is the word `word`.
pub fn query_terms(query: &str) -> Vec<String> {
    query
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| w.chars().count() >= MIN_TERM_CHARS)
        .take(MAX_QUERY_TERMS)
        .collect()
}

impl CatalogEntry {
    /// True when every term is inside the name or inside one tag, ignoring case. No term, no
    /// match. The address is never matched: a query is not an address lookup.
    pub fn matches(&self, terms: &[String]) -> bool {
        if terms.is_empty() {
            return false;
        }
        let name = self.name.as_deref().unwrap_or("").to_lowercase();
        terms
            .iter()
            .all(|t| name.contains(t.as_str()) || self.tags.iter().any(|g| g.contains(t.as_str())))
    }
}

/// Parse a catalog file. Pure: the same bytes and request always give the same result.
pub fn import(input: &[u8], req: &ImportRequest<'_>) -> Result<Catalog, ImportError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ImportError::TooLarge);
    }
    if !valid_label(req.source_label, MAX_LABEL_CHARS) {
        return Err(ImportError::BadSourceLabel);
    }
    if !valid_label(req.license_note, MAX_NOTE_CHARS) {
        return Err(ImportError::BadLicenseNote);
    }
    let base_tags = match req.category {
        None => Vec::new(),
        Some(c) => vec![normalize_tag(c).ok_or(ImportError::BadCategory)?],
    };
    let text = core::str::from_utf8(input).map_err(|_| ImportError::NotUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut collector = Collector::new(req.format, base_tags);
    match req.format {
        Format::MarkdownTable => markdown::parse(text, &mut collector)?,
        Format::MasterCsv => csv::parse(text, &mut collector)?,
        Format::AddressList => parse_list(text, &mut collector)?,
        Format::TorProjectHtml => html::parse(text, &mut collector)?,
    }
    Ok(collector.finish(req, Digest::sha256(input)))
}

/// A caller string: not blank, short, and plain. The sanitizer must leave it unchanged, which
/// refuses bidi marks, zero-width and other invisible characters, line separators and URLs.
/// Markup characters are refused too.
fn valid_label(s: &str, max_chars: usize) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= max_chars
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '[' | ']'))
        && sanitize::sanitize(s, sha256).text == s
}

/// One address or URL per line. Blank lines and lines that start with `#` are skipped.
fn parse_list(text: &str, col: &mut Collector) -> Result<(), ImportError> {
    for raw in text.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_FIELD_BYTES {
            col.reject(Reason::FieldTooLong);
            continue;
        }
        col.row(Candidate {
            target: line,
            name: None,
            status: StatusHint::Unknown,
            tag: None,
        })?;
    }
    Ok(())
}

/// One row from a parser, before validation.
struct Candidate<'a> {
    /// A URL or host, as written in the file.
    target: &'a str,
    /// Raw name text, as written in the file.
    name: Option<&'a str>,
    status: StatusHint,
    /// Raw category text for this row.
    tag: Option<&'a str>,
}

struct Item {
    address: OnionAddress,
    name: Option<String>,
    tags: BTreeSet<String>,
    status: StatusHint,
}

/// Validates rows, merges duplicates and counts. Parsers feed it one row at a time.
struct Collector {
    format: Format,
    base_tags: Vec<String>,
    index: HashMap<OnionAddress, usize>,
    items: Vec<Item>,
    report: ImportReport,
    /// The last raw name and its [`clean_name`] result. Rows can share a name that the input
    /// holds once (an HTML item), and reusing it keeps the cost in step with the input size.
    last_name: Option<(String, Result<Option<CleanName>, Reason>)>,
}

impl Collector {
    fn new(format: Format, base_tags: Vec<String>) -> Self {
        Self {
            format,
            base_tags,
            index: HashMap::new(),
            items: Vec::new(),
            report: ImportReport::default(),
            last_name: None,
        }
    }

    /// [`clean_name`], run once for a run of rows with the same raw name. It is pure, so the
    /// kept result is the one a new call would give.
    fn name(&mut self, raw: &str) -> Result<Option<CleanName>, Reason> {
        if let Some((last, out)) = &self.last_name
            && last == raw
        {
            return out.clone();
        }
        let out = clean_name(raw);
        self.last_name = Some((raw.to_owned(), out.clone()));
        out
    }

    /// Count a row that a parser refused before it reached [`Collector::row`].
    fn reject(&mut self, reason: Reason) {
        self.report.rows_seen += 1;
        self.report.rejected.add(reason);
    }

    fn row(&mut self, c: Candidate<'_>) -> Result<(), ImportError> {
        self.report.rows_seen += 1;
        let (address, dropped) = match host_from_target(c.target) {
            Ok(v) => v,
            Err(r) => {
                self.report.rejected.add(r);
                return Ok(());
            }
        };
        let name = match c.name.map(|raw| self.name(raw)).transpose() {
            Ok(v) => v.flatten(),
            Err(r) => {
                self.report.rejected.add(r);
                return Ok(());
            }
        };
        if self.report.accepted >= MAX_ENTRIES {
            return Err(ImportError::TooManyEntries);
        }
        self.report.accepted += 1;
        self.report.url_parts_dropped += usize::from(dropped.parts);
        self.report.port_dropped += usize::from(dropped.port);
        let name = name.and_then(|n| {
            let r = &mut self.report;
            r.names_sanitized += usize::from(n.sanitized || n.text.is_none() || n.onion_tokens > 0);
            r.names_truncated += usize::from(n.truncated);
            r.names_dropped += usize::from(n.text.is_none());
            r.onion_tokens_removed += n.onion_tokens;
            n.text
        });
        let row_tag = match c.tag {
            None => None,
            Some(raw) => {
                let tag = normalize_tag(raw);
                if tag.is_none() {
                    self.report.tags_dropped += 1;
                }
                tag
            }
        };

        let slot = match self.index.get(&address) {
            Some(&i) => {
                self.report.duplicates_merged += 1;
                i
            }
            None => {
                let i = self.items.len();
                self.index.insert(address.clone(), i);
                self.items.push(Item {
                    address,
                    name: None,
                    tags: BTreeSet::new(),
                    status: StatusHint::Unknown,
                });
                i
            }
        };
        let item = &mut self.items[slot];
        if item.name.is_none() {
            item.name = name;
        }
        item.status = item.status.max(c.status);
        for tag in self.base_tags.iter().cloned().chain(row_tag) {
            if item.tags.contains(&tag) {
                continue;
            }
            if item.tags.len() >= MAX_TAGS {
                self.report.tags_dropped += 1;
            } else {
                item.tags.insert(tag);
            }
        }
        Ok(())
    }

    fn finish(mut self, req: &ImportRequest<'_>, fingerprint: Digest) -> Catalog {
        self.report.entries = self.items.len();
        let provenance = Arc::new(Provenance {
            source_label: req.source_label.to_owned(),
            format: self.format,
            fingerprint,
            entry_count: self.items.len(),
            imported_at: req.imported_at,
            license_note: req.license_note.to_owned(),
        });
        let entries = self
            .items
            .into_iter()
            .map(|i| CatalogEntry {
                address: i.address,
                name: i.name,
                tags: i.tags.into_iter().collect(),
                source_kind: self.format,
                status: i.status,
                provenance: Arc::clone(&provenance),
            })
            .collect();
        Catalog {
            provenance,
            entries,
            report: self.report,
        }
    }
}

/// What [`host_from_target`] dropped from the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dropped {
    /// A path, query, fragment or default port.
    parts: bool,
    /// A port other than the default (80, or 443 for `https`).
    port: bool,
}

/// The host of a URL or bare host, and what was dropped.
///
/// Accepts `[http[s]://]<v3 host>[:<port>][/...]`. Refuses everything else with one reason.
fn host_from_target(target: &str) -> Result<(OnionAddress, Dropped), Reason> {
    let t = target.trim().trim_matches(['<', '>']).trim();
    if t.is_empty() {
        return Err(Reason::NoAddress);
    }
    let (default_port, rest) = match t.split_once("://") {
        Some((scheme, rest)) => {
            let default_port = if scheme.eq_ignore_ascii_case("https") {
                443
            } else if scheme.eq_ignore_ascii_case("http") {
                80
            } else {
                return Err(Reason::BadScheme);
            };
            (default_port, rest)
        }
        None => (80, t),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err(Reason::Userinfo);
    }
    let (host_text, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let address = OnionAddress::parse(host_text).map_err(Reason::from_address_error)?;
    let port = match port {
        None => None,
        Some(p) => Some(parse_port(p).ok_or(Reason::BadPort)?),
    };
    let dropped = Dropped {
        parts: !(tail.is_empty() || tail == "/") || port == Some(default_port),
        port: port.is_some_and(|p| p != default_port),
    };
    Ok((address, dropped))
}

fn parse_port(p: &str) -> Option<u16> {
    if !(1..=5).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse::<u16>().ok().filter(|&n| n != 0)
}

#[derive(Clone)]
struct CleanName {
    /// `None` when the name was empty after cleaning.
    text: Option<String>,
    /// The sanitizer changed or flagged the name.
    sanitized: bool,
    truncated: bool,
    onion_tokens: usize,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    *Digest::sha256(data).as_bytes()
}

/// Text that replaces an onion-shaped token in a name.
pub const ONION_TOKEN_PLACEHOLDER: &str = "[onion removed]";

/// Clean a name. `Ok(None)` when the raw name is blank. A control character other than tab and
/// line break refuses the row. Tabs and line breaks become spaces.
fn clean_name(raw: &str) -> Result<Option<CleanName>, Reason> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let spaced: String = raw
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect();
    if spaced.chars().any(char::is_control) {
        return Err(Reason::NameControlChars);
    }
    let out = sanitize::sanitize(&spaced, sha256);
    let mut sanitized = out.report != sanitize::SanitizeReport::default();
    let (stripped, onion_tokens) = strip_onion_tokens(&out.text);
    // The placeholder sits next to whatever was around the token, so the sanitizer runs again on
    // the final string (defense in depth: the name is also sanitized where it is shown). Cutting
    // to the length limit below only removes the end, so it cannot join anything.
    let again = sanitize::sanitize(&stripped, sha256);
    sanitized |= again.report != sanitize::SanitizeReport::default();
    let collapsed = again.text.split_whitespace().collect::<Vec<_>>().join(" ");
    let only_placeholder = [
        ONION_PLACEHOLDER,
        LIMIT_PLACEHOLDER,
        ONION_TOKEN_PLACEHOLDER,
    ]
    .contains(&collapsed.as_str());
    if collapsed.is_empty() || only_placeholder {
        return Ok(Some(CleanName {
            text: None,
            sanitized,
            truncated: false,
            onion_tokens,
        }));
    }
    let truncated = collapsed.chars().count() > MAX_NAME_CHARS;
    let text = if truncated {
        collapsed
            .chars()
            .take(MAX_NAME_CHARS)
            .collect::<String>()
            .trim_end()
            .to_owned()
    } else {
        collapsed
    };
    Ok(Some(CleanName {
        text: Some(text),
        sanitized,
        truncated,
        onion_tokens,
    }))
}

/// Replace every onion-shaped token with [`ONION_TOKEN_PLACEHOLDER`] and count them.
///
/// A token is one or more host labels (`a-z0-9-`, joined by `.` or `[.]`) that end in `.onion`
/// or `[.]onion`, with no letter, digit, `-` or `_` right after. A bare `.onion` is not a token.
/// One forward pass. The look-back never goes behind the previous token.
fn strip_onion_tokens(text: &str) -> (String, usize) {
    let low = text.to_ascii_lowercase();
    let b = low.as_bytes();
    let is_label = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
    let mut out = String::with_capacity(text.len());
    let mut copied = 0; // text[..copied] is in `out`
    let mut count = 0;
    let mut pos = 0;
    while pos < b.len() {
        let dot = low[pos..].find(".onion").map(|i| (pos + i, 6));
        let bracket = low[pos..].find("[.]onion").map(|i| (pos + i, 8));
        let Some((at, len)) = [dot, bracket].into_iter().flatten().min() else {
            break;
        };
        let end = at + len;
        let after_ok = b
            .get(end)
            .is_none_or(|&c| !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        // Walk back over `label` and `label.` or `label[.]` groups.
        let mut start = at;
        loop {
            let mut j = start;
            while j > copied && is_label(b[j - 1]) {
                j -= 1;
            }
            if j == start && start == at {
                break;
            }
            start = j;
            if start > copied + 1 && b[start - 1] == b'.' && is_label(b[start - 2]) {
                start -= 1;
            } else if start > copied + 3 && b[..start].ends_with(b"[.]") && is_label(b[start - 4]) {
                start -= 3;
            } else {
                break;
            }
        }
        if after_ok && start < at {
            out.push_str(&text[copied..start]);
            out.push_str(ONION_TOKEN_PLACEHOLDER);
            copied = end;
            count += 1;
        }
        pos = end;
    }
    out.push_str(&text[copied..]);
    (out, count)
}

/// Lower case `a-z0-9-` words. Spaces and `_ - / & . ,` become one `-`. Any other character
/// refuses the tag.
fn normalize_tag(raw: &str) -> Option<String> {
    if raw.len() > MAX_TAG_INPUT_BYTES {
        return None;
    }
    let low = raw.to_ascii_lowercase();
    if low.contains(".onion") || low.contains("[.]onion") {
        return None;
    }
    let mut out = String::new();
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_whitespace() || matches!(c, '_' | '-' | '/' | '&' | '.' | ',') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            return None;
        }
    }
    let out: String = out.trim_matches('-').chars().take(MAX_TAG_CHARS).collect();
    let out = out.trim_end_matches('-').to_owned();
    (!out.is_empty()).then_some(out)
}
