//! The evidence record of one fetch (plan 13.5, task P6-4). Pure code: no key, no clock, no file.
//!
//! A record says what this install saw at one URL at one time: the status, a few headers, the
//! SHA-256 of the body and of the extracted text, the tool version and the image digests, and
//! the same hashes of a second fetch on another circuit when the caller asked for one. The
//! server signs the record (`server::evidence`), and this module gives it the bytes to sign.
//!
//! # What is signed
//!
//! [`Record::canonical`] is a list of `key=value` lines in a fixed order, led by a version line.
//! The signature covers exactly these bytes, so a changed field, a removed field or a record from
//! another version fails the check. Every value is validated first: no line feed or other control
//! character can sit in a value, so two different records never give the same bytes. A key with
//! no value is written as `key=` and a [`Record`] never holds an empty string, so absent and
//! empty cannot be confused.
//!
//! # What a record does not show
//!
//! The body hash is the hash of the body as the client read it: after gzip decoding and after the
//! size cap, not the bytes on the wire. A record from `output: sealed` has no headers. The
//! headers are the sanitized values the tool shows, not the raw ones.

use crate::audit::Digest;

/// Version line of the canonical form. A change of the form changes this line.
pub const VERSION_LINE: &str = "onion-researcher/evidence/v1";
/// Longest URL in a record, in bytes.
pub const MAX_URL_BYTES: usize = 1024;
/// Longest header value in a record, in characters.
pub const MAX_FIELD_CHARS: usize = 64;
/// Longest tool version, in bytes.
pub const MAX_VERSION_BYTES: usize = 32;
/// Latest time a record can hold: 9999-12-31T23:59:59Z.
pub const MAX_TIME: u64 = 253_402_300_799;
/// Redaction levels a record can name.
pub const LEVELS: [&str; 3] = ["strict", "standard", "off"];

/// Why a record is not valid. Fixed codes, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    BadUrl,
    BadField,
    BadLevel,
    BadStatus,
    BadVersion,
    BadTime,
    BadSkipReason,
}

impl RecordError {
    pub const fn code(self) -> &'static str {
        match self {
            RecordError::BadUrl => "evidence_bad_url",
            RecordError::BadField => "evidence_bad_field",
            RecordError::BadLevel => "evidence_bad_level",
            RecordError::BadStatus => "evidence_bad_status",
            RecordError::BadVersion => "evidence_bad_version",
            RecordError::BadTime => "evidence_bad_time",
            RecordError::BadSkipReason => "evidence_bad_skip_reason",
        }
    }
}

/// What one fetch gave: the answer and the two hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The HTTP status.
    pub status: u16,
    /// Bytes of the body as the client read it.
    pub body_bytes: u64,
    /// The client cut the body at a size limit.
    pub body_truncated: bool,
    /// SHA-256 of that body.
    pub body_sha256: Digest,
    /// SHA-256 of the sanitized and redacted text (the `content_sha256` of the result).
    pub text_sha256: Digest,
}

/// The second fetch, on another circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Second {
    /// It ran and gave a page.
    Done(Seen),
    /// It did not run or gave no page. A fixed code: `[a-z_]` up to 40 characters.
    Skipped(String),
}

/// One evidence record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The URL the caller asked for, as the tool parsed it.
    pub url: String,
    /// The URL that served the page, when a redirect led elsewhere.
    pub final_url: Option<String>,
    /// Unix seconds, UTC.
    pub fetched_at: u64,
    pub content_type: Option<String>,
    pub charset: Option<String>,
    /// The `Date` header as the server sent it, sanitized.
    pub date: Option<String>,
    /// The redaction level of the text hash: `strict`, `standard` or `off`.
    pub redaction: String,
    pub first: Seen,
    pub second: Option<Second>,
    pub tool_version: String,
    pub image_mcp: Option<Digest>,
    pub image_arti: Option<Digest>,
}

/// A URL of a record. No `<` or `>`: the URL is shown inside a block, and the block cuts a run of
/// three of them, so the shown text would no longer be the signed text.
fn url_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_URL_BYTES
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'<' && b != b'>')
}

fn field_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_FIELD_CHARS && !s.chars().any(char::is_control)
}

/// Media types a fetched page can have in a record: the ones the client reads. A server picks
/// the header, so any other value is left out of the record instead of shown. A structured type
/// of the form `x+json` or `x+xml` is read by the client but not listed here: its first part is
/// free text.
const MEDIA_TYPES: [&str; 9] = [
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "application/json",
    "text/xml",
    "application/xml",
    "application/rss+xml",
    "application/atom+xml",
    "application/feed+json",
];

/// Character sets that go in a record. Any other name is left out.
const CHARSETS: [&str; 24] = [
    "utf-8",
    "utf-16",
    "utf-16le",
    "utf-16be",
    "us-ascii",
    "iso-8859-1",
    "iso-8859-2",
    "iso-8859-5",
    "iso-8859-7",
    "iso-8859-9",
    "iso-8859-15",
    "windows-1250",
    "windows-1251",
    "windows-1252",
    "windows-1253",
    "windows-1254",
    "windows-1256",
    "koi8-r",
    "koi8-u",
    "gb2312",
    "gbk",
    "big5",
    "shift_jis",
    "euc-kr",
];

/// True for a media type that may go in a record (a fixed list, lowercase).
pub fn media_type_shown(s: &str) -> bool {
    MEDIA_TYPES.contains(&s)
}

/// True for a character set name that may go in a record (a fixed list, lowercase).
pub fn charset_shown(s: &str) -> bool {
    CHARSETS.contains(&s)
}

/// True for a `Date` header in the fixed form of HTTP, `Tue, 14 Nov 2023 22:13:20 GMT`, with
/// every part in range. The two old forms are not accepted. Nothing in it is free text.
pub fn http_date_shown(s: &str) -> bool {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let b = s.as_bytes();
    if b.len() != 29 || !s.is_ascii() {
        return false;
    }
    let num = |from: usize, to: usize| -> Option<u32> {
        let part = s.get(from..to)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let day_ok = s.get(0..3).is_some_and(|d| DAYS.contains(&d));
    let month_ok = s.get(8..11).is_some_and(|m| MONTHS.contains(&m));
    let punct_ok = b[3] == b','
        && b[4] == b' '
        && b[7] == b' '
        && b[11] == b' '
        && b[16] == b' '
        && b[19] == b':'
        && b[22] == b':'
        && &b[25..] == b" GMT";
    let ranges_ok = matches!(num(5, 7), Some(1..=31))
        && num(12, 16).is_some()
        && matches!(num(17, 19), Some(0..=23))
        && matches!(num(20, 22), Some(0..=59))
        && matches!(num(23, 25), Some(0..=60));
    day_ok && month_ok && punct_ok && ranges_ok
}

fn code_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn version_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VERSION_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

fn seen_ok(s: &Seen) -> Result<(), RecordError> {
    if (100..=599).contains(&s.status) {
        Ok(())
    } else {
        Err(RecordError::BadStatus)
    }
}

impl Record {
    /// Checks every field. The same checks run before signing and before verifying, so a record
    /// that was not built by this code cannot reach the signature check with a hostile value.
    pub fn check(&self) -> Result<(), RecordError> {
        if !url_ok(&self.url) || self.final_url.as_deref().is_some_and(|u| !url_ok(u)) {
            return Err(RecordError::BadUrl);
        }
        for f in [&self.content_type, &self.charset, &self.date]
            .into_iter()
            .flatten()
        {
            if !field_ok(f) {
                return Err(RecordError::BadField);
            }
        }
        if !LEVELS.contains(&self.redaction.as_str()) {
            return Err(RecordError::BadLevel);
        }
        if self.fetched_at > MAX_TIME {
            return Err(RecordError::BadTime);
        }
        if !version_ok(&self.tool_version) {
            return Err(RecordError::BadVersion);
        }
        seen_ok(&self.first)?;
        match &self.second {
            Some(Second::Done(s)) => seen_ok(s)?,
            Some(Second::Skipped(code)) if !code_ok(code) => {
                return Err(RecordError::BadSkipReason);
            }
            _ => {}
        }
        Ok(())
    }

    /// The bytes the signature covers. See the module docs.
    pub fn canonical(&self) -> Result<String, RecordError> {
        self.check()?;
        let mut out = String::with_capacity(768);
        out.push_str(VERSION_LINE);
        out.push('\n');
        let mut line = |k: &str, v: &str| {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        };
        let opt = |v: &Option<String>| v.clone().unwrap_or_default();
        let opt_hash = |v: &Option<Digest>| v.map(|d| d.to_hex()).unwrap_or_default();
        line("url", &self.url);
        line("final_url", &opt(&self.final_url));
        line("fetched_at", &self.fetched_at.to_string());
        line("content_type", &opt(&self.content_type));
        line("charset", &opt(&self.charset));
        line("date", &opt(&self.date));
        line("redaction", &self.redaction);
        seen_lines(&mut line, "", &self.first);
        match &self.second {
            None => line("second", "none"),
            Some(Second::Skipped(code)) => line("second", &format!("skipped:{code}")),
            Some(Second::Done(s)) => {
                line("second", "done");
                seen_lines(&mut line, "second_", s);
            }
        }
        line("tool_version", &self.tool_version);
        line("image_mcp", &opt_hash(&self.image_mcp));
        line("image_arti", &opt_hash(&self.image_arti));
        Ok(out)
    }

    /// `true` when both fetches ran and their bodies hash alike. `None` when no second fetch ran.
    pub fn same_body(&self) -> Option<bool> {
        match &self.second {
            Some(Second::Done(s)) => Some(s.body_sha256 == self.first.body_sha256),
            _ => None,
        }
    }

    /// Like [`Record::same_body`], for the text hash.
    pub fn same_text(&self) -> Option<bool> {
        match &self.second {
            Some(Second::Done(s)) => Some(s.text_sha256 == self.first.text_sha256),
            _ => None,
        }
    }
}

fn seen_lines(line: &mut impl FnMut(&str, &str), prefix: &str, s: &Seen) {
    let k = |name: &str| format!("{prefix}{name}");
    line(&k("status"), &s.status.to_string());
    line(&k("body_bytes"), &s.body_bytes.to_string());
    line(
        &k("body_truncated"),
        if s.body_truncated { "1" } else { "0" },
    );
    line(&k("body_sha256"), &s.body_sha256.to_hex());
    line(&k("text_sha256"), &s.text_sha256.to_hex());
}

/// `2026-12-10T09:30:00Z` for Unix seconds. A time past [`MAX_TIME`] is cut to it.
pub fn utc(secs: u64) -> String {
    let secs = secs.min(MAX_TIME);
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests;
