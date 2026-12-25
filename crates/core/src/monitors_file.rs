//! The monitors file (plan 12, task P5-2).
//!
//! `monitors.toml` says what the `watch` container runs. A human writes it. No tool changes it
//! (invariant 18). This module parses it and answers nothing else: scope and timing belong to
//! [`crate::monitor`] and [`crate::schedule`], which the parsed values feed.
//!
//! No I/O and no clock. The caller passes the file bytes.
//!
//! # File format
//!
//! TOML, UTF-8, at most [`MAX_FILE_BYTES`]. Unknown keys are errors. The table `[watch]` is
//! optional. At least one and at most [`MAX_MONITORS`] `[[monitor]]` tables are needed.
//!
//! | Key | Rule |
//! |---|---|
//! | `[watch] daily_request_budget` | 1 to 10000, default [`DEFAULT_DAILY_BUDGET`]. One engagement may make this many requests in any rolling 24 hours. A run costs one request per source. |
//! | `[watch] min_host_gap_seconds` | At least 60, default [`DEFAULT_HOST_GAP_SECS`]. No two runs that list one source host start closer than this, also across monitors. |
//! | `[watch] local_index` | Boolean, default false. When true, each page a run reads is added to the sealed local index of the engagement (plan 10.4). Off by default: the index holds the words of the pages. |
//! | `id` | A monitor id: `a-z`, `0-9`, `-`, `_`, 1 to 64 characters, not starting with `-` or `_`. Unique. |
//! | `engagement` | The engagement id, in the same alphabet. An engagement id with an upper case letter or a dot cannot name a monitor: the state store takes ids of this alphabet only. |
//! | `mode` | A hunt mode code. |
//! | `subject` | A subject of the engagement, in the same alphabet: its label (`id` in `engagement.toml`, or `s1`... by place) or its opaque id. `Engagement::operator_subject` resolves both, also a label that holds a term (the operator wrote it). |
//! | `intent` | Optional. An intent code. Without it the mode's only intent is used. An intent the mode does not list is a scope refusal at run time, not a parse error, so a file that names a fixed-limit intent still loads and the run refuses it with a typed code. |
//! | `interval_minutes` | 15 to 43200. |
//! | `jitter_percent` | 10 to 50, default [`DEFAULT_JITTER_PERCENT`]. A monitor with no jitter is a fingerprint, so there is no way to turn it off. |
//! | `run_gap_minutes` | At least 5 and at most the interval. Default: half the interval. |
//! | `[[monitor.source]]` | 1 to 20 tables. Each host once per monitor. |
//! | source `address` | A valid v3 onion host, `<56 characters>.onion`, no scheme and no path. |
//! | source `scheme` | `http` (default) or `https`. |
//! | source `path` | Default `/`. Starts with `/`, at most 200 bytes of `A-Z a-z 0-9 / . _ ~ -`, no `//` and no `.` or `..` segment. No query and no fragment: the watcher reads one page and follows nothing. |
//! | source `parser` | `line_list`, `list_of_links` or `table_rows` ([`crate::pageparse`]). |
//! | source `may_be_empty` | Default false. A page that parses to no items after a page with items is a degraded parse unless this is true. |
//!
//! The watcher fetches only the source addresses. It never adds a host, and it never follows a
//! link. Each source must also pass `policy.toml` and the denylist when it is fetched. A catalog
//! tag does not name a source: a tag would add hosts the operator did not write down.
//!
//! # Errors
//!
//! A [`MonitorsError`] has a stable code, a field path built from fixed names and indexes, and a
//! line number. It never holds text from the file.

use std::fmt;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::address::OnionAddress;
use crate::audit::Digest;
use crate::engagement::{HuntMode, Intent};
use crate::grading::Id;
use crate::monitor::{MAX_SOURCES, Monitor, MonitorError};
use crate::pageparse::ParserKind;
use crate::schedule::{DailyBudget, MIN_HOST_GAP_SECS, Schedule, ScheduleError};

/// Largest file the parser reads.
pub const MAX_FILE_BYTES: usize = 128 * 1024;
/// Most `[[monitor]]` tables.
pub const MAX_MONITORS: usize = 50;
/// The budget when `[watch]` does not say.
pub const DEFAULT_DAILY_BUDGET: u32 = 500;
/// The gap between runs on one host when `[watch]` does not say.
pub const DEFAULT_HOST_GAP_SECS: u64 = 1800;
/// The jitter when a monitor does not say.
pub const DEFAULT_JITTER_PERCENT: u8 = 20;
/// Longest source `path`, in bytes.
pub const MAX_PATH_BYTES: usize = 200;

/// The URL scheme of a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub const fn code(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// One page to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDef {
    address: OnionAddress,
    scheme: Scheme,
    path: String,
    parser: ParserKind,
    may_be_empty: bool,
}

impl SourceDef {
    pub fn address(&self) -> &OnionAddress {
        &self.address
    }

    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Starts with `/`, with no query.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub const fn parser(&self) -> ParserKind {
        self.parser
    }

    pub const fn may_be_empty(&self) -> bool {
        self.may_be_empty
    }

    /// The URL of the page. It holds the host: never write it to a log.
    pub fn url(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme.code(),
            self.address.host(),
            self.path
        )
    }
}

/// One monitor: what runs ([`Monitor`]), when ([`Schedule`]) and where to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorDef {
    monitor: Monitor,
    schedule: Schedule,
    sources: Vec<SourceDef>,
}

impl MonitorDef {
    pub fn monitor(&self) -> &Monitor {
        &self.monitor
    }

    pub const fn schedule(&self) -> Schedule {
        self.schedule
    }

    /// In file order. The same hosts as `monitor().sources()`, in the same order.
    pub fn sources(&self) -> &[SourceDef] {
        &self.sources
    }

    /// The source for `host`, as [`Monitor::sources`] names it.
    pub fn source_for(&self, host: &str) -> Option<&SourceDef> {
        self.sources.iter().find(|s| s.address.host() == host)
    }
}

/// The `[watch]` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub budget: DailyBudget,
    pub host_gap_secs: u64,
    /// `[watch] local_index`. Whether the pages a run reads go into the local index.
    pub local_index: bool,
}

/// A parsed, validated monitors file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorsFile {
    settings: Settings,
    monitors: Vec<MonitorDef>,
    file_hash: Digest,
}

impl MonitorsFile {
    /// Parse and validate the exact bytes of `monitors.toml`.
    pub fn parse(bytes: &[u8]) -> Result<MonitorsFile, MonitorsError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(MonitorsError::bare(ErrorKind::TooLarge));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| MonitorsError::bare(ErrorKind::NotUtf8))?;
        let src = Src { text };
        let root = DeTable::parse(text).map_err(|e| MonitorsError {
            kind: ErrorKind::Syntax,
            path: String::new(),
            line: e.span().and_then(|s| line_of(text, s.start)),
        })?;
        let root = root.into_inner();
        let mut f = Fields::new(&root, "");

        let settings = match f.take("watch") {
            None => Settings {
                budget: DailyBudget::new(DEFAULT_DAILY_BUDGET)
                    .map_err(|_| MonitorsError::bare(ErrorKind::OutOfRange))?,
                host_gap_secs: DEFAULT_HOST_GAP_SECS,
                local_index: false,
            },
            Some(item) => src.settings(item)?,
        };

        let list_item = src.req(&mut f, "monitor")?;
        let list = src.list(list_item, "monitor", MAX_MONITORS)?;
        if list.is_empty() {
            return Err(src.err_at(ErrorKind::InvalidValue, "monitor", list_item));
        }
        let mut monitors: Vec<MonitorDef> = Vec::with_capacity(list.len());
        for (n, entry) in list.iter().enumerate() {
            let def = src.monitor(entry, n, settings.host_gap_secs)?;
            if monitors.iter().any(|m| m.monitor.id() == def.monitor.id()) {
                return Err(src.err_at(ErrorKind::DuplicateId, &format!("monitor[{n}].id"), entry));
            }
            monitors.push(def);
        }
        f.finish(&src)?;
        Ok(MonitorsFile {
            settings,
            monitors,
            file_hash: Digest::sha256(bytes),
        })
    }

    pub const fn settings(&self) -> Settings {
        self.settings
    }

    /// In file order.
    pub fn monitors(&self) -> &[MonitorDef] {
        &self.monitors
    }

    pub fn monitor(&self, id: &str) -> Option<&MonitorDef> {
        self.monitors.iter().find(|m| m.monitor.id().as_str() == id)
    }

    /// SHA-256 of the exact bytes that were parsed. For the audit trail.
    pub fn file_hash(&self) -> Digest {
        self.file_hash
    }
}

// ---------------------------------------------------------------- errors

/// What went wrong. Each has a stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    TooLarge,
    NotUtf8,
    /// Not valid TOML, including nesting over the parser's limit.
    Syntax,
    UnknownKey,
    MissingKey,
    WrongType,
    OutOfRange,
    InvalidValue,
    /// More items than the cap for that list.
    TooMany,
    DuplicateId,
    /// Two sources of one monitor have one host.
    DuplicateSource,
    /// Not a valid v3 onion address (shape, version or checksum).
    BadAddress,
    BadPath,
}

impl ErrorKind {
    pub const fn code(self) -> &'static str {
        match self {
            ErrorKind::TooLarge => "monitors_too_large",
            ErrorKind::NotUtf8 => "monitors_not_utf8",
            ErrorKind::Syntax => "monitors_syntax",
            ErrorKind::UnknownKey => "monitors_unknown_key",
            ErrorKind::MissingKey => "monitors_missing_key",
            ErrorKind::WrongType => "monitors_wrong_type",
            ErrorKind::OutOfRange => "monitors_out_of_range",
            ErrorKind::InvalidValue => "monitors_invalid_value",
            ErrorKind::TooMany => "monitors_too_many",
            ErrorKind::DuplicateId => "monitors_duplicate_id",
            ErrorKind::DuplicateSource => "monitors_duplicate_source",
            ErrorKind::BadAddress => "monitors_bad_address",
            ErrorKind::BadPath => "monitors_bad_path",
        }
    }
}

/// Why a monitors file was rejected.
///
/// `path` names the field, for example `monitor[1].source[0].address`. It is built from fixed
/// names and indexes. An unknown key shows as `?`. `line` is 1-based when known. Nothing here is
/// text from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorsError {
    kind: ErrorKind,
    path: String,
    line: Option<usize>,
}

impl MonitorsError {
    fn bare(kind: ErrorKind) -> Self {
        Self {
            kind,
            path: String::new(),
            line: None,
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// Empty when the error is about the whole file.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn line(&self) -> Option<usize> {
        self.line
    }
}

impl fmt::Display for MonitorsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        if !self.path.is_empty() {
            write!(f, " at {}", self.path)?;
        }
        if let Some(n) = self.line {
            write!(f, " (line {n})")?;
        }
        Ok(())
    }
}

impl std::error::Error for MonitorsError {}

// ---------------------------------------------------------------- parsing

type Item<'i> = Spanned<DeValue<'i>>;

fn line_of(text: &str, offset: usize) -> Option<usize> {
    let head = text.as_bytes().get(..offset)?;
    Some(head.iter().filter(|b| **b == b'\n').count() + 1)
}

fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

/// The keys of one table, each handed out once. A key left over is an unknown key.
struct Fields<'a, 'i> {
    path: String,
    entries: Vec<Entry<'a, 'i>>,
}

struct Entry<'a, 'i> {
    key: &'a str,
    key_start: usize,
    value: &'a Item<'i>,
    taken: bool,
}

impl<'a, 'i> Fields<'a, 'i> {
    fn new(table: &'a DeTable<'i>, path: &str) -> Self {
        Fields {
            path: path.to_owned(),
            entries: table
                .iter()
                .map(|(k, v)| Entry {
                    key: k.get_ref().as_ref(),
                    key_start: k.span().start,
                    value: v,
                    taken: false,
                })
                .collect(),
        }
    }

    fn take(&mut self, key: &str) -> Option<&'a Item<'i>> {
        let e = self.entries.iter_mut().find(|e| !e.taken && e.key == key)?;
        e.taken = true;
        Some(e.value)
    }

    fn finish(self, src: &Src<'_>) -> Result<(), MonitorsError> {
        match self.entries.iter().find(|e| !e.taken) {
            None => Ok(()),
            Some(e) => Err(src.err(
                ErrorKind::UnknownKey,
                &join(&self.path, "?"),
                Some(e.key_start),
            )),
        }
    }
}

struct Src<'t> {
    text: &'t str,
}

impl Src<'_> {
    fn err(&self, kind: ErrorKind, path: &str, at: Option<usize>) -> MonitorsError {
        MonitorsError {
            kind,
            path: path.to_owned(),
            line: at.and_then(|o| line_of(self.text, o)),
        }
    }

    fn err_at(&self, kind: ErrorKind, path: &str, item: &Item<'_>) -> MonitorsError {
        self.err(kind, path, Some(item.span().start))
    }

    fn req<'a, 'i>(
        &self,
        f: &mut Fields<'a, 'i>,
        key: &str,
    ) -> Result<&'a Item<'i>, MonitorsError> {
        f.take(key)
            .ok_or_else(|| self.err(ErrorKind::MissingKey, &join(&f.path, key), None))
    }

    fn str_of<'a>(&self, item: &'a Item<'_>, path: &str) -> Result<&'a str, MonitorsError> {
        match item.get_ref() {
            DeValue::String(s) => Ok(s.as_ref()),
            _ => Err(self.err_at(ErrorKind::WrongType, path, item)),
        }
    }

    fn bool_of(&self, item: &Item<'_>, path: &str) -> Result<bool, MonitorsError> {
        match item.get_ref() {
            DeValue::Boolean(b) => Ok(*b),
            _ => Err(self.err_at(ErrorKind::WrongType, path, item)),
        }
    }

    /// A whole number in `0..=1_000_000_000`. The real range is judged by the schedule types,
    /// so the error names the same field either way.
    fn int_of(&self, item: &Item<'_>, path: &str) -> Result<u64, MonitorsError> {
        let DeValue::Integer(i) = item.get_ref() else {
            return Err(self.err_at(ErrorKind::WrongType, path, item));
        };
        match i64::from_str_radix(i.as_str(), i.radix()) {
            Ok(n) if (0..=1_000_000_000).contains(&n) => {
                u64::try_from(n).map_err(|_| self.err_at(ErrorKind::OutOfRange, path, item))
            }
            _ => Err(self.err_at(ErrorKind::OutOfRange, path, item)),
        }
    }

    fn table<'a, 'i>(
        &self,
        item: &'a Item<'i>,
        path: &str,
    ) -> Result<&'a DeTable<'i>, MonitorsError> {
        match item.get_ref() {
            DeValue::Table(t) => Ok(t),
            _ => Err(self.err_at(ErrorKind::WrongType, path, item)),
        }
    }

    /// The items of an array, at most `cap` of them.
    fn list<'a, 'i>(
        &self,
        item: &'a Item<'i>,
        path: &str,
        cap: usize,
    ) -> Result<&'a [Item<'i>], MonitorsError> {
        let DeValue::Array(a) = item.get_ref() else {
            return Err(self.err_at(ErrorKind::WrongType, path, item));
        };
        if a.len() > cap {
            return Err(self.err_at(ErrorKind::TooMany, path, item));
        }
        Ok(a)
    }

    fn id(&self, item: &Item<'_>, path: &str) -> Result<Id, MonitorsError> {
        Id::new(self.str_of(item, path)?)
            .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, path, item))
    }

    fn settings(&self, item: &Item<'_>) -> Result<Settings, MonitorsError> {
        let table = self.table(item, "watch")?;
        let mut f = Fields::new(table, "watch");
        let (budget, budget_item) = match f.take("daily_request_budget") {
            None => (DEFAULT_DAILY_BUDGET, None),
            Some(it) => {
                let p = "watch.daily_request_budget";
                let n = u32::try_from(self.int_of(it, p)?)
                    .map_err(|_| self.err_at(ErrorKind::OutOfRange, p, it))?;
                (n, Some(it))
            }
        };
        let budget = DailyBudget::new(budget).map_err(|_| {
            self.err_at(
                ErrorKind::OutOfRange,
                "watch.daily_request_budget",
                budget_item.unwrap_or(item),
            )
        })?;
        let host_gap_secs = match f.take("min_host_gap_seconds") {
            None => DEFAULT_HOST_GAP_SECS,
            Some(it) => {
                let p = "watch.min_host_gap_seconds";
                let n = self.int_of(it, p)?;
                if n < MIN_HOST_GAP_SECS {
                    return Err(self.err_at(ErrorKind::OutOfRange, p, it));
                }
                n
            }
        };
        let local_index = match f.take("local_index") {
            None => false,
            Some(it) => self.bool_of(it, "watch.local_index")?,
        };
        f.finish(self)?;
        Ok(Settings {
            budget,
            host_gap_secs,
            local_index,
        })
    }

    fn monitor(
        &self,
        entry: &Item<'_>,
        n: usize,
        host_gap_secs: u64,
    ) -> Result<MonitorDef, MonitorsError> {
        let path = format!("monitor[{n}]");
        let table = self.table(entry, &path)?;
        let mut f = Fields::new(table, &path);
        let p = |key: &str| join(&path, key);

        let id = self.id(self.req(&mut f, "id")?, &p("id"))?;
        let engagement = self.id(self.req(&mut f, "engagement")?, &p("engagement"))?;
        let mode_item = self.req(&mut f, "mode")?;
        let mode = HuntMode::from_code(self.str_of(mode_item, &p("mode"))?)
            .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &p("mode"), mode_item))?;
        let subject = self.id(self.req(&mut f, "subject")?, &p("subject"))?;
        let intent = match f.take("intent") {
            Some(it) => Intent::from_code(self.str_of(it, &p("intent"))?)
                .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &p("intent"), it))?,
            None => match mode.allowed_intents() {
                [only] => *only,
                _ => return Err(self.err_at(ErrorKind::MissingKey, &p("intent"), entry)),
            },
        };

        let interval_item = self.req(&mut f, "interval_minutes")?;
        let interval_secs = self.int_of(interval_item, &p("interval_minutes"))? * 60;
        let (jitter_percent, jitter_item) = match f.take("jitter_percent") {
            None => (DEFAULT_JITTER_PERCENT, None),
            Some(it) => {
                let n = u8::try_from(self.int_of(it, &p("jitter_percent"))?)
                    .map_err(|_| self.err_at(ErrorKind::OutOfRange, &p("jitter_percent"), it))?;
                (n, Some(it))
            }
        };
        let (run_gap_secs, run_gap_item) = match f.take("run_gap_minutes") {
            None => (interval_secs / 2, None),
            Some(it) => (self.int_of(it, &p("run_gap_minutes"))? * 60, Some(it)),
        };
        let schedule = Schedule::new(interval_secs, jitter_percent, run_gap_secs, host_gap_secs)
            .map_err(|e| match e {
                ScheduleError::Interval => {
                    self.err_at(ErrorKind::OutOfRange, &p("interval_minutes"), interval_item)
                }
                ScheduleError::Jitter => self.err_at(
                    ErrorKind::OutOfRange,
                    &p("jitter_percent"),
                    jitter_item.unwrap_or(entry),
                ),
                ScheduleError::RunGap => self.err_at(
                    ErrorKind::OutOfRange,
                    &p("run_gap_minutes"),
                    run_gap_item.unwrap_or(interval_item),
                ),
                ScheduleError::HostGap | ScheduleError::Budget => {
                    self.err_at(ErrorKind::OutOfRange, "watch", entry)
                }
            })?;

        let sources_item = self.req(&mut f, "source")?;
        let sources_path = p("source");
        let list = self.list(sources_item, &sources_path, MAX_SOURCES)?;
        if list.is_empty() {
            return Err(self.err_at(ErrorKind::InvalidValue, &sources_path, sources_item));
        }
        let mut defs = Vec::with_capacity(list.len());
        for (i, s) in list.iter().enumerate() {
            defs.push(self.source(s, &format!("{sources_path}[{i}]"))?);
        }
        f.finish(self)?;

        let addresses = defs.iter().map(|d| d.address.clone()).collect();
        let monitor = Monitor::new(id, engagement, mode, intent, subject, addresses).map_err(
            |e| match e {
                MonitorError::NoSources => {
                    self.err_at(ErrorKind::InvalidValue, &sources_path, sources_item)
                }
                MonitorError::TooManySources => {
                    self.err_at(ErrorKind::TooMany, &sources_path, sources_item)
                }
                MonitorError::DuplicateSource => {
                    self.err_at(ErrorKind::DuplicateSource, &sources_path, sources_item)
                }
            },
        )?;
        Ok(MonitorDef {
            monitor,
            schedule,
            sources: defs,
        })
    }

    fn source(&self, entry: &Item<'_>, path: &str) -> Result<SourceDef, MonitorsError> {
        let table = self.table(entry, path)?;
        let mut f = Fields::new(table, path);
        let p = |key: &str| join(path, key);

        let addr_item = self.req(&mut f, "address")?;
        let address = OnionAddress::parse(self.str_of(addr_item, &p("address"))?)
            .map_err(|_| self.err_at(ErrorKind::BadAddress, &p("address"), addr_item))?;
        let scheme = match f.take("scheme") {
            None => Scheme::Http,
            Some(it) => match self.str_of(it, &p("scheme"))? {
                "http" => Scheme::Http,
                "https" => Scheme::Https,
                _ => return Err(self.err_at(ErrorKind::InvalidValue, &p("scheme"), it)),
            },
        };
        let path_value = match f.take("path") {
            None => "/".to_owned(),
            Some(it) => {
                let s = self.str_of(it, &p("path"))?;
                if !valid_path(s) {
                    return Err(self.err_at(ErrorKind::BadPath, &p("path"), it));
                }
                s.to_owned()
            }
        };
        let parser_item = self.req(&mut f, "parser")?;
        let parser = ParserKind::from_code(self.str_of(parser_item, &p("parser"))?)
            .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &p("parser"), parser_item))?;
        let may_be_empty = match f.take("may_be_empty") {
            None => false,
            Some(it) => self.bool_of(it, &p("may_be_empty"))?,
        };
        f.finish(self)?;
        Ok(SourceDef {
            address,
            scheme,
            path: path_value,
            parser,
            may_be_empty,
        })
    }
}

/// A path that the watcher may request: one plain page, no query, no fragment, no dot segment.
fn valid_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= MAX_PATH_BYTES
        && !s.contains("//")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'-'))
        && !s.split('/').any(|seg| seg == "." || seg == "..")
}
