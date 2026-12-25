//! The stored form of monitor runs (plan 12, task P5-2).
//!
//! The state log of an engagement (`core::state`) holds one payload per record. This module
//! defines the two payloads the watcher writes, and how to get the monitor [`State`] and the
//! scheduler history back from a list of them. Pure code: no file, no clock. A payload holds
//! hashes, counts, ids and fixed codes. No page text and no item text ever enters it.
//!
//! # Records
//!
//! | Record | Written | Holds |
//! |---|---|---|
//! | [`RunStart`] | Before the first fetch of a run | monitor id, start time, runs missed (counted, not replayed), the keyed hash of each source |
//! | [`SourceUpdate`] | After the run, one per listed source | monitor id, time, source hash, failure count, down and degraded flags, whether this run read the page (with its parser warnings), the content hash of the page when it was replaced, and the events of that source |
//!
//! A run is a `RunStart` and then up to 20 `SourceUpdate` records (the sources of the monitor).
//! A record of its own per source keeps every payload under the 256 KiB record cap: a full
//! first run of 500 items is about 100 KB. After the first run only changes are written, so an
//! unchanged page costs about 60 bytes.
//!
//! # Why a crash leaves a consistent store
//!
//! The start record is written before the fetch. The scheduler counts a run from it, so a crash
//! after the fetch never makes the same run happen again at once, and the request budget counts
//! the requests that were made. The state of a source is the replay of its update records, and
//! every update is one record that is written whole or not at all (the state writer checks the
//! log and the torn tail before it appends). A crash between two sources leaves the earlier
//! sources updated and the later ones as they were. Each source is consistent in itself, because
//! a page, its flags and its events are in one record.
//!
//! # State from records
//!
//! [`fold`] applies one update to a [`State`]. The items of the page are the old items with the
//! item changes of the update applied ([`diff::apply`]). [`updates`] makes the updates of a run,
//! and `fold(prev, updates(prev, outcome)) == outcome.state` holds for every run (a test checks
//! it on random runs). An update that carries item changes but no page content is refused: it
//! cannot come from [`updates`], so it is damage.
//!
//! # Encoding
//!
//! Big endian. Byte 0 is the version (`1`), byte 1 the kind (`1` run start, `2` source update).
//! Lengths and counts are bounded, a decoder refuses a payload with bytes left over, a flag bit
//! it does not know, a name that is not a [`Id`], and a count above its cap. It allocates only
//! after the count passed the cap and the bytes that are left can hold it, so a hostile payload
//! cannot ask for a large allocation.

use crate::diff::{Change, Hash, Item, MAX_FIELDS, MAX_ITEMS, Page, apply};
use crate::grading::Id;
use crate::monitor::{Event, MAX_SOURCES, Monitor, Outcome, SourceState, State, source_hash};
use crate::schedule::{RunRecord, WINDOW_SECS};
use crate::state::{EngagementKeys, MAX_PAYLOAD};

/// Version byte of a payload.
pub const VERSION: u8 = 1;
/// Most events one source update may hold: every item new, removed or changed, and the three
/// flag events.
pub const MAX_EVENTS: usize = 2 * MAX_ITEMS + 3;
/// Most field names a changed item may list: the union of the old and new fields.
const MAX_CHANGED_FIELDS: usize = 2 * MAX_FIELDS;

const KIND_RUN: u8 = 1;
const KIND_SOURCE: u8 = 2;

const FLAG_DOWN: u8 = 1;
const FLAG_DEGRADED: u8 = 2;
const FLAG_CONTENT: u8 = 4;
const FLAG_READ: u8 = 8;
const FLAGS_ALL: u8 = FLAG_DOWN | FLAG_DEGRADED | FLAG_CONTENT | FLAG_READ;

const EV_NEW: u8 = 1;
const EV_CHANGED: u8 = 2;
const EV_REMOVED: u8 = 3;
const EV_DOWN: u8 = 4;
const EV_UP: u8 = 5;
const EV_DEGRADED: u8 = 6;

/// Why a payload was refused or could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// The payload ends inside a field.
    Truncated,
    BadVersion,
    BadKind,
    /// An event tag that is not one of the six.
    BadTag,
    /// A name that is not an [`Id`], or a flag bit that is not defined.
    BadValue,
    /// A count above its cap.
    TooMany,
    /// Bytes left after the last field.
    TrailingBytes,
    /// The encoded payload is over the record cap ([`MAX_PAYLOAD`]).
    TooLarge,
    /// An update with item changes and no page content.
    Inconsistent,
}

impl CodecError {
    pub const fn code(self) -> &'static str {
        match self {
            CodecError::Truncated => "runlog_truncated",
            CodecError::BadVersion => "runlog_bad_version",
            CodecError::BadKind => "runlog_bad_kind",
            CodecError::BadTag => "runlog_bad_tag",
            CodecError::BadValue => "runlog_bad_value",
            CodecError::TooMany => "runlog_too_many",
            CodecError::TrailingBytes => "runlog_trailing_bytes",
            CodecError::TooLarge => "runlog_too_large",
            CodecError::Inconsistent => "runlog_inconsistent",
        }
    }
}

/// A run is about to start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunStart {
    pub monitor: Id,
    /// Unix seconds.
    pub at: u64,
    /// Runs that the schedule missed since the planned time. Counted, never replayed.
    pub skipped: u32,
    /// The keyed hash of each source, in the order of the monitor.
    pub hosts: Vec<Hash>,
}

/// What one source gave in one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceUpdate {
    pub monitor: Id,
    pub at: u64,
    pub source: Hash,
    /// Failures in a row after this run.
    pub failures: u32,
    pub down: bool,
    pub degraded: bool,
    /// `Some(parser warnings)` when this run read the page, `None` when it did not (a failed
    /// fetch, a budget, a degraded parse). Without it a source that was not asked would look
    /// like a source that was read and did not change. A record from before this field reads as
    /// `None`, so old data never claims a read that it cannot show.
    pub read: Option<u32>,
    /// The content hash of the page, when this run replaced the stored page. `None`: the stored
    /// page stays.
    pub content: Option<Hash>,
    /// Every event of this source in this run, in the order the run made them.
    pub events: Vec<Event>,
}

/// One payload of the state log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    RunStart(RunStart),
    SourceUpdate(SourceUpdate),
}

// ---------------------------------------------------------------- encode

/// The payload for one record.
pub fn encode(record: &Record) -> Result<Vec<u8>, CodecError> {
    let mut out = vec![VERSION];
    match record {
        Record::RunStart(r) => {
            out.push(KIND_RUN);
            put_id(&mut out, &r.monitor);
            out.extend_from_slice(&r.at.to_be_bytes());
            out.extend_from_slice(&r.skipped.to_be_bytes());
            if r.hosts.len() > MAX_SOURCES {
                return Err(CodecError::TooMany);
            }
            out.push(u8::try_from(r.hosts.len()).map_err(|_| CodecError::TooMany)?);
            for h in &r.hosts {
                out.extend_from_slice(h);
            }
        }
        Record::SourceUpdate(u) => {
            out.push(KIND_SOURCE);
            put_id(&mut out, &u.monitor);
            out.extend_from_slice(&u.at.to_be_bytes());
            out.extend_from_slice(&u.source);
            out.extend_from_slice(&u.failures.to_be_bytes());
            let mut flags = 0;
            if u.down {
                flags |= FLAG_DOWN;
            }
            if u.degraded {
                flags |= FLAG_DEGRADED;
            }
            if u.content.is_some() {
                flags |= FLAG_CONTENT;
            }
            if u.read.is_some() {
                flags |= FLAG_READ;
            }
            out.push(flags);
            if let Some(c) = &u.content {
                out.extend_from_slice(c);
            }
            if let Some(w) = u.read {
                out.extend_from_slice(&w.to_be_bytes());
            }
            if u.events.len() > MAX_EVENTS {
                return Err(CodecError::TooMany);
            }
            let n = u16::try_from(u.events.len()).map_err(|_| CodecError::TooMany)?;
            out.extend_from_slice(&n.to_be_bytes());
            for e in &u.events {
                put_event(&mut out, e)?;
            }
        }
    }
    if out.len() > MAX_PAYLOAD {
        return Err(CodecError::TooLarge);
    }
    Ok(out)
}

fn put_id(out: &mut Vec<u8>, id: &Id) {
    // An `Id` is at most 64 bytes, so the length fits one byte.
    out.push(u8::try_from(id.as_str().len()).unwrap_or(u8::MAX));
    out.extend_from_slice(id.as_str().as_bytes());
}

fn put_item(out: &mut Vec<u8>, item: &Item) -> Result<(), CodecError> {
    if item.fields.len() > MAX_FIELDS {
        return Err(CodecError::TooMany);
    }
    out.extend_from_slice(&item.key);
    out.extend_from_slice(&item.digest);
    out.push(u8::try_from(item.fields.len()).map_err(|_| CodecError::TooMany)?);
    for (name, hash) in &item.fields {
        put_id(out, name);
        out.extend_from_slice(hash);
    }
    Ok(())
}

fn put_event(out: &mut Vec<u8>, e: &Event) -> Result<(), CodecError> {
    match e {
        Event::Item { change, .. } => match change {
            Change::New(item) => {
                out.push(EV_NEW);
                put_item(out, item)?;
            }
            Change::Changed { item, fields } => {
                if fields.len() > MAX_CHANGED_FIELDS {
                    return Err(CodecError::TooMany);
                }
                out.push(EV_CHANGED);
                put_item(out, item)?;
                out.push(u8::try_from(fields.len()).map_err(|_| CodecError::TooMany)?);
                for f in fields {
                    put_id(out, f);
                }
            }
            Change::Removed(key) => {
                out.push(EV_REMOVED);
                out.extend_from_slice(key);
            }
        },
        Event::SourceDown { .. } => out.push(EV_DOWN),
        Event::SourceUp { .. } => out.push(EV_UP),
        Event::ParserDegraded { .. } => out.push(EV_DEGRADED),
    }
    Ok(())
}

// ---------------------------------------------------------------- decode

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.bytes.len() < n {
            return Err(CodecError::Truncated);
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CodecError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(a))
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }

    fn hash(&mut self) -> Result<Hash, CodecError> {
        let mut a = [0u8; 16];
        a.copy_from_slice(self.take(16)?);
        Ok(a)
    }

    fn id(&mut self) -> Result<Id, CodecError> {
        let n = usize::from(self.u8()?);
        let bytes = self.take(n)?;
        std::str::from_utf8(bytes)
            .ok()
            .and_then(Id::new)
            .ok_or(CodecError::BadValue)
    }

    fn item(&mut self) -> Result<Item, CodecError> {
        let key = self.hash()?;
        let digest = self.hash()?;
        let n = usize::from(self.u8()?);
        if n > MAX_FIELDS {
            return Err(CodecError::TooMany);
        }
        let mut fields = Vec::with_capacity(n);
        for _ in 0..n {
            fields.push((self.id()?, self.hash()?));
        }
        // The stored form is sorted by name with unique names. Anything else is not from us.
        if fields
            .windows(2)
            .any(|w| w[0].0.as_str() >= w[1].0.as_str())
        {
            return Err(CodecError::BadValue);
        }
        Ok(Item {
            key,
            digest,
            fields,
        })
    }
}

/// The record in `payload`. Every byte must be used.
pub fn decode(payload: &[u8]) -> Result<Record, CodecError> {
    let mut r = Reader { bytes: payload };
    if r.u8()? != VERSION {
        return Err(CodecError::BadVersion);
    }
    let record = match r.u8()? {
        KIND_RUN => {
            let monitor = r.id()?;
            let at = r.u64()?;
            let skipped = r.u32()?;
            let n = usize::from(r.u8()?);
            if n > MAX_SOURCES {
                return Err(CodecError::TooMany);
            }
            let mut hosts = Vec::with_capacity(n);
            for _ in 0..n {
                hosts.push(r.hash()?);
            }
            Record::RunStart(RunStart {
                monitor,
                at,
                skipped,
                hosts,
            })
        }
        KIND_SOURCE => {
            let monitor = r.id()?;
            let at = r.u64()?;
            let source = r.hash()?;
            let failures = r.u32()?;
            let flags = r.u8()?;
            if flags & !FLAGS_ALL != 0 {
                return Err(CodecError::BadValue);
            }
            let content = if flags & FLAG_CONTENT != 0 {
                Some(r.hash()?)
            } else {
                None
            };
            let read = if flags & FLAG_READ != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            // A source that was read this run is neither down nor degraded after it.
            if read.is_some() && flags & (FLAG_DOWN | FLAG_DEGRADED) != 0 {
                return Err(CodecError::BadValue);
            }
            let n = usize::from(r.u16()?);
            if n > MAX_EVENTS {
                return Err(CodecError::TooMany);
            }
            // The smallest event is one byte, so a count the bytes cannot hold is a cut file.
            if n > r.bytes.len() {
                return Err(CodecError::Truncated);
            }
            let mut events = Vec::with_capacity(n);
            for _ in 0..n {
                events.push(read_event(&mut r, source)?);
            }
            Record::SourceUpdate(SourceUpdate {
                monitor,
                at,
                source,
                failures,
                down: flags & FLAG_DOWN != 0,
                degraded: flags & FLAG_DEGRADED != 0,
                read,
                content,
                events,
            })
        }
        _ => return Err(CodecError::BadKind),
    };
    if !r.bytes.is_empty() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(record)
}

fn read_event(r: &mut Reader<'_>, source: Hash) -> Result<Event, CodecError> {
    Ok(match r.u8()? {
        EV_NEW => Event::Item {
            source,
            change: Change::New(r.item()?),
        },
        EV_CHANGED => {
            let item = r.item()?;
            let n = usize::from(r.u8()?);
            if n > MAX_CHANGED_FIELDS {
                return Err(CodecError::TooMany);
            }
            let mut fields = Vec::with_capacity(n);
            for _ in 0..n {
                fields.push(r.id()?);
            }
            Event::Item {
                source,
                change: Change::Changed { item, fields },
            }
        }
        EV_REMOVED => Event::Item {
            source,
            change: Change::Removed(r.hash()?),
        },
        EV_DOWN => Event::SourceDown { source },
        EV_UP => Event::SourceUp { source },
        EV_DEGRADED => Event::ParserDegraded { source },
        _ => return Err(CodecError::BadTag),
    })
}

// ---------------------------------------------------------------- state

/// The updates of one run: one for each source of `monitor`, in the order of the monitor. `prev`
/// is the state before the run and `outcome` what [`crate::monitor::run`] returned.
pub fn updates(
    prev: &State,
    outcome: &Outcome,
    monitor: &Monitor,
    keys: &EngagementKeys,
    at: u64,
) -> Vec<SourceUpdate> {
    monitor
        .sources()
        .iter()
        .filter_map(|addr| {
            let hash = source_hash(keys, addr);
            let next = outcome.state.sources().iter().find(|s| s.source == hash)?;
            let before = prev.sources().iter().find(|s| s.source == hash);
            let replaced = next.page.as_ref().filter(|p| {
                before
                    .and_then(|b| b.page.as_ref())
                    .is_none_or(|old| old != *p)
            });
            Some(SourceUpdate {
                monitor: monitor.id().clone(),
                at,
                source: hash,
                failures: next.failures,
                down: next.down,
                degraded: next.degraded,
                read: outcome
                    .read
                    .iter()
                    .find(|(h, _)| *h == hash)
                    .map(|(_, warnings)| *warnings),
                content: replaced.map(|p| p.content),
                events: outcome
                    .events
                    .iter()
                    .filter(|e| *e.source() == hash)
                    .cloned()
                    .collect(),
            })
        })
        .collect()
}

/// `state` after `update`.
pub fn fold(state: &State, update: &SourceUpdate) -> Result<State, CodecError> {
    let mut sources: Vec<SourceState> = state.sources().to_vec();
    let at = match sources.iter().position(|s| s.source == update.source) {
        Some(i) => i,
        None => {
            sources.push(SourceState {
                source: update.source,
                page: None,
                failures: 0,
                down: false,
                degraded: false,
            });
            sources.len() - 1
        }
    };
    let s = &mut sources[at];
    s.failures = update.failures;
    s.down = update.down;
    s.degraded = update.degraded;
    let changes: Vec<Change> = update
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Item { change, .. } => Some(change.clone()),
            _ => None,
        })
        .collect();
    match update.content {
        Some(content) => {
            let old: &[Item] = s.page.as_ref().map_or(&[], |p| p.items.as_slice());
            let items = apply(old, &changes);
            s.page = Some(Page { content, items });
        }
        None if !changes.is_empty() => return Err(CodecError::Inconsistent),
        None => {}
    }
    Ok(State::from_sources(sources))
}

/// The state of `monitor` after every update of it in `records`, in order.
pub fn replay(records: &[Record], monitor: &Id) -> Result<State, CodecError> {
    let mut state = State::default();
    for r in records {
        if let Record::SourceUpdate(u) = r
            && &u.monitor == monitor
        {
            state = fold(&state, u)?;
        }
    }
    Ok(state)
}

/// The run history that [`crate::schedule::due`] needs: the runs of the last [`WINDOW_SECS`]
/// seconds before `now` and the latest run of each monitor. A run is counted from its start
/// record.
pub fn history(records: &[Record], now: u64) -> Vec<RunRecord> {
    let all: Vec<RunRecord> = records
        .iter()
        .filter_map(|r| match r {
            Record::RunStart(s) => Some(RunRecord::from_parts(
                s.monitor.clone(),
                s.at,
                s.hosts.clone(),
            )),
            Record::SourceUpdate(_) => None,
        })
        .collect();
    let mut newest: std::collections::HashMap<&Id, u64> = std::collections::HashMap::new();
    for r in &all {
        let at = newest.entry(r.monitor()).or_insert(0);
        *at = (*at).max(r.at());
    }
    all.iter()
        .filter(|r| {
            r.at().saturating_add(WINDOW_SECS) > now || newest.get(r.monitor()) == Some(&r.at())
        })
        .cloned()
        .collect()
}
