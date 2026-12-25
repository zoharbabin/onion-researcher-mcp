//! First seen, last seen and change history per source of a monitor (plan 13.5, last item of
//! "Content integrity and evidence"). Pure code over the decoded run log: no file, no key, no
//! clock. It is a second view of the records that `core::monitor_view` reads, so it needs nothing
//! more than the watcher already stores, and the stored form does not change.
//!
//! # What it says
//!
//! A source is one listed host of one monitor, named by its keyed host hash. Over the whole log
//! (a `since` filter does not apply, or "first seen" would depend on the question):
//!
//! | Field | Meaning |
//! |---|---|
//! | `runs_listed` | Runs whose start listed the source |
//! | `runs_read` | Runs that read its page (the update says `read`) |
//! | `first_seen`, `last_seen` | The first and the last run that read the page: run number and run start time. `None` when no run did |
//! | `totals` | Events of the source over the whole log, by kind |
//! | `entries` | The newest runs in which the source had an event, oldest first, with the count of each kind |
//!
//! "Seen" means the watcher read the page. A source that was listed and never answered has
//! `runs_listed` above 0 and no `first_seen`. The history holds counts and times and nothing else:
//! no item hash, no field name, no text. The events of one run are in `onion_monitor_findings`.
//!
//! # Bounds
//!
//! At most [`MAX_SOURCES`] sources are returned and the rest are counted. At most [`MAX_ENTRIES`]
//! entries per source. Counters saturate. The input is already bounded by the log cap of the
//! reader.
//!
//! # Run numbers
//!
//! Run numbers and the joining of updates to runs are those of [`crate::monitor_view`], so a run
//! number here is the same run there. An update that fits no run is not counted.

use crate::diff::{Change, Hash};
use crate::grading::Id;
use crate::monitor::Event;
use crate::monitor_view::runs_of;
use crate::runlog::Record;

/// Most sources one answer lists.
pub const MAX_SOURCES: usize = 50;
/// Most history entries one source lists, and the largest value of the `per_source` input.
pub const MAX_ENTRIES: usize = 10;

/// Events of one source, by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub item_new: u64,
    pub item_changed: u64,
    pub item_removed: u64,
    pub source_down: u64,
    pub source_up: u64,
    pub parser_degraded: u64,
}

impl Counts {
    fn add(&mut self, e: &Event) {
        let slot = match e {
            Event::Item { change, .. } => match change {
                Change::New(_) => &mut self.item_new,
                Change::Changed { .. } => &mut self.item_changed,
                Change::Removed(_) => &mut self.item_removed,
            },
            Event::SourceDown { .. } => &mut self.source_down,
            Event::SourceUp { .. } => &mut self.source_up,
            Event::ParserDegraded { .. } => &mut self.parser_degraded,
        };
        *slot = slot.saturating_add(1);
    }

    /// All events.
    pub fn total(&self) -> u64 {
        [
            self.item_new,
            self.item_changed,
            self.item_removed,
            self.source_down,
            self.source_up,
            self.parser_degraded,
        ]
        .iter()
        .fold(0, |a, n| a.saturating_add(*n))
    }
}

/// A run: its number and its start time in Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct At {
    pub run: u64,
    pub at: u64,
}

/// One run in which a source had events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub at: At,
    pub counts: Counts,
}

/// The history of one source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceHistory {
    pub monitor: Id,
    /// The keyed hash of the host.
    pub source: Hash,
    pub runs_listed: u64,
    pub runs_read: u64,
    pub first_seen: Option<At>,
    pub last_seen: Option<At>,
    pub totals: Counts,
    /// Runs of the source that had at least one event, over the whole log.
    pub entries_total: u64,
    /// The newest `per_source` of them, oldest first.
    pub entries: Vec<Entry>,
}

/// The answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    /// In order of the first run that listed them: monitor by monitor as the log began them.
    pub sources: Vec<SourceHistory>,
    /// Sources that match, over the whole log.
    pub sources_total: usize,
}

/// The history of the sources of `monitor` (all monitors when `None`), with at most `per_source`
/// entries each, clamped to [`MAX_ENTRIES`].
pub fn source_history(records: &[Record], monitor: Option<&Id>, per_source: usize) -> History {
    let keep = per_source.min(MAX_ENTRIES);
    let (builds, _) = runs_of(records);
    // One slot per (monitor, source), in the order the log first listed it.
    let mut all: Vec<SourceHistory> = Vec::new();
    for b in &builds {
        if monitor.is_some_and(|m| *m != b.start.monitor) {
            continue;
        }
        let here = At {
            run: b.number,
            at: b.start.at,
        };
        for (at, (source, update)) in b.start.hosts.iter().zip(&b.updates).enumerate() {
            // A start that lists one hash twice is damage. The second copy has no update (the
            // join takes the first), and it is not a second run of the source.
            if b.start.hosts[..at].contains(source) {
                continue;
            }
            let i = match all
                .iter()
                .position(|s| s.source == *source && s.monitor == b.start.monitor)
            {
                Some(i) => i,
                None => {
                    all.push(SourceHistory {
                        monitor: b.start.monitor.clone(),
                        source: *source,
                        runs_listed: 0,
                        runs_read: 0,
                        first_seen: None,
                        last_seen: None,
                        totals: Counts::default(),
                        entries_total: 0,
                        entries: Vec::new(),
                    });
                    all.len() - 1
                }
            };
            let s = &mut all[i];
            s.runs_listed = s.runs_listed.saturating_add(1);
            let Some(u) = update else { continue };
            if u.read.is_some() {
                s.runs_read = s.runs_read.saturating_add(1);
                s.first_seen.get_or_insert(here);
                s.last_seen = Some(here);
            }
            let mut counts = Counts::default();
            u.events.iter().for_each(|e| counts.add(e));
            let n = counts.total();
            if n > 0 {
                s.totals = add_counts(s.totals, counts);
                s.entries_total = s.entries_total.saturating_add(1);
                s.entries.push(Entry { at: here, counts });
                if s.entries.len() > keep {
                    s.entries.remove(0);
                }
            }
        }
    }
    let sources_total = all.len();
    all.truncate(MAX_SOURCES);
    History {
        sources: all,
        sources_total,
    }
}

fn add_counts(a: Counts, b: Counts) -> Counts {
    Counts {
        item_new: a.item_new.saturating_add(b.item_new),
        item_changed: a.item_changed.saturating_add(b.item_changed),
        item_removed: a.item_removed.saturating_add(b.item_removed),
        source_down: a.source_down.saturating_add(b.source_down),
        source_up: a.source_up.saturating_add(b.source_up),
        parser_degraded: a.parser_degraded.saturating_add(b.parser_degraded),
    }
}

#[cfg(test)]
#[path = "monitor_history_tests.rs"]
mod tests;
