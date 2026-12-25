//! Applies the retention time to the state volume. The rules are in `core::retention`.
//!
//! Every folder of the volume is looked at, also the folder of an engagement whose
//! `engagement.toml` was replaced: its numbers are in its own `expiry` record.
//!
//! This deletes data, so a doubt keeps it:
//!
//! | Case | Code | Effect |
//! |---|---|---|
//! | `engagement.toml` is not the file this process read | `retention_config_changed` | nothing is deleted anywhere until a restart |
//! | A folder with no expiry record | `retention_no_record` | kept. `watch purge` removes it |
//! | The process made the record of a folder, and the first verified clock finds it overdue | `retention_held` | kept by this process for [`HOLD_SECS`]. A restart or a later `--once` may purge |
//! | No record, an empty log and other data in the folder | `retention_key_unproven` | no record is made, kept |
//! | A record that cannot be read or does not authenticate, also with a wrong key | a `state_` code | kept, and the record is not replaced |
//! | The record changed while the sweep ran | `retention_record_changed` | kept until the next sweep |
//! | The clock is not verified | `retention_clock_unverified` | kept |
//! | A link, a second hard link or a subfolder in the folder, or a lock held | a `state_` code | kept |
//!
//! The file and the record are read again under the lock of the folder, just before anything
//! goes. A purge renames the folder first, and a later sweep finishes one that was cut short.
//!
//! The run log is append-only and is never trimmed. It goes with the full purge.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::time::SystemTime;

use onion_researcher_core::audit::Digest;
use onion_researcher_core::engagement::{Engagement, MAX_FILE_BYTES};
use onion_researcher_core::grading::Id;
use onion_researcher_core::retention::{self, Expiry};

use super::{Fail, Fetcher, NAME, Runner, Store, store_fail};
use crate::build_info;
use crate::catalogs::read_capped;
use crate::selfcheck::{Gate, Health};
use crate::state_store::engagement_dir;

/// What one sweep did. Fixed codes and counts, and the ids of the purged engagements for the
/// audit line, which holds only their keyed hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    /// Engagement folders deleted whole.
    pub purged: usize,
    /// The engagements this sweep decided to purge. A purge that an earlier sweep started and
    /// this one finished is counted in `purged` only.
    pub purged_ids: Vec<Id>,
    pub outbox_removed: usize,
    pub index_removed: usize,
    /// Why some data was not looked at or not deleted.
    pub codes: BTreeSet<&'static str>,
    /// The clock is not verified and a folder has a record, so a later sweep may delete.
    pub waiting: bool,
}

/// What [`Store::record_expiry`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The record was there with these numbers, or was written with new ones. Also when the
    /// engagement file changed, and nothing was written.
    Kept,
    /// The folder had no record and now has one.
    Created,
    /// No record was made: the log is empty and the folder holds other data.
    Unproven,
}

/// Where a sweep of one folder is. [`Store::sweep_observed`] tells a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The record was read. No lock is held.
    Read,
    /// The lock of the folder is held and the file and record are about to be read again.
    Locked,
}

/// How long this process keeps a folder that was overdue when the process made its record.
const HOLD_SECS: u64 = 86_400;

/// A folder whose record this process made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mark {
    /// No verified clock has said yet whether it is overdue.
    New,
    /// It was overdue: kept until this time.
    Held(u64),
}

/// The modification time and size of the files a trim changes. A change means: trim again.
type Stamp = [Option<(u64, Option<SystemTime>)>; 4];

/// What the last trim of one folder saw. Data is aged in days and new data is never old, so a
/// folder is trimmed again only on a new day or after its files changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Trimmed {
    first_kept: u32,
    stamp: Stamp,
}

fn stamp(dir: &Path) -> Stamp {
    ["index", "outbox.jsonl", "index.tmp", "outbox.tmp"].map(|name| {
        fs::symlink_metadata(dir.join(name))
            .ok()
            .map(|m| (m.len(), m.modified().ok()))
    })
}

/// The build time that the clock rule compares with. An unreadable value verifies no clock.
pub(super) fn compiled_epoch() -> Option<u64> {
    build_info::parse_epoch(build_info::COMPILED_EPOCH).unwrap_or(Some(u64::MAX))
}

/// The clock rule of the shipped watcher: the canary passed, lately, and the clock is not before
/// the build time `build_epoch`.
pub fn clock_verified(health: &Health, build_epoch: Option<u64>, now: u64) -> bool {
    retention::clock_verified(
        health.gate() == Gate::Open,
        health.last_canary_ok_seconds_ago(now.saturating_mul(1000)),
        build_epoch,
        now,
    )
}

impl Store {
    /// The `engagement.toml` that this process read, for the changed-file check.
    #[must_use]
    pub fn with_engagement_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.engagement_file = Some(path.into());
        self
    }

    /// True when the file on disk is still the one `engagement` was parsed from. A newer file
    /// may give more time, and this process does not know it.
    fn config_current(&self, engagement: &Engagement) -> bool {
        self.engagement_file.as_ref().is_none_or(|path| {
            read_capped(path, MAX_FILE_BYTES)
                .is_ok_and(|b| Digest::sha256(&b) == engagement.file_hash())
        })
    }

    /// Writes the expiry record of this engagement when it is missing or its numbers changed. A
    /// record that cannot be read is left as it is.
    pub fn record_expiry(&self, engagement: &Engagement) -> Result<Recorded, Fail> {
        self.record_expiry_noting(engagement, || {})
    }

    /// [`Store::record_expiry`], and `first` runs before a folder with no record gets one: a
    /// later step may fail when the record is already on disk.
    fn record_expiry_noting(
        &self,
        engagement: &Engagement,
        first: impl FnOnce(),
    ) -> Result<Recorded, Fail> {
        if !self.config_current(engagement) {
            return Ok(Recorded::Kept);
        }
        let want = Expiry::of(engagement);
        let dir = engagement_dir(self.reader.root(), &self.id);
        let have = self.reader.expiry(&self.root, &dir).map_err(store_fail)?;
        if have.as_ref().is_some_and(|(_, x)| *x == want) {
            return Ok(Recorded::Kept);
        }
        if have.is_none() {
            first();
        }
        let written = self
            .writer
            .write_expiry(&self.root, &self.id, want)
            .map_err(store_fail)?;
        Ok(match (written, have) {
            (false, _) => Recorded::Unproven,
            (true, None) => Recorded::Created,
            (true, Some(_)) => Recorded::Kept,
        })
    }

    /// Applies the retention time at `now`. Nothing is deleted unless `clock_verified`.
    pub fn sweep(&self, engagement: &Engagement, now: u64, clock_verified: bool) -> Sweep {
        self.sweep_observed(engagement, now, clock_verified, |_, _| {})
    }

    /// [`Store::sweep`], and `observe` hears each [`Step`] of each folder, so a test can act as
    /// a second process at that point.
    pub fn sweep_observed(
        &self,
        engagement: &Engagement,
        now: u64,
        clock_verified: bool,
        mut observe: impl FnMut(Step, &Path),
    ) -> Sweep {
        let mut out = Sweep::default();
        if !self.config_current(engagement) {
            out.codes.insert("retention_config_changed");
            return out;
        }
        // A purge that was cut short was decided when its folder got the purge name.
        let (finished, failed) = self.writer.finish_purges();
        out.purged += finished;
        out.codes.extend(failed.into_iter().map(|e| e.code()));
        let dirs = match self.reader.engagement_dirs() {
            Ok(d) => d,
            Err(e) => {
                out.codes.insert(e.code());
                return out;
            }
        };
        let own = engagement_dir(self.reader.root(), &self.id);
        for dir in dirs {
            if dir == own {
                match self.record_expiry_noting(engagement, || self.mark_new(&dir)) {
                    Ok(Recorded::Kept | Recorded::Created) => {}
                    Ok(Recorded::Unproven) => {
                        out.codes.insert("retention_key_unproven");
                        continue;
                    }
                    Err(f) => {
                        out.codes.insert(f.code());
                        continue;
                    }
                }
            }
            let (id, expiry) = match self.reader.expiry(&self.root, &dir) {
                Ok(Some(found)) => found,
                Ok(None) => {
                    out.codes.insert("retention_no_record");
                    continue;
                }
                Err(e) => {
                    out.codes.insert(e.code());
                    continue;
                }
            };
            if self.held(&dir, expiry, now, clock_verified) {
                out.codes.insert("retention_held");
                continue;
            }
            if !clock_verified {
                out.waiting = true;
                if expiry.purge_due(now) {
                    out.codes.insert("retention_clock_unverified");
                }
                continue;
            }
            observe(Step::Read, &dir);
            let folder = Folder {
                engagement,
                dir,
                id,
                expiry,
            };
            self.apply(&mut out, &folder, now, &mut observe);
        }
        out
    }

    fn mark_new(&self, dir: &Path) {
        let mut marks = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        marks.insert(dir.to_path_buf(), Mark::New);
    }

    /// The run that first sees an overdue engagement never deletes it, so the operator reads of
    /// it first: a folder that was due when this process made its record is kept for
    /// [`HOLD_SECS`]. Only a verified clock decides whether it was due.
    fn held(&self, dir: &Path, expiry: Expiry, now: u64, clock_verified: bool) -> bool {
        let mut marks = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        match marks.get(dir).copied() {
            None => false,
            Some(Mark::Held(until)) => now < until,
            // Nothing is deleted on this clock anyway, and the sweep waits for a better one.
            Some(Mark::New) if !clock_verified => false,
            Some(Mark::New) if expiry.purge_due(now) => {
                marks.insert(dir.to_path_buf(), Mark::Held(now.saturating_add(HOLD_SECS)));
                true
            }
            Some(Mark::New) => {
                marks.remove(dir);
                false
            }
        }
    }

    /// Asked under the lock of a folder, just before anything in it goes: the engagement file
    /// and the record are still what the sweep read, and the writer's link rules hold.
    fn unchanged(&self, folder: &Folder<'_>) -> Result<(), &'static str> {
        if !self.config_current(folder.engagement) {
            return Err("retention_config_changed");
        }
        self.writer.check_folder(&folder.id).map_err(|e| e.code())?;
        match self.reader.expiry(&self.root, &folder.dir) {
            Ok(Some((id, x))) if id == folder.id && x == folder.expiry => Ok(()),
            Ok(_) => Err("retention_record_changed"),
            Err(e) => Err(e.code()),
        }
    }

    /// One folder whose record authenticated.
    fn apply(
        &self,
        out: &mut Sweep,
        folder: &Folder<'_>,
        now: u64,
        observe: &mut impl FnMut(Step, &Path),
    ) {
        let mut refused = None;
        let mut proceed = || {
            observe(Step::Locked, &folder.dir);
            self.unchanged(folder)
                .map_err(|code| refused = Some(code))
                .is_ok()
        };
        let mut trimmed = self.trimmed.lock().unwrap_or_else(PoisonError::into_inner);
        if folder.expiry.purge_due(now) {
            match self.writer.purge_if(&folder.id, proceed) {
                Ok(true) => {
                    out.purged += 1;
                    out.purged_ids.push(folder.id.clone());
                }
                Ok(false) => {}
                Err(e) => {
                    out.codes.insert(e.code());
                }
            }
            out.codes.extend(refused);
            trimmed.remove(&folder.dir);
            return;
        }
        let seen = Trimmed {
            first_kept: folder.expiry.first_kept_day(now),
            stamp: stamp(&folder.dir),
        };
        if trimmed.get(&folder.dir) == Some(&seen) {
            return;
        }
        let mut done = true;
        match self
            .writer
            .trim_outbox(&folder.id, seen.first_kept, &mut proceed)
        {
            Ok(n) => out.outbox_removed += n,
            Err(e) => {
                out.codes.insert(e.code());
                done = false;
            }
        }
        // A damaged index is left as it is.
        let index = self.update_index_of(&folder.id, |index| {
            if !proceed() {
                return (false, 0);
            }
            let old = index.evict_before(seen.first_kept);
            (old > 0, old)
        });
        match index {
            Ok((old, _)) => out.index_removed += old,
            Err(f) => {
                out.codes.insert(f.code());
                done = false;
            }
        }
        if let Some(code) = refused {
            out.codes.insert(code);
        } else if done {
            trimmed.insert(folder.dir.clone(), seen);
        }
    }
}

/// One folder as the sweep read it, before the lock.
struct Folder<'a> {
    engagement: &'a Engagement,
    dir: PathBuf,
    id: Id,
    expiry: Expiry,
}

impl<F: Fetcher> Runner<'_, F> {
    /// One sweep on the run's clock.
    pub fn sweep(&self) -> Sweep {
        let now = (self.clock)();
        self.store
            .sweep(self.engagement, now, self.fetcher.clock_verified(now))
    }

    /// One stderr line and audit lines for a sweep that deleted something, or whose codes are
    /// not the ones of `last`. So a folder that stays for days is not reported every minute.
    pub(super) fn report_sweep(&self, sweep: &Sweep, last: &mut Sweep) {
        let removed = sweep.purged + sweep.outbox_removed + sweep.index_removed;
        if removed > 0 || (!sweep.codes.is_empty() && sweep.codes != last.codes) {
            let codes: Vec<&str> = sweep.codes.iter().copied().collect();
            eprintln!(
                "{NAME}: retention purged={} outbox_removed={} index_removed={} codes={}",
                sweep.purged,
                sweep.outbox_removed,
                sweep.index_removed,
                if codes.is_empty() {
                    "none".to_owned()
                } else {
                    codes.join(",")
                }
            );
        }
        for id in &sweep.purged_ids {
            self.audit
                .engagement_decision(self.mode, id.as_str(), "retention_purged");
        }
        if sweep.purged > sweep.purged_ids.len() {
            self.audit
                .session_decision(self.mode, "retention_purge_finished");
        }
        if sweep.outbox_removed + sweep.index_removed > 0 {
            self.audit.session_decision(self.mode, "retention_trimmed");
        }
        last.clone_from(sweep);
    }
}
