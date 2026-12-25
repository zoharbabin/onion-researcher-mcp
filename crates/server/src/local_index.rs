//! Step 2 of the query privacy ladder (plan 10.5): `onion_search` searches the local index that
//! the `watch` service saves (plan 10.4, task P5-7). Owner decision of 2026-12-20, key design
//! (a): `mcp` reads a copy of the state key and opens the sealed file itself.
//!
//! | Input | Where |
//! |---|---|
//! | state folder | `ONION_STATE_DIR`, default `/state` (read-only in `mcp`) |
//! | root key | `ONION_STATE_KEY_FILE`, default `state.key` in the config folder |
//! | engagement | the one loaded at start. Its window must be open now. |
//!
//! Read only (invariant 10): [`IndexReader`] opens files for reading and takes no lock. The key
//! file is read only when an index file is there. The whole file is checked before a search
//! (`core::state` and `core::index::codec`): a wrong key, a changed bit, a cut file or a bad
//! index is a fixed code and no hit, never a partial index.
//!
//! A hit is a host and nothing else. The index keeps words, not text, and this file never
//! returns a word, a day or a key, so no page text can reach a result through it.
//!
//! One load at a time: a load of a file at the 96 MiB cap peaks near three times that, and the
//! `mcp` container has 512 MiB, so two calls never hold two copies. The lock is held until the
//! loaded index is dropped. The caller runs [`LocalIndex::search`] on the blocking pool
//! (`spawn_blocking`), so a long load never stops the one runtime thread of the server.

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::engagement::Validity;
use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{MAX_HITS, Query};

use crate::engagement::EngagementState;
use crate::index_store::IndexReader;
use crate::monitor_tool::{
    ERR_ENGAGEMENT_INVALID, ERR_EXPIRED, ERR_KEY_FILE, ERR_KEY_UNREADABLE, ERR_NO_ENGAGEMENT,
    ERR_NOT_MONITORABLE, ERR_NOT_STARTED, ERR_STATE_DIR,
};
use crate::state_store::{StoreError, load_root_key};

/// `coverage.index` of a search that read the index.
pub const SEARCHED: &str = "searched";
/// No index file, or an empty one. Also the value when no index is set up (tests of the tool).
pub const ABSENT: &str = "absent";
/// The load stopped with no answer (the blocking task panicked). No hit is shown.
pub const LOAD_FAILED: &str = "index_search_failed";

pub struct LocalIndex {
    state_dir: PathBuf,
    key_file: PathBuf,
    reader: IndexReader,
    load: Mutex<()>,
    /// Searches that hold a loaded index now, and the most there ever were at once.
    holding: AtomicUsize,
    peak: AtomicUsize,
    /// A pause while the index is held. Zero outside tests.
    hold: Duration,
}

/// Counts one search that holds an index, until it is dropped.
struct Holding<'a>(&'a AtomicUsize);

impl<'a> Holding<'a> {
    fn enter(now: &'a AtomicUsize, peak: &AtomicUsize) -> Self {
        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(n, Ordering::SeqCst);
        Holding(now)
    }
}

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl LocalIndex {
    pub fn new(state_dir: PathBuf, key_file: PathBuf) -> Self {
        LocalIndex {
            reader: IndexReader::new(&state_dir),
            state_dir,
            key_file,
            load: Mutex::new(()),
            holding: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            hold: Duration::ZERO,
        }
    }

    /// Pauses each search while it holds the loaded index. For tests of the one-at-a-time rule.
    #[must_use]
    pub fn with_hold(mut self, hold: Duration) -> Self {
        self.hold = hold;
        self
    }

    /// The most searches that ever held a loaded index at once. One when the lock works.
    pub fn peak_holding(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    /// The reader that loads the file. Tests lower its caps.
    #[must_use]
    pub fn with_reader(mut self, reader: IndexReader) -> Self {
        self.reader = reader;
        self
    }

    /// The hosts of the best documents for `query` (at most [`MAX_HITS`] documents), best
    /// first, each once. `Err` is the fixed code of why the index was not searched. `now` is
    /// Unix seconds.
    pub fn search(
        &self,
        engagement: &EngagementState,
        query: &str,
        now: u64,
    ) -> Result<Vec<OnionAddress>, &'static str> {
        let e = match engagement {
            EngagementState::Loaded(e) => e,
            EngagementState::Absent => return Err(ERR_NO_ENGAGEMENT),
            EngagementState::Invalid { .. } => return Err(ERR_ENGAGEMENT_INVALID),
        };
        match e.check(now) {
            Validity::Active { .. } => {}
            Validity::NotStarted { .. } => return Err(ERR_NOT_STARTED),
            Validity::Expired { .. } => return Err(ERR_EXPIRED),
        }
        let id = Id::new(e.id()).ok_or(ERR_NOT_MONITORABLE)?;
        // Before the file: a query the index cannot run costs no read.
        let query = Query::parse(query).map_err(|q| q.code())?;
        if !self.state_dir.is_dir() {
            return Err(ERR_STATE_DIR);
        }
        // Declared first, so dropped last: after the index and the count below.
        let _one = self.load.lock().unwrap_or_else(PoisonError::into_inner);
        let _holding = Holding::enter(&self.holding, &self.peak);
        // The code of a key that could not be read, as `onion_monitor_findings` says it.
        let key_failed = Cell::new(None);
        let key = || {
            load_root_key(&self.key_file).inspect_err(|e| {
                key_failed.set(Some(match e {
                    StoreError::Io(std::io::ErrorKind::NotFound) => ERR_KEY_FILE,
                    StoreError::Io(std::io::ErrorKind::PermissionDenied) => ERR_KEY_UNREADABLE,
                    other => other.code(),
                }));
            })
        };
        let index = match self.reader.read_with(key, &id) {
            Ok(Some(ix)) => ix,
            Ok(None) => return Err(ABSENT),
            Err(e) => return Err(key_failed.get().unwrap_or(e.code())),
        };
        if !self.hold.is_zero() {
            std::thread::sleep(self.hold);
        }
        let mut hosts: Vec<OnionAddress> = Vec::new();
        for hit in index.search(&query, MAX_HITS).hits {
            // The loader checked every host. A host that does not parse is never shown.
            let Ok(a) = OnionAddress::parse(hit.host) else {
                continue;
            };
            if !hosts.contains(&a) {
                hosts.push(a);
            }
        }
        Ok(hosts)
    }
}
