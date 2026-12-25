//! Read-only load of the saved local index (plan 10.4, task P5-7b). The format and the checks of
//! the bytes are in `core::index`. The sealing is `core::state`.
//!
//! One file per engagement, next to `salt` and `log` (layout: `state_store.rs`):
//!
//! | File | Content |
//! |---|---|
//! | `index` | one hex record per line, a chain of its own. The payloads, joined in order, are the bytes of `Index::to_bytes`. |
//!
//! A snapshot has a chain of its own, so a new snapshot replaces the file whole and does not grow
//! the monitor log. A cut at a record boundary leaves a valid chain and a short payload, and the
//! checksum inside the payload refuses it. A roll back to an older whole file is not seen: the
//! index holds copies of what pages said, so an old snapshot is stale and nothing more.
//!
//! Invariant 10: this file opens files for reading only. Nothing here creates, locks or deletes
//! a file. The only writer of the snapshot is the write side of the state store
//! (`state_writer.rs`), which the `watch` container calls. Errors carry fixed codes, never a path, an id or a word.

use std::borrow::Borrow;
use std::fs::File;
use std::path::PathBuf;

use onion_researcher_core::grading::Id;
use onion_researcher_core::index::{Index, Limits, LoadError};
use onion_researcher_core::state::{EngagementKeys, RootKey, open};

use crate::state_store::{
    StoreError, check_plain_after, check_plain_before, engagement_dir, log_lines, read_all,
    read_salt,
};

/// Largest `index` file the reader and the writer accept. A bigger file is refused, not cut. The
/// file is hex, so it holds about 48 MiB of index bytes. A load peaks at about three times the
/// file, and `mcp` must hold that next to its catalogs in 512 MiB (decision of 2026-12-21).
pub const MAX_INDEX_FILE_BYTES: u64 = 96 * 1024 * 1024;
/// Name of the index file inside the folder of an engagement.
pub const INDEX_FILE: &str = "index";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexStoreError {
    /// The file or the keys: see [`StoreError`].
    Store(StoreError),
    /// The records opened and the bytes inside are not a good index.
    Load(LoadError),
}

impl IndexStoreError {
    pub const fn code(self) -> &'static str {
        match self {
            IndexStoreError::Store(e) => e.code(),
            IndexStoreError::Load(e) => e.code(),
        }
    }
}

impl From<StoreError> for IndexStoreError {
    fn from(e: StoreError) -> Self {
        IndexStoreError::Store(e)
    }
}

/// Read-only access to the saved index of an engagement.
#[derive(Clone, Debug)]
pub struct IndexReader {
    root: PathBuf,
    max_file_bytes: u64,
    limits: Limits,
}

impl IndexReader {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        IndexReader {
            root: root.into(),
            max_file_bytes: MAX_INDEX_FILE_BYTES,
            limits: Limits::MAX,
        }
    }

    /// Lowers the caps of the index that is loaded (documents, words, pairs). Each stays at or
    /// under its hard cap. For tests: a real index needs 200000 documents to reach one.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits.lowered();
        self
    }

    /// Lowers the size cap. It cannot go above [`MAX_INDEX_FILE_BYTES`].
    #[must_use]
    pub fn with_max_file_bytes(mut self, bytes: u64) -> Self {
        self.max_file_bytes = bytes.min(MAX_INDEX_FILE_BYTES);
        self
    }

    /// The saved index, opened and checked in full. `None` when the engagement has no `index`
    /// file or the file is empty: the caller then starts with an empty index. Any damage is an
    /// error and never a partial index.
    pub fn read(&self, root_key: &RootKey, id: &Id) -> Result<Option<Index>, IndexStoreError> {
        self.read_with(|| Ok(root_key), id)
    }

    /// As [`IndexReader::read`], and the key is asked for only when there is a file to open. So
    /// a process with no index never reads the key file (the `mcp` search, plan 10.5 step 2).
    pub fn read_with<K: Borrow<RootKey>>(
        &self,
        root_key: impl FnOnce() -> Result<K, StoreError>,
        id: &Id,
    ) -> Result<Option<Index>, IndexStoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        let path = dir.join(INDEX_FILE);
        check_plain_before(&path, false)?;
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::from(e).into()),
        };
        check_plain_after(&file, &path)?;
        let text = read_all(&mut file, self.max_file_bytes)?;
        let lines = log_lines(&text);
        if lines.is_empty() {
            return Ok(None);
        }
        let root_key = root_key()?;
        let salt = read_salt(&dir)?.ok_or(StoreError::KeyMissing)?;
        let keys =
            EngagementKeys::derive(root_key.borrow(), &salt, id).map_err(StoreError::from)?;
        let (_, records) = open(&keys, lines, None).map_err(StoreError::from)?;
        drop(text);
        let mut bytes = Vec::with_capacity(records.iter().map(|r| r.payload.len()).sum());
        for record in records {
            bytes.extend_from_slice(&record.payload);
        }
        Index::from_bytes(&bytes, self.limits)
            .map(Some)
            .map_err(IndexStoreError::Load)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The loader tests that need a sealed file are in `tests/index_store.rs`: they name the
    // write side of the state store, which no file under `src` may do (`source_rules.rs`).
    #[test]
    fn the_size_cap_is_96_mib_and_cannot_be_raised() {
        assert_eq!(MAX_INDEX_FILE_BYTES, 100_663_296);
        let r = IndexReader::new("x").with_max_file_bytes(u64::MAX);
        assert_eq!(r.max_file_bytes, MAX_INDEX_FILE_BYTES);
        assert_eq!(r.with_max_file_bytes(10).max_file_bytes, 10);
    }
}
