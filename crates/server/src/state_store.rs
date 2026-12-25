//! File I/O for the watcher state (plan 12, task P5-1). The logic is in `core::state`.
//!
//! Layout under the state volume, one folder per engagement. The folder name is a hash of the
//! engagement id, so an id never becomes a path part.
//!
//! | File | Content |
//! |---|---|
//! | `salt` | 32 random bytes. Deleting it makes the records unreadable. |
//! | `log` | one hex record per line, each ended by a line feed |
//! | `expiry` | the engagement id on one line, then one sealed record with its `Expiry` (retention) |
//!
//! A folder is `e-` and the hash. A purge renames it to `p-` and the hash before it destroys
//! anything, so a purge that was cut short can be finished. Readers look at `e-` only.
//!
//! The folder name is an unkeyed hash, so anyone who can list the volume can test a guessed id
//! offline. It is not a secret. A keyed name was rejected: with a wrong root key it would read as
//! an empty engagement, and a writer would start a second log without an error.
//!
//! Links and files of the wrong kind are refused (`state_not_regular_file`) for the key file,
//! the salt, the log and the folder. The check runs before the open and again on the open
//! handle, so a swap in between is caught. The writer also refuses a file it changes that has a
//! second hard link (`state_writer.rs`).
//!
//! Invariant 10: only the `watch` container writes. This file opens files for reading only.
//! Everything that creates, appends or deletes is in `state_writer.rs`, the one file that
//! `production_code_never_writes_a_file` exempts, and no MCP code may name its type
//! (`state_store_writer_is_named_only_here` in `tests/source_rules.rs`).
//! Errors carry fixed codes and an `io::ErrorKind`, never a path, an id or a payload.

use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

use onion_researcher_core::audit::Digest;
use onion_researcher_core::grading::Id;
use onion_researcher_core::retention::Expiry;
use onion_researcher_core::state::{
    EngagementKeys, ErrorKind, Head, RootKey, Salt, StateError, open, verify_chain,
};
use zeroize::Zeroizing;

/// Largest `log` the reader and the writer accept. A bigger log is refused, not cut. The log is
/// never rotated, so a full log stays full until the engagement is purged.
pub const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Largest key file.
const MAX_KEY_FILE_BYTES: u64 = 256;
/// Name of the expiry record inside the folder of an engagement.
pub const EXPIRY_FILE: &str = "expiry";
/// Far above an id line and one short record.
const MAX_EXPIRY_BYTES: u64 = 1024;
pub(crate) const SALT_LEN: usize = 32;

/// Why a store call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The log or a key failed a check in `core::state`.
    State(StateError),
    /// The log has records and the salt is gone.
    KeyMissing,
    /// The salt file does not hold exactly 32 bytes. Nothing is repaired. The operator purges
    /// the engagement and starts it again (a log with records is lost with it).
    SaltDamaged,
    /// The last line of the log has no line feed: a torn write. An append would fuse the new
    /// record to that line and break both, so the writer refuses until an operator looks.
    TornTail,
    /// Another writer or a purge holds the log.
    Locked,
    TooLarge,
    /// No random bytes.
    Entropy,
    /// A key file, salt, log or folder is a link, or not a regular file or folder.
    NotRegular,
    /// Every user can write the key file.
    KeyFileWritable,
    Io(std::io::ErrorKind),
}

impl StoreError {
    pub const fn code(self) -> &'static str {
        match self {
            StoreError::State(e) => e.kind.code(),
            StoreError::KeyMissing => "state_key_missing",
            StoreError::SaltDamaged => "state_salt_damaged",
            StoreError::TornTail => "state_torn_tail",
            StoreError::Locked => "state_locked",
            StoreError::TooLarge => "state_too_large",
            StoreError::Entropy => "state_entropy",
            StoreError::NotRegular => "state_not_regular_file",
            StoreError::KeyFileWritable => "state_key_file_writable",
            StoreError::Io(_) => "state_io",
        }
    }
}

impl From<StateError> for StoreError {
    fn from(e: StateError) -> Self {
        StoreError::State(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e.kind())
    }
}

/// The root key from a secret file: 64 lowercase hex characters, one trailing line feed allowed.
/// A link or a file that is not a regular file is refused, and so is a file that every user can
/// write. A file that others can read (mode 0444, as Docker secrets often are) is accepted: the
/// container, not the file mode, keeps other users out.
pub fn load_root_key(path: &Path) -> Result<RootKey, StoreError> {
    let bad = StateError::new(ErrorKind::BadKey, None);
    check_plain_before(path, false)?;
    let file = File::open(path)?;
    let meta = check_plain_after(&file, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return Err(StoreError::KeyFileWritable);
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let mut buf = Zeroizing::new(Vec::new());
    let read = file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if read as u64 > MAX_KEY_FILE_BYTES {
        return Err(bad.into());
    }
    let text = std::str::from_utf8(&buf).map_err(|_| bad)?;
    Ok(RootKey::from_hex(text)?)
}

pub(crate) fn engagement_dir(root: &Path, id: &Id) -> PathBuf {
    let digest = Digest::sha256(format!("onion-researcher/state/dir/{}", id.as_str()).as_bytes());
    root.join(format!("e-{}", &digest.to_hex()[..32]))
}

/// Before opening `path`: a link, or a file or folder of the wrong kind, is refused. A missing
/// path passes (the open reports it). Opening a pipe would block, so this runs first.
pub(crate) fn check_plain_before(path: &Path, dir: bool) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || (dir && !m.is_dir()) || (!dir && !m.is_file()) => {
            Err(StoreError::NotRegular)
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// After opening `path`: the handle is still the regular file that the path names now. This
/// catches a swap between the check and the open. Returns the handle's metadata.
pub(crate) fn check_plain_after(file: &File, path: &Path) -> Result<Metadata, StoreError> {
    let opened = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !opened.is_file() || !named.is_file() || !same_file(&opened, &named) {
        return Err(StoreError::NotRegular);
    }
    Ok(opened)
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &Metadata, _: &Metadata) -> bool {
    true
}

/// The log as text. A last line without its line feed stays, and `core::state` rejects a cut
/// one as malformed.
fn read_log(path: &Path, max: u64) -> Result<Option<String>, StoreError> {
    check_plain_before(path, false)?;
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_plain_after(&file, path)?;
    read_all(&mut file, max).map(Some)
}

/// Reads at most `max` bytes. One more byte is read, to tell "exactly `max`" from "more".
pub(crate) fn read_all(file: &mut File, max: u64) -> Result<String, StoreError> {
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(StoreError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| StateError::new(ErrorKind::Malformed, None).into())
}

pub(crate) fn log_lines(text: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = text.split('\n').collect();
    // A log that ends in a line feed gives one empty piece at the end. Anything else is a line.
    if parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

pub(crate) fn read_salt(dir: &Path) -> Result<Option<Salt>, StoreError> {
    let path = dir.join("salt");
    check_plain_before(&path, false)?;
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_plain_after(&file, &path)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(SALT_LEN as u64 + 1).read_to_end(&mut bytes)?;
    <[u8; SALT_LEN]>::try_from(bytes.as_slice())
        .map(|a| Some(Salt::from_bytes(a)))
        .map_err(|_| StoreError::SaltDamaged)
}

/// Read-only access. It never creates, locks or writes a file.
#[derive(Clone, Debug)]
pub struct StateReader {
    root: PathBuf,
    max_log_bytes: u64,
}

impl StateReader {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        StateReader {
            root: root.into(),
            max_log_bytes: MAX_LOG_BYTES,
        }
    }

    /// Lowers the size cap. It cannot go above [`MAX_LOG_BYTES`]. For tests and small volumes.
    #[must_use]
    pub fn with_max_log_bytes(mut self, bytes: u64) -> Self {
        self.max_log_bytes = bytes.min(MAX_LOG_BYTES);
        self
    }

    /// The state folder this reader was made for.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The keys of one engagement, derived from its salt, or `None` when it has none yet. Reads
    /// only: the salt is never made here. `onion_monitor_findings` uses them to name a source
    /// by the same keyed hash that the watcher wrote.
    pub fn keys(&self, root_key: &RootKey, id: &Id) -> Result<Option<EngagementKeys>, StoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        match read_salt(&dir)? {
            Some(salt) => Ok(Some(EngagementKeys::derive(root_key, &salt, id)?)),
            None => Ok(None),
        }
    }

    /// The engagement folders of the state volume (`e-` and 32 hex characters), sorted. Other
    /// names are not ours. A missing volume has none.
    pub fn engagement_dirs(&self) -> Result<Vec<PathBuf>, StoreError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let ours = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("e-"))
                .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            if ours {
                out.push(entry.path());
            }
        }
        out.sort();
        Ok(out)
    }

    /// The expiry record of the folder `dir`, and the id of its engagement. `None` when the
    /// folder has no record. The record counts only when it opens with the keys of the named id
    /// and this folder's salt, and the folder is the one of that id. Anything else is an error.
    pub fn expiry(
        &self,
        root_key: &RootKey,
        dir: &Path,
    ) -> Result<Option<(Id, Expiry)>, StoreError> {
        check_plain_before(dir, true)?;
        let Some(text) = read_log(&dir.join(EXPIRY_FILE), MAX_EXPIRY_BYTES)? else {
            return Ok(None);
        };
        let bad = || StoreError::State(StateError::new(ErrorKind::Malformed, None));
        let lines = log_lines(&text);
        let [name, sealed] = lines[..] else {
            return Err(bad());
        };
        let id = Id::new(name).ok_or_else(bad)?;
        if engagement_dir(&self.root, &id) != dir {
            return Err(bad());
        }
        let salt = read_salt(dir)?.ok_or(StoreError::KeyMissing)?;
        let keys = EngagementKeys::derive(root_key, &salt, &id)?;
        let (_, records) = open(&keys, [sealed], None)?;
        let expiry = records
            .first()
            .and_then(|r| Expiry::decode(&r.payload))
            .ok_or_else(bad)?;
        Ok(Some((id, expiry)))
    }

    /// Every record of one engagement, checked in full. An engagement with no log reads as
    /// empty. With an `anchor`, a cut or rolled back log is an error.
    pub fn read(
        &self,
        root_key: &RootKey,
        id: &Id,
        anchor: Option<&Head>,
    ) -> Result<(Head, Vec<onion_researcher_core::state::Record>), StoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        let text = read_log(&dir.join("log"), self.max_log_bytes)?.unwrap_or_default();
        let lines = log_lines(&text);
        if lines.is_empty() {
            return Ok((verify_chain([], anchor)?, Vec::new()));
        }
        let salt = read_salt(&dir)?.ok_or(StoreError::KeyMissing)?;
        let keys = EngagementKeys::derive(root_key, &salt, id)?;
        Ok(open(&keys, lines, anchor)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code of the store is in the next_step table: `onion_monitor_findings` shows it as
    /// the reason of a `state_unavailable` result.
    #[test]
    fn every_store_error_has_a_next_step_entry() {
        use onion_researcher_core::next_step;
        for e in [
            StoreError::KeyMissing,
            StoreError::SaltDamaged,
            StoreError::TornTail,
            StoreError::Locked,
            StoreError::TooLarge,
            StoreError::Entropy,
            StoreError::NotRegular,
            StoreError::KeyFileWritable,
            StoreError::Io(std::io::ErrorKind::NotFound),
        ] {
            assert!(next_step::for_reason(e.code()).is_some(), "{}", e.code());
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("onion-plain-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_check_before_the_open_knows_files_folders_and_links() {
        let d = scratch("before");
        let file = d.join("f");
        fs::write(&file, "x").unwrap();
        // A missing path passes: the open reports it.
        assert!(check_plain_before(&d.join("none"), false).is_ok());
        assert!(check_plain_before(&d.join("none"), true).is_ok());
        assert!(check_plain_before(&file, false).is_ok());
        assert!(check_plain_before(&d, true).is_ok());
        assert_eq!(check_plain_before(&file, true), Err(StoreError::NotRegular));
        assert_eq!(check_plain_before(&d, false), Err(StoreError::NotRegular));
        #[cfg(unix)]
        {
            let link = d.join("l");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(
                check_plain_before(&link, false),
                Err(StoreError::NotRegular)
            );
            let dir_link = d.join("dl");
            std::os::unix::fs::symlink(&d, &dir_link).unwrap();
            assert_eq!(
                check_plain_before(&dir_link, true),
                Err(StoreError::NotRegular)
            );
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_handle_must_be_the_file_that_the_path_names() {
        let d = scratch("after");
        let (a, b) = (d.join("a"), d.join("b"));
        fs::write(&a, "a").unwrap();
        fs::write(&b, "b").unwrap();
        let handle = File::open(&a).unwrap();
        assert!(check_plain_after(&handle, &a).is_ok());
        // Another file took the name after the open: the swap that the second check is for.
        assert!(matches!(
            check_plain_after(&handle, &b),
            Err(StoreError::NotRegular)
        ));
        #[cfg(unix)]
        {
            let link = d.join("l");
            std::os::unix::fs::symlink(&a, &link).unwrap();
            assert!(matches!(
                check_plain_after(&handle, &link),
                Err(StoreError::NotRegular)
            ));
        }
        let folder = File::open(&d).unwrap();
        assert!(matches!(
            check_plain_after(&folder, &d),
            Err(StoreError::NotRegular)
        ));
        fs::remove_dir_all(&d).unwrap();
    }
}
