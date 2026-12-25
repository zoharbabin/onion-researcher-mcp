//! The write side of the watcher state (plan 12, task P5-1). Read `state_store.rs` first.
//!
//! Only the `watch` container may name [`StateWriter`]. The MCP server must not, and it cannot
//! write the volume (read-only mount, P5-4).
//!
//! The source scan for invariant 10 skips this whole file. What keeps the MCP server from
//! writing is that it never names this type (`state_store_writer_is_named_only_here`) and the
//! read-only mount.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use onion_researcher_core::grading::Id;
use onion_researcher_core::retention::{self, Expiry};
use onion_researcher_core::state::{
    Appender, ENTROPY_LEN, EngagementKeys, Head, MAX_PAYLOAD, RootKey, Salt, open, sealed_line_len,
};

use crate::hex::random_array;
use crate::index_store::{INDEX_FILE, MAX_INDEX_FILE_BYTES};
use crate::state_store::{
    EXPIRY_FILE, MAX_LOG_BYTES, SALT_LEN, StoreError, check_plain_after, check_plain_before,
    engagement_dir, log_lines, read_all, read_salt,
};

/// Largest outbox file. Past it, new lines are refused and the operator empties or purges it.
pub const MAX_OUTBOX_BYTES: u64 = 16 * 1024 * 1024;
/// Name of the outbox file inside the folder of an engagement.
pub const OUTBOX_FILE: &str = "outbox.jsonl";
/// The temporary file of [`StateWriter::replace_index`], renamed over the index when complete.
const INDEX_TMP: &str = "index.tmp";
const OUTBOX_TMP: &str = "outbox.tmp";
const EXPIRY_TMP: &str = "expiry.tmp";
/// A purge renames the folder of an engagement from `e-` to this prefix before it destroys
/// anything, so a purge that was cut short can be finished.
const PURGING: &str = "p-";

/// The only type that writes. The `watch` service builds it. The MCP server must not.
#[derive(Clone, Debug)]
pub struct StateWriter {
    root: PathBuf,
    max_log_bytes: u64,
    max_outbox_bytes: u64,
    max_index_bytes: u64,
}

impl StateWriter {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        StateWriter {
            root: root.into(),
            max_log_bytes: MAX_LOG_BYTES,
            max_outbox_bytes: MAX_OUTBOX_BYTES,
            max_index_bytes: MAX_INDEX_FILE_BYTES,
        }
    }

    /// Lowers the size cap. It cannot go above [`MAX_LOG_BYTES`]. For tests and small volumes.
    #[must_use]
    pub fn with_max_log_bytes(mut self, bytes: u64) -> Self {
        self.max_log_bytes = bytes.min(MAX_LOG_BYTES);
        self
    }

    /// Lowers the outbox cap. It cannot go above [`MAX_OUTBOX_BYTES`]. For tests.
    #[must_use]
    pub fn with_max_outbox_bytes(mut self, bytes: u64) -> Self {
        self.max_outbox_bytes = bytes.min(MAX_OUTBOX_BYTES);
        self
    }

    /// Whether an index of `plain_len` bytes (`Index::to_bytes`) seals to a file within the cap,
    /// so a caller can make room before it calls [`StateWriter::replace_index`].
    pub fn index_fits(&self, plain_len: usize) -> bool {
        index_file_len(plain_len) <= self.max_index_bytes
    }

    /// Lowers the cap of the saved index file. It cannot go above [`MAX_INDEX_FILE_BYTES`]. For
    /// tests.
    #[must_use]
    pub fn with_max_index_bytes(mut self, bytes: u64) -> Self {
        self.max_index_bytes = bytes.min(MAX_INDEX_FILE_BYTES);
        self
    }

    /// Adds one record. The whole log is read and checked first (also against `anchor`), so a
    /// wrong key, a changed log or a torn line stops the write. A log whose last line has no
    /// line feed is refused with `state_torn_tail`: the writer never repairs a log. Returns the
    /// new head. Appends are serialized by a lock on the log file, and so is a purge.
    pub fn append(
        &self,
        root_key: &RootKey,
        id: &Id,
        payload: &[u8],
        anchor: Option<&Head>,
    ) -> Result<Head, StoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        create_private_dir(&dir)?;
        let log = dir.join("log");
        check_plain_before(&log, false)?;
        let mut file = open_log(&log)?;
        check_written(&file, &log)?;
        lock(&file)?;
        let text = read_all(&mut file, self.max_log_bytes)?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(StoreError::TornTail);
        }
        let existing = log_lines(&text);
        let salt = match read_salt(&dir)? {
            Some(s) => s,
            None if existing.is_empty() => self.create_salt(&dir)?,
            None => return Err(StoreError::KeyMissing),
        };
        let keys = EngagementKeys::derive(root_key, &salt, id)?;
        let (head, _) = open(&keys, existing, anchor)?;
        let entropy = random_array().map_err(|_| StoreError::Entropy)?;
        let mut appender = Appender::new(head);
        let mut line = appender.seal(&keys, entropy, payload)?;
        if text.len() as u64 + line.len() as u64 + 1 > self.max_log_bytes {
            return Err(StoreError::TooLarge);
        }
        line.push('\n');
        let before = text.len() as u64;
        if let Err(e) = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_data())
        {
            // Put the file back, so a failed write leaves no torn line behind.
            let _ = file.set_len(before);
            return Err(e.into());
        }
        Ok(appender.head())
    }

    /// The keys of an engagement. The first call for a new engagement creates its folder and its
    /// salt, so the keys exist before the first record. A folder that has records and no salt is
    /// refused (`state_key_missing`): the salt is never made again. A wrong root key is not seen
    /// here. It shows on the first read or append.
    pub fn engagement_keys(
        &self,
        root_key: &RootKey,
        id: &Id,
    ) -> Result<EngagementKeys, StoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        create_private_dir(&dir)?;
        let salt = match read_salt(&dir)? {
            Some(s) => s,
            None => {
                let log = dir.join("log");
                check_plain_before(&log, false)?;
                match fs::metadata(&log) {
                    Ok(m) if m.len() > 0 => return Err(StoreError::KeyMissing),
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                self.create_salt(&dir)?
            }
        };
        Ok(EngagementKeys::derive(root_key, &salt, id)?)
    }

    /// Adds one line to the outbox of an engagement: `outbox.jsonl` in its folder, so a purge
    /// removes it with the log. `line` must not hold a line feed. The file is plain text, not
    /// sealed. It never grows past [`MAX_OUTBOX_BYTES`] (`state_too_large`). A failed write is
    /// cut back, so no torn line stays. `state_locked` while another append or a trim has the
    /// file, also when a trim replaced it under this call: the caller tries again.
    pub fn append_outbox(&self, id: &Id, line: &[u8]) -> Result<(), StoreError> {
        self.append_outbox_with(id, line, || {})
    }

    /// `before_lock` runs between the open and the lock: a test replaces the file there.
    fn append_outbox_with(
        &self,
        id: &Id,
        line: &[u8],
        before_lock: impl FnOnce(),
    ) -> Result<(), StoreError> {
        if line.contains(&b'\n') {
            return Err(StoreError::Io(std::io::ErrorKind::InvalidInput));
        }
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        create_private_dir(&dir)?;
        let path = dir.join(OUTBOX_FILE);
        check_plain_before(&path, false)?;
        let mut file = open_log(&path)?;
        before_lock();
        lock(&file)?;
        // A trim may have replaced the file since the open. A link or another kind of file at
        // the path is refused by the next call, before its open.
        check_plain_after(&file, &path).map_err(|e| match e {
            StoreError::NotRegular => StoreError::Locked,
            e => e,
        })?;
        check_written(&file, &path)?;
        let before = file.metadata()?.len();
        if before + line.len() as u64 + 1 > self.max_outbox_bytes {
            return Err(StoreError::TooLarge);
        }
        let mut out = Vec::with_capacity(line.len() + 1);
        out.extend_from_slice(line);
        out.push(b'\n');
        if let Err(e) = file.write_all(&out).and_then(|()| file.sync_data()) {
            let _ = file.set_len(before);
            return Err(e.into());
        }
        Ok(())
    }

    /// Replaces the saved local index of an engagement with `index_bytes` (`Index::to_bytes`):
    /// [`StateWriter::lock_index`], then [`IndexLock::replace`]. It does not read the old file.
    /// A caller that adds to the old index or takes from it keeps the lock over the read and the
    /// write (`watch::Store::update_index`).
    pub fn replace_index(
        &self,
        root_key: &RootKey,
        id: &Id,
        index_bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.lock_index(root_key, id)?.replace(index_bytes)
    }

    /// Takes the lock of the log, so it fails with `state_locked` while another writer or a
    /// purge holds it. The log is read and checked first, so a wrong key stops the write (as in
    /// [`StateWriter::append`]). The salt is made if it is not there yet.
    pub fn lock_index(&self, root_key: &RootKey, id: &Id) -> Result<IndexLock<'_>, StoreError> {
        let (keys, dir, log) = self.lock_checked(root_key, id)?;
        Ok(IndexLock {
            writer: self,
            keys,
            dir,
            _log: log,
        })
    }

    /// Replaces the expiry record of an engagement, the file `expiry`: its id in clear text,
    /// then `expiry` sealed with the keys of the engagement. The same checks and the same lock as
    /// [`StateWriter::replace_index`], so a wrong key never writes over a record or a log.
    ///
    /// Returns `false` and writes nothing for a first record over an empty log in a folder that
    /// holds other data: nothing there shows that the key is the one that wrote the data.
    pub fn write_expiry(
        &self,
        root_key: &RootKey,
        id: &Id,
        expiry: Expiry,
    ) -> Result<bool, StoreError> {
        let (keys, dir, guard) = self.lock_checked(root_key, id)?;
        if guard.metadata()?.len() == 0 && !has_record(&dir)? && holds_data(&dir)? {
            return Ok(false);
        }
        let entropy = random_array().map_err(|_| StoreError::Entropy)?;
        let line = Appender::new(Head::EMPTY).seal(&keys, entropy, &expiry.encode())?;
        let text = format!("{}\n{line}\n", id.as_str());
        let result = replace(&dir, EXPIRY_TMP, EXPIRY_FILE, None, |file| {
            Ok(file.write_all(text.as_bytes())?)
        });
        drop(guard);
        result.map(|()| true)
    }

    /// The keys and folder of an engagement, with its log locked and checked against the key.
    fn lock_checked(
        &self,
        root_key: &RootKey,
        id: &Id,
    ) -> Result<(EngagementKeys, PathBuf, File), StoreError> {
        let keys = self.engagement_keys(root_key, id)?;
        let dir = engagement_dir(&self.root, id);
        let log = dir.join("log");
        check_plain_before(&log, false)?;
        let mut guard = open_log(&log)?;
        check_written(&guard, &log)?;
        lock(&guard)?;
        let text = read_all(&mut guard, self.max_log_bytes)?;
        let existing = log_lines(&text);
        if !existing.is_empty() {
            open(&keys, existing, None)?;
        }
        Ok((keys, dir, guard))
    }

    /// Removes the outbox lines older than `first_kept_day` and returns how many went. The file
    /// is replaced whole and keeps its mode, so a failure leaves it as it was. The temporary
    /// files that a crash left go too. The log is not changed.
    ///
    /// `proceed` is asked under the lock of the log, before anything goes. `false` changes
    /// nothing.
    pub fn trim_outbox(
        &self,
        id: &Id,
        first_kept_day: u32,
        proceed: impl FnOnce() -> bool,
    ) -> Result<usize, StoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        let _log = lock_log(&dir)?;
        if !proceed() {
            return Ok(0);
        }
        // A temporary file may hold old data. Its writers hold this lock, so none is in use.
        for tmp in [OUTBOX_TMP, INDEX_TMP, EXPIRY_TMP] {
            match fs::remove_file(dir.join(tmp)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let path = dir.join(OUTBOX_FILE);
        check_plain_before(&path, false)?;
        let mut file = match OpenOptions::new().read(true).open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        check_written(&file, &path)?;
        lock(&file)?;
        let text = read_all(&mut file, MAX_OUTBOX_BYTES)?;
        let Some((kept, removed)) = retention::trim_outbox(&text, first_kept_day) else {
            return Ok(0);
        };
        let mode = mode_of(&file.metadata()?);
        replace(&dir, OUTBOX_TMP, OUTBOX_FILE, mode, |tmp| {
            Ok(tmp.write_all(kept.as_bytes())?)
        })?;
        Ok(removed)
    }

    /// Refuses (`state_not_regular_file`) a folder that holds anything but regular files with one
    /// name each. Retention deletes nothing in such a folder.
    pub fn check_folder(&self, id: &Id) -> Result<(), StoreError> {
        let dir = engagement_dir(&self.root, id);
        check_plain_before(&dir, true)?;
        for entry in fs::read_dir(&dir)? {
            let meta = fs::symlink_metadata(entry?.path())?;
            if !meta.is_file() || link_count(&meta) != 1 {
                return Err(StoreError::NotRegular);
            }
        }
        Ok(())
    }

    fn write_index_file(
        &self,
        keys: &EngagementKeys,
        file: &mut File,
        index_bytes: &[u8],
    ) -> Result<(), StoreError> {
        let mut appender = Appender::new(Head::EMPTY);
        let mut written: u64 = 0;
        let mut out = std::io::BufWriter::new(file);
        for part in index_bytes.chunks(MAX_PAYLOAD) {
            let entropy: [u8; ENTROPY_LEN] = random_array().map_err(|_| StoreError::Entropy)?;
            let mut line = appender.seal(keys, entropy, part)?;
            line.push('\n');
            written += line.len() as u64;
            if written > self.max_index_bytes {
                return Err(StoreError::TooLarge);
            }
            out.write_all(line.as_bytes())?;
        }
        out.flush()?;
        Ok(())
    }

    fn create_salt(&self, dir: &Path) -> Result<Salt, StoreError> {
        let bytes: [u8; SALT_LEN] = random_array().map_err(|_| StoreError::Entropy)?;
        let mut file = create_new_private(&dir.join("salt"))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(Salt::from_bytes(bytes))
    }

    /// Destroys the engagement's salt, then its log. Explicit and separate from `append`.
    /// Returns `false` when there was nothing to remove. A second call is a no-op. It takes the
    /// same lock as `append` and fails with `state_locked` while a writer holds it. It refuses a
    /// salt, log or folder that is a link. The records are unreadable once the salt is gone,
    /// even with a copy of the log and the root key. A copy of the salt (a volume backup) keeps
    /// them readable: the operator removes backups.
    ///
    /// The folder is renamed first. A purge that stops after that is finished by
    /// [`StateWriter::finish_purges`] or by another call for the same id.
    pub fn purge(&self, id: &Id) -> Result<bool, StoreError> {
        // What an earlier purge of this id left goes also when the engagement has no folder.
        let finished = finish_purge(&self.parked(&engagement_dir(&self.root, id)))?;
        Ok(self.purge_if(id, || true)? || finished)
    }

    /// [`StateWriter::purge`], asked under the lock of the log: `proceed` returns `false` and
    /// the engagement stays. `true` only when the folder of the engagement itself went.
    pub fn purge_if(&self, id: &Id, proceed: impl FnOnce() -> bool) -> Result<bool, StoreError> {
        let dir = engagement_dir(&self.root, id);
        match fs::symlink_metadata(&dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        check_plain_before(&dir, true)?;
        // Held until the folder is gone.
        let _guard = lock_log(&dir)?;
        // A salt that cannot be wiped stops the purge before the folder gets its other name.
        let salt = dir.join("salt");
        check_plain_before(&salt, false)?;
        // Opened for writing: a salt that may only be read is refused here too.
        match OpenOptions::new().write(true).open(&salt) {
            Ok(f) => check_written(&f, &salt)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        if !proceed() {
            return Ok(false);
        }
        let parked = self.parked(&dir);
        // Left by an earlier purge of this id. It goes first, so the name is free.
        finish_purge(&parked)?;
        fs::rename(&dir, &parked)?;
        File::open(&self.root)?.sync_all()?;
        destroy(&parked)?;
        Ok(true)
    }

    /// Finishes every purge that stopped half way: each was decided before its folder got the
    /// `p-` name. Returns how many folders went, and why the others stayed.
    pub fn finish_purges(&self) -> (usize, Vec<StoreError>) {
        let (mut gone, mut failed) = (0, Vec::new());
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, failed),
            Err(e) => return (0, vec![e.into()]),
        };
        for entry in entries {
            let result = entry.map_err(StoreError::from).and_then(|entry| {
                let ours = entry
                    .file_name()
                    .to_str()
                    .and_then(|n| n.strip_prefix(PURGING))
                    .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()));
                if ours {
                    finish_purge(&entry.path())
                } else {
                    Ok(false)
                }
            });
            match result {
                Ok(done) => gone += usize::from(done),
                Err(e) => failed.push(e),
            }
        }
        (gone, failed)
    }

    /// The name that the folder `dir` has while it is destroyed.
    fn parked(&self, dir: &Path) -> PathBuf {
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let hash = name.strip_prefix("e-").unwrap_or(name);
        self.root.join(format!("{PURGING}{hash}"))
    }
}

/// The exclusive use of the index of one engagement, held while this lives.
pub struct IndexLock<'a> {
    writer: &'a StateWriter,
    keys: EngagementKeys,
    dir: PathBuf,
    _log: File,
}

impl IndexLock<'_> {
    /// Replaces the index file with `index_bytes`, sealed in records of its own (plan 10.4, task
    /// P5-7). The records go to `index.tmp`, which is flushed and then renamed over `index`, so
    /// a reader sees the old file or the new one and never half of one. A failure leaves the old
    /// file as it was and removes the temporary file. The file never grows past
    /// [`MAX_INDEX_FILE_BYTES`] (`state_too_large`): the reader refuses a bigger one.
    pub fn replace(&self, index_bytes: &[u8]) -> Result<(), StoreError> {
        replace(&self.dir, INDEX_TMP, INDEX_FILE, None, |file| {
            self.writer.write_index_file(&self.keys, file, index_bytes)
        })
    }
}

/// Destroys a folder that has its purge name. `false` when it is not there.
fn finish_purge(parked: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(parked) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    check_plain_before(parked, true)?;
    let _guard = lock_log(parked)?;
    destroy(parked)?;
    Ok(true)
}

/// Overwrites and removes the salt, then removes the folder.
fn destroy(dir: &Path) -> Result<(), StoreError> {
    let salt = dir.join("salt");
    check_plain_before(&salt, false)?;
    match OpenOptions::new().write(true).open(&salt) {
        Ok(mut f) => {
            check_written(&f, &salt)?;
            // Best effort. A flash or copy-on-write disk may keep the old blocks.
            f.write_all(&[0u8; SALT_LEN])?;
            f.sync_all()?;
            fs::remove_file(&salt)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

/// Whether the folder has an expiry record, readable or not.
fn has_record(dir: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(dir.join(EXPIRY_FILE)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Whether the folder holds anything beside the salt, the log and a half-written record.
fn holds_data(dir: &Path) -> Result<bool, StoreError> {
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if !["salt", "log", EXPIRY_TMP].iter().any(|n| name == *n) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The lock of the log of the folder `dir`, held while the handle lives. `None` when there is no
/// log. The log is opened for reading only: a second name of it is not changed.
fn lock_log(dir: &Path) -> Result<Option<File>, StoreError> {
    let log = dir.join("log");
    check_plain_before(&log, false)?;
    match OpenOptions::new().read(true).open(&log) {
        Ok(f) => {
            check_plain_after(&f, &log)?;
            lock(&f)?;
            Ok(Some(f))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Replaces `dir/name` with what `fill` writes. It goes to `dir/tmp`, which is flushed and then
/// renamed over the file, so a reader sees the old file or the new one. A failure leaves the old
/// file and removes the temporary one. The new file has `mode`, or 0600, minus the umask.
fn replace(
    dir: &Path,
    tmp: &str,
    name: &str,
    mode: Option<u32>,
    fill: impl FnOnce(&mut File) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let path = dir.join(name);
    let tmp = dir.join(tmp);
    check_plain_before(&path, false)?;
    check_plain_before(&tmp, false)?;
    let write = || -> Result<(), StoreError> {
        // Cut only after the check: a path swapped for a link between the checks must not cut
        // the file it points to.
        let mut options = OpenOptions::new();
        private(options.write(true).create(true).truncate(false));
        if let Some(mode) = mode {
            with_mode(&mut options, mode);
        }
        let mut file = options.open(&tmp)?;
        check_written(&file, &tmp)?;
        file.set_len(0)?;
        fill(&mut file)?;
        file.sync_all()?;
        fs::rename(&tmp, &path)?;
        // The rename is in the folder, so the folder is flushed too.
        File::open(dir)?.sync_all()?;
        Ok(())
    };
    let result = write();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// [`check_plain_after`], and the file has one name only. A second hard link passes the type
/// and inode checks, and a write, an append or a cut through this name would change the other
/// file too, so the writer refuses it (`state_not_regular_file`). The link count comes from the
/// open handle, so no swap can slip in between.
fn check_written(file: &File, path: &Path) -> Result<(), StoreError> {
    let opened = check_plain_after(file, path)?;
    if link_count(&opened) != 1 {
        return Err(StoreError::NotRegular);
    }
    Ok(())
}

#[cfg(unix)]
fn link_count(m: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    m.nlink()
}

#[cfg(not(unix))]
fn link_count(_: &std::fs::Metadata) -> u64 {
    1
}

/// Size of the sealed index file for `plain_len` bytes: one line per record of
/// [`MAX_PAYLOAD`] bytes, the last one shorter, each with its line feed.
fn index_file_len(plain_len: usize) -> u64 {
    let line = |payload: usize| sealed_line_len(payload) as u64 + 1;
    let (full, rest) = (plain_len / MAX_PAYLOAD, plain_len % MAX_PAYLOAD);
    full as u64 * line(MAX_PAYLOAD) + if rest > 0 { line(rest) } else { 0 }
}

fn lock(file: &File) -> Result<(), StoreError> {
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => StoreError::Locked,
        std::fs::TryLockError::Error(e) => e.into(),
    })
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn private(opts: &mut OpenOptions) -> &mut OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600)
}

#[cfg(not(unix))]
fn private(opts: &mut OpenOptions) -> &mut OpenOptions {
    opts
}

/// The mode a new file is made with. The watcher changes no mode afterwards: its seccomp profile
/// has no `chmod`.
#[cfg(unix)]
fn with_mode(opts: &mut OpenOptions, mode: u32) {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(mode);
}

#[cfg(not(unix))]
fn with_mode(_: &mut OpenOptions, _: u32) {}

#[cfg(unix)]
fn mode_of(m: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_: &std::fs::Metadata) -> Option<u32> {
    None
}

fn open_log(path: &Path) -> std::io::Result<File> {
    private(OpenOptions::new().read(true).append(true).create(true)).open(path)
}

fn create_new_private(path: &Path) -> std::io::Result<File> {
    private(OpenOptions::new().write(true).create_new(true)).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("onion-writer-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn root() -> RootKey {
        RootKey::from_bytes([9; 32])
    }

    /// The size known before the seal is the size written: across the record boundary, and
    /// `index_fits` says yes up to the exact byte and no one byte past it.
    #[test]
    fn the_index_file_size_is_known_before_the_write() {
        let id = Id::new("eng-size").unwrap();
        for len in [
            1,
            2,
            MAX_PAYLOAD - 1,
            MAX_PAYLOAD,
            MAX_PAYLOAD + 1,
            3 * MAX_PAYLOAD + 5,
        ] {
            let dir = scratch(&format!("size-{len}"));
            let w = StateWriter::new(&dir);
            w.replace_index(&root(), &id, &vec![3u8; len]).unwrap();
            let got = fs::metadata(engagement_dir(&dir, &id).join(INDEX_FILE))
                .unwrap()
                .len();
            assert_eq!(index_file_len(len), got, "len={len}");
            assert!(
                StateWriter::new(&dir)
                    .with_max_index_bytes(got)
                    .index_fits(len)
            );
            assert!(
                !StateWriter::new(&dir)
                    .with_max_index_bytes(got - 1)
                    .index_fits(len)
            );
            fs::remove_dir_all(&dir).unwrap();
        }
        assert_eq!(index_file_len(0), 0);
    }

    #[test]
    fn the_index_file_cap_is_96_mib_and_cannot_be_raised() {
        assert_eq!(MAX_INDEX_FILE_BYTES, 96 * 1024 * 1024);
        let w = StateWriter::new("x");
        assert_eq!(w.max_index_bytes, 100_663_296);
        assert_eq!(
            w.with_max_index_bytes(u64::MAX).max_index_bytes,
            100_663_296
        );
        assert_eq!(
            StateWriter::new("x")
                .with_max_index_bytes(10)
                .max_index_bytes,
            10
        );
    }

    fn id() -> Id {
        Id::new("eng-w").unwrap()
    }

    #[test]
    fn engagement_keys_make_the_salt_once_and_give_the_same_keys_again() {
        let d = scratch("keys");
        let w = StateWriter::new(&d);
        let a = w.engagement_keys(&root(), &id()).unwrap();
        let salt = fs::read(engagement_dir(&d, &id()).join("salt")).unwrap();
        assert_eq!(salt.len(), SALT_LEN);
        let b = w.engagement_keys(&root(), &id()).unwrap();
        assert_eq!(
            fs::read(engagement_dir(&d, &id()).join("salt")).unwrap(),
            salt
        );
        assert_eq!(a.keyed_hash("x", b"y"), b.keyed_hash("x", b"y"));
        // An empty log file does not stop a first salt.
        let d2 = scratch("keys-empty-log");
        let dir = engagement_dir(&d2, &id());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("log"), b"").unwrap();
        StateWriter::new(&d2)
            .engagement_keys(&root(), &id())
            .unwrap();
        assert!(dir.join("salt").exists());
        // Another engagement gets other keys.
        let other = w
            .engagement_keys(&root(), &Id::new("eng-x").unwrap())
            .unwrap();
        assert_ne!(a.keyed_hash("x", b"y"), other.keyed_hash("x", b"y"));
        fs::remove_dir_all(&d).unwrap();
        fs::remove_dir_all(&d2).unwrap();
    }

    /// A second name of a file is refused before anything is written through it, and the other
    /// file stays byte for byte. With only the type and inode checks, a cut of `index.tmp`
    /// emptied it, an outbox append grew it, and a purge wrote zeros over it. The log case is
    /// also stopped by the check of the log text, unless the other file is a log of this key.
    #[test]
    fn a_hard_link_at_a_file_the_writer_changes_is_refused_and_the_other_file_is_kept() {
        #[cfg(unix)]
        {
            let original = vec![b'v'; 14_000];
            type Write = fn(&StateWriter) -> Result<(), StoreError>;
            let cases: [(&str, Write); 4] = [
                ("index.tmp", |w| {
                    w.replace_index(&root(), &id(), b"index bytes")
                }),
                ("log", |w| {
                    w.append(&root(), &id(), b"two", None).map(|_| ())
                }),
                (OUTBOX_FILE, |w| w.append_outbox(&id(), b"{}")),
                ("salt", |w| w.purge(&id()).map(|_| ())),
            ];
            for (name, write) in cases {
                let d = scratch(&format!("hardlink-{name}"));
                let w = StateWriter::new(&d);
                w.append(&root(), &id(), b"one", None).unwrap();
                w.append_outbox(&id(), b"{}").unwrap();
                let dir = engagement_dir(&d, &id());
                let victim = d.join("victim");
                fs::write(&victim, &original).unwrap();
                let _ = fs::remove_file(dir.join(name));
                fs::hard_link(&victim, dir.join(name)).unwrap();
                assert_eq!(write(&w), Err(StoreError::NotRegular), "{name}");
                assert_eq!(fs::read(&victim).unwrap(), original, "{name}");
                fs::remove_dir_all(&d).unwrap();
            }
        }
    }

    /// A trim renames a new outbox over the old one. An append that had the old file open must
    /// not report a line as written there. It says `state_locked`, so the caller tries again.
    #[test]
    fn an_append_to_an_outbox_that_a_trim_replaced_is_refused() {
        let d = scratch("outbox-race");
        let w = StateWriter::new(&d);
        w.append_outbox(&id(), br#"{"at":86400}"#).unwrap();
        let new = br#"{"at":4000000000}"#;
        let got = w.append_outbox_with(&id(), new, || {
            assert_eq!(w.trim_outbox(&id(), 100, || true), Ok(1));
        });
        assert_eq!(got, Err(StoreError::Locked));
        let path = engagement_dir(&d, &id()).join(OUTBOX_FILE);
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        w.append_outbox(&id(), new).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_log_with_records_and_no_salt_never_gets_a_new_salt() {
        let d = scratch("keys-nosalt");
        let dir = engagement_dir(&d, &id());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("log"), b"abc\n").unwrap();
        let e = StateWriter::new(&d)
            .engagement_keys(&root(), &id())
            .unwrap_err();
        assert_eq!(e, StoreError::KeyMissing);
        assert!(!dir.join("salt").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_linked_folder_or_log_is_refused_by_engagement_keys() {
        #[cfg(unix)]
        {
            let d = scratch("keys-link");
            let target = scratch("keys-link-target");
            std::os::unix::fs::symlink(&target, engagement_dir(&d, &id())).unwrap();
            let e = StateWriter::new(&d)
                .engagement_keys(&root(), &id())
                .unwrap_err();
            assert_eq!(e, StoreError::NotRegular);
            let d2 = scratch("keys-link-log");
            let dir = engagement_dir(&d2, &id());
            fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink(target.join("x"), dir.join("log")).unwrap();
            let e = StateWriter::new(&d2)
                .engagement_keys(&root(), &id())
                .unwrap_err();
            assert_eq!(e, StoreError::NotRegular);
            for p in [d, target, d2] {
                fs::remove_dir_all(&p).unwrap();
            }
        }
    }

    #[test]
    fn the_outbox_gets_whole_lines_and_obeys_its_cap_exactly() {
        let d = scratch("outbox");
        // Each line is 4 bytes and a line feed. The cap allows exactly three.
        let w = StateWriter::new(&d).with_max_outbox_bytes(15);
        for _ in 0..3 {
            w.append_outbox(&id(), b"abcd").unwrap();
        }
        let path = engagement_dir(&d, &id()).join(OUTBOX_FILE);
        assert_eq!(fs::read_to_string(&path).unwrap(), "abcd\nabcd\nabcd\n");
        assert_eq!(w.append_outbox(&id(), b"abcd"), Err(StoreError::TooLarge));
        assert_eq!(
            fs::read_to_string(&path).unwrap().len(),
            15,
            "nothing was added"
        );
        // A shorter line still fits one byte under the cap, and a line that is one over does not.
        let d2 = scratch("outbox-edge");
        let w2 = StateWriter::new(&d2).with_max_outbox_bytes(5);
        w2.append_outbox(&id(), b"abcd").unwrap();
        let d3 = scratch("outbox-over");
        let w3 = StateWriter::new(&d3).with_max_outbox_bytes(4);
        assert_eq!(w3.append_outbox(&id(), b"abcd"), Err(StoreError::TooLarge));
        // The cap cannot be raised past the constant.
        assert_eq!(
            StateWriter::new(&d)
                .with_max_outbox_bytes(u64::MAX)
                .max_outbox_bytes,
            MAX_OUTBOX_BYTES
        );
        for p in [d, d2, d3] {
            fs::remove_dir_all(&p).unwrap();
        }
    }

    #[test]
    fn a_line_feed_inside_an_outbox_line_a_linked_file_and_a_folder_are_refused() {
        let d = scratch("outbox-bad");
        let w = StateWriter::new(&d);
        assert_eq!(
            w.append_outbox(&id(), b"a\nb"),
            Err(StoreError::Io(std::io::ErrorKind::InvalidInput))
        );
        assert!(!engagement_dir(&d, &id()).join(OUTBOX_FILE).exists());
        #[cfg(unix)]
        {
            let dir = engagement_dir(&d, &id());
            fs::create_dir_all(&dir).unwrap();
            let target = d.join("elsewhere");
            fs::write(&target, b"keep\n").unwrap();
            std::os::unix::fs::symlink(&target, dir.join(OUTBOX_FILE)).unwrap();
            assert_eq!(w.append_outbox(&id(), b"abcd"), Err(StoreError::NotRegular));
            assert_eq!(fs::read(&target).unwrap(), b"keep\n");
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_purge_takes_the_outbox_with_the_folder() {
        let d = scratch("outbox-purge");
        let w = StateWriter::new(&d);
        w.engagement_keys(&root(), &id()).unwrap();
        w.append_outbox(&id(), b"abcd").unwrap();
        assert!(w.purge(&id()).unwrap());
        assert!(!engagement_dir(&d, &id()).exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_second_salt_never_replaces_the_first() {
        let dir = std::env::temp_dir().join(format!("onion-salt-once-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let w = StateWriter::new(&dir);
        let first = w.create_salt(&dir).unwrap();
        let on_disk = fs::read(dir.join("salt")).unwrap();
        let again = w.create_salt(&dir).unwrap_err();
        assert_eq!(again, StoreError::Io(std::io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(dir.join("salt")).unwrap(), on_disk);
        assert_eq!(first.as_bytes().as_slice(), on_disk.as_slice());
        fs::remove_dir_all(&dir).unwrap();
    }
}
