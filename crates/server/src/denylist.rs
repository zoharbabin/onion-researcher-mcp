//! The abuse denylist snapshot in the config folder (plan 8.1, control POL-02).
//!
//! No image holds it. The operator runs `scripts/setup.sh`, which writes two files into
//! `<config folder>/denylist/`, mounted read-only:
//!
//! | File | Holds |
//! |---|---|
//! | `denylist.txt` | Ahmia's abuse hash list, one MD5 of a host per line (see `core::denylist`) |
//! | `denylist.meta` | `fetched_at=<Unix seconds>` and `sha256=<64 hex>` of `denylist.txt`, one per line |
//!
//! The server reads both once at start and never writes them. A missing or broken snapshot does
//! not stop the server: it reports the level `untrusted` and the tools add the warning
//! `denylist_untrusted`. In `tag` mode (the default) it then serves with no list. In `block` mode
//! it refuses every tool call ([`Snapshot::blocks_all`]). Error text is a fixed code. It never holds list text.
//! Nothing from the list reaches a result, a log or the audit trail except counts, the time and
//! the SHA-256 of the whole file (never a hash of an entry).

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::{DenylistFact, Digest};
use onion_researcher_core::denylist::{
    DenyList, Level, ListError, MAX_LIST_BYTES, MIN_ENTRIES, Refusal,
};
use onion_researcher_core::policy::DenylistMode;

use crate::hex::sha256;

/// Env var that names the folder with the snapshot.
pub const DIR_ENV: &str = "ONION_DENYLIST_DIR";
/// The folder of the snapshot inside the config folder.
pub const SUBDIR: &str = "denylist";
pub const LIST_FILE: &str = "denylist.txt";
pub const META_FILE: &str = "denylist.meta";
/// The `meta` file is two short lines. Anything larger is not one.
const MAX_META_BYTES: usize = 512;

/// The folder of the snapshot: `env_value` (`ONION_DENYLIST_DIR`) when it is set and not empty,
/// else `denylist` inside the config folder.
pub fn dir(env_value: Option<OsString>, config_dir: &Path) -> PathBuf {
    match env_value {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => config_dir.join(SUBDIR),
    }
}

/// Why a snapshot was not loaded. Only a fixed code, never file text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    /// A file is absent.
    Missing,
    Unreadable,
    /// `denylist.meta` is not `fetched_at=<digits>` and `sha256=<64 hex>`.
    MetaInvalid,
    /// The SHA-256 of `denylist.txt` is not the one in `denylist.meta`.
    HashMismatch,
    /// `core::denylist` refused the list (too large, too many entries, a bad line).
    ListInvalid(ListError),
}

impl LoadError {
    pub fn code(self) -> &'static str {
        match self {
            LoadError::Missing => "denylist_missing",
            LoadError::Unreadable => "denylist_unreadable",
            LoadError::MetaInvalid => "denylist_meta_invalid",
            LoadError::HashMismatch => "denylist_hash_mismatch",
            LoadError::ListInvalid(_) => "denylist_list_invalid",
        }
    }
}

/// The list and its facts. Counts only: entries, the time, the level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    /// A snapshot is loaded.
    pub loaded: bool,
    /// `untrusted` when nothing is loaded.
    pub level: Level,
    pub entries: usize,
    pub fetched_at: Option<u64>,
    /// Whole days since `fetched_at`. `None` when nothing is loaded.
    pub age_days: Option<u64>,
    /// SHA-256 of the list file, as the meta file states it and the load checked it.
    pub sha256: Option<Digest>,
}

/// Warning codes a result carries when the list cannot be fully relied on.
pub const WARN_UNTRUSTED: &str = "denylist_untrusted";
pub const WARN_STALE: &str = "denylist_stale";
pub const WARN_CLOCK_SKEW: &str = "denylist_clock_skew";

/// The static code of a tagged host: the `reason` of its audit event and the warning of a result
/// (owner decision, 2026-12-12). It names no host.
pub const TAGGED: &str = "denylist_tagged";
/// The audit reason written once at start when the mode is `tag`.
pub const TAG_MODE_ON: &str = "denylist_tag_mode_on";
/// The line on stderr at start when the mode is `tag`. Fixed text: no address.
pub const TAG_MODE_NOTICE: &str = "denylist mode is tag (the default): hosts on the abuse denylist are not refused. They load through the normal gates and every result about them is tagged denylisted. Set denylist = \"block\" in policy.toml to refuse them.";
/// The line on stderr at start when the mode is `block` and there is no list to rely on.
pub const BLOCK_NO_LIST_NOTICE: &str = "denylist mode is block and no usable list is loaded: every tool call and monitor run is refused. Set it up (README, \"Denylist setup\"), then start again.";

/// A loaded snapshot, or none, and what to do with a host on it.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    list: Option<DenyList>,
    mode: DenylistMode,
}

impl Snapshot {
    /// No list. It names no host and the level is `untrusted`.
    pub fn none() -> Self {
        Snapshot {
            list: None,
            mode: DenylistMode::default(),
        }
    }

    /// Reads `dir/denylist.txt` and `dir/denylist.meta`. The mode is `tag` until
    /// [`Snapshot::with_mode`] says otherwise.
    pub fn load(dir: &Path) -> Result<Self, LoadError> {
        load_files(&dir.join(LIST_FILE), &dir.join(META_FILE)).map(|list| Snapshot {
            list: Some(list),
            mode: DenylistMode::default(),
        })
    }

    /// Sets what happens to a listed host: `block` refuses it, `tag` lets it through the normal
    /// gates and every result about it says so. A missing or broken list stays a list with no
    /// entries in both modes, so `tag` never makes anything less safe than no list.
    #[must_use]
    pub fn with_mode(mut self, mode: DenylistMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn mode(&self) -> DenylistMode {
        self.mode
    }

    /// True when the host is on the loaded list, whatever the mode. No list: false.
    fn listed(&self, host: &OnionAddress) -> bool {
        self.list.as_ref().is_some_and(|l| l.enforce(host).is_err())
    }

    /// True when the mode is `tag` and the host is on the list: the result about it carries the
    /// tag. Always false in `block` mode, where a listed host is refused before it gets a result.
    pub fn tagged(&self, host: &OnionAddress) -> bool {
        self.mode == DenylistMode::Tag && self.listed(host)
    }

    /// Facts at `now` (Unix seconds).
    pub fn view(&self, now: u64) -> View {
        match &self.list {
            None => View {
                loaded: false,
                level: Level::Untrusted,
                entries: 0,
                fetched_at: None,
                age_days: None,
                sha256: None,
            },
            Some(l) => {
                let a = l.assess(now);
                View {
                    loaded: true,
                    level: a.level,
                    entries: l.meta().entries,
                    fetched_at: Some(l.meta().fetched_at),
                    age_days: Some(a.age_days),
                    sha256: Some(l.meta().sha256),
                }
            }
        }
    }

    /// The audit form of [`Snapshot::view`].
    pub fn fact(&self, now: u64) -> DenylistFact {
        let v = self.view(now);
        DenylistFact {
            level: v.loaded.then_some(v.level),
            entries: v.entries,
            fetched_at: v.fetched_at,
            sha256: v.sha256,
        }
    }

    /// The warning every `onion_fetch` result and `onion_status` carries at `now`, or `None` when
    /// the list is fresh. `untrusted` (no list, or too small) beats the age warnings.
    pub fn warning(&self, now: u64) -> Option<&'static str> {
        if self.untrusted() {
            return Some(WARN_UNTRUSTED);
        }
        match self.view(now).level {
            Level::Fresh => None,
            Level::Warn => Some(WARN_STALE),
            Level::ClockSkew => Some(WARN_CLOCK_SKEW),
            Level::Untrusted => Some(WARN_UNTRUSTED),
        }
    }

    /// What `onion_status` says to do about the warning at `now`. Fixed text, `None` for a fresh
    /// list.
    pub fn status_detail(&self, now: u64) -> Option<&'static str> {
        Some(match self.warning(now)? {
            WARN_STALE => {
                "The abuse denylist is old. Ask the operator to run the denylist setup again (README, \"Denylist setup\"), then start a new session."
            }
            WARN_CLOCK_SKEW => {
                "The abuse denylist is dated after the clock. Ask the operator to check the clock, or to run the denylist setup again (README, \"Denylist setup\")."
            }
            _ if self.blocks_all() => {
                "No usable abuse denylist is loaded and the mode is block, so every tool call is refused. Ask the operator to set it up (README, \"Denylist setup\"), then start a new session."
            }
            _ => {
                "No usable abuse denylist is loaded. Ask the operator to set it up (README, \"Denylist setup\"), then start a new session."
            }
        })
    }

    /// True when the mode is `tag` and a list is loaded: the cases where a result can be tagged.
    /// With no list `tag` is the same as `block`: nothing is listed, so there is nothing to say
    /// at start and the audit trail has no `denylist_tag_mode_on` event.
    pub fn tag_active(&self) -> bool {
        self.mode == DenylistMode::Tag && self.list.is_some()
    }

    /// True in `block` mode with no list to rely on. Nothing can be checked, so every tool call is
    /// refused: `block` is an explicit opt-in (decided 2026-12-22).
    pub fn blocks_all(&self) -> bool {
        self.mode == DenylistMode::Block && self.untrusted()
    }

    /// True when the list cannot be relied on: no list, or a list too small. In `discover` and
    /// `open` mode an unlisted host is then refused, because the list is the only guard there.
    pub fn untrusted(&self) -> bool {
        match &self.list {
            None => true,
            Some(l) => l.meta().entries < MIN_ENTRIES,
        }
    }

    /// The line for stderr at start when a loaded list is stale, dated after the clock, or too
    /// small. It holds a fixed code and counts, never a hash. `None` for a fresh list, and for no
    /// list (the load error is printed on its own).
    pub fn startup_notice(&self, now: u64) -> Option<String> {
        let v = self.view(now);
        if !v.loaded {
            return None;
        }
        let w = self.warning(now)?;
        Some(match w {
            WARN_STALE => format!(
                "{w}: the denylist snapshot is {} days old, run the denylist setup again",
                v.age_days.unwrap_or(0)
            ),
            WARN_CLOCK_SKEW => {
                format!("{w}: the denylist snapshot is dated after the clock, its age is unknown")
            }
            _ => format!("{w}: the denylist snapshot has only {} entries", v.entries),
        })
    }

    /// Refuses a denied host in `block` mode. Call it before any network call, after
    /// [`Snapshot::blocks_all`]: with no list this denies nothing. In `tag` mode nothing is refused: the caller tags the result with
    /// [`Snapshot::tagged`] instead.
    pub fn enforce(&self, host: &OnionAddress) -> Result<(), Refusal> {
        match (&self.list, self.mode) {
            (Some(l), DenylistMode::Block) => l.enforce(host),
            _ => Ok(()),
        }
    }
}

/// Reads and checks a list file and its meta file. Used by the server at start and by
/// `denylist-check`, so the build refuses what the server would refuse.
pub fn load_files(list: &Path, meta: &Path) -> Result<DenyList, LoadError> {
    let meta_bytes = read_capped(meta, MAX_META_BYTES, LoadError::MetaInvalid)?;
    let (fetched_at, want) = parse_meta(&meta_bytes)?;
    let bytes = read_capped(
        list,
        MAX_LIST_BYTES,
        LoadError::ListInvalid(ListError::TooLarge),
    )?;
    if Digest::from_bytes(sha256(&bytes)) != want {
        return Err(LoadError::HashMismatch);
    }
    DenyList::parse(&bytes, fetched_at).map_err(LoadError::ListInvalid)
}

/// The whole file, or `too_big` when it is larger than `cap` bytes. Only a regular file is
/// opened: opening a FIFO would wait for a writer and hang the start.
fn read_capped(path: &Path, cap: usize, too_big: LoadError) -> Result<Vec<u8>, LoadError> {
    let io = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => LoadError::Missing,
        _ => LoadError::Unreadable,
    };
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(LoadError::Unreadable);
    }
    let file = std::fs::File::open(path).map_err(io)?;
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    let mut out = Vec::new();
    file.take(limit)
        .read_to_end(&mut out)
        .map_err(|_| LoadError::Unreadable)?;
    if out.len() > cap {
        return Err(too_big);
    }
    Ok(out)
}

/// `fetched_at=<digits>` and `sha256=<64 lower hex>`, one per line, each once. Nothing else.
fn parse_meta(bytes: &[u8]) -> Result<(u64, Digest), LoadError> {
    let text = std::str::from_utf8(bytes).map_err(|_| LoadError::MetaInvalid)?;
    let (mut fetched_at, mut digest) = (None, None);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("fetched_at", v))
                if fetched_at.is_none()
                    && (1..=19).contains(&v.len())
                    && v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                fetched_at = v.parse::<u64>().ok();
            }
            Some(("sha256", v)) if digest.is_none() => digest = Digest::from_hex(v),
            _ => return Err(LoadError::MetaInvalid),
        }
    }
    match (fetched_at, digest) {
        (Some(t), Some(d)) => Ok((t, d)),
        _ => Err(LoadError::MetaInvalid),
    }
}

/// Result of `denylist-check`: counts and the file hash. The hash is of the whole file, never of an entry.
#[derive(Debug, PartialEq, Eq)]
pub struct CheckReport {
    pub entries: usize,
    pub lines: usize,
    pub blank: usize,
    pub duplicates: usize,
    pub fetched_at: u64,
    pub sha256: Digest,
    /// At least `min_entries` different hashes.
    pub trusted: bool,
}

/// What the `denylist-check <list> <meta>` subcommand runs. `min_entries` is the floor for
/// `trusted`: the server's own floor ([`MIN_ENTRIES`]) at run time, a higher one at build time.
pub fn check(list: &Path, meta: &Path, min_entries: usize) -> Result<CheckReport, LoadError> {
    let l = load_files(list, meta)?;
    let m = l.meta();
    let s = l.stats();
    Ok(CheckReport {
        entries: m.entries,
        lines: s.lines,
        blank: s.blank,
        duplicates: s.duplicates,
        fetched_at: m.fetched_at,
        sha256: m.sha256,
        trusted: m.entries >= min_entries.max(MIN_ENTRIES),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_researcher_core::denylist::host_hash_hex;

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    const OTHER: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";

    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let d =
                std::env::temp_dir().join(format!("onion-denylist-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A list of `hosts` plus filler hashes of invented names, up to `total` lines.
    fn list_text(hosts: &[&str], total: usize) -> String {
        let mut out = String::new();
        for h in hosts {
            out.push_str(&host_hash_hex(h));
            out.push('\n');
        }
        for i in 0..total.saturating_sub(hosts.len()) {
            out.push_str(&host_hash_hex(&format!("filler{i}.onion")));
            out.push('\n');
        }
        out
    }

    fn write(dir: &Dir, list: &str, fetched_at: u64) {
        std::fs::write(dir.0.join(LIST_FILE), list).unwrap();
        let meta = format!(
            "fetched_at={fetched_at}\nsha256={}\n",
            Digest::from_bytes(sha256(list.as_bytes())).to_hex()
        );
        std::fs::write(dir.0.join(META_FILE), meta).unwrap();
    }

    fn addr(h: &str) -> OnionAddress {
        OnionAddress::parse(h).unwrap()
    }

    #[test]
    fn the_tag_notice_is_plain_text_and_states_the_mode() {
        assert!(TAG_MODE_NOTICE.contains("denylist mode is tag"));
        assert!(TAG_MODE_NOTICE.contains("abuse denylist"));
        assert!(!TAG_MODE_NOTICE.to_lowercase().contains("counsel"));
        assert!(!TAG_MODE_NOTICE.contains("WARNING"));
    }

    #[test]
    fn the_mode_decides_between_refusing_and_tagging_and_the_default_is_tag() {
        let dir = Dir::new("modes");
        write(&dir, &list_text(&[HOST], MIN_ENTRIES + 5), 1_700_000_000);
        let loaded = Snapshot::load(&dir.0).unwrap();
        assert_eq!(loaded.mode(), DenylistMode::Tag);
        assert_eq!(Snapshot::none().mode(), DenylistMode::Tag);
        // (snapshot, enforce(listed), tagged(listed), tagged(other))
        let cases = [
            (
                "block",
                loaded.clone().with_mode(DenylistMode::Block),
                Err(Refusal),
                false,
                false,
            ),
            ("tag", loaded.clone(), Ok(()), true, false),
            (
                "no list in tag mode",
                Snapshot::none(),
                Ok(()),
                false,
                false,
            ),
        ];
        for (label, snap, enforced, tagged, other) in cases {
            assert_eq!(snap.enforce(&addr(HOST)), enforced, "{label}");
            assert_eq!(snap.tagged(&addr(HOST)), tagged, "{label}");
            assert_eq!(snap.tagged(&addr(OTHER)), other, "{label}");
            assert_eq!(snap.enforce(&addr(OTHER)), Ok(()), "{label}");
        }
    }

    #[test]
    fn a_good_snapshot_denies_its_hosts_and_no_others() {
        let dir = Dir::new("good");
        write(&dir, &list_text(&[HOST], MIN_ENTRIES + 5), 1_700_000_000);
        let snap = Snapshot::load(&dir.0)
            .unwrap()
            .with_mode(DenylistMode::Block);
        assert_eq!(snap.enforce(&addr(HOST)), Err(Refusal));
        assert_eq!(snap.enforce(&addr(OTHER)), Ok(()));
        let v = snap.view(1_700_000_000 + 86_400 * 3);
        assert_eq!(
            (v.loaded, v.level, v.entries, v.fetched_at, v.age_days),
            (
                true,
                Level::Fresh,
                MIN_ENTRIES + 5,
                Some(1_700_000_000),
                Some(3)
            )
        );
        assert!(!snap.untrusted());
        assert_eq!(snap.view(1_700_000_000 + 86_400 * 14).level, Level::Warn);
        assert_eq!(snap.view(1_699_999_999).level, Level::ClockSkew);
        // The audit fact has no list data beyond the count and the time.
        let f = snap.fact(1_700_000_000);
        assert_eq!(f.level, Some(Level::Fresh));
        assert_eq!(
            (f.entries, f.fetched_at),
            (MIN_ENTRIES + 5, Some(1_700_000_000))
        );
    }

    #[test]
    fn the_folder_is_in_the_config_folder_unless_the_variable_names_one() {
        let cfg = Path::new("/config");
        let cases = [
            (None, "/config/denylist"),
            (Some(""), "/config/denylist"),
            (Some("/elsewhere"), "/elsewhere"),
        ];
        for (env, want) in cases {
            assert_eq!(
                dir(env.map(OsString::from), cfg),
                Path::new(want),
                "{env:?}"
            );
        }
    }

    #[test]
    fn no_snapshot_is_untrusted_and_denies_nothing() {
        let snap = Snapshot::none();
        assert_eq!(snap.enforce(&addr(HOST)), Ok(()));
        let v = snap.view(1_700_000_000);
        assert_eq!((v.loaded, v.level, v.entries), (false, Level::Untrusted, 0));
        assert_eq!((v.fetched_at, v.age_days), (None, None));
        assert!(snap.untrusted());
        assert_eq!(snap.fact(1).level, None);
    }

    #[test]
    fn a_small_list_loads_but_is_untrusted() {
        let dir = Dir::new("small");
        write(&dir, &list_text(&[HOST], 10), 1_700_000_000);
        let snap = Snapshot::load(&dir.0)
            .unwrap()
            .with_mode(DenylistMode::Block);
        // Still denies: a small list is not thrown away, only not relied on.
        assert_eq!(snap.enforce(&addr(HOST)), Err(Refusal));
        assert_eq!(snap.view(1_700_000_000).level, Level::Untrusted);
        assert!(snap.untrusted());
        assert_eq!(snap.fact(1_700_000_000).level, Some(Level::Untrusted));
    }

    /// `block` with no list to rely on refuses everything. A good list, and `tag` with any list,
    /// do not.
    #[test]
    fn only_block_mode_with_no_usable_list_refuses_everything() {
        let good = Dir::new("all-good");
        write(&good, &list_text(&[HOST], MIN_ENTRIES), 1_700_000_000);
        let small = Dir::new("all-small");
        write(&small, &list_text(&[HOST], MIN_ENTRIES - 1), 1_700_000_000);
        let cases = [
            ("no list", Snapshot::none(), true),
            ("small list", Snapshot::load(&small.0).unwrap(), true),
            ("good list", Snapshot::load(&good.0).unwrap(), false),
        ];
        for (label, snap, unusable) in cases {
            assert!(!snap.blocks_all(), "{label} in tag mode");
            let block = snap.with_mode(DenylistMode::Block);
            assert_eq!(block.blocks_all(), unusable, "{label}");
            let detail = block.status_detail(1_700_000_000);
            assert_eq!(
                detail.is_some_and(|d| d.contains("every tool call is refused")),
                unusable,
                "{label}"
            );
        }
    }

    /// Known-false snapshots. Each must fail to load, with a fixed code.
    #[test]
    fn broken_snapshots_are_refused_with_a_fixed_code() {
        let good = list_text(&[HOST], MIN_ENTRIES);
        let sum = Digest::from_bytes(sha256(good.as_bytes())).to_hex();
        let bad_hash = "0".repeat(64);
        let cases: Vec<(&str, Option<String>, Option<String>, &str)> = vec![
            ("no files", None, None, "denylist_missing"),
            ("no meta", Some(good.clone()), None, "denylist_missing"),
            (
                "no list",
                None,
                Some(format!("fetched_at=1\nsha256={sum}\n")),
                "denylist_missing",
            ),
            (
                "hash differs",
                Some(good.clone()),
                Some(format!("fetched_at=1\nsha256={bad_hash}\n")),
                "denylist_hash_mismatch",
            ),
            (
                "list changed after the meta was written",
                Some(format!("{good}{}\n", host_hash_hex("late.onion"))),
                Some(format!("fetched_at=1\nsha256={sum}\n")),
                "denylist_hash_mismatch",
            ),
            (
                "meta without time",
                Some(good.clone()),
                Some(format!("sha256={sum}\n")),
                "denylist_meta_invalid",
            ),
            (
                "meta without hash",
                Some(good.clone()),
                Some("fetched_at=1\n".into()),
                "denylist_meta_invalid",
            ),
            (
                "meta time not digits",
                Some(good.clone()),
                Some(format!("fetched_at=1e9\nsha256={sum}\n")),
                "denylist_meta_invalid",
            ),
            (
                "meta time negative",
                Some(good.clone()),
                Some(format!("fetched_at=-1\nsha256={sum}\n")),
                "denylist_meta_invalid",
            ),
            (
                "meta time too large",
                Some(good.clone()),
                Some(format!("fetched_at=99999999999999999999\nsha256={sum}\n")),
                "denylist_meta_invalid",
            ),
            (
                "meta hash upper case",
                Some(good.clone()),
                Some(format!("fetched_at=1\nsha256={}\n", sum.to_uppercase())),
                "denylist_meta_invalid",
            ),
            (
                "meta key repeated",
                Some(good.clone()),
                Some(format!("fetched_at=1\nfetched_at=2\nsha256={sum}\n")),
                "denylist_meta_invalid",
            ),
            (
                "meta unknown key",
                Some(good.clone()),
                Some(format!("fetched_at=1\nsha256={sum}\nnote=x\n")),
                "denylist_meta_invalid",
            ),
            (
                "meta too large",
                Some(good.clone()),
                Some(format!("fetched_at=1\nsha256={sum}\n{}", "#".repeat(600))),
                "denylist_meta_invalid",
            ),
            (
                "list line is not a hash",
                Some("not a hash\n".into()),
                Some(format!(
                    "fetched_at=1\nsha256={}\n",
                    Digest::from_bytes(sha256(b"not a hash\n")).to_hex()
                )),
                "denylist_list_invalid",
            ),
        ];
        for (tag, list, meta, want) in cases {
            let dir = Dir::new(&tag.replace(' ', "-"));
            if let Some(l) = &list {
                std::fs::write(dir.0.join(LIST_FILE), l).unwrap();
            }
            if let Some(m) = &meta {
                std::fs::write(dir.0.join(META_FILE), m).unwrap();
            }
            let err = Snapshot::load(&dir.0).unwrap_err();
            assert_eq!(err.code(), want, "case {tag}");
            assert!(
                err.code()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
        }
    }

    #[test]
    fn a_folder_that_is_a_file_is_unreadable_not_a_panic() {
        let dir = Dir::new("isdir");
        std::fs::create_dir(dir.0.join(LIST_FILE)).unwrap();
        std::fs::write(dir.0.join(META_FILE), "fetched_at=1\nsha256=00\n").unwrap();
        assert!(Snapshot::load(&dir.0).is_err());
    }

    #[test]
    fn check_reports_counts_and_the_file_hash_only() {
        let dir = Dir::new("check");
        let text = format!(
            "{}\n{}",
            list_text(&[HOST], MIN_ENTRIES + 1),
            host_hash_hex(HOST)
        );
        write(&dir, &text, 42);
        let r = check(&dir.0.join(LIST_FILE), &dir.0.join(META_FILE), 0).unwrap();
        assert_eq!(r.entries, MIN_ENTRIES + 1);
        assert_eq!((r.duplicates, r.blank), (1, 1));
        assert_eq!(r.fetched_at, 42);
        assert_eq!(r.sha256, Digest::from_bytes(sha256(text.as_bytes())));
        assert!(r.trusted);
        let small = Dir::new("check-small");
        write(&small, &list_text(&[HOST], 3), 42);
        let r = check(&small.0.join(LIST_FILE), &small.0.join(META_FILE), 0).unwrap();
        assert!(!r.trusted);
        // The build floor is higher than the server's. A list the server trusts can fail it, and
        // the floor can only be raised: 5 does not lower the server's own.
        let (l, m) = (dir.0.join(LIST_FILE), dir.0.join(META_FILE));
        assert!(check(&l, &m, MIN_ENTRIES + 1).unwrap().trusted);
        assert!(!check(&l, &m, MIN_ENTRIES + 2).unwrap().trusted);
        assert!(
            !check(&small.0.join(LIST_FILE), &small.0.join(META_FILE), 5)
                .unwrap()
                .trusted
        );
    }

    #[test]
    fn warnings_follow_the_level() {
        let dir = Dir::new("warn");
        write(&dir, &list_text(&[HOST], MIN_ENTRIES + 5), 1_700_000_000);
        let snap = Snapshot::load(&dir.0).unwrap();
        let day = 86_400;
        // (now, warning, a word the start line must hold)
        let cases = [
            (1_700_000_000 + 13 * day, None, ""),
            (1_700_000_000 + 14 * day, Some(WARN_STALE), "14 days old"),
            (1_699_999_999, Some(WARN_CLOCK_SKEW), "after the clock"),
        ];
        for (now, want, word) in cases {
            assert_eq!(snap.warning(now), want, "{now}");
            let notice = snap.startup_notice(now);
            assert_eq!(notice.is_some(), want.is_some(), "{now}");
            let detail = snap.status_detail(now);
            assert_eq!(detail.is_some(), want.is_some(), "{now}");
            assert!(detail.is_none_or(|d| d.contains("README, \"Denylist setup\"")));
            if let Some(n) = notice {
                assert!(n.contains(word) && n.starts_with(want.unwrap()), "{n}");
                // Counts and codes only: no hash of the file or of an entry.
                assert!(!n.contains(&host_hash_hex(HOST)));
            }
        }
        // Untrusted beats the age warnings, for a small list and for none.
        let small = Dir::new("warn-small");
        write(&small, &list_text(&[HOST], 10), 1_700_000_000);
        let s = Snapshot::load(&small.0).unwrap();
        assert_eq!(s.warning(1_700_000_000 + 30 * day), Some(WARN_UNTRUSTED));
        assert!(
            s.startup_notice(1_700_000_000)
                .unwrap()
                .contains("10 entries")
        );
        assert_eq!(Snapshot::none().warning(1), Some(WARN_UNTRUSTED));
        assert_eq!(Snapshot::none().startup_notice(1), None);
        assert!(
            Snapshot::none()
                .status_detail(1)
                .unwrap()
                .contains("README, \"Denylist setup\"")
        );
    }
}
