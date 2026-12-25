//! User catalogs, loaded once at start (plan 10.3, task P3-13).
//!
//! The operator puts files in `<config>/catalogs/` and lists them in `catalogs.toml` there
//! (format: [`onion_researcher_core::catalog::manifest`]). The folder is mounted read-only. The
//! server reads it once at start and never writes it (invariant 10).
//!
//! | Case | Result |
//! |---|---|
//! | No `catalogs/` folder, or no `catalogs.toml` | `manifest: absent`, no catalogs, no warning |
//! | `catalogs.toml` unreadable or invalid as a whole | `manifest: invalid` with a fixed code, no catalogs, a stderr warning |
//! | One entry bad, or its file missing, too big, not a regular file, with no accepted entry, or refused by the importer | that entry is skipped and listed in `failures` with a fixed code. The others load. |
//! | More than [`MAX_TOTAL_ENTRIES`] entries over all catalogs | the catalog that would go over the cap is skipped with the code `catalog_entry_cap`. The earlier ones stay. |
//!
//! Failure is visible: `onion_status` shows the counts and the codes, and the start prints one
//! line per skipped catalog (the index and the code, never a file name or an address).
//!
//! A catalog gives candidates only (plan 10.3). Nothing here reads policy, and no entry says
//! whether a host may be fetched. Names and tags come from third party files: callers treat them
//! as untrusted text.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::Digest;
use onion_researcher_core::catalog::manifest::{self, ManifestEntry};
use onion_researcher_core::catalog::{
    self, Catalog, CatalogEntry, Format, ImportReport, ImportRequest, MAX_INPUT_BYTES,
};
use serde_json::{Value, json};

/// The folder under the config folder.
pub const CATALOG_DIR: &str = "catalogs";
/// The manifest inside it.
pub const MANIFEST_FILE: &str = "catalogs.toml";
/// Most entries over all loaded catalogs. A catalog that would go over it is skipped. Start-up
/// memory grows with this number (see `docs/measurements.md`).
pub const MAX_TOTAL_ENTRIES: usize = 250_000;
/// Most hosts one search takes from the catalogs, whatever `max_results` says.
pub const MAX_FOUND_HOSTS: usize = 200;

/// How the manifest looked at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestState {
    /// No folder or no file. Not an error: catalogs are optional.
    Absent,
    Ok,
    /// Unusable as a whole. The code says why.
    Invalid(&'static str),
}

impl ManifestState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Ok => "ok",
            Self::Invalid(_) => "invalid",
        }
    }
}

/// A catalog that loaded.
#[derive(Debug)]
pub struct Loaded {
    /// The operator's source label. Operator text, not network text.
    pub label: String,
    pub format: Format,
    pub catalog: Catalog,
}

/// A catalog entry of the manifest that did not load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    /// Position of the `[[catalog]]` entry in the manifest, from 0.
    pub index: usize,
    pub code: &'static str,
}

/// One host that matched a query, merged over every catalog that lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMatch {
    pub address: OnionAddress,
    /// The first name found. Third party text.
    pub name: Option<String>,
    /// Tags of every listing, sorted and without repeats. Third party text.
    pub tags: Vec<String>,
    /// Source labels of the catalogs that list the host, in catalog order.
    pub labels: Vec<String>,
}

/// What [`CatalogSet::find`] found.
#[derive(Debug, Default)]
pub struct Found {
    /// At most `limit` hosts, in catalog order then entry order.
    pub hosts: Vec<HostMatch>,
    /// Matching entries that did not fit. An entry listed in two catalogs counts twice.
    pub more: usize,
    /// Different hosts that matched and that `skip` refused (the denylist). Never shown.
    pub denied: usize,
}

/// What [`CatalogSet::hunt_sources`] found.
#[derive(Debug, Default)]
pub struct HuntSources {
    /// The chosen hosts with their position in the list, ascending.
    pub hosts: Vec<(usize, HostMatch)>,
    /// Different hosts in the whole list.
    pub total: usize,
}

/// Every catalog the server loaded. There is no host index: it would cost memory for every
/// entry, and a search looks up at most a few dozen hosts, with one scan ([`CatalogSet::lookup_many`]).
#[derive(Debug)]
pub struct CatalogSet {
    manifest: ManifestState,
    /// SHA-256 of the bytes of `catalogs.toml`, when they were read.
    manifest_sha256: Option<Digest>,
    configured: usize,
    loaded: Vec<Loaded>,
    failures: Vec<Failure>,
}

impl CatalogSet {
    /// No catalogs, manifest absent.
    pub fn none() -> Self {
        Self {
            manifest: ManifestState::Absent,
            manifest_sha256: None,
            configured: 0,
            loaded: Vec::new(),
            failures: Vec::new(),
        }
    }

    /// Reads `<config_dir>/catalogs/catalogs.toml` and the files it names. `now` is Unix seconds
    /// and dates the import. This is the only place the server reads catalog files.
    pub fn load(config_dir: &Path, now: u64) -> Self {
        Self::load_capped(config_dir, now, MAX_TOTAL_ENTRIES)
    }

    /// Like [`CatalogSet::load`], with this cap on the entries over all catalogs.
    pub fn load_capped(config_dir: &Path, now: u64, max_entries: usize) -> Self {
        let dir = config_dir.join(CATALOG_DIR);
        let text = match read_capped(&dir.join(MANIFEST_FILE), manifest::MAX_MANIFEST_BYTES) {
            Ok(b) => b,
            Err(ReadFail::Missing) => return Self::none(),
            Err(ReadFail::TooLarge) => return Self::invalid("manifest_too_large"),
            Err(ReadFail::Other) => return Self::invalid("manifest_unreadable"),
        };
        let sha = Digest::sha256(&text);
        let Ok(text) = String::from_utf8(text) else {
            return Self::invalid_with("manifest_not_utf8", sha);
        };
        let entries = match manifest::parse(&text) {
            Ok(e) => e,
            Err(e) => return Self::invalid_with(e.code(), sha),
        };
        let mut set = Self::none();
        set.manifest = ManifestState::Ok;
        set.manifest_sha256 = Some(sha);
        set.configured = entries.len();
        let mut total = 0usize;
        for (index, entry) in entries.into_iter().enumerate() {
            match entry
                .map_err(|e| e.code())
                .and_then(|e| import(&dir, &e, now))
            {
                Ok(l) if total.saturating_add(l.catalog.entries.len()) > max_entries => {
                    set.failures.push(Failure {
                        index,
                        code: "catalog_entry_cap",
                    });
                }
                Ok(l) => {
                    total += l.catalog.entries.len();
                    set.loaded.push(l);
                }
                Err(code) => set.failures.push(Failure { index, code }),
            }
        }
        set
    }

    fn invalid(code: &'static str) -> Self {
        Self {
            manifest: ManifestState::Invalid(code),
            ..Self::none()
        }
    }

    /// An invalid manifest whose bytes were read: the start event still binds them.
    fn invalid_with(code: &'static str, sha: Digest) -> Self {
        Self {
            manifest_sha256: Some(sha),
            ..Self::invalid(code)
        }
    }

    /// The one digest the start event carries (plan 14, control AUD-04): SHA-256 over the hash of
    /// `catalogs.toml` and then the hash of every catalog file that loaded, in manifest order. A
    /// changed manifest, a changed file, and a catalog that stops loading all change it. `None`
    /// when no manifest was read.
    pub fn binding_digest(&self) -> Option<Digest> {
        let mut parts: Vec<u8> = self.manifest_sha256?.as_bytes().to_vec();
        for l in &self.loaded {
            parts.extend_from_slice(l.catalog.provenance.fingerprint.as_bytes());
        }
        Some(Digest::sha256(&parts))
    }

    pub fn manifest(&self) -> ManifestState {
        self.manifest
    }

    /// Catalogs that loaded.
    pub fn loaded(&self) -> &[Loaded] {
        &self.loaded
    }

    pub fn failures(&self) -> &[Failure] {
        &self.failures
    }

    /// Different entries over all catalogs, repeats across catalogs counted each time.
    pub fn entry_count(&self) -> usize {
        self.loaded.iter().map(|l| l.catalog.entries.len()).sum()
    }

    /// Hosts of the entries whose name or tags hold every term, merged per host, in catalog order
    /// then entry order. At most `limit` hosts: the scan keeps borrowed references and builds the
    /// owned records only for those, so a query that matches every entry costs no more memory
    /// than one that matches `limit`. No term gives none. A host `skip` refuses is not taken and
    /// does not use up the limit.
    pub fn find(
        &self,
        terms: &[String],
        limit: usize,
        skip: &dyn Fn(&OnionAddress) -> bool,
    ) -> Found {
        let mut groups: Vec<Vec<(&CatalogEntry, &str)>> = Vec::new();
        let mut at: HashMap<&str, usize> = HashMap::new();
        let mut denied_hosts: HashSet<&str> = HashSet::new();
        let mut over: HashSet<&str> = HashSet::new();
        for l in &self.loaded {
            for e in l.catalog.entries.iter().filter(|e| e.matches(terms)) {
                if denied_hosts.contains(e.address.host()) {
                    continue;
                }
                if let Some(&i) = at.get(e.address.host()) {
                    groups[i].push((e, l.label.as_str()));
                } else if skip(&e.address) {
                    denied_hosts.insert(e.address.host());
                } else if groups.len() < limit {
                    at.insert(e.address.host(), groups.len());
                    groups.push(vec![(e, l.label.as_str())]);
                } else {
                    over.insert(e.address.host());
                }
            }
        }
        let more = over.len();
        let hosts = groups
            .into_iter()
            .filter_map(|g| {
                let mut m = new_match(g.first()?.0);
                for (e, label) in g {
                    merge(&mut m, e, label);
                }
                Some(m)
            })
            .collect();
        Found {
            hosts,
            more,
            denied: denied_hosts.len(),
        }
    }

    /// The sources of one hunt call. The list is every different host with an entry that has a
    /// tag in `tags` (any tag when `tags` is `None`), in catalog order then entry order, and it
    /// does not change in a session. `choose` gets its length and gives the positions to read, and
    /// the hosts come back in that order. Each host is merged over every entry that counts.
    pub fn hunt_sources(
        &self,
        tags: Option<&[&str]>,
        choose: impl FnOnce(usize) -> Vec<usize>,
    ) -> HuntSources {
        let wanted = |e: &CatalogEntry| {
            tags.is_none_or(|t| {
                e.tags
                    .iter()
                    .any(|have| t.iter().any(|w| have.eq_ignore_ascii_case(w)))
            })
        };
        let entries = || {
            self.loaded
                .iter()
                .flat_map(|l| l.catalog.entries.iter().map(move |e| (e, l.label.as_str())))
                .filter(|(e, _)| wanted(e))
        };
        let mut order: Vec<&str> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for (e, _) in entries() {
            if seen.insert(e.address.host()) {
                order.push(e.address.host());
            }
        }
        let positions = choose(order.len());
        // Host to its place in `positions` and its place in the list.
        let at: HashMap<&str, (usize, usize)> = positions
            .iter()
            .enumerate()
            .filter_map(|(i, p)| order.get(*p).map(|h| (*h, (i, *p))))
            .collect();
        let mut chosen: BTreeMap<(usize, usize), HostMatch> = BTreeMap::new();
        for (e, label) in entries() {
            if let Some(key) = at.get(e.address.host()) {
                merge(chosen.entry(*key).or_insert_with(|| new_match(e)), e, label);
            }
        }
        HuntSources {
            hosts: chosen.into_iter().map(|((_, p), m)| (p, m)).collect(),
            total: order.len(),
        }
    }

    /// What every catalog says about each of `hosts`, merged, by host. A host no catalog lists is
    /// absent. One scan over all entries, whatever the number of hosts.
    pub fn lookup_many(&self, hosts: &[&str]) -> HashMap<String, HostMatch> {
        let wanted: HashSet<&str> = hosts.iter().copied().collect();
        let mut out: HashMap<String, HostMatch> = HashMap::new();
        if wanted.is_empty() {
            return out;
        }
        for l in &self.loaded {
            for e in &l.catalog.entries {
                if wanted.contains(e.address.host()) {
                    let m = out
                        .entry(e.address.host().to_owned())
                        .or_insert_with(|| new_match(e));
                    merge(m, e, &l.label);
                }
            }
        }
        out
    }

    /// The `catalogs` object of `onion_status`: counts, hashes and codes. No address, no name,
    /// no tag.
    pub fn status_json(&self) -> Value {
        let loaded: Vec<Value> = self
            .loaded
            .iter()
            .map(|l| {
                let p = &l.catalog.provenance;
                let r: &ImportReport = &l.catalog.report;
                json!({
                    "label": l.label,
                    "format": l.format.code(),
                    "entries": l.catalog.entries.len(),
                    "sha256": p.fingerprint.to_hex(),
                    "imported_at": p.imported_at,
                    "rows_seen": r.rows_seen,
                    "accepted": r.accepted,
                    "rejected": r.rejected.total(),
                    "duplicates_merged": r.duplicates_merged,
                    "url_parts_dropped": r.url_parts_dropped,
                    "port_dropped": r.port_dropped,
                    "names_sanitized": r.names_sanitized,
                })
            })
            .collect();
        let failures: Vec<Value> = self
            .failures
            .iter()
            .map(|f| json!({ "index": f.index, "code": f.code }))
            .collect();
        json!({
            "manifest": self.manifest.code(),
            "manifest_error": match self.manifest {
                ManifestState::Invalid(c) => json!(c),
                _ => Value::Null,
            },
            "configured": self.configured,
            "loaded": self.loaded.len(),
            "failed": self.failures.len(),
            "entries": self.entry_count(),
            "failures": failures,
            "catalogs": loaded,
        })
    }

    /// One fixed line per problem, for stderr at start. Codes and indexes only.
    pub fn startup_notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let ManifestState::Invalid(c) = self.manifest {
            out.push(format!("catalogs not loaded: {c}"));
        }
        for f in &self.failures {
            out.push(format!(
                "catalog {} of the manifest was skipped: {}",
                f.index, f.code
            ));
        }
        out
    }
}

fn new_match(e: &CatalogEntry) -> HostMatch {
    HostMatch {
        address: e.address.clone(),
        name: None,
        tags: Vec::new(),
        labels: Vec::new(),
    }
}

fn merge(m: &mut HostMatch, e: &CatalogEntry, label: &str) {
    if m.name.is_none() {
        m.name.clone_from(&e.name);
    }
    for t in &e.tags {
        if let Err(pos) = m.tags.binary_search(t) {
            m.tags.insert(pos, t.clone());
        }
    }
    if !m.labels.iter().any(|l| l == label) {
        m.labels.push(label.to_owned());
    }
}

/// Reads and imports one manifest entry.
fn import(dir: &Path, e: &ManifestEntry, now: u64) -> Result<Loaded, &'static str> {
    let bytes = read_capped(&dir.join(&e.file), MAX_INPUT_BYTES).map_err(|r| match r {
        ReadFail::Missing => "file_missing",
        ReadFail::TooLarge => "too_large",
        ReadFail::Other => "file_unreadable",
    })?;
    let req = ImportRequest {
        format: e.format,
        source_label: &e.source,
        license_note: &e.license,
        category: e.category.as_deref(),
        imported_at: now,
    };
    let catalog = catalog::import(&bytes, &req).map_err(catalog::ImportError::code)?;
    // A catalog with nothing in it is not a source that was searched: "nothing found" must not
    // rest on an empty file.
    if catalog.entries.is_empty() {
        return Err("no_entries");
    }
    Ok(Loaded {
        label: e.source.clone(),
        format: e.format,
        catalog,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadFail {
    Missing,
    TooLarge,
    Other,
}

/// Reads a file, at most `max` bytes. A longer file is `TooLarge`, and the rest is not read.
/// Only a regular file is opened. A FIFO would block the open, and a device, a socket, a
/// directory or a symlink is not what an operator puts in this folder.
pub(crate) fn read_capped(path: &Path, max: usize) -> Result<Vec<u8>, ReadFail> {
    let not_found = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ReadFail::Missing
        } else {
            ReadFail::Other
        }
    };
    let meta = std::fs::symlink_metadata(path).map_err(not_found)?;
    if !meta.file_type().is_file() {
        return Err(ReadFail::Other);
    }
    let file = std::fs::File::open(path).map_err(not_found)?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| ReadFail::Other)?;
    if buf.len() > max {
        return Err(ReadFail::TooLarge);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const TOR_PROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    /// A fresh config folder under the system temp dir, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir()
                .join(format!("onion-catalogs-ut-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }

        fn catalogs(&self) -> PathBuf {
            let d = self.0.join(CATALOG_DIR);
            std::fs::create_dir_all(&d).unwrap();
            d
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/catalog")
            .join(name);
        std::fs::read(p).unwrap()
    }

    fn entry(file: &str, format: &str, source: &str) -> String {
        format!(
            "[[catalog]]\nfile = \"{file}\"\nformat = \"{format}\"\nsource = \"{source}\"\nlicense = \"synthetic\"\n\n"
        )
    }

    fn terms(s: &str) -> Vec<String> {
        catalog::query_terms(s)
    }

    #[test]
    fn no_folder_or_no_manifest_is_absent_and_not_an_error() {
        let d = Dir::new("absent");
        let set = CatalogSet::load(&d.0, 1);
        assert_eq!(set.manifest(), ManifestState::Absent);
        assert!(set.startup_notices().is_empty());
        std::fs::create_dir_all(d.0.join(CATALOG_DIR)).unwrap();
        let set = CatalogSet::load(&d.0, 1);
        assert_eq!(set.manifest(), ManifestState::Absent);
        assert_eq!(set.status_json()["failed"], 0);
        assert!(
            set.find(&terms("example search"), 10, &|_| false)
                .hosts
                .is_empty()
        );
    }

    #[test]
    fn an_unusable_manifest_is_invalid_with_a_fixed_code() {
        // (name, bytes, code)
        let cases: [(&str, Vec<u8>, &str); 5] = [
            ("syntax", b"[[catalog]\n".to_vec(), "manifest_syntax"),
            (
                "unknown key",
                b"other = 1\n".to_vec(),
                "manifest_unknown_key",
            ),
            (
                "wrong type",
                b"catalog = 5\n".to_vec(),
                "manifest_wrong_type",
            ),
            ("not utf8", vec![0xff, 0xfe, 0x00], "manifest_not_utf8"),
            (
                "too large",
                vec![b'#'; manifest::MAX_MANIFEST_BYTES + 1],
                "manifest_too_large",
            ),
        ];
        for (name, bytes, code) in cases {
            let d = Dir::new(&format!("bad-{}", name.replace(' ', "-")));
            std::fs::write(d.catalogs().join(MANIFEST_FILE), bytes).unwrap();
            std::fs::write(d.catalogs().join("master.csv"), fixture("master.csv")).unwrap();
            let set = CatalogSet::load(&d.0, 1);
            assert_eq!(set.manifest(), ManifestState::Invalid(code), "{name}");
            assert!(
                set.loaded().is_empty(),
                "{name}: nothing loads from a bad manifest"
            );
            let st = set.status_json();
            assert_eq!(st["manifest"], "invalid");
            assert_eq!(st["manifest_error"], code);
            assert_eq!(
                set.startup_notices(),
                [format!("catalogs not loaded: {code}")]
            );
        }
    }

    #[test]
    fn a_bad_entry_is_skipped_with_its_code_and_the_others_load() {
        let d = Dir::new("mixed");
        let c = d.catalogs();
        std::fs::write(c.join("master.csv"), fixture("master.csv")).unwrap();
        std::fs::write(c.join("list.txt"), fixture("address_list.txt")).unwrap();
        std::fs::write(c.join("binary.csv"), [0xff, 0xfe, 0x00]).unwrap();
        std::fs::write(c.join("noheader.csv"), b"a,b\n1,2\n").unwrap();
        std::fs::write(c.join("huge.txt"), vec![b'x'; MAX_INPUT_BYTES + 1]).unwrap();
        std::fs::create_dir_all(c.join("folder.csv")).unwrap();
        let mut m = String::new();
        m.push_str(&entry("master.csv", "csv", "Master"));
        m.push_str(&entry("missing.csv", "csv", "Gone"));
        m.push_str(&entry("list.txt", "list", "List"));
        m.push_str(&entry("binary.csv", "csv", "Binary"));
        m.push_str(&entry("noheader.csv", "csv", "No header"));
        m.push_str(&entry("huge.txt", "list", "Huge"));
        m.push_str(&entry("folder.csv", "csv", "Folder"));
        m.push_str(&entry("../escape.csv", "csv", "Escape"));
        m.push_str(&entry("master.csv", "csv", ""));
        std::fs::write(c.join(MANIFEST_FILE), m).unwrap();

        let set = CatalogSet::load(&d.0, 1_700_000_000);
        assert_eq!(set.manifest(), ManifestState::Ok);
        let labels: Vec<&str> = set.loaded().iter().map(|l| l.label.as_str()).collect();
        assert_eq!(labels, ["Master", "List"]);
        let failed: Vec<(usize, &str)> = set.failures().iter().map(|f| (f.index, f.code)).collect();
        assert_eq!(
            failed,
            [
                (1, "file_missing"),
                (3, "not_utf8"),
                (4, "bad_header"),
                (5, "too_large"),
                (6, "file_unreadable"),
                (7, "entry_bad_file"),
                (8, "bad_source_label"),
            ]
        );
        let st = set.status_json();
        assert_eq!(st["configured"], 9);
        assert_eq!(st["loaded"], 2);
        assert_eq!(st["failed"], 7);
        // Counts and codes only. No file name, no label of a failed catalog, no address.
        let failures = st["failures"].to_string();
        for t in [
            "missing.csv",
            "Gone",
            "Binary",
            "huge",
            "escape",
            "folder",
            ".onion",
        ] {
            assert!(!failures.contains(t), "{t}: {failures}");
        }
        assert_eq!(set.startup_notices().len(), 7);
        assert!(
            set.startup_notices()
                .iter()
                .all(|n| !n.contains("csv") && !n.contains(".onion"))
        );
    }

    #[test]
    fn find_matches_every_term_in_names_and_tags_and_merges_by_host() {
        let d = Dir::new("find");
        let c = d.catalogs();
        std::fs::write(c.join("master.csv"), fixture("master.csv")).unwrap();
        let mut m = entry("master.csv", "csv", "First");
        m.push_str(&entry("master.csv", "csv", "Second"));
        std::fs::write(c.join(MANIFEST_FILE), m).unwrap();
        let set = CatalogSet::load(&d.0, 1);
        assert_eq!(set.loaded().len(), 2);
        let none = |_: &OnionAddress| false;

        let found = set.find(&terms("example search"), 10, &none);
        let hits = &found.hosts;
        assert_eq!(hits.len(), 1, "two catalogs list the host, one match");
        assert_eq!(hits[0].labels, ["First", "Second"]);
        assert_eq!(hits[0].name.as_deref(), Some("Example Search"));
        assert_eq!((found.more, found.denied), (0, 0));
        // Every term must be found: one word that is nowhere gives nothing.
        assert!(
            set.find(&terms("example zzzzzz"), 10, &none)
                .hosts
                .is_empty()
        );
        // No usable term gives nothing, not everything.
        assert!(set.find(&[], 10, &none).hosts.is_empty());
        assert!(set.find(&terms("a b"), 10, &none).hosts.is_empty());
        // `lookup_many` is by host and does not need a query.
        let host = hits[0].address.host().to_owned();
        let known = set.lookup_many(&[host.as_str(), TOR_PROJECT]);
        assert_eq!(known.len(), 1);
        assert_eq!(known[&host].labels, ["First", "Second"]);
        assert!(set.lookup_many(&[]).is_empty());
    }

    #[test]
    fn find_takes_at_most_limit_hosts_counts_the_rest_and_skips_denied_hosts() {
        let d = Dir::new("limit");
        let c = d.catalogs();
        std::fs::write(c.join("master.csv"), fixture("master.csv")).unwrap();
        std::fs::write(c.join(MANIFEST_FILE), entry("master.csv", "csv", "Master")).unwrap();
        let set = CatalogSet::load(&d.0, 1);
        let n = set.entry_count();
        assert!(n >= 4, "the fixture has several entries");
        // Several fixture names start with this word.
        let word = "example";
        let none = |_: &OnionAddress| false;
        let wide = set.find(&terms(word), 1000, &none);
        let total = wide.hosts.len();
        assert!(total >= 2, "the word {word} matches several hosts");
        let narrow = set.find(&terms(word), 1, &none);
        assert_eq!(narrow.hosts.len(), 1);
        assert_eq!(narrow.more, total - 1, "the rest is counted, not built");
        assert!(set.find(&terms(word), 0, &none).hosts.is_empty());

        // A denied host is not taken, does not use the limit, and is counted once.
        let first = wide.hosts[0].address.host().to_owned();
        let deny_first = |a: &OnionAddress| a.host() == first;
        let skipped = set.find(&terms(word), 1, &deny_first);
        assert_eq!(skipped.denied, 1);
        assert_eq!(skipped.hosts.len(), 1);
        assert_ne!(skipped.hosts[0].address.host(), first);
    }

    #[test]
    fn hosts_over_the_limit_are_counted_once_even_when_two_catalogs_list_them() {
        let d = Dir::new("overlimit");
        let c = d.catalogs();
        std::fs::write(c.join("master.csv"), fixture("master.csv")).unwrap();
        let mut m = entry("master.csv", "csv", "First");
        m.push_str(&entry("master.csv", "csv", "Second"));
        std::fs::write(c.join(MANIFEST_FILE), m).unwrap();
        let set = CatalogSet::load(&d.0, 1);
        let none = |_: &OnionAddress| false;
        let all = set.find(&terms("example"), 1000, &none).hosts.len();
        assert!(all >= 3);
        let one = set.find(&terms("example"), 1, &none);
        assert_eq!(one.hosts.len(), 1);
        assert_eq!(one.more, all - 1, "a host listed twice is one host");
    }

    #[test]
    fn a_catalog_with_no_accepted_entry_is_a_failure_not_a_searched_source() {
        let d = Dir::new("empty");
        let c = d.catalogs();
        std::fs::write(c.join("empty.txt"), b"").unwrap();
        std::fs::write(c.join("words.txt"), b"nothing useful here\njust words\n").unwrap();
        std::fs::write(c.join("master.csv"), fixture("master.csv")).unwrap();
        let mut m = entry("empty.txt", "list", "Empty file");
        m.push_str(&entry("words.txt", "list", "No address"));
        m.push_str(&entry("master.csv", "csv", "Master"));
        std::fs::write(c.join(MANIFEST_FILE), m).unwrap();
        let set = CatalogSet::load(&d.0, 1);
        let failed: Vec<(usize, &str)> = set.failures().iter().map(|f| (f.index, f.code)).collect();
        assert_eq!(failed, [(0, "no_entries"), (1, "no_entries")]);
        assert_eq!(set.loaded().len(), 1);
        assert_eq!(set.status_json()["failed"], 2);
    }

    #[test]
    fn the_entry_cap_skips_the_catalog_that_would_go_over_it() {
        let d = Dir::new("cap");
        let c = d.catalogs();
        std::fs::write(c.join("master.csv"), fixture("master.csv")).unwrap();
        std::fs::write(c.join("list.txt"), fixture("address_list.txt")).unwrap();
        let mut m = entry("master.csv", "csv", "Master");
        m.push_str(&entry("list.txt", "list", "List"));
        m.push_str(&entry("master.csv", "csv", "Master again"));
        std::fs::write(c.join(MANIFEST_FILE), m).unwrap();
        let free = CatalogSet::load(&d.0, 1);
        assert_eq!(
            free.loaded().len(),
            3,
            "no cap is reached with the real limit"
        );
        let n1 = free.loaded()[0].catalog.entries.len();
        let n2 = free.loaded()[1].catalog.entries.len();

        // Exactly the first two fit. The third would go over.
        let set = CatalogSet::load_capped(&d.0, 1, n1 + n2);
        let labels: Vec<&str> = set.loaded().iter().map(|l| l.label.as_str()).collect();
        assert_eq!(labels, ["Master", "List"]);
        let failed: Vec<(usize, &str)> = set.failures().iter().map(|f| (f.index, f.code)).collect();
        assert_eq!(failed, [(2, "catalog_entry_cap")]);
        assert_eq!(set.entry_count(), n1 + n2);
        // One entry less and the second one is skipped too.
        let tight = CatalogSet::load_capped(&d.0, 1, n1 + n2 - 1);
        assert_eq!(tight.loaded().len(), 1);
        assert_eq!(tight.failures()[0].code, "catalog_entry_cap");
        // A catalog that is skipped for the cap is reported by code only.
        assert!(!set.status_json()["failures"].to_string().contains("again"));
    }

    const OTHER_HOST: &str = "366ltqvokspi6itp5a65mh6k5fcisx3hxniw43elg6dyoeylbsresuqd.onion";

    fn list_entry(file: &str, source: &str, category: &str) -> String {
        format!(
            "[[catalog]]\nfile = \"{file}\"\nformat = \"list\"\nsource = \"{source}\"\nlicense = \"synthetic\"\ncategory = \"{category}\"\n\n"
        )
    }

    fn hunt_set(tag: &str, files: &[(&str, &str, &str, &str)]) -> (Dir, CatalogSet) {
        let d = Dir::new(tag);
        let c = d.catalogs();
        let mut manifest = String::new();
        for (file, source, category, body) in files {
            std::fs::write(c.join(file), body).unwrap();
            manifest.push_str(&list_entry(file, source, category));
        }
        std::fs::write(c.join(MANIFEST_FILE), manifest).unwrap();
        let set = CatalogSet::load(&d.0, 1);
        (d, set)
    }

    /// The first `n` sources of the list: the hosts and the length of the whole list.
    fn first_hosts(set: &CatalogSet, tags: Option<&[&str]>, n: usize) -> (Vec<HostMatch>, usize) {
        let got = set.hunt_sources(tags, |total| (0..total.min(n)).collect());
        (got.hosts.into_iter().map(|(_, h)| h).collect(), got.total)
    }

    #[test]
    fn hunt_sources_pick_by_tag_without_regard_to_case_and_merge_a_repeated_host() {
        let both = format!("{TOR_PROJECT}\n{OTHER_HOST}\n");
        let (_d, set) = hunt_set(
            "hunt-tags",
            &[
                ("a.txt", "One", "Leak-Site", &both),
                ("b.txt", "Two", "forum", TOR_PROJECT),
            ],
        );
        // A tag is matched without regard to case, in either direction.
        for want in ["leak-site", "LEAK-SITE", "Leak-Site"] {
            let (got, total) = first_hosts(&set, Some(&[want]), 10);
            let hosts: Vec<&str> = got.iter().map(|h| h.address.host()).collect();
            assert_eq!(hosts, [TOR_PROJECT, OTHER_HOST], "{want}");
            assert_eq!(total, 2);
        }
        // Only the catalog with the tag is a source of that host, and the labels say which.
        let (forum, _) = first_hosts(&set, Some(&["forum"]), 10);
        assert_eq!(forum.len(), 1);
        assert_eq!(forum[0].labels, ["Two"]);
        // A word that no catalog has gives no source.
        let (none, total) = first_hosts(&set, Some(&["market"]), 10);
        assert!(none.is_empty());
        assert_eq!(total, 0);
        // No tag filter: every host once, the repeated one merged from both catalogs.
        let (all, _) = first_hosts(&set, None, 10);
        assert_eq!(all.len(), 2);
        let merged = all
            .iter()
            .find(|h| h.address.host() == TOR_PROJECT)
            .unwrap();
        assert_eq!(merged.labels, ["One", "Two"]);
        assert!(merged.tags.iter().any(|t| t == "leak-site"));
        assert!(merged.tags.iter().any(|t| t == "forum"));
    }

    #[test]
    fn hunt_sources_read_the_chosen_positions_and_count_each_host_once() {
        let both = format!("{TOR_PROJECT}\n{OTHER_HOST}\n");
        let (_d, set) = hunt_set(
            "hunt-limit",
            &[
                ("a.txt", "One", "forum", &both),
                ("b.txt", "Two", "forum", &both),
            ],
        );
        let (one, total) = first_hosts(&set, None, 1);
        // The second host is in two catalogs and is counted once.
        assert_eq!((one.len(), total), (1, 2));
        // A chosen host merges every catalog that lists it.
        assert_eq!(one[0].labels, ["One", "Two"]);
        let second = set.hunt_sources(None, |_| vec![1]);
        assert_eq!(second.hosts.len(), 1);
        assert_eq!(second.hosts[0].0, 1);
        assert_eq!(second.hosts[0].1.address.host(), OTHER_HOST);
        assert_eq!(second.hosts[0].1.labels, ["One", "Two"]);
        // A position past the end gives nothing.
        assert!(set.hunt_sources(None, |_| vec![2]).hosts.is_empty());
        let (zero, total) = first_hosts(&set, None, 0);
        assert_eq!((zero.len(), total), (0, 2));
    }
}
