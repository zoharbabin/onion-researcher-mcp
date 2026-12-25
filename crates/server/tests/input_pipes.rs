#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A named pipe where a catalog or a denylist file should be. Opening a pipe for reading blocks
//! until someone writes, so the loaders must refuse it before the open.
//!
//! These tests start a child process (`mkfifo`), so they take no file lock and their binary has
//! no test that does (see `no_source_file_starts_a_process` in `source_rules.rs`).

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use onion_researcher_core::audit::Digest;
use onion_researcher_core::denylist::{MIN_ENTRIES, host_hash_hex};
use onion_researcher_mcp::catalogs::{CATALOG_DIR, CatalogSet, MANIFEST_FILE};
use onion_researcher_mcp::denylist::{LIST_FILE, LoadError, META_FILE, Snapshot};
use onion_researcher_mcp::hex::sha256;

/// A fresh folder under the system temp dir, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let d =
            std::env::temp_dir().join(format!("onion-input-pipes-{}-{tag}", std::process::id()));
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

fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

/// Runs `work` in a thread. A call that blocks on a pipe fails the test instead of hanging it.
fn within_a_few_seconds<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the load hung on a file that is not a regular file")
}

fn entry(file: &str, source: &str) -> String {
    format!(
        "[[catalog]]\nfile = \"{file}\"\nformat = \"csv\"\nsource = \"{source}\"\nlicense = \"synthetic\"\n\n"
    )
}

#[test]
fn only_a_regular_file_is_opened_a_fifo_a_link_and_a_folder_are_not() {
    let d = Dir::new("catalogs");
    let c = d.0.join(CATALOG_DIR);
    std::fs::create_dir_all(&c).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/catalog")
        .join("master.csv");
    std::fs::copy(fixture, c.join("master.csv")).unwrap();
    std::os::unix::fs::symlink(c.join("master.csv"), c.join("link.csv")).unwrap();
    std::fs::create_dir_all(c.join("folder.csv")).unwrap();
    mkfifo(&c.join("pipe.csv"));
    let mut m = entry("master.csv", "Master");
    m.push_str(&entry("link.csv", "Link"));
    m.push_str(&entry("folder.csv", "Folder"));
    m.push_str(&entry("pipe.csv", "Pipe"));
    std::fs::write(c.join(MANIFEST_FILE), m).unwrap();

    let root = d.0.clone();
    let (loaded, failed) = within_a_few_seconds(move || {
        let set = CatalogSet::load(&root, 1);
        let failed: Vec<(usize, &str)> = set.failures().iter().map(|f| (f.index, f.code)).collect();
        (set.loaded().len(), failed)
    });
    assert_eq!(loaded, 1);
    assert_eq!(
        failed,
        [
            (1, "file_unreadable"),
            (2, "file_unreadable"),
            (3, "file_unreadable")
        ]
    );
}

/// A FIFO in place of a snapshot file must fail at once. Opening it would wait for a writer, and
/// the server would never start.
#[test]
fn a_fifo_as_a_snapshot_file_does_not_hang() {
    let list: String = (0..MIN_ENTRIES)
        .map(|i| format!("{}\n", host_hash_hex(&format!("filler{i}.onion"))))
        .collect();
    let meta = format!(
        "fetched_at=1700000000\nsha256={}\n",
        Digest::from_bytes(sha256(list.as_bytes())).to_hex()
    );
    for name in [META_FILE, LIST_FILE] {
        let dir = Dir::new(&format!("denylist-{name}"));
        std::fs::write(dir.0.join(LIST_FILE), &list).unwrap();
        std::fs::write(dir.0.join(META_FILE), &meta).unwrap();
        // The snapshot is good before the pipe takes the place of one of its files.
        assert!(Snapshot::load(&dir.0).is_ok());
        std::fs::remove_file(dir.0.join(name)).unwrap();
        mkfifo(&dir.0.join(name));
        let path = dir.0.clone();
        let got = within_a_few_seconds(move || Snapshot::load(&path).map(|_| ()));
        assert_eq!(got, Err(LoadError::Unreadable), "{name}");
    }
}
