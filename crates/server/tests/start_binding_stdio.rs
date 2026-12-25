#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The start event binds the hashes of the engagement, monitors and catalogs files (plan 14,
//! control AUD-04). The real server twin starts over a config folder, and the first audit line is
//! compared with the SHA-256 of the bytes on disk. Each known-false case changes one file and
//! shows that the hash moves.

mod common;

use common::{A, B, Mcp, TempDir, policy};
use onion_researcher_core::audit::Digest;
use onion_researcher_mcp::hex::sha256_hex;
use serde_json::Value;

const MONITORS: &str = r#"[[monitor]]
id = "mon-1"
engagement = "eng-1"
mode = "leak_site_watch"
subject = "org-main"
interval_minutes = 15

[[monitor.source]]
address = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
parser = "line_list"
"#;

const MANIFEST: &str = "[[catalog]]\nfile = \"c0.txt\"\nformat = \"list\"\nsource = \"Fixture\"\nlicense = \"synthetic\"\ncategory = \"leak\"\n";

fn config(tag: &str) -> TempDir {
    TempDir::with_policy(tag, &policy(&[A], ""))
}

fn catalogs(dir: &TempDir, manifest: &str, files: &[(&str, &str)]) {
    let cat = dir.0.join("catalogs");
    std::fs::create_dir_all(&cat).unwrap();
    std::fs::write(cat.join("catalogs.toml"), manifest).unwrap();
    for (name, text) in files {
        std::fs::write(cat.join(name), text).unwrap();
    }
}

/// The `config` object of the first audit line of one server run.
fn start_config(dir: &TempDir) -> Value {
    let stderr = Mcp::start(&dir.0, None).finish().stderr;
    let first = stderr
        .lines()
        .find(|l| l.starts_with("{\"seq\":0,"))
        .unwrap_or_else(|| panic!("no start line in:\n{stderr}"));
    let v: Value = serde_json::from_str(first).unwrap();
    assert_eq!(v["kind"], "config_bound");
    v["config"].clone()
}

fn digest_of(parts: &[&[u8]]) -> String {
    Digest::sha256(&parts.concat()).to_hex()
}

#[test]
fn start_event_binds_the_monitors_and_catalogs_files() {
    let dir = config("bind-all");
    std::fs::write(dir.0.join("monitors.toml"), MONITORS).unwrap();
    catalogs(&dir, MANIFEST, &[("c0.txt", &format!("{B}\n"))]);
    let c = start_config(&dir);
    assert_eq!(c["monitors"], sha256_hex(MONITORS.as_bytes()));
    // The catalogs digest is SHA-256 over the manifest hash and the hash of each loaded file.
    let manifest_hash = Digest::sha256(MANIFEST.as_bytes());
    let file_hash = Digest::sha256(format!("{B}\n").as_bytes());
    assert_eq!(
        c["catalogs"],
        digest_of(&[manifest_hash.as_bytes(), file_hash.as_bytes()])
    );
}

#[test]
fn start_event_says_absent_for_files_that_do_not_exist() {
    let dir = config("bind-absent");
    let c = start_config(&dir);
    assert_eq!(c["engagement"], "absent");
    assert_eq!(c["monitors"], "absent");
    assert_eq!(c["catalogs"], "absent");
}

#[test]
fn a_change_to_any_of_the_files_moves_its_hash_and_no_other() {
    let dir = config("bind-change");
    std::fs::write(dir.0.join("monitors.toml"), MONITORS).unwrap();
    catalogs(&dir, MANIFEST, &[("c0.txt", &format!("{B}\n"))]);
    let before = start_config(&dir);

    // One space in monitors.toml.
    std::fs::write(dir.0.join("monitors.toml"), format!("{MONITORS} ")).unwrap();
    let after = start_config(&dir);
    assert_ne!(after["monitors"], before["monitors"]);
    assert_eq!(after["catalogs"], before["catalogs"]);
    assert_eq!(after["policy"], before["policy"]);

    // One more host in a catalog file.
    std::fs::write(dir.0.join("monitors.toml"), MONITORS).unwrap();
    catalogs(&dir, MANIFEST, &[("c0.txt", &format!("{B}\n{A}\n"))]);
    let after = start_config(&dir);
    assert_eq!(after["monitors"], before["monitors"]);
    assert_ne!(after["catalogs"], before["catalogs"]);

    // The manifest changes and the file stays.
    catalogs(
        &dir,
        &format!("{MANIFEST}\n# note\n"),
        &[("c0.txt", &format!("{B}\n"))],
    );
    let after = start_config(&dir);
    assert_ne!(after["catalogs"], before["catalogs"]);
}

#[test]
fn a_catalog_that_does_not_load_changes_the_digest_and_a_bad_manifest_is_still_bound() {
    let dir = config("bind-failed");
    catalogs(&dir, MANIFEST, &[("c0.txt", &format!("{B}\n"))]);
    let loaded = start_config(&dir)["catalogs"].clone();

    // The listed file is gone: the catalog is skipped, and the digest says the set differs.
    std::fs::remove_file(dir.0.join("catalogs/c0.txt")).unwrap();
    let gone = start_config(&dir)["catalogs"].clone();
    assert_ne!(gone, loaded);
    assert_eq!(
        gone,
        digest_of(&[Digest::sha256(MANIFEST.as_bytes()).as_bytes()])
    );

    // A manifest that does not parse still has a hash: the trail shows which bytes were refused.
    let bad = "this is not toml [[";
    catalogs(&dir, bad, &[]);
    let invalid = start_config(&dir)["catalogs"].clone();
    assert_eq!(
        invalid,
        digest_of(&[Digest::sha256(bad.as_bytes()).as_bytes()])
    );
}

#[test]
fn a_monitors_file_that_does_not_parse_is_still_bound() {
    let dir = config("bind-bad-monitors");
    let bad = "monitor = 3\n";
    std::fs::write(dir.0.join("monitors.toml"), bad).unwrap();
    assert_eq!(start_config(&dir)["monitors"], sha256_hex(bad.as_bytes()));
}

#[test]
fn a_manifest_that_is_not_text_is_still_hashed() {
    let dir = config("hash-binary");
    let bytes: &[u8] = &[0xff, 0xfe, 0x00, b'[', b'[', 0x80];
    catalogs(&dir, "", &[]);
    std::fs::write(dir.0.join("catalogs/catalogs.toml"), bytes).unwrap();
    assert_eq!(
        start_config(&dir)["catalogs"],
        digest_of(&[Digest::sha256(bytes).as_bytes()])
    );
}

const ENGAGEMENT: &str = r#"id = "eng-1"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = 2020-01-01T00:00:00Z
expires = 2090-01-01T00:00:00Z
modes = ["leak_site_watch"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#;

/// A comment line repeated until the file is one byte over `limit`.
fn over(limit: usize, head: &str) -> String {
    let mut s = head.to_owned();
    while s.len() <= limit {
        s.push_str("# padding padding padding padding padding padding\n");
    }
    s
}

#[test]
fn an_engagement_file_is_hashed_only_when_it_loaded() {
    let dir = config("bind-engagement");
    let path = dir.0.join("engagement.toml");

    // Loaded: the hash of the bytes.
    std::fs::write(&path, ENGAGEMENT).unwrap();
    assert_eq!(
        start_config(&dir)["engagement"],
        sha256_hex(ENGAGEMENT.as_bytes())
    );
    // The known-false cases: a file that is there and is not loaded says absent.
    // Invalid (does not parse), over the 256 KiB limit, and not readable as a file.
    std::fs::write(&path, "this is not toml [[").unwrap();
    assert_eq!(start_config(&dir)["engagement"], "absent", "invalid");
    std::fs::write(&path, over(256 * 1024, ENGAGEMENT)).unwrap();
    assert_eq!(start_config(&dir)["engagement"], "absent", "too large");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(start_config(&dir)["engagement"], "absent", "unreadable");
    std::fs::remove_dir(&path).unwrap();
    assert_eq!(start_config(&dir)["engagement"], "absent", "missing");
}

#[test]
fn a_monitors_file_is_hashed_when_read_in_full_and_absent_otherwise() {
    let dir = config("bind-monitors-cases");
    let path = dir.0.join("monitors.toml");
    // Read in full and valid, and read in full and invalid: both have the hash.
    std::fs::write(&path, MONITORS).unwrap();
    assert_eq!(
        start_config(&dir)["monitors"],
        sha256_hex(MONITORS.as_bytes())
    );
    let bad = "monitor = 3\n";
    std::fs::write(&path, bad).unwrap();
    assert_eq!(start_config(&dir)["monitors"], sha256_hex(bad.as_bytes()));
    // Over the 128 KiB limit: not read in full, so absent.
    std::fs::write(&path, over(128 * 1024, MONITORS)).unwrap();
    assert_eq!(start_config(&dir)["monitors"], "absent", "too large");
    // Not a file.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(start_config(&dir)["monitors"], "absent", "unreadable");
    std::fs::remove_dir(&path).unwrap();
    assert_eq!(start_config(&dir)["monitors"], "absent", "missing");
}

#[test]
fn a_catalogs_manifest_is_bound_when_read_in_full_and_absent_otherwise() {
    let dir = config("bind-catalogs-cases");
    let manifest = dir.0.join("catalogs/catalogs.toml");
    // Over the 64 KiB limit: not read in full, so absent.
    catalogs(&dir, &over(64 * 1024, MANIFEST), &[]);
    assert_eq!(start_config(&dir)["catalogs"], "absent", "too large");
    // Not a file.
    std::fs::remove_file(&manifest).unwrap();
    std::fs::create_dir(&manifest).unwrap();
    assert_eq!(start_config(&dir)["catalogs"], "absent", "unreadable");
    std::fs::remove_dir(&manifest).unwrap();
    assert_eq!(start_config(&dir)["catalogs"], "absent", "missing");
    // The same folder with a manifest that is read in full: bound, even when it is invalid.
    let bad = "this is not toml [[";
    std::fs::write(&manifest, bad).unwrap();
    assert_eq!(
        start_config(&dir)["catalogs"],
        digest_of(&[Digest::sha256(bad.as_bytes()).as_bytes()])
    );
}
