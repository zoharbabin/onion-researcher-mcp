#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Loading the evidence key from a file (task P6-4, control EVD-02). These tests write files, so
//! they live here and not in `src` (the write rule of `tool_rules.rs` scans `src`). Every seed is
//! built at run time from a label, so no key sits in the source.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use onion_researcher_mcp::evidence::{
    DEFAULT_KEY_FILE, KeyError, SigningKey, load_at_start, load_key,
};
use onion_researcher_mcp::hex::{self, sha256};

fn seed(tag: &str) -> [u8; 32] {
    sha256(format!("test-seed/{tag}").as_bytes())
}

fn key(tag: &str) -> SigningKey {
    SigningKey::from_seed(seed(tag)).unwrap()
}

fn tmp(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "onion-evidence-test-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ------------------------------------------------------------------------------------ the key

#[test]
fn the_key_file_loads_with_one_line_feed_and_signs() {
    let dir = tmp("key-ok");
    let hex = hex::encode(&seed("file"));
    for (name, text) in [("plain", hex.clone()), ("lf", format!("{hex}\n"))] {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        let k = load_key(&path).unwrap();
        assert_eq!(k.public(), key("file").public(), "{name}");
    }
}

/// Known-false: each of these must not give a key.
#[test]
fn bad_key_files_are_refused() {
    let dir = tmp("key-bad");
    let good = hex::encode(&seed("bad"));
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("short", good[..62].to_owned()),
        ("long", format!("{good}00")),
        ("upper", good.to_uppercase()),
        ("two line feeds", format!("{good}\n\n")),
        ("crlf", format!("{good}\r\n")),
        ("prefix", format!("0x{good}")),
        ("not hex", "g".repeat(64)),
        ("huge", "a".repeat(1000)),
    ];
    for (name, text) in cases {
        let path = dir.join(name.replace(' ', "-"));
        std::fs::write(&path, text).unwrap();
        assert_eq!(load_key(&path).err(), Some(KeyError::Bad), "{name}");
    }
    assert_eq!(
        load_key(&dir.join("missing")).err(),
        Some(KeyError::Missing)
    );
}

#[cfg(unix)]
#[test]
fn a_link_a_folder_and_a_world_writable_file_are_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tmp("key-kind");
    let good = dir.join("good");
    std::fs::write(&good, hex::encode(&seed("kind"))).unwrap();
    let link = dir.join("link");
    symlink(&good, &link).unwrap();
    assert_eq!(load_key(&link).err(), Some(KeyError::NotRegular));
    assert_eq!(load_key(&dir).err(), Some(KeyError::NotRegular));
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(load_key(&good).err(), Some(KeyError::Writable));
    // Only the bit for every user counts: a file that others can write is refused even when the
    // group cannot, and a file the group can write is not.
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o602)).unwrap();
    assert_eq!(load_key(&good).err(), Some(KeyError::Writable));
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert!(load_key(&good).is_ok());
    // Readable by others is fine, as for the state key.
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_key(&good).is_ok());
}

#[test]
fn a_missing_default_file_means_no_key_and_a_missing_named_file_is_an_error() {
    let dir = tmp("key-start");
    assert!(load_at_start(&dir, None).unwrap().is_none());
    assert!(
        load_at_start(&dir, Some(String::new().into()))
            .unwrap()
            .is_none()
    );
    let named = dir.join("elsewhere");
    assert_eq!(
        load_at_start(&dir, Some(named.clone().into())).err(),
        Some(KeyError::Missing)
    );
    // A file that exists and is bad stops the start, also as the default file.
    std::fs::write(dir.join(DEFAULT_KEY_FILE), "nope").unwrap();
    assert_eq!(load_at_start(&dir, None).err(), Some(KeyError::Bad));
    std::fs::write(dir.join(DEFAULT_KEY_FILE), hex::encode(&seed("start"))).unwrap();
    assert!(load_at_start(&dir, None).unwrap().is_some());
}
