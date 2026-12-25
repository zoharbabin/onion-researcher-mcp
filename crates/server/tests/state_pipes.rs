#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A named pipe where a key file, log or salt should be (task P5-1). Opening a pipe for reading
//! blocks until someone writes, so the code must refuse it before the open.
//!
//! This test is alone in its own test binary on purpose. It starts a child process (`mkfifo`).
//! A child forked while another test holds a file lock keeps that lock alive for a moment, and
//! made the lock tests in `state_store.rs` fail at random.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use onion_researcher_core::grading::Id;
use onion_researcher_core::state::RootKey;
use onion_researcher_mcp::state_store::{StateReader, StoreError, load_root_key};
use onion_researcher_mcp::state_writer::StateWriter;

fn root() -> RootKey {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::try_from(i).unwrap().wrapping_mul(31).wrapping_add(5);
    }
    RootKey::from_bytes(b)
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
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the call blocked on a pipe")
}

fn reads_with_a_pipe_at(dir: &Path, file: &Path, eng: &Id) {
    let saved = fs::read(file).unwrap();
    fs::remove_file(file).unwrap();
    mkfifo(file);
    let (root_dir, eng) = (dir.to_path_buf(), eng.clone());
    let e = within_a_few_seconds(move || {
        StateReader::new(&root_dir)
            .read(&root(), &eng, None)
            .unwrap_err()
    });
    assert_eq!(e, StoreError::NotRegular);
    fs::remove_file(file).unwrap();
    fs::write(file, saved).unwrap();
}

#[test]
fn a_pipe_is_refused_for_the_key_file_the_log_and_the_salt() {
    let dir: PathBuf = std::env::temp_dir().join(format!("onion-pipes-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let eng = Id::new("eng-a").unwrap();
    StateWriter::new(&dir)
        .append(&root(), &eng, b"one", None)
        .unwrap();
    let folder = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .next()
        .unwrap();

    let key_pipe = dir.join("key-pipe");
    mkfifo(&key_pipe);
    let e = within_a_few_seconds(move || load_root_key(&key_pipe).unwrap_err());
    assert_eq!(e, StoreError::NotRegular);

    reads_with_a_pipe_at(&dir, &folder.join("log"), &eng);
    reads_with_a_pipe_at(&dir, &folder.join("salt"), &eng);
    let head = StateReader::new(&dir).read(&root(), &eng, None).unwrap().0;
    assert_eq!(head.count, 1);
    fs::remove_dir_all(&dir).unwrap();
}
