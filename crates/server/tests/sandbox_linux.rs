//! The Landlock sandbox of `mcp` against a real kernel (task P7-2, control CTR-06).
//!
//! Landlock cannot be lifted, so the checks run in a child process: the test starts its own
//! binary again with `SANDBOX_CHILD` set, and the child applies the sandbox to itself. A control
//! run (`baseline`) does the same operations with no sandbox and shows that each one works, so a
//! pass of the sandbox run cannot come from an operation that never worked.
//!
//! macOS has no Landlock, so the file is empty there. On Linux, a kernel without Landlock makes
//! the sandbox run report `unavailable`. The test then says so and passes, unless
//! `ONION_REQUIRE_LANDLOCK_TEST=1` is set, which turns that into a failure. The container run of
//! this test (see tests/README.md) sets it.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use onion_researcher_mcp::sandbox::{self, State};

const CHILD_ENV: &str = "SANDBOX_CHILD";
const REQUIRE_ENV: &str = "ONION_REQUIRE_LANDLOCK_TEST";

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("onion-sandbox-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("allowed")).unwrap();
        fs::create_dir_all(root.join("other")).unwrap();
        for name in ["ok.txt", "del.txt", "ren.txt"] {
            fs::write(root.join("allowed").join(name), b"readable").unwrap();
        }
        fs::write(root.join("other/secret.txt"), b"not for the server").unwrap();
        fs::write(root.join("other/del.txt"), b"x").unwrap();
        // A program inside a granted folder. The grant is read-only, so it must not run.
        fs::copy("/bin/true", root.join("allowed/prog")).unwrap();
        Dirs { root }
    }

    fn allowed(&self) -> PathBuf {
        self.root.join("allowed")
    }

    fn other(&self) -> PathBuf {
        self.root.join("other")
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn denied<T>(what: &str, r: std::io::Result<T>) -> Result<(), String> {
    match r {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(format!("{what}: failed with {e}, want permission denied")),
        Ok(_) => Err(format!("{what}: worked, want permission denied")),
    }
}

fn worked<T>(what: &str, r: std::io::Result<T>) -> Result<(), String> {
    r.map(|_| ())
        .map_err(|e| format!("{what}: failed with {e}, want success"))
}

/// Every operation the sandbox must stop, and the reads it must keep. `sandboxed` says which
/// answer is right for the stoppable ones: denied with the sandbox, success without it.
fn operations(d: &Dirs, sandboxed: bool) -> Vec<String> {
    let a = d.allowed();
    let o = d.other();
    let stop = |what: &str, r: std::io::Result<()>| {
        if sandboxed {
            denied(what, r)
        } else {
            worked(what, r)
        }
    };
    let mut bad = Vec::new();
    let results = vec![
        // What the server needs stays possible.
        worked(
            "read a file in a granted folder",
            fs::read(a.join("ok.txt")),
        ),
        worked("list a granted folder", fs::read_dir(&a).map(|_| ())),
        worked(
            "read /proc/self/status",
            fs::read_to_string("/proc/self/status"),
        ),
        // Writes of every kind in a granted folder.
        stop(
            "create a file",
            fs::File::create(a.join("new.txt")).map(|_| ()),
        ),
        stop(
            "open a file for write",
            fs::OpenOptions::new()
                .write(true)
                .open(a.join("ok.txt"))
                .map(|_| ()),
        ),
        stop(
            "open a file to append",
            fs::OpenOptions::new()
                .append(true)
                .open(a.join("ok.txt"))
                .map(|_| ()),
        ),
        stop(
            "truncate a file on open",
            fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(a.join("ok.txt"))
                .map(|_| ()),
        ),
        stop("delete a file", fs::remove_file(a.join("del.txt"))),
        stop(
            "rename a file",
            fs::rename(a.join("ren.txt"), a.join("moved.txt")),
        ),
        stop("make a folder", fs::create_dir(a.join("sub"))),
        stop(
            "make a symlink",
            std::os::unix::fs::symlink("ok.txt", a.join("link")),
        ),
        stop(
            "make a hard link",
            fs::hard_link(a.join("ok.txt"), a.join("hard")),
        ),
        // Outside the granted folders nothing is readable or writable.
        stop("write outside", fs::write(o.join("new.txt"), b"x")),
        stop("delete outside", fs::remove_file(o.join("del.txt"))),
        // Nothing may run, also not a program that sits in a folder the server may read. This
        // alone would pass with Execute granted, because a dynamic program also needs its loader
        // from `/lib`, which is outside the grant. The `root_grant` run below closes that gap.
        stop(
            "run a program",
            Command::new("/bin/true").status().map(|_| ()),
        ),
        stop(
            "run a program inside a granted folder",
            Command::new(a.join("prog")).status().map(|_| ()),
        ),
    ];
    // Reads outside the grant: allowed without the sandbox, denied with it.
    let read_outside = fs::read(o.join("secret.txt")).map(|_| ());
    let read_outside = if sandboxed {
        denied("read outside", read_outside)
    } else {
        worked("read outside", read_outside)
    };
    for r in results.into_iter().chain([read_outside]) {
        if let Err(e) = r {
            bad.push(e);
        }
    }
    bad
}

/// The child. Without `SANDBOX_CHILD` it does nothing, so a plain `cargo test` passes through it.
#[test]
fn child_run() {
    let Ok(mode) = std::env::var(CHILD_ENV) else {
        return;
    };
    let d = Dirs::new(&mode);
    if mode == "baseline" {
        let bad = operations(&d, false);
        assert!(bad.is_empty(), "baseline: {bad:#?}");
        println!("SANDBOX_RESULT baseline ok");
        return;
    }
    // The read grant on the whole file system. Every file is then readable, and still no program
    // may run: the sandbox grants no Execute right anywhere, so the loader and the program are
    // both denied. With Execute granted, the program would run.
    let root = mode == "root_grant";
    let scope = if root {
        sandbox::Scope::for_mcp(
            Path::new("/"),
            &d.allowed().join("state"),
            &d.allowed().join("state.key"),
            None,
            &d.allowed().join("denylist"),
        )
    } else {
        sandbox::Scope::for_mcp(
            &d.allowed(),
            &d.allowed().join("state"),
            &d.allowed().join("state.key"),
            None,
            &d.allowed().join("denylist"),
        )
    };
    let report = sandbox::apply(&scope);
    println!(
        "SANDBOX_RESULT state={} abi={:?}",
        report.state.code(),
        report.kernel_abi
    );
    if report.state == State::Unavailable {
        return;
    }
    assert_eq!(report.state, State::Enforced, "{report:?}");
    // A full enforcement of the rights of ABI 3 needs a kernel of ABI 3 or newer, and the report
    // says which one.
    assert!(
        report.kernel_abi.is_some_and(|abi| abi >= 3),
        "enforced with no ABI of 3 or more: {report:?}"
    );
    if root {
        let a = d.allowed();
        let results = [
            worked("read a file anywhere", fs::read("/proc/self/status")),
            worked(
                "read a file in the other folder",
                fs::read(d.other().join("secret.txt")),
            ),
            denied("run /bin/true", Command::new("/bin/true").status()),
            denied(
                "run a program inside a granted folder",
                Command::new(a.join("prog")).status(),
            ),
            denied(
                "create a file anywhere",
                fs::File::create(d.other().join("new.txt")),
            ),
        ];
        let bad: Vec<String> = results.into_iter().filter_map(Result::err).collect();
        assert!(bad.is_empty(), "root_grant: {bad:#?}");
        println!("SANDBOX_RESULT checks ok");
        return;
    }
    let bad = operations(&d, true);
    assert!(bad.is_empty(), "sandbox: {bad:#?}");
    // A thread made after the sandbox is under it as well.
    let a = d.allowed();
    let from_thread = std::thread::spawn(move || {
        denied(
            "create a file from a new thread",
            fs::File::create(a.join("thread.txt")),
        )
    })
    .join()
    .unwrap();
    assert_eq!(from_thread, Ok(()));
    // A write to stderr (an inherited descriptor) still works: logs and the audit trail use it.
    writeln!(std::io::stderr(), "stderr works after the sandbox").unwrap();
    println!("SANDBOX_RESULT checks ok");
}

fn run_child(mode: &str) -> (bool, String) {
    let me = std::env::current_exe().unwrap();
    let child = Command::new(me)
        .args(["--exact", "child_run", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, mode)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let out = child.wait_with_output().unwrap();
    // The sandboxed child cannot delete its own folder. The parent can.
    let _ = fs::remove_dir_all(std::env::temp_dir().join(format!("onion-sandbox-{mode}-{pid}")));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn without_the_sandbox_every_operation_works() {
    let (ok, text) = run_child("baseline");
    assert!(ok, "{text}");
    assert!(text.contains("SANDBOX_RESULT baseline ok"), "{text}");
}

#[test]
fn with_the_sandbox_nothing_can_be_written_or_run_and_only_the_grant_can_be_read() {
    let (ok, text) = run_child("sandboxed");
    assert!(ok, "{text}");
    if text.contains("SANDBOX_RESULT state=unavailable") {
        assert!(
            std::env::var(REQUIRE_ENV).as_deref() != Ok("1"),
            "this kernel has no Landlock and {REQUIRE_ENV}=1 is set: {text}"
        );
        eprintln!("SKIPPED: no Landlock in this kernel, the sandbox was not tested");
        return;
    }
    assert!(text.contains("SANDBOX_RESULT state=enforced"), "{text}");
    assert!(text.contains("SANDBOX_RESULT checks ok"), "{text}");
}

/// Known-false for a grant of Execute: with read access to the whole file system, no program runs.
#[test]
fn a_read_grant_on_the_whole_file_system_still_runs_nothing() {
    let (ok, text) = run_child("root_grant");
    assert!(ok, "{text}");
    if text.contains("SANDBOX_RESULT state=unavailable") {
        assert!(
            std::env::var(REQUIRE_ENV).as_deref() != Ok("1"),
            "this kernel has no Landlock and {REQUIRE_ENV}=1 is set: {text}"
        );
        eprintln!("SKIPPED: no Landlock in this kernel, the sandbox was not tested");
        return;
    }
    assert!(text.contains("SANDBOX_RESULT state=enforced"), "{text}");
    assert!(text.contains("SANDBOX_RESULT checks ok"), "{text}");
}

/// Known-false: a scope that grants a folder write access cannot be built. The scope type has no
/// way to say it, so the check is that the grant list holds only what the constructor was given.
#[test]
fn the_scope_never_holds_a_path_that_was_not_given() {
    let d = Dirs::new("scope");
    let scope = sandbox::Scope::for_mcp(
        &d.allowed(),
        &d.allowed().join("state"),
        &d.allowed().join("state.key"),
        None,
        &d.allowed().join("denylist"),
    );
    let outside: &Path = &d.other();
    assert!(scope.read_paths().iter().all(|p| !p.starts_with(outside)));
}
