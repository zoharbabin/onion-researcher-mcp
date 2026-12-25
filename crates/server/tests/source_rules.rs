#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Source scans for invariants 1 to 3: no proxy environment variables, no name resolution.

use std::path::{Path, PathBuf};

const PROXY_ENV: [&str; 4] = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"];
const RESOLVER_CALLS: [&str; 5] = [
    "to_socket_addrs",
    "lookup_host",
    "getaddrinfo",
    "gethostbyname",
    "ToSocketAddrs",
];

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Production sources of every crate except the test fakes.
fn production_sources() -> Vec<(PathBuf, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for name in ["core", "net", "server"] {
        rust_sources(&crates.join(name).join("src"), &mut files);
    }
    assert!(
        files.len() >= 5,
        "scan found too few files: {}",
        files.len()
    );
    files
        .into_iter()
        .map(|p| (p.clone(), std::fs::read_to_string(&p).unwrap()))
        .collect()
}

fn mentions_proxy_env(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    PROXY_ENV.iter().any(|n| lower.contains(n))
}

fn calls_a_resolver(text: &str) -> bool {
    RESOLVER_CALLS.iter().any(|n| text.contains(n))
}

#[test]
fn detectors_catch_known_bad_text() {
    assert!(mentions_proxy_env(r#"std::env::var("HTTP_PROXY")"#));
    assert!(mentions_proxy_env(r#"env::var("https_proxy")"#));
    assert!(mentions_proxy_env("let k = \"ALL_PROXY\";"));
    assert!(mentions_proxy_env("NO_PROXY"));
    assert!(calls_a_resolver("addr.to_socket_addrs()"));
    assert!(calls_a_resolver("tokio::net::lookup_host(h)"));
    assert!(!mentions_proxy_env("let addr = ONION_SOCKS_ADDR;"));
    assert!(!calls_a_resolver("TcpStream::connect(proxy)"));
}

#[test]
fn no_code_reads_a_proxy_environment_variable() {
    for (path, text) in production_sources() {
        assert!(
            !mentions_proxy_env(&text),
            "{} names a proxy environment variable",
            path.display()
        );
    }
}

#[test]
fn no_code_resolves_a_name() {
    for (path, text) in production_sources() {
        assert!(
            !calls_a_resolver(&text),
            "{} calls a resolver",
            path.display()
        );
    }
}

// Invariant 10: only the watcher writes state. Only these files may name the write side.
const STATE_WRITE_NAMES: [&str; 2] = ["StateWriter", "Appender"];
// `state_tests.rs` is compiled only for tests.
const STATE_WRITE_FILES: [&str; 4] = [
    "core/src/state.rs",
    "core/src/state_tests.rs",
    "server/src/state_writer.rs",
    "server/src/watch.rs",
];

fn names_state_writer(text: &str) -> bool {
    STATE_WRITE_NAMES.iter().any(|n| text.contains(n))
}

#[test]
fn state_store_writer_is_named_only_here() {
    assert!(names_state_writer("let w = StateWriter::new(dir);"));
    assert!(names_state_writer("let mut a = Appender::new(head);"));
    assert!(!names_state_writer("let r = StateReader::new(dir);"));
    let mut checked_mcp = false;
    for (path, text) in &production_sources() {
        let p = path.to_string_lossy().replace('\\', "/");
        checked_mcp |= p.ends_with("server/src/mcp.rs");
        if !STATE_WRITE_FILES.iter().any(|f| p.ends_with(f)) {
            assert!(!names_state_writer(text), "{p} names the state write side");
        }
    }
    assert!(checked_mcp, "the scan did not reach mcp.rs");
}

// TLS checks are always on, except in one place: the certificate probe of the HTTPS report. It
// sends nothing after the handshake. No other file may replace the certificate verifier.
const VERIFIER_NAMES: [&str; 3] = [
    ".dangerous()",
    "with_custom_certificate_verifier",
    "impl ServerCertVerifier",
];

fn replaces_the_verifier(text: &str) -> bool {
    VERIFIER_NAMES.iter().any(|n| text.contains(n))
}

#[test]
fn the_certificate_verifier_is_replaced_only_by_the_probe() {
    assert!(replaces_the_verifier(
        "cfg.dangerous().with_custom_certificate_verifier(v)"
    ));
    assert!(replaces_the_verifier(
        "impl ServerCertVerifier for Anything {"
    ));
    assert!(!replaces_the_verifier(
        "ClientConfig::builder().with_root_certificates(roots)"
    ));
    let mut checked_tls = false;
    for (path, text) in &production_sources() {
        let p = path.to_string_lossy().replace('\\', "/");
        if p.ends_with("net/src/tls.rs") {
            checked_tls = true;
            // One replacement, and it is in `probe`, after the `connect` function.
            assert_eq!(text.matches(".dangerous()").count(), 1, "{p}");
            let at = text.find(".dangerous()").unwrap();
            let probe = text.find("pub async fn probe").unwrap();
            let connect = text.find("pub async fn connect<").unwrap();
            assert!(at > probe && probe > connect, "{p}");
        } else {
            assert!(!replaces_the_verifier(text), "{p} replaces the verifier");
        }
    }
    assert!(checked_tls, "the scan did not reach tls.rs");
}

// A child process holds a copy of every open file of its parent until it execs, file locks
// included. No shipped code starts one. A unit test that does makes the lock tests of its binary
// fail at random, so a test that needs a child goes in `tests/`, in a binary that takes no lock
// or runs one test at a time.
fn starts_a_process(text: &str) -> bool {
    text.contains("process::Command") || text.contains("Command::new(")
}

#[test]
fn no_source_file_starts_a_process() {
    assert!(starts_a_process(r#"std::process::Command::new("mkfifo")"#));
    assert!(starts_a_process(r#"Command::new("sh").status()"#));
    assert!(!starts_a_process("Command::Once(id)"));
    for (path, text) in production_sources() {
        assert!(
            !starts_a_process(&text),
            "{} starts a process",
            path.display()
        );
    }
}

// `docker/seccomp/watch.json` lists no sleep system call, and the standard library panics when
// `thread::sleep` is refused. `watch` waits with `park_timeout` (a futex) or with tokio. The one
// call left is a test hook of `mcp` that no shipped path sets.
const TEST_HOOK_SLEEP: &str = "std::thread::sleep(self.hold)";

fn sleeps_the_thread(text: &str) -> bool {
    let text = text.replace(TEST_HOOK_SLEEP, "");
    text.contains("thread::sleep") || imports_the_sleep(&text)
}

/// A `use` that lets the sleep be called without `thread::` in front of it.
fn imports_the_sleep(text: &str) -> bool {
    text.split(';')
        .filter_map(|s| s.rfind("use ").map(|at| &s[at..]))
        .any(|u| {
            let u: String = u.split_whitespace().collect::<Vec<_>>().join(" ");
            (u.contains("thread::{") && u.contains("sleep"))
                || u.contains("thread::*")
                || u.contains("thread as ")
        })
}

#[test]
fn no_source_file_uses_thread_sleep() {
    for bad in [
        "std::thread::sleep(WAIT);",
        "thread::sleep(self.hold)",
        "use std::thread::{self, sleep};\nfn f() { sleep(WAIT) }",
        "use std::thread::{\n    self,\n    sleep as nap,\n};",
        "use std::{io, thread::{sleep}};",
        "use std::thread::*;",
        "use std::thread as t;\nfn f() { t::sleep(WAIT) }",
    ] {
        assert!(sleeps_the_thread(bad), "{bad}");
    }
    for good in [
        TEST_HOOK_SLEEP,
        "tokio::time::sleep(WAIT).await",
        "use std::thread::{self, JoinHandle};\nuse tokio::time::sleep;",
        "use std::thread;\nfn f() { thread::park_timeout(WAIT) }",
    ] {
        assert!(!sleeps_the_thread(good), "{good}");
    }
    for (path, text) in production_sources() {
        assert!(
            !sleeps_the_thread(&text),
            "{} calls thread::sleep",
            path.display()
        );
    }
}
