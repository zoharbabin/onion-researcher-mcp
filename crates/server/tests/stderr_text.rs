#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Error and crash lines on stderr hold fixed text only (invariant 20). Each case puts a marker
//! into the failing input and looks for it on stderr. No network is involved.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-harness");
const SERVER: &str = env!("CARGO_BIN_EXE_onion-researcher-mcp");
const MARKER: &str = "marker-7f3a9c";
/// Set for the child process of the crash test.
const CRASH_CHILD: &str = "ONION_TEST_CRASH_CHILD";

fn serve(input: &[String]) -> Output {
    let no_config =
        std::env::temp_dir().join(format!("onion-stderr-text-absent-{}", std::process::id()));
    let mut child = Command::new(BIN)
        .arg("mcp")
        .env("ONION_CONFIG_DIR", no_config)
        .env("HARNESS_CANARY", "pending")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for line in input {
        writeln!(stdin, "{line}").unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn a_session_error_line_holds_fixed_text_only() {
    let reply = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"text":"{MARKER}"}}}}"#);
    let failure =
        format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-32000,"message":"{MARKER}"}}}}"#);
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_owned();
    let cases = [
        vec![reply.clone()],
        vec![failure.clone()],
        vec![ping.clone(), reply],
        vec![ping, failure],
    ];
    for (i, input) in cases.iter().enumerate() {
        let out = serve(input);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "case {i}: {stderr}");
        assert!(!stderr.contains(MARKER), "case {i}: {stderr}");
        assert!(
            stderr
                .lines()
                .any(|l| l == "onion-researcher-mcp: session_start_unexpected_message"),
            "case {i}: {stderr}"
        );
    }
}

/// A line over the limit (256 KiB) that is a reply and not a request is ignored. Before
/// `initialize` too: it must not end the session.
#[test]
fn a_reply_over_the_line_limit_is_ignored() {
    let long = "a".repeat(300 * 1024);
    let reply = format!(r#"{{"jsonrpc":"2.0","id":7,"result":{{"text":"{long}"}}}}"#);
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#.to_owned();
    let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned();
    let ping = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#.to_owned();
    let cases = [
        vec![reply.clone(), init.clone(), ready.clone(), ping.clone()],
        vec![init, ready, reply, ping],
    ];
    for (i, input) in cases.iter().enumerate() {
        let out = serve(input);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "case {i}: {stderr}");
        assert!(stdout.contains(r#""id":2,"result""#), "case {i}: {stdout}");
        assert!(!stdout.contains(r#""id":7"#), "case {i}: {stdout}");
    }
}

/// Known-false: an error reply of the client with only a part of the shape that is ignored is
/// read like any other reply. Before `initialize` that ends the session.
#[test]
fn an_error_reply_with_a_partial_long_reply_marker_is_read() {
    let reply = format!(
        r#"{{"jsonrpc":"2.0","id":7,"error":{{"code":-32603,"message":"{MARKER}","data":{{"io.modelcontextprotocol/oversizedMessage":1}}}}}}"#
    );
    let out = serve(&[reply]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains(MARKER), "{stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "onion-researcher-mcp: session_start_unexpected_message"),
        "{stderr}"
    );
}

/// The child is this test binary, run again for this one test.
#[test]
fn a_crash_line_holds_the_source_location_only() {
    if std::env::var_os(CRASH_CHILD).is_some() {
        onion_researcher_mcp::crash::install();
        panic!("{MARKER}");
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_crash_line_holds_the_source_location_only",
            "--nocapture",
        ])
        .env(CRASH_CHILD, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(!stderr.contains(MARKER), "{stderr}");
    assert!(!stdout.contains(MARKER), "{stdout}");
    assert!(
        stderr.contains("onion-researcher-mcp: crashed at ") && stderr.contains("stderr_text.rs:"),
        "{stderr}"
    );
}

#[test]
fn an_argument_error_line_holds_fixed_text_only() {
    let cases: [(&[&str], &str); 3] = [
        (&[MARKER], "unknown command"),
        (&["selftest", MARKER], "selftest: unknown option"),
        (&["selftest", "--fresh", MARKER], "selftest: unknown option"),
    ];
    for (args, line) in cases {
        let out = Command::new(SERVER).args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(64), "{line}: {stderr}");
        assert!(!stderr.contains(MARKER), "{stderr}");
        assert!(stderr.lines().any(|l| l == line), "{line}: {stderr}");
    }
}

/// True when the first statement of `main` installs the crash hook.
fn installs_first(source: &str) -> bool {
    source
        .split_once("\nfn main(")
        .and_then(|(_, rest)| rest.split_once("{\n"))
        .is_some_and(|(_, body)| {
            let first = body.trim_start();
            first.starts_with("crash::install();")
                || first.starts_with("onion_researcher_mcp::crash::install();")
        })
}

/// The source of every binary of the crates in `crates`: each `path` of a `[[bin]]`, and the
/// files that Cargo builds by itself (`src/main.rs`, `src/bin/*.rs`, `src/bin/*/main.rs`).
fn binary_sources(crates: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for krate in std::fs::read_dir(crates).unwrap() {
        let krate = krate.unwrap().path();
        let manifest = std::fs::read_to_string(krate.join("Cargo.toml")).unwrap_or_default();
        for table in manifest.split("\n[[bin]]\n").skip(1) {
            let table = table.split("\n[").next().unwrap_or_default();
            if let Some((_, rest)) = table.split_once("path = \"") {
                found.insert(krate.join(rest.split('"').next().unwrap_or_default()));
            }
        }
        let main = krate.join("src/main.rs");
        if main.is_file() {
            found.insert(main);
        }
        for entry in std::fs::read_dir(krate.join("src/bin"))
            .into_iter()
            .flatten()
        {
            let path = entry.unwrap().path();
            if path.join("main.rs").is_file() {
                found.insert(path.join("main.rs"));
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.insert(path);
            }
        }
    }
    found
}

#[test]
fn every_binary_installs_the_crash_hook_first() {
    let binaries = binary_sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."));
    for name in ["src/main.rs", "harness/mcp_harness.rs"] {
        assert!(
            binaries.iter().any(|p| p.ends_with(name)),
            "{name}: {binaries:?}"
        );
    }
    for path in &binaries {
        let source = std::fs::read_to_string(path).unwrap();
        assert!(installs_first(&source), "{}", path.display());
    }
    // Known-false: no call, and a call that comes late.
    assert!(!installs_first("\nfn main() -> ExitCode {\n    run()\n}\n"));
    assert!(!installs_first(
        "\nfn main() {\n    run();\n    crash::install();\n}\n"
    ));
}

#[test]
fn a_binary_that_cargo_finds_by_itself_is_seen() {
    let root = std::env::temp_dir().join(format!("onion-stderr-text-bins-{}", std::process::id()));
    let bin = root.join("one/src/bin");
    std::fs::create_dir_all(bin.join("dir")).unwrap();
    for file in ["plain.rs", "dir/main.rs", "dir/helper.rs"] {
        std::fs::write(bin.join(file), "fn main() {}\n").unwrap();
    }
    let found = binary_sources(&root);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(
        found,
        BTreeSet::from([bin.join("dir/main.rs"), bin.join("plain.rs")])
    );
}
