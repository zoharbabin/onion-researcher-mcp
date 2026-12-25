#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A real session through `scripts/save-audit.sh`: the saved file is accepted by
//! `audit-verify` and read by `onion_report` as it is. No Docker and no network. The other
//! cases of the script are in `scripts/save-audit-test.sh`.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const HARNESS: &str = env!("CARGO_BIN_EXE_mcp-harness");
const SERVER: &str = env!("CARGO_BIN_EXE_onion-researcher-mcp");
const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/save-audit.sh");

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One session: the handshake, one call, end of input. Returns the answer to the call and
/// the rest of the output of the process.
fn session(mut command: Command, config: &Path, tool: &str, args: Value) -> (Value, Output) {
    let mut child = command
        .env("ONION_CONFIG_DIR", config)
        .env("HARNESS_CANARY", "pending")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for msg in [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": { "name": "t", "version": "0" } } }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": tool, "arguments": args } }),
    ] {
        writeln!(stdin, "{msg}").unwrap();
    }
    let answer = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|l| serde_json::from_str::<Value>(&l.unwrap()).unwrap())
        .find(|m| m["id"] == 2)
        .unwrap();
    drop(stdin);
    // Returns when stderr has ended, so when the copier of the script has ended too.
    (answer, child.wait_with_output().unwrap())
}

fn verify(file: &Path) -> Option<i32> {
    Command::new(SERVER)
        .arg("audit-verify")
        .arg(file)
        .output()
        .unwrap()
        .status
        .code()
}

#[test]
fn the_saved_file_passes_audit_verify_and_onion_report_reads_it() {
    let tmp = TempDir(std::env::temp_dir().join(format!("save-audit-it-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    let (config, logs) = (tmp.0.join("config"), tmp.0.join("logs"));
    std::fs::create_dir_all(&config).unwrap();

    // A line like the ones Compose adds to stderr, then the server.
    let mut command = Command::new("sh");
    command
        .args([SCRIPT, "sh", "-c"])
        .arg(r#"echo ' Container onion-researcher-net-1  Running' >&2; exec "$0" mcp"#)
        .arg(HARNESS)
        .env("ONION_AUDIT_LOG_DIR", &logs);
    let (_, out) = session(command, &config, "onion_status", json!({}));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("Container onion-researcher-net-1"),
        "{stderr}"
    );

    let files: Vec<PathBuf> = std::fs::read_dir(&logs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1, "{stderr}");
    let saved = std::fs::read_to_string(&files[0]).unwrap();
    let audit_lines: Vec<&str> = stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":") || l.contains(": audit chain head "))
        .collect();
    assert!(audit_lines.len() > 3, "{stderr}");
    assert_eq!(saved.lines().collect::<Vec<_>>(), audit_lines);
    assert_eq!(verify(&files[0]), Some(0), "{saved}");

    // Known-false: the same file with one changed line.
    let changed = tmp.0.join("changed.log");
    std::fs::write(&changed, saved.replacen("\"strict\"", "\"discover\"", 1)).unwrap();
    assert_eq!(verify(&changed), Some(1));

    std::fs::copy(&files[0], config.join("audit-trail.log")).unwrap();
    let mut server = Command::new(HARNESS);
    server.arg("mcp");
    let (answer, _) = session(
        server,
        &config,
        "onion_report",
        json!({ "source": "file", "format": "json" }),
    );
    let report = &answer["result"]["structuredContent"];
    assert_eq!(report["trust"], "intact", "{answer}");
    assert_eq!(report["lines_used"], audit_lines.len() - 1, "{answer}");
}
