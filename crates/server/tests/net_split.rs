#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The split fetcher (plan 18, task P7-1) through real processes: `mcp-harness mcp` has no
//! proxy address and reaches the world only through `mcp-harness net-serve` on a Unix socket,
//! which dials a fake SOCKS proxy. No Tor traffic.

mod common;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{A, Fake, HARNESS, Mcp, TempDir, closed_port, first, html, policy};
use onion_researcher_testkit::Script;
use serde_json::json;

static NEXT: AtomicUsize = AtomicUsize::new(0);
const PAGE: &str = "<html><head><title>Plain title</title></head><body><p>Hello over the socket.</p></body></html>";

/// A socket path short enough for a Unix socket on macOS and Linux.
fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "onr-split-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

/// A running `net-serve`, killed when dropped.
struct Net {
    child: Child,
    socket: PathBuf,
}

impl Net {
    fn start(socks: std::net::SocketAddr) -> Net {
        let socket = socket_path();
        let _ = std::fs::remove_file(&socket);
        let child = Command::new(HARNESS)
            .arg("net-serve")
            .env("ONION_SOCKS_ADDR", socks.to_string())
            .env("ONION_NET_SOCKET", &socket)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !socket.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "net-serve did not listen"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Net { child, socket }
    }

    fn mcp(&self, dir: &TempDir) -> Mcp {
        Mcp::start_with_env(
            &dir.0,
            None,
            &[("ONION_NET_SOCKET", self.socket.to_str().unwrap())],
        )
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn run_to_end(mut cmd: Command) -> (Option<i32>, String, String) {
    let out = cmd.stdin(Stdio::null()).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_page_fetched_through_the_net_process_is_framed_by_mcp() {
    let fake = Fake::start(html(PAGE));
    let net = Net::start(fake.addr);
    let dir = TempDir::with_policy("split-one", &policy(&[A], ""));
    let mut s = net.mcp(&dir);
    let result = s.fetch(json!({ "url": format!("http://{A}/") }));
    let rec = first(&result);
    assert_eq!(rec["status"], "fetched", "{result}");
    // The sanitizer and the untrusted-content frame run in `mcp`, not in `net`.
    let content = rec["content"].as_str().unwrap();
    assert!(
        content.starts_with("<<<UNTRUSTED_CONTENT nonce=")
            && content.contains(" source=page_text>>>\n"),
        "{content}"
    );
    assert!(content.contains("Hello over the socket."));
    // Arti saw the host as a domain name, once.
    let seen = fake.handshakes();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].atyp, 3);
    assert_eq!(seen[0].host, A.as_bytes());
    let finished = s.finish();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
}

/// A call that the client cancels ends the connection from `net` to the proxy at once, not at
/// the deadline of the fetch: `mcp` drops the call, and `net` sees its connection close.
#[test]
fn a_cancelled_call_closes_the_connection_from_net_to_the_proxy() {
    let fake = Fake::start(Script::SlowDrip {
        gap: Duration::from_millis(200),
    });
    let net = Net::start(fake.addr);
    let dir = TempDir::with_policy("split-cancel", &policy(&[A], ""));
    let mut s = net.mcp(&dir);
    let id = s.send_call("onion_fetch", json!({ "url": format!("http://{A}/") }));
    fake.wait_open(1, Duration::from_secs(10));
    s.cancel(id);
    fake.wait_open(0, Duration::from_secs(2));
    let finished = s.finish();
    assert_eq!(finished.code, Some(0), "{}", finished.stderr);
}

#[test]
fn several_mcp_sessions_share_one_net_process_and_never_share_circuits() {
    let fake = Fake::start(html(PAGE));
    let net = Net::start(fake.addr);
    let dir = TempDir::with_policy("split-many", &policy(&[A], ""));
    // All three are open at the same time, as three clients that each start one `mcp`.
    let mut sessions: Vec<Mcp> = (0..3).map(|_| net.mcp(&dir)).collect();
    for s in &mut sessions {
        let result = s.fetch(json!({ "url": format!("http://{A}/") }));
        assert_eq!(first(&result)["status"], "fetched", "{result}");
    }
    let mut users: Vec<Vec<u8>> = fake.handshakes().into_iter().map(|h| h.username).collect();
    assert_eq!(users.len(), 3);
    users.sort();
    users.dedup();
    assert_eq!(users.len(), 3, "two sessions used the same isolation token");
}

#[test]
fn when_net_is_gone_a_fetch_is_tor_unavailable() {
    let fake = Fake::start(html(PAGE));
    let net = Net::start(fake.addr);
    let dir = TempDir::with_policy("split-gone", &policy(&[A], ""));
    let mut s = net.mcp(&dir);
    assert_eq!(
        first(&s.fetch(json!({ "url": format!("http://{A}/") })))["status"],
        "fetched"
    );
    drop(net);
    let result = s.fetch(json!({ "url": format!("http://{A}/other") }));
    assert_eq!(first(&result)["status"], "tor_unavailable", "{result}");
    // No other path was tried: the proxy saw the first request only.
    assert_eq!(fake.handshakes().len(), 1);
}

#[test]
fn when_arti_is_down_net_gives_the_same_typed_status() {
    let net = Net::start(closed_port());
    let dir = TempDir::with_policy("split-arti-down", &policy(&[A], ""));
    let mut s = net.mcp(&dir);
    let result = s.fetch(json!({ "url": format!("http://{A}/") }));
    assert_eq!(first(&result)["status"], "tor_unavailable", "{result}");
}

#[test]
fn a_bad_upstream_setting_stops_mcp_and_writes_nothing_to_stdout() {
    let dir = TempDir::with_policy("split-config", &policy(&[A], ""));
    let long = "/a".repeat(60);
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "both set",
            vec![
                ("ONION_SOCKS_ADDR", "10.199.0.2:9150"),
                ("ONION_NET_SOCKET", "/run/net/fetch.sock"),
            ],
        ),
        (
            "relative path",
            vec![("ONION_NET_SOCKET", "net/fetch.sock")],
        ),
        ("empty path", vec![("ONION_NET_SOCKET", "")]),
        ("path too long", vec![("ONION_NET_SOCKET", &long)]),
    ];
    for (name, env) in cases {
        let mut cmd = Command::new(HARNESS);
        cmd.env("ONION_CONFIG_DIR", &dir.0)
            .env_remove("ONION_SOCKS_ADDR")
            .env_remove("ONION_NET_SOCKET")
            .envs(env);
        let (code, stdout, stderr) = run_to_end(cmd);
        assert_eq!(code, Some(78), "{name}: {stderr}");
        assert_eq!(stdout, "", "{name}");
    }
}

#[test]
fn net_serve_refuses_a_missing_arti_address_and_a_path_that_is_not_a_socket() {
    let mut cmd = Command::new(HARNESS);
    cmd.arg("net-serve")
        .env_remove("ONION_SOCKS_ADDR")
        .env("ONION_NET_SOCKET", socket_path());
    assert_eq!(run_to_end(cmd).0, Some(78));

    let mut cmd = Command::new(HARNESS);
    cmd.arg("net-serve")
        .env("ONION_SOCKS_ADDR", "arti:9150")
        .env("ONION_NET_SOCKET", socket_path());
    assert_eq!(
        run_to_end(cmd).0,
        Some(78),
        "a host name is not a literal IP"
    );

    let dir = TempDir::new("split-notsocket");
    let file = dir.0.join("fetch.sock");
    std::fs::write(&file, b"keep me").unwrap();
    let fake = Fake::start(html(PAGE));
    let mut cmd = Command::new(HARNESS);
    cmd.arg("net-serve")
        .env("ONION_SOCKS_ADDR", fake.addr.to_string())
        .env("ONION_NET_SOCKET", &file);
    assert_eq!(run_to_end(cmd).0, Some(1));
    assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
}

/// `net-check` is the health check of the `net` container. It is the real binary, because it needs
/// no injected facts: it connects to the socket and asks for a greeting.
fn net_check(socket: &std::path::Path) -> Option<i32> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_onion-researcher-mcp"));
    cmd.arg("net-check").env("ONION_NET_SOCKET", socket);
    let (code, out, err) = run_to_end(cmd);
    assert!(
        out.is_empty() && err.is_empty(),
        "the health check prints nothing: {out} {err}"
    );
    code
}

#[test]
fn the_health_check_passes_only_while_net_and_arti_both_answer() {
    // `net` and a proxy that answers: healthy.
    let fake = Fake::start(html(PAGE));
    let net = Net::start(fake.addr);
    assert_eq!(net_check(&net.socket), Some(0));
    assert!(
        fake.handshakes().is_empty(),
        "a greeting opens no stream to any host"
    );

    // `net` is up and Arti is gone: the same typed failure as a fetch, exit 1.
    let dead = Net::start(closed_port());
    assert_eq!(net_check(&dead.socket), Some(1));

    // No `net` at all: exit 1. A path that is not absolute is a settings error, exit 78.
    assert_eq!(net_check(&socket_path()), Some(1));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_onion-researcher-mcp"));
    cmd.arg("net-check")
        .env("ONION_NET_SOCKET", "relative.sock");
    assert_eq!(run_to_end(cmd).0, Some(78));
}
