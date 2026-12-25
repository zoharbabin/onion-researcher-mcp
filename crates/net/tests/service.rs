#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The `net` service over a real Unix socket, with the fake SOCKS proxy behind it.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use onion_researcher_net::client::{ConnectError, Fetcher, Limits, Method, Outcome, Request1};
use onion_researcher_net::remote;
use onion_researcher_net::service::{MAX_CONNECTIONS, READ_DEADLINE, Service};
use onion_researcher_net::session::proxy_unreachable;
use onion_researcher_net::socks::{Isolation, SocksError};
use onion_researcher_net::wire::{self, FetchRequest, LimitsWire, Reply, Request};
use onion_researcher_testkit::{FakeSocks, Script};
use tokio::net::{UnixListener, UnixStream};

// Valid v3 addresses published by the Tor Project at https://onion.torproject.org/
const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const DEADLINE: Duration = Duration::from_secs(10);

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A socket path that is short enough for a Unix socket on macOS and Linux.
fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "onr-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

/// Starts the service in front of `proxy` and returns the socket path.
fn start(proxy: std::net::SocketAddr) -> PathBuf {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let service = Arc::new(Service::new(proxy).unwrap());
    tokio::spawn(service.serve(listener));
    path
}

fn leak(path: &std::path::Path) -> &'static std::path::Path {
    Box::leak(path.to_path_buf().into_boxed_path())
}

fn ok_page(body: &str) -> Script {
    Script::Http {
        status: 200,
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: body.as_bytes().to_vec(),
    }
}

fn iso() -> Isolation {
    Isolation::new(b"session|host|0", b"isolate").unwrap()
}

async fn fetch(f: &Fetcher, host: &str, path: &str) -> Result<Outcome, ConnectError> {
    let req = Request1 {
        method: Method::Get,
        host,
        port: 80,
        default_port: 80,
        path_and_query: path,
    };
    f.fetch(
        &req,
        false,
        &iso(),
        Limits {
            deadline: DEADLINE,
            ..Limits::default()
        },
    )
    .await
}

fn raw_fetch(host: &str, port: u16, path: &str, https: bool) -> Request {
    Request::Fetch(FetchRequest {
        method: Method::Get,
        https,
        host: host.into(),
        port,
        path_and_query: path.into(),
        user: b"u".to_vec(),
        password: b"p".to_vec(),
        limits: LimitsWire::from_limits(&Limits::default()),
    })
}

#[tokio::test]
async fn a_fetch_through_the_net_service_gives_the_page_of_a_direct_fetch() {
    let fake = FakeSocks::start(ok_page("hello onion")).await;
    let path = start(fake.addr);
    let remote_fetcher = Fetcher::net(leak(&path));
    let direct = Fetcher::new(fake.addr).unwrap();
    let (Outcome::Page(via_net), Outcome::Page(plain)) = (
        fetch(&remote_fetcher, A, "/x").await.unwrap(),
        fetch(&direct, A, "/x").await.unwrap(),
    ) else {
        panic!("not a page");
    };
    assert_eq!(via_net.status, plain.status);
    assert_eq!(via_net.body, b"hello onion");
    assert_eq!(via_net.body, plain.body);
    assert_eq!(via_net.media_type, plain.media_type);
}

#[tokio::test]
async fn the_proxy_sees_the_host_as_a_domain_name_and_the_isolation_token() {
    let fake = FakeSocks::start(ok_page("x")).await;
    let path = start(fake.addr);
    fetch(&Fetcher::net(leak(&path)), A, "/").await.unwrap();
    let seen = fake.handshakes();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].atyp, 3, "the host goes as a domain name");
    assert_eq!(seen[0].host, A.as_bytes());
    assert_eq!(seen[0].username, b"session|host|0");
    // The request head is the fixed one: no cookie, no referer, no validator.
    let head = String::from_utf8(seen[0].request_head.clone())
        .unwrap()
        .to_ascii_lowercase();
    for name in [
        "cookie",
        "referer",
        "if-none-match",
        "if-modified-since",
        "authorization",
    ] {
        assert!(!head.contains(name), "{name} in {head}");
    }
}

#[tokio::test]
async fn a_request_the_floor_refuses_is_never_dialed() {
    let fake = FakeSocks::start(ok_page("x")).await;
    let floor = Service::new(fake.addr).unwrap();
    // One request goes through the socket, so that the codec and the floor are seen together.
    let path = start(fake.addr);
    let reply = remote::call(&path, &raw_fetch("example.com", 80, "/", false), DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        reply,
        Reply::Fetch(Err(ConnectError::Socks(SocksError::BadArgument(_))))
    ));
    // The same host with the first letter changed breaks the v3 checksum.
    let bad_checksum = format!("b{}", &A[1..]);
    let cases: Vec<(&str, Request)> = vec![
        ("clearnet host", raw_fetch("example.com", 80, "/", false)),
        ("ip address", raw_fetch("127.0.0.1", 80, "/", false)),
        (
            "v2 length name",
            raw_fetch("expyuzz4wqqyqhjn.onion", 80, "/", false),
        ),
        ("bad checksum", raw_fetch(&bad_checksum, 80, "/", false)),
        (
            "upper case host",
            raw_fetch(&A.to_uppercase(), 80, "/", false),
        ),
        ("port 0", raw_fetch(A, 0, "/", false)),
        ("path without a slash", raw_fetch(A, 80, "x", false)),
        ("space in the path", raw_fetch(A, 80, "/a b", false)),
        (
            "a second authority",
            raw_fetch(A, 80, "@evil.example/", false),
        ),
        ("a fragment", raw_fetch(A, 80, "/#frag", false)),
        ("CR in the path", raw_fetch(A, 80, "/a\rb", false)),
        ("LF in the path", raw_fetch(A, 80, "/a\nb", false)),
        ("NUL in the path", raw_fetch(A, 80, "/a\0b", false)),
        (
            "CR LF in the host",
            raw_fetch(&format!("{A}\r\nX-Evil: 1"), 80, "/", false),
        ),
        (
            "NUL in the host",
            raw_fetch(&format!("{A}\0"), 80, "/", false),
        ),
        (
            "user info in the host",
            raw_fetch(&format!("user@{A}"), 80, "/", false),
        ),
        (
            "percent encoding in the host",
            raw_fetch(&format!("%32{}", &A[1..]), 80, "/", false),
        ),
        (
            "unicode host",
            raw_fetch("\u{fc}nicode.onion", 80, "/", false),
        ),
        ("trailing dot", raw_fetch(&format!("{A}."), 80, "/", false)),
        (
            "a very long name",
            raw_fetch(&format!("{}.onion", "a".repeat(250)), 80, "/", false),
        ),
        ("localhost", raw_fetch("localhost", 80, "/", false)),
        (
            "the https form of a clearnet host",
            raw_fetch("example.com", 443, "/", true),
        ),
        ("empty credentials", {
            let Request::Fetch(mut r) = raw_fetch(A, 80, "/", false) else {
                panic!()
            };
            r.user.clear();
            Request::Fetch(r)
        }),
    ];
    // Straight into the floor, not through the codec: a taken-over `mcp` is not bound by the encoder
    // of this crate, and some of these inputs the encoder would refuse before they were sent.
    for (name, req) in cases {
        let reply = floor.execute(&req).await;
        let Reply::Fetch(Err(ConnectError::Socks(SocksError::BadArgument(_)))) = reply else {
            panic!("{name}: not refused: {reply:?}");
        };
    }
    assert!(
        fake.handshakes().is_empty(),
        "a refused request reached the proxy"
    );
}

#[tokio::test]
async fn a_probe_for_a_clearnet_host_is_refused() {
    let fake = FakeSocks::start(ok_page("x")).await;
    let floor = Service::new(fake.addr).unwrap();
    let bad_checksum = format!("b{}", &A[1..]);
    // Each of these must be refused before any dial. The upper case host and the trailing dot
    // parse as the same address, so only the check that the host equals its canonical form stops them.
    let hosts = [
        "example.com".to_owned(),
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        bad_checksum,
        A.to_uppercase(),
        format!("{A}."),
        format!("user@{A}"),
        format!("{A}\r\nX: y"),
        format!("{A}\0"),
        format!("%32{}", &A[1..]),
        "\u{fc}nicode.onion".to_owned(),
        format!("{}.onion", "a".repeat(250)),
    ];
    for host in hosts {
        let req = Request::Probe(wire::ProbeRequest {
            host: host.clone(),
            user: b"u".to_vec(),
            password: b"p".to_vec(),
            deadline_ms: 5000,
        });
        let reply = floor.execute(&req).await;
        assert!(
            matches!(
                reply,
                Reply::Probe(Err(ConnectError::Socks(SocksError::BadArgument(_))))
            ),
            "{host:?}: not refused: {reply:?}"
        );
    }
    assert!(fake.handshakes().is_empty());
}

#[tokio::test]
async fn a_caller_cannot_raise_a_cap() {
    // The request asks for a 100 MiB body. The service reads at most its own default (5 MiB).
    let big = vec![b'a'; 6 * 1024 * 1024];
    let fake = FakeSocks::start(Script::Http {
        status: 200,
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: big,
    })
    .await;
    let path = start(fake.addr);
    let Request::Fetch(mut r) = raw_fetch(A, 80, "/", false) else {
        panic!()
    };
    r.limits = LimitsWire {
        deadline_ms: 60_000,
        max_compressed: 100 * 1024 * 1024,
        max_decompressed: 100 * 1024 * 1024,
        max_ratio: 100,
        max_headers: 64,
        max_header_bytes: 16 * 1024,
    };
    let Reply::Fetch(Ok(Outcome::Page(p))) = remote::call(&path, &Request::Fetch(r), DEADLINE)
        .await
        .unwrap()
    else {
        panic!("not a page");
    };
    assert!(p.truncated);
    assert!(p.body.len() <= Limits::default().max_compressed);
}

#[tokio::test]
async fn a_dead_proxy_is_a_typed_error_that_counts_as_unreachable() {
    // Bind a port, then close it: the connect is refused.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let path = start(closed);
    let err = fetch(&Fetcher::net(leak(&path)), A, "/").await.unwrap_err();
    assert!(
        matches!(&err, ConnectError::Socks(SocksError::Io(_))),
        "{err:?}"
    );
    assert!(proxy_unreachable(&err), "{err:?}");
    assert!(!remote::greet(&path, DEADLINE).await);
}

#[tokio::test]
async fn a_missing_socket_is_a_typed_error_that_counts_as_unreachable() {
    let path = socket_path();
    let err = fetch(&Fetcher::net(leak(&path)), A, "/").await.unwrap_err();
    assert!(
        matches!(&err, ConnectError::Socks(SocksError::Io(_))),
        "{err:?}"
    );
    assert!(proxy_unreachable(&err), "{err:?}");
    assert!(!remote::greet(&path, DEADLINE).await);
}

#[tokio::test]
async fn the_greeting_goes_to_the_proxy_and_opens_no_stream() {
    let fake = FakeSocks::start(ok_page("x")).await;
    let path = start(fake.addr);
    assert!(remote::greet(&path, DEADLINE).await);
    assert!(fake.handshakes().iter().all(|h| h.host.is_empty()));
}

#[tokio::test]
async fn garbage_gets_no_reply_and_the_service_keeps_serving() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fake = FakeSocks::start(ok_page("still here")).await;
    let path = start(fake.addr);
    for bytes in [
        vec![],
        vec![0, 0, 0, 3, 9, 9, 9],
        u32::MAX.to_be_bytes().to_vec(),
        vec![0, 0, 0, 200, 1, 2],
    ] {
        let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
        s.write_all(&bytes).await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "a reply to garbage");
    }
    assert!(fetch(&Fetcher::net(leak(&path)), A, "/").await.is_ok());
}

#[tokio::test]
async fn many_sessions_share_one_service() {
    let fake = FakeSocks::start(ok_page("shared")).await;
    let path = start(fake.addr);
    let socket = leak(&path);
    let mut tasks = Vec::new();
    for _ in 0..16 {
        tasks.push(tokio::spawn(async move {
            fetch(&Fetcher::net(socket), A, "/").await
        }));
    }
    for t in tasks {
        assert!(matches!(t.await.unwrap().unwrap(), Outcome::Page(_)));
    }
    assert_eq!(fake.handshakes().len(), 16);
}

fn greet_frame() -> Vec<u8> {
    Request::Greet.encode().unwrap()
}

fn is_greeting_ok(frame: &[u8]) -> bool {
    matches!(
        Reply::decode(&Request::Greet, frame),
        Ok(Reply::Greet(Ok(())))
    )
}

#[tokio::test]
async fn the_connection_after_the_last_free_slot_waits_until_one_is_free() {
    let fake = FakeSocks::start(ok_page("x")).await;
    let path = start(fake.addr);
    // One slot is left: a request is served at once.
    let mut idle: Vec<UnixStream> = Vec::new();
    for _ in 0..MAX_CONNECTIONS - 1 {
        idle.push(UnixStream::connect(&path).await.unwrap());
    }
    // No sleep is needed: the service accepts in the order of connection, so `last` is accepted
    // after the idle ones and `late` below after the 32nd.
    let mut last = UnixStream::connect(&path).await.unwrap();
    wire::write_frame(&mut last, &greet_frame()).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        wire::read_frame(&mut last, wire::MAX_REPLY),
    )
    .await
    .expect("not served with a slot free")
    .unwrap();
    assert!(is_greeting_ok(&frame));
    drop(last);
    // Now every slot is held by an idle connection: the next request waits.
    idle.push(UnixStream::connect(&path).await.unwrap());
    let mut late = UnixStream::connect(&path).await.unwrap();
    wire::write_frame(&mut late, &greet_frame()).await.unwrap();
    let early = tokio::time::timeout(
        Duration::from_millis(500),
        wire::read_frame(&mut late, wire::MAX_REPLY),
    )
    .await;
    assert!(early.is_err(), "served while every slot was held");
    // The idle connections are closed at the read deadline. Then the late one is served.
    let frame = tokio::time::timeout(
        READ_DEADLINE + Duration::from_secs(10),
        wire::read_frame(&mut late, wire::MAX_REPLY),
    )
    .await
    .expect("never served after the slots were freed")
    .unwrap();
    assert!(is_greeting_ok(&frame));
    drop(idle);
}

#[tokio::test]
async fn a_connection_that_sends_nothing_is_closed_at_the_read_deadline() {
    use tokio::io::AsyncReadExt;
    let fake = FakeSocks::start(ok_page("x")).await;
    let path = start(fake.addr);
    let mut s = UnixStream::connect(&path).await.unwrap();
    let start = std::time::Instant::now();
    let mut got = Vec::new();
    let n = tokio::time::timeout(
        READ_DEADLINE + Duration::from_secs(3),
        s.read_to_end(&mut got),
    )
    .await
    .expect("an idle connection was kept open")
    .unwrap_or(0);
    assert_eq!(n, 0, "bytes for a client that sent nothing");
    assert!(
        start.elapsed() >= READ_DEADLINE - Duration::from_millis(300),
        "closed after {:?}, before the deadline",
        start.elapsed()
    );
}

#[tokio::test]
async fn a_second_request_on_one_connection_gets_no_reply() {
    use tokio::io::AsyncReadExt;
    let fake = FakeSocks::start(ok_page("x")).await;
    let path = start(fake.addr);
    let mut s = UnixStream::connect(&path).await.unwrap();
    wire::write_frame(&mut s, &greet_frame()).await.unwrap();
    wire::write_frame(&mut s, &greet_frame()).await.unwrap();
    let first = wire::read_frame(&mut s, wire::MAX_REPLY).await.unwrap();
    assert!(is_greeting_ok(&first));
    // The connection ends after one reply. No second frame follows.
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut rest))
        .await
        .expect("the connection stayed open for a second request")
        .unwrap_or(0);
    assert_eq!(n, 0, "a second reply on one connection");
}

/// The proxy sees the connection end soon after `fake` has `want` open, or the test fails.
async fn wait_open(fake: &FakeSocks, want: usize, within: Duration) {
    let end = std::time::Instant::now() + within;
    while fake.open_now() != want {
        assert!(
            std::time::Instant::now() < end,
            "{} connections open, wanted {want}",
            fake.open_now()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A client that closes its connection (its call was cancelled) stops the dial: the connection
/// to the proxy ends at once, not at the deadline of the fetch.
#[tokio::test]
async fn a_client_that_closes_its_connection_stops_the_dial() {
    let fake = FakeSocks::start(Script::SlowDrip {
        gap: Duration::from_millis(200),
    })
    .await;
    let path = start(fake.addr);
    let mut s = UnixStream::connect(&path).await.unwrap();
    wire::write_frame(&mut s, &raw_fetch(A, 80, "/", false).encode().unwrap())
        .await
        .unwrap();
    wait_open(&fake, 1, Duration::from_secs(5)).await;
    drop(s);
    wait_open(&fake, 0, Duration::from_secs(3)).await;
}

/// Bytes after the request are not a close: the work runs on and the extra bytes get no answer.
#[tokio::test]
async fn extra_bytes_from_the_client_do_not_stop_the_dial() {
    use tokio::io::AsyncWriteExt;
    let fake = FakeSocks::start(ok_page("still here")).await;
    let path = start(fake.addr);
    let mut s = UnixStream::connect(&path).await.unwrap();
    let mut both = Vec::new();
    wire::write_frame(&mut both, &raw_fetch(A, 80, "/", false).encode().unwrap())
        .await
        .unwrap();
    both.extend_from_slice(&[7u8; 64]);
    s.write_all(&both).await.unwrap();
    let frame = wire::read_frame(&mut s, wire::MAX_REPLY).await.unwrap();
    assert!(!frame.is_empty());
}
