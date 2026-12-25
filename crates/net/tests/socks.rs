#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! SOCKS5 client against the fake proxy (loopback only).

use std::time::Duration;

use onion_researcher_net::client::{Limits, Method, Request1, fetch_over};
use onion_researcher_net::socks::{self, Isolation, SocksError};
use onion_researcher_testkit::{FakeSocks, Script};

const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const DEADLINE: Duration = Duration::from_secs(5);

fn iso(user: &[u8]) -> Isolation {
    Isolation::new(user, b"pw").unwrap()
}

fn page(body: &[u8]) -> Script {
    Script::Http {
        status: 200,
        headers: vec![("Content-Type".into(), "text/html".into())],
        body: body.to_vec(),
    }
}

#[tokio::test]
async fn socks_handshake_carries_hostname() {
    let fake = FakeSocks::start(page(b"ok")).await;
    let s = socks::dial(fake.addr, HOST, 80, &iso(b"u"), DEADLINE)
        .await
        .unwrap();
    let req = Request1 {
        method: Method::Get,
        host: HOST,
        port: 80,
        default_port: 80,
        path_and_query: "/",
    };
    fetch_over(s, &req, Limits::default()).await.unwrap();
    let hs = fake.handshakes();
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0].atyp, 3, "must be a domain-name request, never an IP");
    assert_eq!(hs[0].host, HOST.as_bytes());
    assert_eq!(hs[0].port, 80);
    assert_eq!(hs[0].methods, vec![2], "only user/password is offered");
}

#[tokio::test]
async fn socks_auth_carries_isolation_token() {
    let fake = FakeSocks::start(page(b"ok")).await;
    for user in [&b"nonce-a|host"[..], b"nonce-b|host"] {
        socks::dial(
            fake.addr,
            HOST,
            80,
            &Isolation::new(user, b"secret").unwrap(),
            DEADLINE,
        )
        .await
        .unwrap();
    }
    let hs = fake.handshakes();
    assert_eq!(hs.len(), 2);
    let users: Vec<_> = hs.iter().map(|h| h.username.clone()).collect();
    assert!(users.contains(&b"nonce-a|host".to_vec()) && users.contains(&b"nonce-b|host".to_vec()));
    assert!(hs.iter().all(|h| h.password == b"secret"));
}

#[tokio::test]
async fn refusal_codes_reach_the_caller() {
    let fake = FakeSocks::start(Script::Reject(0xF0)).await;
    let res = socks::dial(fake.addr, HOST, 80, &iso(b"u"), DEADLINE).await;
    assert!(matches!(res, Err(SocksError::Refused(0xF0))), "{res:?}");
}

#[tokio::test]
async fn greeting_reaches_the_proxy_and_opens_no_stream() {
    let fake = FakeSocks::start(page(b"ok")).await;
    socks::greet(fake.addr, DEADLINE).await.unwrap();
    // No CONNECT request was made, so the proxy recorded no stream.
    assert!(fake.handshakes().is_empty());
}

#[tokio::test]
async fn greeting_to_a_closed_port_fails() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let res = socks::greet(addr, DEADLINE).await;
    assert!(matches!(res, Err(SocksError::Io(_))), "{res:?}");
}

#[tokio::test]
async fn greeting_to_a_server_that_never_answers_hits_the_deadline() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let _held = tokio::spawn(async move {
        let (conn, _) = l.accept().await.unwrap();
        // Keep the connection open and say nothing.
        std::future::pending::<()>().await;
        drop(conn);
    });
    let res = socks::greet(addr, Duration::from_millis(200)).await;
    assert!(matches!(res, Err(SocksError::Deadline)), "{res:?}");
}
