#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! TLS to an onion origin: valid chain works, everything else is refused.

use std::time::Duration;

use onion_researcher_net::client::{ConnectError, Fetcher, Limits, Method, Outcome, Request1};
use onion_researcher_net::socks::Isolation;
use onion_researcher_net::tls::{self, TlsError};
use onion_researcher_testkit::pki::{self, Pki};
use onion_researcher_testkit::{FakeSocks, Script};

const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const OTHER: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";

fn limits() -> Limits {
    Limits {
        deadline: Duration::from_secs(5),
        ..Limits::default()
    }
}

async fn https(
    fake: &FakeSocks,
    pki_roots: rustls::RootCertStore,
) -> Result<Outcome, ConnectError> {
    let fetcher = Fetcher::with_tls(fake.addr, tls::connector_with_roots(pki_roots).unwrap());
    let req = Request1 {
        method: Method::Get,
        host: HOST,
        port: 443,
        default_port: 443,
        path_and_query: "/",
    };
    fetcher
        .fetch(&req, true, &Isolation::new(b"u", b"p").unwrap(), limits())
        .await
}

#[tokio::test]
async fn valid_chain_is_accepted() {
    let pki = Pki::new();
    let fake = FakeSocks::start(Script::Https {
        config: pki::server_config(pki.leaf(HOST)),
        body: b"secure".to_vec(),
    })
    .await;
    match https(&fake, pki.roots()).await.unwrap() {
        Outcome::Page(p) => assert_eq!(p.body, b"secure"),
        other => panic!("{other:?}"),
    }
    assert_eq!(fake.handshakes()[0].port, 443);
}

#[tokio::test]
async fn self_signed_is_refused() {
    let pki = Pki::new();
    let fake = FakeSocks::start(Script::Https {
        config: pki::server_config(pki::self_signed(HOST)),
        body: vec![],
    })
    .await;
    let err = https(&fake, pki.roots()).await.unwrap_err();
    assert!(
        matches!(err, ConnectError::Tls(TlsError::CertificateUntrusted)),
        "{err:?}"
    );
}

#[tokio::test]
async fn wrong_name_is_refused() {
    let pki = Pki::new();
    let fake = FakeSocks::start(Script::Https {
        config: pki::server_config(pki.leaf(OTHER)),
        body: vec![],
    })
    .await;
    let err = https(&fake, pki.roots()).await.unwrap_err();
    assert!(
        matches!(err, ConnectError::Tls(TlsError::CertificateNameMismatch)),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_ca_we_do_not_trust_is_refused() {
    let (good, evil) = (Pki::new(), Pki::new());
    let fake = FakeSocks::start(Script::Https {
        config: pki::server_config(evil.leaf(HOST)),
        body: vec![],
    })
    .await;
    let err = https(&fake, good.roots()).await.unwrap_err();
    assert!(
        matches!(err, ConnectError::Tls(TlsError::CertificateUntrusted)),
        "{err:?}"
    );
}

#[tokio::test]
async fn the_default_connector_trusts_no_test_ca() {
    let pki = Pki::new();
    let fake = FakeSocks::start(Script::Https {
        config: pki::server_config(pki.leaf(HOST)),
        body: vec![],
    })
    .await;
    let fetcher = Fetcher::new(fake.addr).unwrap();
    let req = Request1 {
        method: Method::Get,
        host: HOST,
        port: 443,
        default_port: 443,
        path_and_query: "/",
    };
    let err = fetcher
        .fetch(&req, true, &Isolation::new(b"u", b"p").unwrap(), limits())
        .await
        .unwrap_err();
    assert!(
        matches!(err, ConnectError::Tls(TlsError::CertificateUntrusted)),
        "{err:?}"
    );
}

#[tokio::test]
async fn plain_http_server_on_a_tls_request_never_succeeds() {
    // The fake waits for an HTTP head that a ClientHello never sends, so the
    // deadline ends this. A real server would answer with junk and fail the handshake.
    let fake = FakeSocks::start(Script::Http {
        status: 200,
        headers: vec![],
        body: b"x".to_vec(),
    })
    .await;
    let fetcher = Fetcher::with_tls(
        fake.addr,
        tls::connector_with_roots(Pki::new().roots()).unwrap(),
    );
    let req = Request1 {
        method: Method::Get,
        host: HOST,
        port: 443,
        default_port: 443,
        path_and_query: "/",
    };
    let l = Limits {
        deadline: Duration::from_millis(800),
        ..limits()
    };
    let err = fetcher
        .fetch(&req, true, &Isolation::new(b"u", b"p").unwrap(), l)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ConnectError::Tls(_) | ConnectError::Fetch(_)),
        "{err:?}"
    );
}

#[tokio::test]
async fn http_requests_skip_tls() {
    let fake = FakeSocks::start(Script::Http {
        status: 200,
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: b"plain".to_vec(),
    })
    .await;
    let fetcher = Fetcher::new(fake.addr).unwrap();
    let req = Request1 {
        method: Method::Get,
        host: HOST,
        port: 80,
        default_port: 80,
        path_and_query: "/",
    };
    match fetcher
        .fetch(&req, false, &Isolation::new(b"u", b"p").unwrap(), limits())
        .await
        .unwrap()
    {
        Outcome::Page(p) => assert_eq!(p.body, b"plain"),
        other => panic!("{other:?}"),
    }
}
