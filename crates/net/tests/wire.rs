#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The messages of the `net` service: every shape survives a round trip, and every malformed
//! frame is refused.

use std::io;
use std::time::Duration;

use onion_researcher_core::cert::Trust;
use onion_researcher_net::client::{ConnectError, FetchError, Limits, Method, Outcome, Page};
use onion_researcher_net::socks::SocksError;
use onion_researcher_net::tls::{Probe, TlsError};
use onion_researcher_net::wire::{
    self, FetchRequest, LimitsWire, MAX_REQUEST, ProbeRequest, Reply, Request, WireError,
};

const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

fn fetch_request() -> Request {
    Request::Fetch(FetchRequest {
        method: Method::Head,
        https: true,
        host: HOST.into(),
        port: 443,
        path_and_query: "/a/b?c=d".into(),
        user: b"session|host|0".to_vec(),
        password: b"isolate".to_vec(),
        limits: LimitsWire::from_limits(&Limits::default()),
    })
}

fn probe_request() -> Request {
    Request::Probe(ProbeRequest {
        host: HOST.into(),
        user: b"u".to_vec(),
        password: b"p".to_vec(),
        deadline_ms: 30_000,
    })
}

#[test]
fn requests_survive_a_round_trip() {
    for req in [fetch_request(), probe_request(), Request::Greet] {
        let bytes = req.encode().unwrap();
        assert_eq!(Request::decode(&bytes).unwrap(), req);
    }
}

fn page() -> Outcome {
    Outcome::Page(Page {
        status: 200,
        media_type: "text/html".into(),
        charset: Some("utf-8".into()),
        body: b"<p>hello</p>".to_vec(),
        truncated: true,
        compressed_len: 33,
        elapsed: Duration::from_micros(1234),
        date: Some("Thu, 01 Jan 2026 00:00:00 GMT".into()),
    })
}

/// A reply as text, so two replies compare without `PartialEq` on `io::Error`.
fn show(r: &Reply) -> String {
    format!("{r:?}")
}

#[test]
fn every_reply_shape_survives_a_round_trip() {
    let fetch = fetch_request();
    let probe = probe_request();
    let io_err = |k: io::ErrorKind| ConnectError::Socks(SocksError::Io(io::Error::from(k)));
    let cases: Vec<(&Request, Reply)> = vec![
        (&fetch, Reply::Fetch(Ok(page()))),
        (
            &fetch,
            Reply::Fetch(Ok(Outcome::Redirect {
                status: 302,
                location: Some("/next".into()),
            })),
        ),
        (
            &fetch,
            Reply::Fetch(Ok(Outcome::Redirect {
                status: 301,
                location: None,
            })),
        ),
        (
            &fetch,
            Reply::Fetch(Ok(Outcome::OtherType {
                status: 200,
                media_type: "image/png".into(),
                content_length: Some(99),
            })),
        ),
        (
            &fetch,
            Reply::Fetch(Ok(Outcome::OtherType {
                status: 200,
                media_type: "unknown".into(),
                content_length: None,
            })),
        ),
        (
            &fetch,
            Reply::Fetch(Err(io_err(io::ErrorKind::ConnectionRefused))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(io_err(io::ErrorKind::HostUnreachable))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Socks(SocksError::Deadline))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Socks(SocksError::AuthRejected))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Socks(SocksError::Refused(0xF0)))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Socks(SocksError::Protocol(
                "bad auth reply version",
            )))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Socks(SocksError::BadArgument(
                wire::REFUSED,
            )))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Tls(TlsError::CertificateExpired))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Fetch(FetchError::Deadline))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Fetch(FetchError::Http("timeout")))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Fetch(FetchError::CompressionBomb))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Fetch(FetchError::BadEncoding))),
        ),
        (
            &fetch,
            Reply::Fetch(Err(ConnectError::Fetch(FetchError::UnsupportedEncoding))),
        ),
        (
            &probe,
            Reply::Probe(Ok(Probe {
                chain: vec![vec![1, 2, 3], vec![4; 100]],
                chain_len: 3,
                trust: Trust::UntrustedIssuer,
                complete: false,
            })),
        ),
        (
            &probe,
            Reply::Probe(Err(ConnectError::Tls(TlsError::Handshake))),
        ),
        (&Request::Greet, Reply::Greet(Ok(()))),
        (
            &Request::Greet,
            Reply::Greet(Err(io_err(io::ErrorKind::NotFound))),
        ),
    ];
    for (req, reply) in cases {
        let bytes = reply.encode().unwrap();
        let back = Reply::decode(req, &bytes).unwrap();
        assert_eq!(show(&back), show(&reply));
    }
}

#[test]
fn a_text_that_is_not_in_the_table_never_travels() {
    // Network text must not ride in an error: it becomes the fixed fallback of its table.
    let reply = Reply::Fetch(Err(ConnectError::Fetch(FetchError::Http(
        "text from a hostile server",
    ))));
    let back = Reply::decode(&fetch_request(), &reply.encode().unwrap()).unwrap();
    assert!(show(&back).contains("\"http error\""), "{}", show(&back));
}

#[test]
fn every_error_text_in_the_code_is_in_the_tables() {
    // The check that a new `Protocol(..)`, `BadArgument(..)` or `Http(..)` text is added to the
    // wire tables, or it would reach `mcp` as the fallback text.
    let sources = [
        include_str!("../src/socks.rs"),
        include_str!("../src/client.rs"),
        include_str!("../src/service.rs"),
        include_str!("../src/remote.rs"),
    ];
    // The test modules of those files and this file's own known-false text are not code.
    for src in sources {
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(wire::missing_texts(code), Vec::<String>::new());
    }
    // The texts that `classify` builds with an `if` chain are not matched by the scan above.
    for t in [
        "malformed or oversized response head",
        "connection closed early",
        "timeout",
        "http error",
        "invalid request",
    ] {
        assert!(
            wire::missing_texts(&format!("Http(\"{t}\")")).is_empty(),
            "{t}"
        );
    }
    // Known-false: a text that is not in a table is found.
    assert_eq!(
        wire::missing_texts("SocksError::Protocol(\"a new text\") Http(\"another\")"),
        vec!["a new text".to_owned(), "another".to_owned()]
    );
}

#[test]
fn malformed_requests_are_refused() {
    let good = fetch_request().encode().unwrap();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut bad_op = good.clone();
    bad_op[0] = 9;
    let mut bad_method = good.clone();
    bad_method[1] = 7;
    let mut bad_flag = good.clone();
    bad_flag[2] = 2;
    // Host text that is not UTF-8: the byte after the host length.
    let mut bad_text = good.clone();
    bad_text[4] = 0xFF;
    let cases: Vec<(&str, Vec<u8>, WireError)> = vec![
        ("empty", vec![], WireError::Short),
        ("cut", good[..good.len() - 1].to_vec(), WireError::Short),
        ("trailing", trailing, WireError::Trailing),
        ("unknown op", bad_op, WireError::BadTag),
        ("unknown method", bad_method, WireError::BadTag),
        ("flag that is not 0 or 1", bad_flag, WireError::BadTag),
        ("host that is not text", bad_text, WireError::BadText),
        ("greet with a body", vec![3, 0], WireError::Trailing),
    ];
    for (name, bytes, want) in cases {
        assert_eq!(Request::decode(&bytes).unwrap_err(), want, "{name}");
    }
}

#[test]
fn a_request_over_its_cap_cannot_be_built() {
    let Request::Fetch(mut r) = fetch_request() else {
        panic!("not a fetch");
    };
    r.path_and_query = format!("/{}", "a".repeat(MAX_REQUEST));
    assert_eq!(Request::Fetch(r).encode().unwrap_err(), WireError::TooLong);
}

#[test]
fn malformed_replies_are_refused() {
    let req = fetch_request();
    let good = Reply::Fetch(Ok(page())).encode().unwrap();
    let mut trailing = good.clone();
    trailing.push(0);
    // A reply for another operation.
    let greet = Reply::Greet(Ok(())).encode().unwrap();
    let mut bad_kind = good.clone();
    bad_kind[2] = 9;
    // An error with an I/O kind that is not in the table.
    let bad_io = vec![1, 1, 0, 1, 200];
    // An error whose text index is not in the table.
    let bad_text_index = vec![1, 1, 0, 3, 200];
    // A body longer than the frame.
    let mut long_body = vec![1, 0, 0, 0, 200, 0, 0];
    long_body.extend_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF]);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("cut", good[..good.len() - 1].to_vec()),
        ("trailing", trailing),
        ("other operation", greet),
        ("unknown outcome", bad_kind),
        ("unknown io kind", bad_io),
        ("unknown text index", bad_text_index),
        ("body longer than the frame", long_body),
    ];
    for (name, bytes) in cases {
        assert!(Reply::decode(&req, &bytes).is_err(), "{name} was accepted");
    }
}

#[test]
fn limits_can_only_go_down() {
    let default = Limits::default();
    let huge = LimitsWire {
        deadline_ms: u32::MAX,
        max_compressed: u32::MAX,
        max_decompressed: u32::MAX,
        max_ratio: u32::MAX,
        max_headers: u32::MAX,
        max_header_bytes: u32::MAX,
    };
    let got = huge.clamp_to(&default);
    assert_eq!(got.deadline, default.deadline);
    assert_eq!(got.max_compressed, default.max_compressed);
    assert_eq!(got.max_decompressed, default.max_decompressed);
    assert_eq!(got.max_ratio, default.max_ratio);
    assert_eq!(got.max_headers, default.max_headers);
    assert_eq!(got.max_header_bytes, default.max_header_bytes);
    // A smaller value is honored.
    let small = LimitsWire {
        max_decompressed: 1000,
        deadline_ms: 2000,
        ..huge
    }
    .clamp_to(&default);
    assert_eq!(small.max_decompressed, 1000);
    assert_eq!(small.deadline, Duration::from_secs(2));
}

#[tokio::test]
async fn a_frame_over_the_cap_is_refused_before_it_is_read() {
    // The length says 4 GiB. The reader must refuse at the length, not allocate.
    // The client stays open: a reader that waited for the payload would hang, so it has a second.
    let (mut client, mut server) = tokio::io::duplex(64);
    tokio::io::AsyncWriteExt::write_all(&mut client, &u32::MAX.to_be_bytes())
        .await
        .unwrap();
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        wire::read_frame(&mut server, MAX_REQUEST),
    )
    .await
    .expect("the reader waited for a payload that the length already refuses")
    .unwrap_err();
    assert_eq!(err, WireError::TooLong);
    drop(client);
}
