#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The hardened client against hostile origins (loopback, through the fake SOCKS5 proxy).

use std::io::Write;
use std::time::Duration;

use onion_researcher_net::client::{
    FetchError, Limits, Method, Outcome, Page, Request1, fetch_over,
};
use onion_researcher_net::socks::{self, Isolation};
use onion_researcher_testkit::{FakeSocks, Script};

const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

fn limits() -> Limits {
    Limits {
        deadline: Duration::from_secs(5),
        ..Limits::default()
    }
}

async fn run(
    script: Script,
    method: Method,
    limits: Limits,
) -> (Result<Outcome, FetchError>, FakeSocks) {
    let fake = FakeSocks::start(script).await;
    let iso = Isolation::new(b"u", b"p").unwrap();
    let s = socks::dial(fake.addr, HOST, 80, &iso, Duration::from_secs(5))
        .await
        .unwrap();
    let req = Request1 {
        method,
        host: HOST,
        port: 80,
        default_port: 80,
        path_and_query: "/a?b=c",
    };
    (fetch_over(s, &req, limits).await, fake)
}

async fn get(script: Script) -> Result<Outcome, FetchError> {
    run(script, Method::Get, limits()).await.0
}

fn raw(head: &str, body: &[u8]) -> Script {
    let mut v = head.as_bytes().to_vec();
    v.extend_from_slice(body);
    Script::Raw(v)
}

fn page(o: Outcome) -> Page {
    match o {
        Outcome::Page(p) => p,
        other => panic!("expected a page, got {other:?}"),
    }
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn gz_response(body: &[u8]) -> Script {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    raw(&head, body)
}

#[tokio::test]
async fn normal_page_with_charset() {
    let o = get(raw("HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; Charset=\"UTF-8\"\r\nContent-Length: 5\r\n\r\n", b"hello")).await.unwrap();
    let p = page(o);
    assert_eq!(
        (p.status, p.media_type.as_str(), p.charset.as_deref()),
        (200, "text/html", Some("utf-8"))
    );
    assert_eq!(p.body, b"hello");
    assert!(!p.truncated);
}

#[tokio::test]
async fn request_is_small_fixed_and_stateless() {
    let (res, fake) = run(
        raw(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            b"",
        ),
        Method::Get,
        limits(),
    )
    .await;
    res.unwrap();
    let head = String::from_utf8(fake.handshakes()[0].request_head.clone()).unwrap();
    let mut names: Vec<String> = head
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| l.split(':').next().unwrap().to_ascii_lowercase())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "accept",
            "accept-encoding",
            "connection",
            "host",
            "user-agent"
        ]
    );
    assert!(head.starts_with("GET /a?b=c HTTP/1.1\r\n"));
    assert!(
        head.contains(&format!("host: {HOST}\r\n")) || head.contains(&format!("Host: {HOST}\r\n"))
    );
}

#[tokio::test]
async fn head_requests_send_head_and_return_no_body() {
    let (res, fake) = run(
        raw(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1000\r\n\r\n",
            b"",
        ),
        Method::Head,
        limits(),
    )
    .await;
    let p = page(res.unwrap());
    assert!(p.body.is_empty());
    assert!(
        fake.handshakes()[0]
            .request_head
            .starts_with(b"HEAD /a?b=c HTTP/1.1\r\n")
    );
}

#[tokio::test]
async fn non_default_port_is_in_the_host_header() {
    let fake = FakeSocks::start(raw(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
        b"",
    ))
    .await;
    let iso = Isolation::new(b"u", b"p").unwrap();
    let s = socks::dial(fake.addr, HOST, 8080, &iso, Duration::from_secs(5))
        .await
        .unwrap();
    let req = Request1 {
        method: Method::Get,
        host: HOST,
        port: 8080,
        default_port: 80,
        path_and_query: "/",
    };
    fetch_over(s, &req, limits()).await.unwrap();
    let head = String::from_utf8(fake.handshakes()[0].request_head.clone())
        .unwrap()
        .to_ascii_lowercase();
    assert!(head.contains(&format!("host: {HOST}:8080\r\n")));
}

#[tokio::test]
async fn gzip_is_decoded() {
    let p = page(get(gz_response(&gz(b"<p>zipped</p>"))).await.unwrap());
    assert_eq!(p.body, b"<p>zipped</p>");
    assert!(!p.truncated);
}

#[tokio::test]
async fn gzip_bomb_is_refused() {
    // 20 MB of zeros compresses to about 20 KB: ratio far over the cap.
    let bomb = gz(&vec![0u8; 20 * 1024 * 1024]);
    assert!(bomb.len() < 100_000);
    assert_eq!(
        get(gz_response(&bomb)).await.unwrap_err(),
        FetchError::CompressionBomb
    );
}

#[tokio::test]
async fn gzip_over_the_output_cap_is_cut() {
    let data: Vec<u8> = (0..20_000u32).flat_map(|i| i.to_le_bytes()).collect();
    let l = Limits {
        max_decompressed: 1000,
        max_ratio: 1_000_000,
        ..limits()
    };
    let p = page(
        run(gz_response(&gz(&data)), Method::Get, l)
            .await
            .0
            .unwrap(),
    );
    assert_eq!(p.body.len(), 1000);
    assert!(p.truncated);
}

#[tokio::test]
async fn compressed_body_over_the_input_cap_is_cut() {
    let data: Vec<u8> = (0..50_000u32)
        .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let z = gz(&data);
    assert!(z.len() > 5000);
    let l = Limits {
        max_compressed: 4000,
        ..limits()
    };
    let p = page(run(gz_response(&z), Method::Get, l).await.0.unwrap());
    assert!(p.truncated);
    assert!(!p.body.is_empty());
}

#[tokio::test]
async fn invalid_gzip_and_unknown_encodings_are_refused() {
    assert_eq!(
        get(gz_response(b"this is not gzip")).await.unwrap_err(),
        FetchError::BadEncoding
    );
    let br = raw(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: br\r\nContent-Length: 3\r\n\r\n",
        b"abc",
    );
    assert_eq!(get(br).await.unwrap_err(), FetchError::UnsupportedEncoding);
}

#[tokio::test]
async fn other_content_types_report_type_and_size_only() {
    let png = raw(
        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4096\r\n\r\n",
        &[0x89, b'P', b'N', b'G'],
    );
    match get(png).await.unwrap() {
        Outcome::OtherType {
            status: 200,
            media_type,
            content_length: Some(4096),
        } => assert_eq!(media_type, "image/png"),
        other => panic!("{other:?}"),
    }
    let none = raw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"\x00\x01");
    assert!(
        matches!(get(none).await.unwrap(), Outcome::OtherType { ref media_type, .. } if media_type == "unknown")
    );
}

#[tokio::test]
async fn structured_types_are_read() {
    for t in [
        "application/json",
        "application/ld+json",
        "application/rss+xml",
        "text/xml",
        "text/plain",
    ] {
        let o = get(raw(
            &format!("HTTP/1.1 200 OK\r\nContent-Type: {t}\r\nContent-Length: 2\r\n\r\n"),
            b"{}",
        ))
        .await
        .unwrap();
        assert!(matches!(o, Outcome::Page(_)), "{t}");
    }
}

#[tokio::test]
async fn redirects_are_reported_not_followed() {
    let o = get(raw(
        "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n",
        b"",
    ))
    .await
    .unwrap();
    assert!(matches!(o, Outcome::Redirect { status: 302, location: Some(ref l) } if l == "/next"));
    for bad in [
        format!("/{}", "a".repeat(600)),
        "/a b".to_owned(),
        String::new(),
    ] {
        let o = get(raw(
            &format!("HTTP/1.1 301 X\r\nLocation: {bad}\r\nContent-Length: 0\r\n\r\n"),
            b"",
        ))
        .await
        .unwrap();
        assert!(
            matches!(o, Outcome::Redirect { location: None, .. }),
            "{bad:.20}"
        );
    }
    let o = get(raw("HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", b""))
        .await
        .unwrap();
    assert!(matches!(o, Outcome::Redirect { location: None, .. }));
}

#[tokio::test]
async fn head_limits_are_enforced() {
    let big = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Pad: {}\r\nContent-Length: 0\r\n\r\n",
        "a".repeat(20_000)
    );
    assert!(matches!(
        get(raw(&big, b"")).await,
        Err(FetchError::Http(_))
    ));
    let many: String = (0..70).map(|i| format!("X-{i}: v\r\n")).collect();
    let h =
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{many}Content-Length: 0\r\n\r\n");
    assert!(matches!(get(raw(&h, b"")).await, Err(FetchError::Http(_))));
    assert!(matches!(
        get(Script::EndlessHead).await,
        Err(FetchError::Http(_) | FetchError::Deadline)
    ));
}

#[tokio::test]
async fn framing_attacks_are_refused() {
    let cases = [
        (
            "space before colon",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length : 2\r\n\r\nhi",
        ),
        (
            "plus in length",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: +2\r\n\r\nhi",
        ),
        (
            "conflicting lengths",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi",
        ),
        (
            "lf only line ends with bare cr",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX: a\rb\r\nContent-Length: 2\r\n\r\nhi",
        ),
        ("not http", "SSH-2.0-OpenSSH\r\n\r\n"),
        (
            "short body",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\nhi",
        ),
    ];
    for (name, bytes) in cases {
        let res = get(raw(bytes, b"")).await;
        assert!(res.is_err(), "{name}: accepted {res:?}");
    }
}

#[tokio::test]
async fn chunked_and_length_together_never_use_the_length() {
    // Whatever hyper decides, the body must not be read by the Content-Length of 2.
    let bytes = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    match get(raw(bytes, b"")).await {
        Ok(Outcome::Page(p)) => assert_eq!(p.body, b"hello"),
        Err(_) => {}
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn slow_drip_is_cut_by_the_deadline() {
    let l = Limits {
        deadline: Duration::from_millis(400),
        ..limits()
    };
    let started = std::time::Instant::now();
    let res = run(
        Script::SlowDrip {
            gap: Duration::from_millis(50),
        },
        Method::Get,
        l,
    )
    .await
    .0;
    assert_eq!(res.unwrap_err(), FetchError::Deadline);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn endless_body_stops_at_the_compressed_cap() {
    let l = Limits {
        max_compressed: 50_000,
        ..limits()
    };
    let p = page(run(Script::EndlessBody, Method::Get, l).await.0.unwrap());
    assert_eq!(p.body.len(), 50_000);
    assert!(p.truncated);
}

#[tokio::test]
async fn errors_never_carry_network_text() {
    let marker = "CANARY-TEXT-FROM-NETWORK";
    let bytes = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-{marker}: \x01\r\nContent-Length: 0\r\n\r\n"
    );
    let err = get(raw(&bytes, b"")).await.unwrap_err();
    assert!(!format!("{err} {err:?}").contains(marker));
}

#[tokio::test]
async fn date_header_is_kept_when_short_and_printable() {
    let ok = get(raw(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Tue, 14 Nov 2023 22:13:20 GMT\r\nContent-Length: 2\r\n\r\n",
        b"hi",
    ))
    .await
    .unwrap();
    assert_eq!(
        page(ok).date.as_deref(),
        Some("Tue, 14 Nov 2023 22:13:20 GMT")
    );
}

/// Known-false: no header, an over-long value and a value with a control byte give `None`.
#[tokio::test]
async fn date_header_is_dropped_when_missing_long_or_unprintable() {
    let long = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: {}\r\nContent-Length: 2\r\n\r\n",
        "a".repeat(65)
    );
    let heads = [
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\n".to_owned(),
        long,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Tue\t14\r\nContent-Length: 2\r\n\r\n"
            .to_owned(),
        // Two Date headers are ambiguous, even when both are fine.
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Tue, 14 Nov 2023 22:13:20 GMT\r\nDate: Tue, 14 Nov 2023 22:13:21 GMT\r\nContent-Length: 2\r\n\r\n"
            .to_owned(),
    ];
    for head in heads {
        let o = get(raw(&head, b"hi")).await.unwrap();
        assert_eq!(page(o).date, None, "{head:?}");
    }
}
