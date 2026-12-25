//! The HTTP/1.1 client of `onion-researcher-net` against a hostile server (plan 7.2): response
//! head, header caps, `Content-Length`, chunked bodies, gzip and gzip bombs, redirects, the
//! `Date` and `Content-Type` headers. The bytes are played back from memory. No socket is used.
//!
//! The first bytes of the input pick a mode that puts a fixed head in front of the rest, so the
//! fuzzer reaches the chunked and gzip readers without having to guess a valid head first. A
//! second pick chooses one of three sets of limits:
//!
//! - default: the limits of the real client.
//! - bomb: a small compressed cap (4 KiB) and a ratio of 8, so a bomb is refused early.
//! - reach: a ratio so high that only the decompressed cap (100 KB) can stop a body, so that
//!   cap is reachable with a small gzip of zeros.
//!
//! Promises: the compressed size never passes the compressed cap, the body never passes the
//! decompressed cap, a body over the ratio floor (64 KiB) never has a ratio above the limit unless
//! it was cut at the decompressed cap, a head with more headers or more bytes than the limits is
//! refused, the status is 100 to 999, a redirect target is short and visible ASCII, the `Date` is
//! short printable ASCII, and the type and charset are short and lower case. A deadline cannot
//! fire on in-memory input, but a loaded machine can make it fire, so it is not an error here.
#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use onion_researcher_fuzz::canned::{Canned, runtime};
use onion_researcher_fuzz::cursor::Cursor;
use onion_researcher_net::client::{Limits, Method, Outcome, Request1, fetch_over};

const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n";

/// The floor of the ratio check in the client: output at or under it is never judged by ratio.
const RATIO_FLOOR: usize = 64 * 1024;

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(runtime)
}

fn limits(profile: u8) -> Limits {
    let deadline = Duration::from_secs(30);
    match profile % 3 {
        0 => {
            // Plan 7.2, written again here: the default limits are the published ones. The
            // other profiles are tight on purpose, so a body of 64 KiB (the longest input)
            // could never reach 2 MB, and this is the only place that looks at the default.
            let d = Limits::default();
            assert_eq!(
                (d.max_compressed, d.max_decompressed, d.max_headers, d.max_header_bytes, d.deadline),
                (2 * 1024 * 1024, 5 * 1024 * 1024, 64, 16 * 1024, Duration::from_secs(60)),
                "the default limits differ from plan 7.2"
            );
            Limits { deadline, ..d }
        }
        1 => Limits {
            deadline,
            max_compressed: 4096,
            max_decompressed: 100_000,
            max_ratio: 8,
            max_headers: 16,
            max_header_bytes: 2048,
        },
        _ => Limits {
            deadline,
            max_compressed: 65_536,
            max_decompressed: 100_000,
            max_ratio: 100_000,
            max_headers: 16,
            max_header_bytes: 2048,
        },
    }
}

/// Header lines and head size of what the server sends, read from the wire as text. The head ends
/// at the first empty line, which is `\r\n` or a bare `\n` (the client accepts both).
fn head_stats(wire: &[u8]) -> Option<(usize, usize)> {
    let mut pos = 0;
    let mut lines = 0;
    let mut first = true;
    loop {
        let rest = wire.get(pos..)?;
        let nl = rest.iter().position(|b| *b == b'\n')?;
        let line = &rest[..nl];
        pos += nl + 1;
        if first {
            first = false;
        } else if line.is_empty() || line == b"\r" {
            return Some((lines, pos));
        } else if !matches!(line.first(), Some(b' ' | b'\t')) {
            lines += 1;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let mode = c.u8();
    let chunk = usize::from(c.u8() % 64) + 1;
    let profile = c.u8();
    let flood = usize::from(c.u8());
    let payload = c.rest();

    let mut wire: Vec<u8> = Vec::new();
    match mode % 8 {
        0 => {}
        1 => wire.extend_from_slice(format!("{HEAD}Content-Encoding: gzip\r\n\r\n").as_bytes()),
        2 => wire.extend_from_slice(format!("{HEAD}Transfer-Encoding: chunked\r\n\r\n").as_bytes()),
        3 => wire.extend_from_slice(
            format!("{HEAD}Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n").as_bytes(),
        ),
        4 => wire.extend_from_slice(format!("{HEAD}Content-Length: 64\r\n\r\n").as_bytes()),
        5 => wire.extend_from_slice(
            "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/x\r\nDate: Fri, 15 Jan 2027 08:00:00 GMT\r\n\r\n"
                .as_bytes(),
        ),
        // A head with a number of extra headers, and a long value in the last one.
        6 => {
            wire.extend_from_slice(HEAD.as_bytes());
            for i in 0..flood % 100 {
                wire.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
            }
            wire.extend_from_slice(format!("X-Long: {}\r\n\r\n", "a".repeat(flood * 16)).as_bytes());
        }
        _ => wire.extend_from_slice(format!("{HEAD}Content-Encoding: gzip\r\nContent-Length: 40\r\n\r\n").as_bytes()),
    }
    wire.extend_from_slice(payload);

    let limits = limits(profile);
    let sent = head_stats(&wire);
    let req = Request1 {
        method: if mode & 0x80 == 0 { Method::Get } else { Method::Head },
        host: "example.onion",
        port: 80,
        default_port: 80,
        path_and_query: "/",
    };
    let res = rt().block_on(fetch_over(Canned::new(wire, chunk), &req, limits));

    // The head caps hold for every answer, including a redirect and a type that is not read.
    if let (Ok(_), Some((lines, bytes))) = (&res, sent) {
        assert!(lines <= limits.max_headers, "accepted a head of {lines} headers");
        assert!(bytes <= limits.max_header_bytes, "accepted a head of {bytes} bytes");
    }

    match res {
        Ok(Outcome::Page(p)) => {
            // The http crate takes any three digit code, 100 to 999.
            assert!((100..=999).contains(&p.status), "status {}", p.status);
            assert!(p.compressed_len <= limits.max_compressed, "compressed cap passed");
            assert!(p.body.len() <= limits.max_decompressed, "body over the decompressed cap");
            // A body over the floor was either cut at the cap, or its ratio is within the limit.
            if p.body.len() > RATIO_FLOOR && p.body.len() != limits.max_decompressed {
                assert!(
                    p.body.len() / p.compressed_len.max(1) <= limits.max_ratio,
                    "a body of {} bytes from {} compressed bytes passed the ratio limit",
                    p.body.len(),
                    p.compressed_len
                );
            }
            assert!(!p.media_type.contains(';') && p.media_type == p.media_type.to_ascii_lowercase());
            if let Some(cs) = &p.charset {
                assert!(cs.len() <= 32 && !cs.is_empty());
            }
            if let Some(d) = &p.date {
                assert!(d.len() <= 64 && d.bytes().all(|b| (0x20..0x7f).contains(&b)));
            }
        }
        Ok(Outcome::Redirect { status, location }) => {
            assert!((300..=399).contains(&status));
            if let Some(l) = location {
                assert!(!l.is_empty() && l.len() <= 512 && l.bytes().all(|b| b.is_ascii_graphic()));
            }
        }
        Ok(Outcome::OtherType { media_type, .. }) => assert!(media_type.chars().count() <= 64),
        // The deadline is real time. A busy machine can reach it, so it says nothing about the code.
        Err(_) => {}
    }
});
