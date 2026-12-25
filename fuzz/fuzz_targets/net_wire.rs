//! The wire format between `mcp` and the `net` service (`onion-researcher-net::wire`, plan 18).
//! `net` reads what a taken-over `mcp` sends, and `mcp` reads what `net` answers, so both
//! directions take untrusted bytes.
//!
//! Input: one selector byte, then the bytes.
//!
//! Promise:
//! - A request that decodes encodes back to the same bytes. The codec has one form per request.
//! - A reply that decodes encodes back to bytes that decode to the same bytes again.
//! - `read_frame` returns a frame exactly when the input holds a 4 byte length that is at most the
//!   cap and that many bytes after it, and the frame is those bytes. It never allocates for a
//!   length over the cap.
//! - Nothing panics, whatever the bytes.
#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use onion_researcher_fuzz::cursor::Cursor;
use onion_researcher_net::wire::{self, FetchRequest, LimitsWire, ProbeRequest, Reply, Request};

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
    })
}

/// One request of each kind, so a reply can be read against each.
fn request(kind: u8) -> Request {
    match kind % 3 {
        0 => Request::Fetch(FetchRequest {
            method: onion_researcher_net::client::Method::Get,
            https: false,
            host: "a.onion".to_string(),
            port: 80,
            path_and_query: "/".to_string(),
            user: Vec::new(),
            password: Vec::new(),
            limits: LimitsWire {
                deadline_ms: 1000,
                max_compressed: 1000,
                max_decompressed: 1000,
                max_ratio: 10,
                max_headers: 10,
                max_header_bytes: 1000,
            },
        }),
        1 => Request::Probe(ProbeRequest {
            host: "a.onion".to_string(),
            user: Vec::new(),
            password: Vec::new(),
            deadline_ms: 1000,
        }),
        _ => Request::Greet,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let selector = c.u8();
    match selector % 3 {
        0 => {
            let bytes = c.rest();
            if let Ok(req) = Request::decode(bytes) {
                let again = req.encode().expect("a request that decoded must encode");
                assert_eq!(again, bytes, "request has two forms: {bytes:02x?}");
            }
        }
        1 => {
            let req = request(c.u8());
            let bytes = c.rest();
            if let Ok(reply) = Reply::decode(&req, bytes) {
                let once = reply.encode().expect("a reply that decoded must encode");
                let twice = Reply::decode(&req, &once)
                    .expect("an encoded reply must decode")
                    .encode()
                    .expect("and encode again");
                assert_eq!(once, twice, "reply changes on a second pass: {bytes:02x?}");
            }
        }
        _ => {
            let max = usize::from(c.u16());
            let mut input: &[u8] = c.rest();
            let all = input;
            let got = rt().block_on(wire::read_frame(&mut input, max));
            let want = all
                .get(..4)
                .map(|h| usize::try_from(u32::from_be_bytes([h[0], h[1], h[2], h[3]])).unwrap_or(usize::MAX))
                .filter(|n| *n <= max)
                .and_then(|n| all.get(4..4 + n));
            match (got, want) {
                (Ok(frame), Some(w)) => assert_eq!(frame, w, "frame differs from the input"),
                (Err(_), None) => {}
                (got, want) => panic!("read_frame {got:?} but the plain reading is {want:?}"),
            }
        }
    }
});
