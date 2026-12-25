//! The audit trail report (`core::report`, plan 14): the reader of audit lines and the three
//! renderings of the report. A saved trail comes from a file in the config folder, and anyone who
//! can write that file can write a whole valid chain: the hash chain has no key. So the reader
//! must not trust the text, and this target does not mutate lines against the chain. It makes a
//! valid chain out of the input instead: each input part is the rest of one line, and the target
//! writes the sequence number and the previous hash in front of it.
//!
//! Promises: any trail gives a report and not a panic, a hang or a large allocation. The Markdown
//! form has no control character and no Markdown link opener. The JSON form is JSON. The STIX
//! form passes the bundle checker. None of them shows a character of the lines that is not in the
//! fixed alphabets the reader accepts: the reader takes a code as `a-z`, `0-9` and `_` only, so
//! `~` and `^`, which the compiled-in text of the report never holds, must not appear in any form.
//! The seeds put a `~` at the end of one code value of a real trail, line by line.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::audit::Digest;
use onion_researcher_core::report::{Origin, TrailInput, build};
use onion_researcher_fuzz::cursor::Cursor;
use onion_researcher_fuzz::oracle::sanitized_problem;

/// Characters that no code, hex value or label of the reader holds and that the compiled-in text
/// of the report does not use.
const POISON: [char; 2] = ['~', '^'];

/// A printable ASCII body that starts with `,` and ends with `}`, the way a line continues after
/// `"prev":"<hex>"`.
fn body_of(part: &[u8]) -> String {
    let mut s: String = part
        .iter()
        .map(|b| if (0x20..0x7f).contains(b) { char::from(*b) } else { char::from(0x20 + b % 0x5f) })
        .collect();
    if !s.starts_with(',') {
        s.insert(0, ',');
    }
    if !s.ends_with('}') {
        s.push('}');
    }
    s
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let origin = if c.u8() & 1 == 0 { Origin::File } else { Origin::Session };
    let mut lines: Vec<String> = Vec::new();
    let mut prev = Digest::GENESIS;
    while lines.len() < 200 {
        let part = c.part();
        if part.is_empty() {
            break;
        }
        let line = format!("{{\"seq\":{},\"prev\":\"{}\"{}", lines.len(), prev.to_hex(), body_of(part));
        let mut joined = prev.as_bytes().to_vec();
        joined.extend_from_slice(line.as_bytes());
        prev = Digest::sha256(&joined);
        lines.push(line);
    }
    let input = TrailInput {
        origin,
        lines: lines.iter().map(String::as_str).collect(),
        head_lines: Vec::new(),
        expected_head: None,
        lines_not_read: 0,
        input_cut: false,
        scope: None,
    };
    let report = build(&input);
    let md = report.to_markdown();
    let json = report.to_json();
    let stix = report.to_stix().ok();
    for (name, text) in [("Markdown", Some(&md)), ("JSON", Some(&json)), ("STIX", stix.as_ref())] {
        if let Some(t) = text {
            assert!(!t.contains(POISON), "the {name} report shows a character outside the code alphabet");
        }
    }
    if let Some(why) = sanitized_problem(&md) {
        panic!("the Markdown report has a {why}");
    }
    serde_json::from_str::<serde_json::Value>(&json).expect("the JSON report is JSON");
    if let Some(stix) = &stix {
        onion_researcher_core::report::check_bundle(stix).expect("the STIX bundle passes its checker");
    }
});
