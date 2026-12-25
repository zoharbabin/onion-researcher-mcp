//! Evidence records (`core::evidence`, `server::evidence`, plan 13.5). The input is the JSON of
//! the `evidence` object of a fetch result, as `onion_researcher_mcp evidence-verify` reads a
//! file. The fixture key is the trusted key, and it signed a fixed list of records.
//!
//! The first byte picks how the object is made:
//!
//! - mode 0: the rest of the input is the JSON, as a file would hold it.
//! - mode 1: the object of one fixture record, signed by the fixture key, by another key, or not
//!   signed at all, then up to 3 edits of single values, found by their place in the object. A
//!   short part for a string edit picks a level or a known word, so a value stays valid. A flag
//!   byte asks to bring `fetched_at_utc` in line with `fetched_at` after the edits, because the
//!   reader refuses the two when they differ and one edit alone would never get past that.
//!
//! Promises, checked without `Record::canonical`, so a field that the signature does not cover
//! cannot hide behind it:
//!
//! - A record is accepted only when it is equal, field by field, to a record the fixture key
//!   signed, and the key in the answer is the fixture key.
//! - An unedited object signed by the fixture key is accepted. One signed by another key, or
//!   unsigned, is refused while a key is trusted.
//! - Edits that change the record never give an accepted record that differs from a signed one.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::evidence::Record;
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::{
    Who, evidence_object_by, evidence_public, evidence_records, json_leaves,
};
use onion_researcher_core::evidence::utc;
use onion_researcher_mcp::evidence::{record_from_json, verify};
use serde_json::Value;

thread_local! {
    static RECORDS: Vec<Record> = evidence_records();
    static PUBLIC: [u8; 32] = evidence_public();
    /// `OBJECTS[record][who]`.
    static OBJECTS: Vec<Vec<Value>> = evidence_records()
        .iter()
        .map(|r| [Who::Fixture, Who::Attacker, Who::Nobody].map(|w| evidence_object_by(w, r)).to_vec())
        .collect();
}

fn at<'a>(v: &'a mut Value, path: &[String]) -> Option<&'a mut Value> {
    let mut cur = v;
    for p in path {
        cur = match cur {
            Value::Object(m) => m.get_mut(p)?,
            Value::Array(a) => a.get_mut(p.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

const LEVELS: [&str; 3] = ["strict", "standard", "off"];

/// One edit of one leaf. `kind` and `arg` come from the input.
fn edit(v: &mut Value, path: &[String], kind: u8, arg: &[u8]) {
    if kind % 8 == 1 {
        // Remove the key.
        if let Some((last, parent)) = path.split_last()
            && let Some(Value::Object(m)) = at(v, parent)
        {
            m.remove(last);
        }
        return;
    }
    let Some(leaf) = at(v, path) else { return };
    let n = arg.iter().fold(0u64, |a, b| a.wrapping_mul(251).wrapping_add(u64::from(*b)));
    *leaf = match (kind % 8, &*leaf) {
        (0, _) => Value::Null,
        // One byte picks a redaction level, so the edit stays a valid record.
        (2, Value::String(_)) if arg.len() == 1 => {
            Value::String(LEVELS[usize::from(arg[0]) % LEVELS.len()].to_owned())
        }
        (2, _) => Value::String(lossy(arg)),
        (3, Value::Number(x)) => Value::from(x.as_u64().unwrap_or(0).wrapping_add(1)),
        (4, _) => Value::from(n),
        (5, Value::Bool(b)) => Value::Bool(!b),
        (5, Value::String(s)) => Value::String(format!("{s}x")),
        // Change one character, so a value keeps its shape (a hex digest stays a hex digest).
        (6, Value::String(s)) if !s.is_empty() => {
            let mut chars: Vec<char> = s.chars().collect();
            let i = usize::try_from(n).unwrap_or(0) % chars.len();
            let alphabet: Vec<char> = "0123456789abcdef".chars().collect();
            let next = alphabet[usize::try_from(n >> 8).unwrap_or(0) % alphabet.len()];
            chars[i] = if chars[i] == next { 'z' } else { next };
            Value::String(chars.into_iter().collect())
        }
        (7, Value::String(s)) => Value::String(s.chars().rev().collect()),
        _ => return,
    };
}

/// Runs `verify` with the fixture key trusted and applies the promises. True when accepted.
fn judged(v: &Value) -> bool {
    RECORDS.with(|records| {
        PUBLIC.with(|public| match verify(v, Some(public)) {
            Ok(ok) => {
                assert!(
                    records.contains(&ok.record),
                    "accepted a record that the key never signed: {:?}",
                    ok.record
                );
                assert_eq!(ok.key, Some(*public), "accepted under another key");
                true
            }
            Err(_) => false,
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let mode = c.u8();
    if mode % 2 == 0 {
        let Ok(v) = serde_json::from_slice::<Value>(c.rest()) else {
            return;
        };
        judged(&v);
        // With no trusted key an unsigned record passes by design. It must still be strict.
        if let Ok(ok) = verify(&v, None) {
            ok.record.check().expect("a verified record passes its own check");
        }
        if let Ok(r) = record_from_json(&v) {
            let _ = r.check();
        }
        return;
    }

    let record = usize::from(c.u8());
    let who = usize::from(c.u8()) % 3;
    let line_up = c.u8() % 2 == 1;
    let edits = usize::from(c.u8()) % 4;
    let base = OBJECTS.with(|o| o[record % o.len()][who].clone());
    let mut v = base.clone();
    let places = json_leaves(&base);
    for _ in 0..edits {
        let pick = usize::from(c.u16());
        let kind = c.u8();
        let arg = c.part();
        if let Some(path) = places.get(pick % places.len().max(1)) {
            edit(&mut v, path, kind, arg);
        }
    }

    if line_up
        && let Some(Value::Object(m)) = v.get_mut("record")
        && let Some(n) = m.get("fetched_at").and_then(Value::as_u64)
        && m.contains_key("fetched_at_utc")
    {
        m.insert("fetched_at_utc".into(), Value::String(utc(n)));
    }

    let accepted = judged(&v);
    if v == base {
        // Nothing changed: only the fixture key's own object is accepted.
        assert_eq!(accepted, who == 0, "wrong verdict for an unedited object (signer {who})");
    } else if who != 0 {
        assert!(!accepted, "accepted an object that the fixture key did not sign (signer {who})");
    }
});
