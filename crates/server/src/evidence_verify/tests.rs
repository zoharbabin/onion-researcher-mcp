use std::sync::Arc;

use super::*;
use crate::evidence::{EvidenceStore, Kit, SigningKey, gzip};
use crate::hex::sha256;
use onion_researcher_core::audit::Digest;
use onion_researcher_core::evidence::{Record, Seen};
use serde_json::json;

const ADDR: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const BODY: &[u8] = b"<html>the page</html>";

fn key(tag: &str) -> SigningKey {
    SigningKey::from_seed(sha256(format!("verify-test/{tag}").as_bytes())).unwrap()
}

fn record() -> Record {
    Record {
        url: format!("http://{ADDR}/"),
        final_url: None,
        fetched_at: 1_700_000_000,
        content_type: Some("text/html".into()),
        charset: None,
        date: None,
        redaction: "standard".into(),
        first: Seen {
            status: 200,
            body_bytes: BODY.len() as u64,
            body_truncated: false,
            body_sha256: Digest::sha256(BODY),
            text_sha256: Digest::sha256(b"text"),
        },
        second: None,
        tool_version: "0.4.0".into(),
        image_mcp: None,
        image_arti: None,
    }
}

fn evidence(tag: Option<&str>) -> Value {
    let k = Kit::new(tag.map(key), Arc::new(EvidenceStore::default()), None, None);
    k.issue(&record(), Err(evidence::OMIT_SEALED))
}

#[test]
fn a_result_or_its_evidence_object_both_verify() {
    let ev = evidence(Some("a"));
    let signer = *key("a").public();
    assert_eq!(check(&ev, None, None), Ok(Some(signer)));
    let result = json!({ "results": [{ "status": "fetched", "evidence": ev }], "budget": {} });
    assert_eq!(check(&result, Some(&signer), None), Ok(Some(signer)));
}

#[test]
fn the_body_file_is_checked_when_given() {
    let ev = evidence(Some("a"));
    let gz = gzip(BODY).unwrap();
    assert_eq!(check(&ev, None, Some(&gz)).map(|k| k.is_some()), Ok(true));
    let other = gzip(b"<html>the pagE</html>").unwrap();
    assert_eq!(
        check(&ev, None, Some(&other)),
        Err(VerifyError::BodyMismatch)
    );
}

#[test]
fn an_unsigned_record_is_valid_but_has_no_signer() {
    let ev = evidence(None);
    assert_eq!(check(&ev, None, None), Ok(None));
    let trusted = *key("a").public();
    assert_eq!(
        check(&ev, Some(&trusted), None),
        Err(VerifyError::NotSigned)
    );
}

/// Known-false: a result with no evidence, and input of the wrong kind, fail.
#[test]
fn input_that_is_not_evidence_fails() {
    for input in [
        json!({ "results": [{ "status": "fetched" }] }),
        json!({ "results": [] }),
        json!({}),
        json!([]),
        json!("text"),
        json!(null),
    ] {
        assert_eq!(
            check(&input, None, None),
            Err(VerifyError::Malformed),
            "{input}"
        );
    }
}

#[test]
fn a_capped_read_refuses_what_is_over_the_cap() {
    assert_eq!(read_capped(&b"abc"[..], 3), Some(b"abc".to_vec()));
    assert_eq!(read_capped(&b"abcd"[..], 3), None);
    assert_eq!(read_capped(&b""[..], 3), Some(Vec::new()));
}
