use std::sync::Arc;

use super::*;
use crate::hex::sha256;

const ADDR: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

/// A seed that is built at run time, so no key-like literal sits in the source.
fn seed(tag: &str) -> [u8; 32] {
    sha256(format!("test-seed/{tag}").as_bytes())
}

fn key(tag: &str) -> SigningKey {
    SigningKey::from_seed(seed(tag)).unwrap()
}

fn seen(tag: &str) -> Seen {
    Seen {
        status: 200,
        body_bytes: 42,
        body_truncated: false,
        body_sha256: Digest::sha256(format!("body/{tag}").as_bytes()),
        text_sha256: Digest::sha256(format!("text/{tag}").as_bytes()),
    }
}

fn record() -> Record {
    Record {
        url: format!("http://{ADDR}/a"),
        final_url: Some(format!("http://{ADDR}/b")),
        fetched_at: 1_700_000_000,
        content_type: Some("text/html".into()),
        charset: Some("utf-8".into()),
        date: Some("Tue, 14 Nov 2023 22:13:20 GMT".into()),
        redaction: "standard".into(),
        first: seen("one"),
        second: Some(Second::Done(seen("one"))),
        tool_version: TOOL_VERSION.into(),
        image_mcp: Some(Digest::sha256(b"image/mcp")),
        image_arti: None,
    }
}

fn kit(tag: &str) -> Kit {
    Kit::new(Some(key(tag)), Arc::default(), None, None)
}

#[test]
fn base64_matches_rfc_4648() {
    let cases = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (plain, want) in cases {
        assert_eq!(base64(plain.as_bytes()), want, "{plain:?}");
    }
    assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
}

#[test]
fn key_error_codes_and_debug_hold_no_key() {
    let k = key("debug");
    let shown = format!("{k:?} {k:#?} {:?}", KeyError::Bad);
    let raw = seed("debug");
    assert!(!shown.contains(&hex::encode(&raw)), "{shown}");
    assert!(!shown.contains(&base64(&raw)), "{shown}");
    assert!(!shown.contains(&format!("{raw:?}")), "{shown}");
    assert!(!shown.contains(&format!("{:?}", &raw[..8])), "{shown}");
    assert!(!shown.contains(&base64(k.public())), "{shown}");
    assert_eq!(format!("{k:?}"), "SigningKey(..)");
    assert!(!shown.contains(&hex::encode(k.public())), "{shown}");
    for e in [
        KeyError::Missing,
        KeyError::NotRegular,
        KeyError::Writable,
        KeyError::Bad,
        KeyError::Io,
    ] {
        assert!(e.code().starts_with("evidence_key_"));
    }
}

// --------------------------------------------------------------------------- sign and verify

#[test]
fn a_signed_record_verifies_and_names_its_key() {
    let k = kit("sign");
    let ev = k.issue(&record(), Err(OMIT_SEALED));
    let v = verify(&ev, None).unwrap();
    assert_eq!(v.record, record());
    assert_eq!(v.key.as_ref(), Some(key("sign").public()));
    let trusted = *key("sign").public();
    assert!(verify(&ev, Some(&trusted)).is_ok());
    // The same record and key give the same signature (Ed25519 has no randomness).
    assert_eq!(
        ev["signature"],
        k.issue(&record(), Err(OMIT_SEALED))["signature"]
    );
}

#[test]
fn an_unsigned_kit_gives_a_record_with_no_signature() {
    let ev = Kit::default().issue(&record(), Err(OMIT_SEALED));
    assert!(ev["signature"].is_null());
    let v = verify(&ev, None).unwrap();
    assert!(v.key.is_none());
    let trusted = *key("none").public();
    assert_eq!(
        verify(&ev, Some(&trusted)).err(),
        Some(VerifyError::NotSigned)
    );
}

fn evidence(tag: &str) -> Value {
    kit(tag).issue(&record(), Err(OMIT_SEALED))
}

fn edit(ev: &Value, f: impl Fn(&mut Value)) -> Value {
    let mut v = ev.clone();
    f(&mut v);
    v
}

/// Known-false: a changed record, a changed signature and a swapped key all fail.
#[test]
fn a_tampered_record_fails_the_signature() {
    // The unsigned comparison is checked against the record on its own (see below), so these
    // cases leave it out and reach the signature check.
    let ev = edit(&evidence("tamper"), |v| {
        v.as_object_mut().unwrap().remove("comparison");
    });
    let other = hex::encode(key("other").public());
    let cases: Vec<(&str, Value, VerifyError)> = vec![
        (
            "url",
            edit(&ev, |v| {
                v["record"]["url"] = json!(format!("http://{ADDR}/c"))
            }),
            VerifyError::BadSignature,
        ),
        (
            "time",
            edit(&ev, |v| {
                v["record"]["fetched_at"] = json!(1_700_000_001u64);
                v["record"]["fetched_at_utc"] = json!("2023-11-14T22:13:21Z");
            }),
            VerifyError::BadSignature,
        ),
        (
            "body hash",
            edit(&ev, |v| {
                v["record"]["first"]["body_sha256"] = json!(Digest::sha256(b"x").to_hex())
            }),
            VerifyError::BadSignature,
        ),
        (
            "status",
            edit(&ev, |v| v["record"]["first"]["status"] = json!(404)),
            VerifyError::BadSignature,
        ),
        (
            "second removed",
            edit(&ev, |v| {
                v["record"].as_object_mut().unwrap().remove("second");
            }),
            VerifyError::BadSignature,
        ),
        (
            "header removed",
            edit(&ev, |v| {
                v["record"].as_object_mut().unwrap().remove("content_type");
            }),
            VerifyError::BadSignature,
        ),
        (
            "signature bit",
            edit(&ev, |v| {
                let s = v["signature"]["value"].as_str().unwrap().to_owned();
                let flipped = if s.starts_with('0') { "1" } else { "0" };
                v["signature"]["value"] = json!(format!("{flipped}{}", &s[1..]));
            }),
            VerifyError::BadSignature,
        ),
        (
            "other public key",
            edit(&ev, |v| v["signature"]["public_key"] = json!(other.clone())),
            VerifyError::BadSignature,
        ),
    ];
    for (name, ev, want) in cases {
        assert_eq!(verify(&ev, None).err(), Some(want), "{name}");
    }
}

#[test]
fn another_trusted_key_is_a_mismatch_even_when_the_signature_is_good() {
    let ev = evidence("a");
    let trusted = *key("b").public();
    assert_eq!(
        verify(&ev, Some(&trusted)).err(),
        Some(VerifyError::KeyMismatch)
    );
    // A record that a second install signed fails under the first install's key.
    let forged = evidence("b");
    let first = *key("a").public();
    assert_eq!(
        verify(&forged, Some(&first)).err(),
        Some(VerifyError::KeyMismatch)
    );
}

/// Known-false: a record cut short or padded is `Malformed`, never a pass.
#[test]
fn a_truncated_or_padded_record_is_malformed() {
    let ev = evidence("shape");
    let cases: Vec<(&str, Value)> = vec![
        ("not an object", json!([1, 2])),
        ("string", json!("x")),
        (
            "no record",
            edit(&ev, |v| {
                v.as_object_mut().unwrap().remove("record");
            }),
        ),
        (
            "no signature",
            edit(&ev, |v| {
                v.as_object_mut().unwrap().remove("signature");
            }),
        ),
        ("extra top key", edit(&ev, |v| v["extra"] = json!(1))),
        (
            "extra record key",
            edit(&ev, |v| v["record"]["extra"] = json!(1)),
        ),
        (
            "no url",
            edit(&ev, |v| {
                v["record"].as_object_mut().unwrap().remove("url");
            }),
        ),
        (
            "no first",
            edit(&ev, |v| {
                v["record"].as_object_mut().unwrap().remove("first");
            }),
        ),
        (
            "first short",
            edit(&ev, |v| {
                v["record"]["first"]
                    .as_object_mut()
                    .unwrap()
                    .remove("text_sha256");
            }),
        ),
        (
            "first without body_truncated",
            edit(&ev, |v| {
                v["record"]["first"]
                    .as_object_mut()
                    .unwrap()
                    .remove("body_truncated");
            }),
        ),
        (
            "body_truncated as a string",
            edit(&ev, |v| {
                v["record"]["first"]["body_truncated"] = json!("false")
            }),
        ),
        (
            "body_truncated as a number",
            edit(&ev, |v| v["record"]["first"]["body_truncated"] = json!(0)),
        ),
        (
            "second without body_truncated",
            edit(&ev, |v| {
                v["record"]["second"]
                    .as_object_mut()
                    .unwrap()
                    .remove("body_truncated");
            }),
        ),
        (
            "format",
            edit(&ev, |v| {
                v["record"]["format"] = json!("onion-researcher/evidence/v2")
            }),
        ),
        (
            "utc lie",
            edit(&ev, |v| {
                v["record"]["fetched_at_utc"] = json!("2020-01-01T00:00:00Z")
            }),
        ),
        (
            "time as text",
            edit(&ev, |v| v["record"]["fetched_at"] = json!("1700000000")),
        ),
        (
            "status text",
            edit(&ev, |v| v["record"]["first"]["status"] = json!("200")),
        ),
        (
            "status huge",
            edit(&ev, |v| v["record"]["first"]["status"] = json!(70_000)),
        ),
        (
            "hash upper",
            edit(&ev, |v| {
                v["record"]["first"]["body_sha256"] = json!("A".repeat(64))
            }),
        ),
        (
            "hash short",
            edit(&ev, |v| v["record"]["first"]["body_sha256"] = json!("ab")),
        ),
        (
            "signature null key",
            edit(&ev, |v| v["signature"] = json!(5)),
        ),
        (
            "signature short",
            edit(&ev, |v| {
                let s = v["signature"]["value"].as_str().unwrap().to_owned();
                v["signature"]["value"] = json!(s[..126]);
            }),
        ),
        (
            "signature upper",
            edit(&ev, |v| {
                let s = v["signature"]["value"].as_str().unwrap().to_uppercase();
                v["signature"]["value"] = json!(s);
            }),
        ),
        ("alg", edit(&ev, |v| v["signature"]["alg"] = json!("rsa"))),
        (
            "signature extra",
            edit(&ev, |v| v["signature"]["extra"] = json!(1)),
        ),
        (
            "skipped and more",
            edit(&ev, |v| {
                v["record"]["second"] = json!({"skipped": "x", "status": 1})
            }),
        ),
        (
            "second text",
            edit(&ev, |v| v["record"]["second"] = json!("done")),
        ),
    ];
    for (name, ev) in cases {
        assert_eq!(
            verify(&ev, None).err(),
            Some(VerifyError::Malformed),
            "{name}"
        );
    }
}

/// Known-false: a hostile header value is refused by the record checks, not signed.
#[test]
fn hostile_values_in_a_record_are_refused() {
    let ev = evidence("hostile");
    for (path, value) in [
        ("content_type", "text/html\nsecond=none"),
        ("charset", "utf-8\r"),
        ("date", "a\u{1b}[31m"),
        ("url", "http://x y"),
    ] {
        let tampered = edit(&ev, |v| v["record"][path] = json!(value));
        assert!(
            matches!(verify(&tampered, None), Err(VerifyError::Record(_))),
            "{path}"
        );
    }
    // The issuing side refuses the same values and signs nothing.
    let mut r = record();
    r.content_type = Some("a\nb".into());
    let ev = kit("hostile").issue(&r, Err(OMIT_SEALED));
    assert_eq!(ev, json!({ "error": "evidence_bad_field" }));
}

#[test]
fn the_json_form_round_trips() {
    let mut cases = vec![record()];
    let mut r = record();
    r.second = None;
    r.final_url = None;
    r.content_type = None;
    r.charset = None;
    r.date = None;
    r.image_mcp = None;
    cases.push(r.clone());
    r.second = Some(Second::Skipped("call_deadline".into()));
    cases.push(r);
    for r in cases {
        assert_eq!(record_from_json(&record_json(&r)).unwrap(), r);
    }
}

#[test]
fn a_comparison_is_shown_only_when_both_fetches_gave_a_page() {
    let k = kit("compare");
    assert_eq!(
        k.issue(&record(), Err(OMIT_SEALED))["comparison"],
        json!({ "same_body": true, "same_text": true })
    );
    let mut r = record();
    r.second = Some(Second::Done(seen("two")));
    assert_eq!(
        k.issue(&r, Err(OMIT_SEALED))["comparison"],
        json!({ "same_body": false, "same_text": false })
    );
    // Each flag follows its own hash: the same body with other text, and the reverse.
    let mut same_body = seen("one");
    same_body.text_sha256 = Digest::sha256(b"other text");
    r.second = Some(Second::Done(same_body));
    let ev = k.issue(&r, Err(OMIT_SEALED));
    assert_eq!(
        ev["comparison"],
        json!({ "same_body": true, "same_text": false })
    );
    // The check of the unsigned field reads each flag from its own hash.
    assert!(verify(&ev, None).is_ok());
    let mut same_text = seen("one");
    same_text.body_sha256 = Digest::sha256(b"other body");
    r.second = Some(Second::Done(same_text));
    let ev = k.issue(&r, Err(OMIT_SEALED));
    assert_eq!(
        ev["comparison"],
        json!({ "same_body": false, "same_text": true })
    );
    // The check of the unsigned field reads each flag from its own hash.
    assert!(verify(&ev, None).is_ok());
    r.second = Some(Second::Skipped("timeout".into()));
    assert!(k.issue(&r, Err(OMIT_SEALED)).get("comparison").is_none());
    r.second = None;
    assert!(k.issue(&r, Err(OMIT_SEALED)).get("comparison").is_none());
}

// ---------------------------------------------------------------------------- body and store

#[test]
fn a_body_resource_is_gzip_that_unpacks_to_the_body() {
    let k = kit("body");
    let body = b"<html>hello hello hello hello</html>".repeat(50);
    let id = "ab".repeat(16);
    let ev = k.issue(&record(), Ok((&id, &body, "somehost.onion")));
    assert_eq!(ev["resource"]["uri"], json!(format!("{URI_PREFIX}{id}")));
    assert_eq!(ev["resource"]["mime_type"], json!(MIME));
    let (gz, host) = k.store().read(&format!("{URI_PREFIX}{id}")).unwrap();
    assert_eq!(host, "somehost.onion");
    assert_eq!(ev["resource"]["bytes"], json!(gz.len()));
    assert!(gz.len() < body.len());
    assert_eq!(gunzip(&gz, MAX_BODY_BYTES).unwrap(), body);
    assert_eq!(gzip(&body).unwrap(), gz, "same body, same bytes");
}

#[test]
fn sealed_output_keeps_no_body() {
    let k = kit("sealed");
    let ev = k.issue(&record(), Err(OMIT_SEALED));
    assert_eq!(ev["resource_omitted"], json!(OMIT_SEALED));
    assert!(ev.get("resource").is_none());
    assert!(k.store().list().is_empty());
}

fn id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

#[test]
fn the_store_keeps_the_last_bodies_in_bounds() {
    let s = EvidenceStore::default();
    for n in 0..(MAX_ITEMS as u8 + 3) {
        s.put(id(n), vec![n; 10], "h").unwrap();
    }
    let listed = s.list();
    assert_eq!(listed.len(), MAX_ITEMS);
    assert_eq!(listed[0].0, format!("{URI_PREFIX}{}", id(3)));
    assert!(s.read(&format!("{URI_PREFIX}{}", id(0))).is_none());
    assert_eq!(
        s.read(&format!("{URI_PREFIX}{}", id(10))),
        Some((vec![10; 10], "h".to_owned()))
    );

    // The total cap drops old bodies until the new one fits.
    let s = EvidenceStore::default();
    let big = MAX_ITEM_BYTES;
    for n in 0..4u8 {
        s.put(id(n), vec![0; big], "h").unwrap();
    }
    let total: usize = s.list().iter().map(|(_, n)| n).sum();
    assert!(total <= MAX_TOTAL_BYTES, "{total}");
    assert_eq!(s.list().len(), MAX_TOTAL_BYTES / big);
    assert!(s.read(&format!("{URI_PREFIX}{}", id(3))).is_some());
}

#[test]
fn a_body_over_the_item_cap_is_refused_and_drops_nothing() {
    let s = EvidenceStore::default();
    s.put(id(1), vec![1; 10], "h").unwrap();
    assert_eq!(
        s.put(id(2), vec![0; MAX_ITEM_BYTES + 1], "h"),
        Err(OMIT_TOO_LARGE)
    );
    assert_eq!(s.list().len(), 1);
    assert!(s.put(id(3), vec![0; MAX_ITEM_BYTES], "h").is_ok());
}

/// Known-false: only the exact URI of a kept body reads.
#[test]
fn other_uris_read_nothing() {
    let s = EvidenceStore::default();
    s.put(id(1), vec![1; 10], "h").unwrap();
    let good = format!("{URI_PREFIX}{}", id(1));
    assert!(s.read(&good).is_some());
    let upper = good.to_uppercase();
    let cases = [
        String::new(),
        id(1),
        format!("file:///{}", id(1)),
        format!("{good}/"),
        format!("{good}x"),
        format!("{good}?a=b"),
        format!("{URI_PREFIX}../{}", id(1)),
        format!("{URI_PREFIX}{}", "ab".repeat(15)),
        format!("{URI_PREFIX}{}", id(2)),
        upper,
        format!("{URI_PREFIX}{}", "zz".repeat(16)),
        format!(" {good}"),
    ];
    for c in cases {
        assert!(s.read(&c).is_none(), "{c:?}");
    }
}

// ------------------------------------------------------------------------------ check_body

fn record_for(body: &[u8]) -> Record {
    let mut r = record();
    r.first.body_bytes = body.len() as u64;
    r.first.body_sha256 = Digest::sha256(body);
    r
}

#[test]
fn a_body_file_must_match_the_record() {
    let body = b"the page".to_vec();
    let r = record_for(&body);
    let gz = gzip(&body).unwrap();
    assert_eq!(check_body(&r, &gz), Ok(()));
    // The same length and another content.
    let other = gzip(b"the pagE").unwrap();
    assert_eq!(check_body(&r, &other), Err(VerifyError::BodyMismatch));
    // Another length.
    let longer = gzip(b"the page!").unwrap();
    assert_eq!(check_body(&r, &longer), Err(VerifyError::BodyMismatch));
    // The right content with a record that names another length.
    let mut wrong_len = r.clone();
    wrong_len.first.body_bytes += 1;
    assert_eq!(check_body(&wrong_len, &gz), Err(VerifyError::BodyMismatch));
}

#[test]
fn a_cut_or_foreign_body_file_is_not_gzip() {
    let body = b"the page, long enough to need a few bytes of gzip".to_vec();
    let r = record_for(&body);
    let gz = gzip(&body).unwrap();
    assert_eq!(
        check_body(&r, &gz[..gz.len() - 4]),
        Err(VerifyError::BodyNotGzip)
    );
    assert_eq!(check_body(&r, &gz[..5]), Err(VerifyError::BodyNotGzip));
    assert_eq!(check_body(&r, b"plain text"), Err(VerifyError::BodyNotGzip));
    assert_eq!(check_body(&r, b""), Err(VerifyError::BodyNotGzip));
}

/// Known-false: a compression bomb stops at the cap and never fills memory.
#[test]
fn a_compression_bomb_is_stopped_at_the_cap() {
    let at_cap = vec![0u8; MAX_BODY_BYTES];
    let gz = gzip(&at_cap).unwrap();
    assert!(gz.len() < 20_000, "zeros compress well: {}", gz.len());
    assert_eq!(check_body(&record_for(&at_cap), &gz), Ok(()));
    let over = vec![0u8; MAX_BODY_BYTES + 1];
    let bomb = gzip(&over).unwrap();
    assert_eq!(
        check_body(&record_for(&over), &bomb),
        Err(VerifyError::BodyTooLarge)
    );
    assert_eq!(gunzip(&bomb, 1000), Err(VerifyError::BodyTooLarge));
    // Far over the cap: the reader stops after cap + 1 bytes, and says so.
    let huge = gzip(&vec![0u8; 64 * 1024 * 1024]).unwrap();
    assert_eq!(
        gunzip(&huge, MAX_BODY_BYTES),
        Err(VerifyError::BodyTooLarge)
    );
}

#[test]
fn verify_error_codes_are_fixed() {
    let all = [
        VerifyError::Malformed,
        VerifyError::BadSignature,
        VerifyError::KeyMismatch,
        VerifyError::NotSigned,
        VerifyError::BodyMismatch,
        VerifyError::BodyTooLarge,
        VerifyError::BodyNotGzip,
    ];
    let mut seen = std::collections::HashSet::new();
    for e in all {
        assert!(e.code().starts_with("evidence_") && seen.insert(e.code()));
    }
    assert_eq!(
        VerifyError::Record(RecordError::BadUrl).code(),
        "evidence_bad_url"
    );
}

const NONCE: &str = "5f1c9e0a7b2d4c3e8f6a1b0d9c8e7f6a";

fn end(nonce: &str) -> String {
    format!("<<<END_UNTRUSTED_CONTENT nonce={nonce}>>>")
}

#[test]
fn unframe_url_reads_the_new_header_and_the_old_one_and_refuses_the_rest() {
    let url = "http://example.test/a";
    // The header of this build, and the header of a record saved before the codes.
    for open in [
        format!("<<<UNTRUSTED_CONTENT nonce={NONCE} source=evidence_url>>>"),
        format!("<<<UNTRUSTED_CONTENT nonce={NONCE}>>>"),
    ] {
        let shown = format!("{open}\n{url}\n{}", end(NONCE));
        assert_eq!(unframe_url(&shown).unwrap(), url, "{shown}");
    }
    // A value that is not a block is taken as it is.
    assert_eq!(unframe_url(url).unwrap(), url);
    // Known-false: each of these is a block that is wrong, so it is `Malformed`, never the text.
    let other = "0".repeat(32);
    let cases = [
        // Another code, a code outside the set, a second code, an empty code.
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=title>>>\n{url}\n{}",
            end(NONCE)
        ),
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=system>>>\n{url}\n{}",
            end(NONCE)
        ),
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=evidence_url source=title>>>\n{url}\n{}",
            end(NONCE)
        ),
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=>>>\n{url}\n{}",
            end(NONCE)
        ),
        // The end marker has another nonce, or the wrong shape.
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=evidence_url>>>\n{url}\n{}",
            end(&other)
        ),
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE}>>>\n{url}\n{}",
            end(&other)
        ),
        // No new line after the header, or before the end marker.
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=evidence_url>>>{url}\n{}",
            end(NONCE)
        ),
        format!("<<<UNTRUSTED_CONTENT nonce={NONCE}>>>{url}\n{}", end(NONCE)),
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=evidence_url>>>\n{url}{}",
            end(NONCE)
        ),
        // A nonce that is not 32 lower case hex characters, and a cut header.
        format!(
            "<<<UNTRUSTED_CONTENT nonce={} source=evidence_url>>>\n{url}\n{}",
            NONCE.to_uppercase(),
            end(&NONCE.to_uppercase())
        ),
        format!("<<<UNTRUSTED_CONTENT nonce={}", &NONCE[..10]),
        // Text after the end marker.
        format!(
            "<<<UNTRUSTED_CONTENT nonce={NONCE} source=evidence_url>>>\n{url}\n{} x",
            end(NONCE)
        ),
    ];
    for shown in cases {
        assert!(
            matches!(unframe_url(&shown), Err(VerifyError::Malformed)),
            "{shown}"
        );
    }
}
