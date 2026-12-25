#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `onion_verify` through the real binary over stdio (task P2-18).
//!
//! The tool is offline. Every test points the server at a tripwire and checks
//! that nothing connects. Addresses are generated here with valid checksums.

mod common;

use common::{A, B, TempDir, Tripwire, invalid_arguments, policy};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out
}

fn decode(label: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in label.bytes() {
        let v = ALPHABET.iter().position(|&a| a == c).unwrap() as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn checksum(pubkey: &[u8], version: u8) -> [u8; 2] {
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(pubkey);
    h.update([version]);
    let d = h.finalize();
    [d[0], d[1]]
}

/// A v3 host for a made-up public key, with a correct checksum.
fn host_for(pubkey: &[u8]) -> String {
    let mut raw = pubkey.to_vec();
    raw.extend(checksum(pubkey, 3));
    raw.push(3);
    format!("{}.onion", encode(&raw))
}

fn key(seed: u8) -> Vec<u8> {
    (0..32u8)
        .map(|i| seed.wrapping_mul(31).wrapping_add(i).wrapping_mul(7))
        .collect()
}

/// Valid address that shares its first 40 characters with `of`.
fn lookalike(of: &str) -> String {
    let label = of.strip_suffix(".onion").unwrap();
    let mut k = decode(label)[..32].to_vec();
    k[31] ^= 0xff;
    host_for(&k)
}

fn verify(s: &mut common::Mcp, address: &str) -> Value {
    let resp = s.call("onion_verify", json!({ "address": address }));
    let result = &resp["result"];
    assert_eq!(result["isError"], false, "{resp}");
    let structured = result["structuredContent"].clone();
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), structured);
    structured
}

const NOT_RUN: [&str; 4] = ["omg", "key_continuity", "mirrors", "https_certificate"];

#[test]
fn a_valid_unlisted_address_is_unverified() {
    let trip = Tripwire::new();
    let dir = TempDir::new("verify-valid");
    let mut s = common::Mcp::start(&dir.0, Some(trip.addr));
    let host = host_for(&key(1));
    let v = verify(&mut s, &host);
    assert_eq!(
        v,
        json!({
            "address": host,
            "syntax_valid": true,
            "version": 3,
            "checksum_valid": true,
            "allowlisted": false,
            "lookalike_of": null,
            "level": "unverified",
            "checks_not_run": NOT_RUN,
            "error": null
        })
    );
    // Input is normalized: upper case and one trailing dot are accepted.
    let v = verify(&mut s, &format!("{}.", host.to_uppercase()));
    assert_eq!(v["address"], host);
    trip.assert_never_dialed("onion_verify");
    s.finish();
}

#[test]
fn known_bad_addresses_are_invalid_and_never_echoed() {
    let trip = Tripwire::new();
    let dir = TempDir::new("verify-bad");
    let mut s = common::Mcp::start(&dir.0, Some(trip.addr));
    let good = host_for(&key(2));
    let label = good.strip_suffix(".onion").unwrap();
    let mut bad_sum = decode(label);
    bad_sum[33] ^= 1;
    let mut bad_ver = decode(label);
    bad_ver[34] = 2;
    let cs = checksum(&key(2), 2);
    bad_ver[32] = cs[0];
    bad_ver[33] = cs[1];

    // (input, syntax_valid, version, error)
    let table: Vec<(String, bool, Value, &str)> = vec![
        (
            format!("{}.onion", encode(&bad_sum)),
            true,
            json!(3),
            "bad_checksum",
        ),
        (
            format!("{}.onion", encode(&bad_ver)),
            true,
            Value::Null,
            "bad_version",
        ),
        ("abcdefghijklmnop.onion".into(), false, Value::Null, "v2"),
        (format!("{good}.."), false, Value::Null, "trailing_dot"),
        (
            format!("xn--{}.onion", &label[4..]),
            false,
            Value::Null,
            "idn",
        ),
        (format!("user@{good}"), false, Value::Null, "userinfo"),
        (
            format!("{}%41.onion", &label[..55]),
            false,
            Value::Null,
            "percent_encoded",
        ),
        ("example.com".into(), false, Value::Null, "not_onion"),
        (
            format!("http://{good}/"),
            false,
            Value::Null,
            "invalid_character",
        ),
        (format!("www.{good}"), false, Value::Null, "subdomain"),
        (String::new(), false, Value::Null, "empty"),
        ("caf\u{e9}.onion".into(), false, Value::Null, "non_ascii"),
        (
            format!("{}.onion", &label[..40]),
            false,
            Value::Null,
            "bad_length",
        ),
        ("a".repeat(500), false, Value::Null, "not_onion"),
    ];
    for (input, syntax, version, error) in table {
        let v = verify(&mut s, &input);
        // Length and characters are right for these two, so the text must not ask for them.
        let detail = v["detail"].as_str().unwrap_or_default();
        match error {
            "bad_version" => assert!(detail.contains("ends in d.onion"), "{v}"),
            "bad_checksum" => assert!(detail.contains("checksum does not match"), "{v}"),
            _ => assert!(detail.contains("Use 56 characters"), "{v}"),
        }
        let shown: String = input.chars().take(40).collect();
        assert_eq!(v["address"], Value::Null, "{shown}");
        assert_eq!(v["syntax_valid"], syntax, "{shown}");
        assert_eq!(v["version"], version, "{shown}");
        assert_eq!(v["checksum_valid"], false, "{shown}");
        assert_eq!(v["allowlisted"], false, "{shown}");
        assert_eq!(v["lookalike_of"], Value::Null, "{shown}");
        assert_eq!(v["level"], "invalid", "{shown}");
        assert_eq!(v["checks_not_run"], json!(NOT_RUN), "{shown}");
        assert_eq!(v["error"], error, "{shown}");
        // The result never holds the input.
        if !input.is_empty() {
            assert!(!v.to_string().contains(&input), "echoed {shown}");
        }
    }
    trip.assert_never_dialed("onion_verify");
    s.finish();
}

#[test]
fn allowlist_membership_and_lookalikes_are_reported() {
    let trip = Tripwire::new();
    let listed = host_for(&key(3));
    let mirror = host_for(&key(4));
    let other = host_for(&key(5));
    let text = format!("[[allow]]\nhost = \"{listed}\"\nmirrors = [\"{mirror}\"]\n");
    let dir = TempDir::with_policy("verify-list", &text);
    let mut s = common::Mcp::start(&dir.0, Some(trip.addr));

    for (host, allowed) in [(&listed, true), (&mirror, true), (&other, false)] {
        let v = verify(&mut s, host);
        assert_eq!(v["allowlisted"], allowed, "{host}");
        assert_eq!(v["lookalike_of"], Value::Null, "{host}");
        assert_eq!(v["level"], "unverified");
    }
    // A valid clone of a pinned address: the allowlist host, its mirror, and the
    // Tor Project address that is always pinned.
    for pinned in [listed.as_str(), mirror.as_str(), A] {
        let fake = lookalike(pinned);
        assert_ne!(fake, pinned);
        let v = verify(&mut s, &fake);
        assert_eq!(v["lookalike_of"], pinned, "{fake}");
        assert_eq!(v["allowlisted"], false, "{fake}");
        assert_eq!(v["checksum_valid"], true, "{fake}");
        assert_eq!(v["level"], "unverified", "{fake}");
    }
    // Known-false: an unrelated valid address is not a lookalike of anything.
    assert_eq!(verify(&mut s, B)["lookalike_of"], Value::Null);
    // The pinned Tor Project address is not a lookalike of itself.
    assert_eq!(verify(&mut s, A)["lookalike_of"], Value::Null);
    trip.assert_never_dialed("onion_verify");
    s.finish();
}

#[test]
fn bad_arguments_are_errors_with_fixed_messages() {
    let dir = TempDir::new("verify-args");
    let mut s = common::Mcp::start(&dir.0, None);
    let long = "a".repeat(513);
    let cases: Vec<(Value, &str)> = vec![
        (json!({}), "address is required"),
        (json!({ "address": 5 }), "address must be a string"),
        (json!({ "address": null }), "address must be a string"),
        (json!({ "address": long }), "address is too long"),
        (
            json!({ "address": A, "<<<UNTRUSTED>>>": 1 }),
            "unknown argument",
        ),
    ];
    for (args, message) in cases {
        let resp = s.call("onion_verify", args.clone());
        assert_eq!(invalid_arguments(&resp), message, "{args}");
        assert!(!resp.to_string().contains("UNTRUSTED"), "echoed: {resp}");
    }
    let resp = s.request("tools/call", json!({ "name": "onion_verify" }));
    assert_eq!(invalid_arguments(&resp), "address is required");
    s.finish();
}

#[test]
fn the_result_has_exactly_the_declared_fields() {
    let dir = TempDir::new("verify-schema");
    let mut s = common::Mcp::start(&dir.0, None);
    let tools = s.tools();
    let tool = tools.iter().find(|t| t["name"] == "onion_verify").unwrap();
    let declared = tool["outputSchema"]["properties"].as_object().unwrap();
    for input in [A.to_owned(), "not an address".to_owned()] {
        let v = verify(&mut s, &input);
        let mut got: Vec<&String> = v.as_object().unwrap().keys().collect();
        // The three check objects are declared and present only when the check is asked for. `denylisted` is declared and present only for a listed address. `detail` and `next_step` are present only when `error` is set.
        let has_error = !v["error"].is_null();
        let mut want: Vec<&String> = declared
            .keys()
            .filter(|k| {
                !matches!(
                    k.as_str(),
                    "https_certificate" | "omg_files" | "mirrors" | "denylisted"
                ) && (has_error || !matches!(k.as_str(), "detail" | "next_step"))
            })
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "{input}");
    }
    assert_eq!(
        tool["annotations"],
        json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": true
        })
    );
    s.finish();
}

#[test]
fn verify_makes_no_connection_even_with_a_working_proxy_configured() {
    let trip = Tripwire::new();
    let dir = TempDir::with_policy("verify-offline", &policy(&[A], ""));
    let mut s = common::Mcp::start(&dir.0, Some(trip.addr));
    for _ in 0..5 {
        verify(&mut s, A);
    }
    trip.assert_never_dialed("five verifies");
    s.finish();
}
