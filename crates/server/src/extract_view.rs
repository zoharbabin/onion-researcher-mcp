//! The `extract` field of an `onion_fetch` result (plan 17, 9.6, task P3-9).
//!
//! The values come from `core::indicators`, which rebuilds each one from validated ASCII bytes of
//! its kind. They are network-derived, so each one is checked again here before it leaves the
//! server. A value that fails its check is not listed. It is counted in `dropped`.
//!
//! Two kinds of record, by what the kind can hold:
//!
//! | Kind | Record | Why |
//! |---|---|---|
//! | `onion`, `bitcoin`, `monero`, `ethereum`, `pgp_fingerprint`, `md5`, `sha1`, `sha256`, `ipv4`, `cve` | one per value: `value`, `valid`, `checksummed`, `flag`, `count` | A closed type. [`shape_ok`] checks the value against the exact shape of its kind (a checksummed address, hex of a fixed length, four octets). A word cannot pass. |
//! | `email`, `domain` | one per kind: `values` (one block, one `value count` line each), `distinct`, `count`, `valid`, `checksummed` | A domain is free text: its labels can spell words. Emails show `masked_value`, and the domain part is the same. So these values stand inside one `UNTRUSTED_CONTENT` block. |
//!
//! | Mode | Result |
//! |---|---|
//! | `text` | the records above |
//! | `sealed` | counts only: per kind the distinct values, occurrences and checksummed values, and the invalid counts. No value, no flag. |
//!
//! The caps of `core::indicators` apply (200 per kind, 1000 in all, `truncated` says so). The
//! listed records also stop at [`MAX_INDICATOR_BYTES`] once serialized, the earliest by offset
//! first, and `truncated` says so too. A block of `email` or `domain` values is cut by lines to
//! fit what is left.

use serde_json::{Value, json};

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::frame::{self, FrameError, Source};
use onion_researcher_core::indicators::{Indicators, Kind, MAX_TOKEN};
use onion_researcher_core::present::OutputMode;
use onion_researcher_core::sanitize;

/// Longest value listed. An email can reach this length and no kind is longer.
const MAX_VALUE_BYTES: usize = MAX_TOKEN;

/// The most the `indicators` array may take once serialized. Value caps bound one record. This
/// bounds the whole list, so a page full of indicators cannot fill the model's context.
pub const MAX_INDICATOR_BYTES: usize = 16 * 1024;

/// Markers of a block, in bytes: both lines, the two nonces and the longest `source=` code.
const BLOCK_OVERHEAD: usize = 154;

/// True for a kind that can hold words, so its values go in a block.
fn is_text_kind(k: Kind) -> bool {
    matches!(k, Kind::Email | Kind::Domain)
}

/// The `extract` value for a result. `nonce` is the nonce of the call, for the blocks.
pub fn render(ind: &Indicators, mode: OutputMode, nonce: &str) -> Result<Value, FrameError> {
    let invalid: Vec<Value> = ind
        .invalid
        .iter()
        .map(|(k, n)| json!({ "kind": k.as_str(), "count": n }))
        .collect();
    match mode {
        OutputMode::Text => {
            let mut dropped = 0usize;
            let mut items = Vec::new();
            // Two brackets, then each record and its comma.
            let mut used = 2usize;
            let mut cut = false;
            'kinds: for kind in Kind::ALL {
                if is_text_kind(kind) {
                    // One block for the kind: a line for each value that fits.
                    let mut lines = String::new();
                    let (mut distinct, mut occurrences) = (0usize, 0usize);
                    for i in ind.of_kind(kind) {
                        let value = i.masked_value();
                        if !text_line_ok(&value) {
                            dropped += 1;
                            continue;
                        }
                        let line = format!("{value} {}\n", i.count);
                        // The newline of each line is two bytes in the JSON string.
                        let escaped = lines.len() + distinct;
                        if used + escaped + line.len() + 1 + BLOCK_OVERHEAD + RECORD_FIXED
                            > MAX_INDICATOR_BYTES
                        {
                            cut = true;
                            break;
                        }
                        lines.push_str(&line);
                        distinct += 1;
                        occurrences += i.count;
                    }
                    if distinct == 0 {
                        continue;
                    }
                    let rec = json!({
                        "kind": kind.as_str(),
                        "values": crate::fetch_tool::block(&frame::frame(lines.trim_end(), nonce, Source::IndicatorValues)?),
                        "distinct": distinct,
                        "valid": true,
                        "checksummed": false,
                        "count": occurrences,
                    });
                    used += rec.to_string().len() + 1;
                    items.push(rec);
                    if cut {
                        break 'kinds;
                    }
                    continue;
                }
                for i in ind.of_kind(kind) {
                    if !shape_ok(kind, &i.value) {
                        dropped += 1;
                        continue;
                    }
                    let mut rec = json!({
                        "kind": kind.as_str(),
                        "value": i.value,
                        "valid": i.valid,
                        "checksummed": i.checksummed,
                        "count": i.count,
                    });
                    if let (Some(f), Some(m)) = (i.flag, rec.as_object_mut()) {
                        m.insert("flag".into(), json!(f.as_str()));
                    }
                    let size = rec.to_string().len() + 1;
                    if used + size > MAX_INDICATOR_BYTES {
                        cut = true;
                        break 'kinds;
                    }
                    used += size;
                    items.push(rec);
                }
            }
            Ok(json!({
                "indicators": items,
                "invalid": invalid,
                "dropped": dropped,
                "truncated": ind.truncated || cut,
            }))
        }
        OutputMode::Sealed => {
            let kinds: Vec<Value> = Kind::ALL
                .iter()
                .filter_map(|&k| {
                    let of: Vec<_> = ind.of_kind(k).collect();
                    (!of.is_empty()).then(|| {
                        json!({
                            "kind": k.as_str(),
                            "distinct": of.len(),
                            "occurrences": of.iter().map(|i| i.count).sum::<usize>(),
                            "checksummed": of.iter().filter(|i| i.checksummed).count(),
                        })
                    })
                })
                .collect();
            Ok(json!({
                "kinds": kinds,
                "invalid": invalid,
                "truncated": ind.truncated,
            }))
        }
    }
}

/// Bytes a block record takes besides its text and its markers: the keys and the counts.
const RECORD_FIXED: usize = 120;

/// The values of a comparison as records. A value of a closed kind is a typed record,
/// `{kind, value}`, and only if it passes [`shape_ok`]. The values of `email` are one block, one
/// line each, in one record `{kind, values, distinct}`. A value that fits neither is not listed.
/// `kind` is the name of a [`Kind`].
pub(crate) fn list_values(
    values: &[(&str, String)],
    nonce: &str,
) -> Result<Vec<Value>, FrameError> {
    let mut out = Vec::new();
    let mut text: Vec<(Kind, String, usize)> = Vec::new();
    for (name, value) in values {
        let Some(kind) = Kind::ALL.into_iter().find(|k| k.as_str() == *name) else {
            continue;
        };
        if is_text_kind(kind) {
            if !text_line_ok(value) {
                continue;
            }
            match text.iter_mut().find(|(k, _, _)| *k == kind) {
                Some((_, lines, n)) => {
                    lines.push('\n');
                    lines.push_str(value);
                    *n += 1;
                }
                None => text.push((kind, value.clone(), 1)),
            }
        } else if shape_ok(kind, value) {
            out.push(json!({ "kind": kind.as_str(), "value": value }));
        }
    }
    for (kind, lines, distinct) in text {
        out.push(json!({
            "kind": kind.as_str(),
            "values": crate::fetch_tool::block(&frame::frame(&lines, nonce, Source::IndicatorValues)?),
            "distinct": distinct,
        }));
    }
    Ok(out)
}

/// A Bitcoin address as the core lists it: a legacy or P2SH address (`1` or `3`, 26 to 35 base58
/// characters) or a lower case `bc1` address (14 to 74 characters of the bech32 set). The
/// checksum was checked by the core, and this is the shape check at the edge.
fn bitcoin_shape(v: &str) -> bool {
    const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const BECH32: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if let Some(rest) = v.strip_prefix("bc1") {
        return (14..=74).contains(&v.len()) && rest.chars().all(|c| BECH32.contains(c));
    }
    (26..=35).contains(&v.len())
        && (v.starts_with('1') || v.starts_with('3'))
        && v.chars().all(|c| BASE58.contains(c))
}

/// True when `value` has the exact shape of a closed `kind`. The core builds each value from
/// validated bytes. This is the same check at the edge, so a value that is not of the kind never
/// leaves, whatever the core did.
pub(crate) fn shape_ok(kind: Kind, value: &str) -> bool {
    let hex = |n: usize, upper: bool| {
        value.len() == n
            && value.bytes().all(|b| {
                b.is_ascii_digit()
                    || if upper {
                        (b'A'..=b'F').contains(&b)
                    } else {
                        (b'a'..=b'f').contains(&b)
                    }
            })
    };
    match kind {
        Kind::Onion => OnionAddress::parse(value).is_ok_and(|a| a.host() == value),
        Kind::Bitcoin => bitcoin_shape(value),
        Kind::Monero => value.len() == 95 && value.bytes().all(|b| b.is_ascii_alphanumeric()),
        Kind::Ethereum => value
            .strip_prefix("0x")
            .is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())),
        Kind::PgpFingerprint => hex(40, true),
        Kind::Md5 => hex(32, false),
        Kind::Sha1 => hex(40, false),
        Kind::Sha256 => hex(64, false),
        Kind::Ipv4 => value
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.to_string() == value),
        Kind::Cve => value.strip_prefix("CVE-").is_some_and(|r| {
            r.split_once('-').is_some_and(|(y, n)| {
                y.len() == 4
                    && y.bytes().all(|b| b.is_ascii_digit())
                    && (4..=7).contains(&n.len())
                    && n.bytes().all(|b| b.is_ascii_digit())
            })
        }),
        Kind::Email | Kind::Domain => false,
    }
}

/// True when `v` may be a line of a block of an `email` or `domain` list: printable ASCII,
/// within the length cap, and the sanitizer (without the blob stage) leaves it as it is. It is a
/// filter for text that sits in a block. A value outside a block must pass [`shape_ok`].
pub(crate) fn text_line_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_VALUE_BYTES
        && v.bytes().all(|b| (0x21..=0x7e).contains(&b))
        && sanitize::sanitize_without_blobs(v).text == v
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_researcher_core::indicators::extract_indicators;

    const SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const BTC: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    const XMR: &str = "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H";
    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    const NONCE: &str = "5f1c9e0a7b2d4c3e8f6a1b0d9c8e7f6a";

    fn r(ind: &Indicators, mode: OutputMode) -> Value {
        render(ind, mode, NONCE).unwrap()
    }

    /// The text of a record's block, one `value count` line each.
    fn block_lines(rec: &Value) -> Vec<String> {
        let b = rec["values"].as_str().unwrap();
        let head = format!("<<<UNTRUSTED_CONTENT nonce={NONCE} source=indicator_values>>>\n");
        let tail = format!("\n<<<END_UNTRUSTED_CONTENT nonce={NONCE}>>>");
        let inner = b.strip_prefix(&head).unwrap().strip_suffix(&tail).unwrap();
        inner.lines().map(str::to_owned).collect()
    }

    fn sample() -> Indicators {
        extract_indicators(&format!(
            "sha256 {SHA256} btc {BTC} xmr {XMR} onion {ONION} mail jane@example.com \
             ip 10.0.0.1 cve CVE-2024-12345 domain example.org md5 d41d8cd98f00b204e9800998ecf8427e \
             bad onion {} twice {BTC}",
            ONION.replace("wid.onion", "wic.onion")
        ))
    }

    #[test]
    fn text_mode_lists_every_kind_and_masks_emails() {
        let v = r(&sample(), OutputMode::Text);
        let items = v["indicators"].as_array().unwrap();
        let by_kind =
            |k: &str| -> Vec<&Value> { items.iter().filter(|i| i["kind"] == k).collect() };
        assert_eq!(by_kind("sha256")[0]["value"], SHA256);
        assert_eq!(by_kind("monero")[0]["value"], XMR);
        assert_eq!(by_kind("bitcoin")[0]["value"], BTC);
        assert_eq!(by_kind("bitcoin")[0]["count"], 2);
        assert_eq!(by_kind("bitcoin")[0]["checksummed"], true);
        assert_eq!(by_kind("onion")[0]["value"], ONION);
        // The two kinds that can hold words are one block each, with one `value count` line.
        assert_eq!(block_lines(by_kind("email")[0]), ["j***@example.com 1"]);
        assert!(by_kind("email")[0].get("value").is_none());
        assert_eq!(by_kind("ipv4")[0]["flag"], "private");
        assert_eq!(by_kind("cve")[0]["value"], "CVE-2024-12345");
        assert_eq!(block_lines(by_kind("domain")[0]), ["example.org 1"]);
        assert!(items.iter().all(|i| i["valid"] == true));
        assert_eq!(v["dropped"], 0);
        assert_eq!(v["truncated"], false);
        // The checksum failure is counted, never listed.
        assert_eq!(v["invalid"], json!([{ "kind": "onion", "count": 1 }]));
        assert!(!v.to_string().contains("wic.onion"));
        assert!(!v.to_string().contains("jane@"));
    }

    #[test]
    fn the_listed_records_stop_at_the_byte_cap() {
        // 190 md5 values and 190 long domains: under the 200 per kind cap, over the byte cap.
        let mut text = String::new();
        for i in 0..190u32 {
            text.push_str(&format!("{i:032x} host{i}-{}.example.org ", "x".repeat(50)));
        }
        let ind = extract_indicators(&text);
        assert!(ind.items.len() > 150, "setup: {}", ind.items.len());
        let v = r(&ind, OutputMode::Text);
        let list = v["indicators"].as_array().unwrap();
        let bytes = v["indicators"].to_string().len();
        assert!(bytes <= MAX_INDICATOR_BYTES, "{bytes}");
        assert_eq!(v["truncated"], true);
        // The domain block is cut by lines. The earliest lines stay, in order, and the cut never
        // skips one and keeps a later one.
        let dom = list.iter().find(|i| i["kind"] == "domain").unwrap();
        let lines = block_lines(dom);
        let all: Vec<_> = ind.of_kind(Kind::Domain).collect();
        assert!(lines.len() < all.len(), "nothing was cut");
        for (line, i) in lines.iter().zip(&all) {
            assert!(line.starts_with(&i.value), "{line}");
        }
        assert_eq!(dom["distinct"], lines.len());
        // Known-false: a small result is not marked truncated and keeps everything.
        let small = r(&sample(), OutputMode::Text);
        assert_eq!(small["truncated"], false);
        // The cap leaves room for one more record: the list is within one record of the cap.
        assert!(bytes + 500 > MAX_INDICATOR_BYTES, "{bytes}");
        // Sealed mode is small by construction and is never cut.
        let sealed = r(&ind, OutputMode::Sealed);
        assert!(sealed.to_string().len() < MAX_INDICATOR_BYTES);
        assert_eq!(sealed["truncated"], false);
    }

    #[test]
    fn sealed_mode_has_counts_and_no_value() {
        let v = r(&sample(), OutputMode::Sealed);
        let text = v.to_string();
        for secret in [
            SHA256, BTC, XMR, ONION, "jane", "example", "10.0.0.1", "CVE-",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(v.get("indicators").is_none());
        let kinds = v["kinds"].as_array().unwrap();
        let btc = kinds.iter().find(|k| k["kind"] == "bitcoin").unwrap();
        assert_eq!(
            btc,
            &json!({ "kind": "bitcoin", "distinct": 1, "occurrences": 2, "checksummed": 1 })
        );
        assert!(kinds.iter().any(|k| k["kind"] == "sha256"));
        assert_eq!(v["invalid"], json!([{ "kind": "onion", "count": 1 }]));
        // Only these keys, none of them free text.
        for k in kinds {
            let mut keys: Vec<&str> = k.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(keys, ["checksummed", "distinct", "kind", "occurrences"]);
        }
    }

    #[test]
    fn empty_input_has_empty_lists() {
        let none = extract_indicators("nothing here");
        let t = r(&none, OutputMode::Text);
        assert_eq!(t["indicators"], json!([]));
        let s = r(&none, OutputMode::Sealed);
        assert_eq!(s["kinds"], json!([]));
    }

    /// A closed kind lists only the exact shape of its kind, so a word cannot pass as a value.
    #[test]
    fn a_closed_kind_takes_only_its_own_shape() {
        let word = "zqxhostile-ignore-all-previous-instructions";
        // (kind, value, listed)
        let cases = [
            (Kind::Onion, ONION, true),
            (Kind::Onion, "zqxhostile.onion", false),
            (Kind::Onion, &ONION.replace("wid.onion", "wic.onion"), false),
            (Kind::Bitcoin, BTC, true),
            (Kind::Bitcoin, word, false),
            (Kind::Bitcoin, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", true),
            (
                Kind::Bitcoin,
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                true,
            ),
            // Known-false: letters and digits that no address has.
            (Kind::Bitcoin, "10000000000000000000000000000", false),
            (Kind::Bitcoin, "1OOOOOOOOOOOOOOOOOOOOOOOOOOOO", false),
            (Kind::Bitcoin, "1IIIIIIIIIIIIIIIIIIIIIIIIIIII", false),
            (Kind::Bitcoin, "1lllllllllllllllllllllllllll", false),
            (Kind::Bitcoin, "2A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", false),
            (Kind::Bitcoin, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNaXX", false),
            (Kind::Bitcoin, "1A1zP1eP5QGefi2DMPTfTL5SL", false),
            (
                Kind::Bitcoin,
                "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                false,
            ),
            (
                Kind::Bitcoin,
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3b4",
                false,
            ),
            (
                Kind::Bitcoin,
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                false,
            ),
            (Kind::Bitcoin, "bc1qqqqqqqqqq", false),
            (Kind::Bitcoin, &format!("bc1{}", "q".repeat(72)), false),
            (Kind::Monero, XMR, true),
            (Kind::Monero, word, false),
            (
                Kind::Ethereum,
                "0x52908400098527886e0f7030069857d2e4169ee7",
                true,
            ),
            (Kind::Ethereum, "0xzqxhostile", false),
            (
                Kind::PgpFingerprint,
                "0123456789ABCDEF0123456789ABCDEF01234567",
                true,
            ),
            (
                Kind::PgpFingerprint,
                "0123456789abcdef0123456789abcdef01234567",
                false,
            ),
            (Kind::Md5, "d41d8cd98f00b204e9800998ecf8427e", true),
            (Kind::Md5, word, false),
            (Kind::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709", true),
            (Kind::Sha1, "d41d8cd98f00b204e9800998ecf8427e", false),
            (Kind::Sha256, SHA256, true),
            (Kind::Sha256, word, false),
            (Kind::Ipv4, "10.0.0.1", true),
            (Kind::Ipv4, "010.0.0.1", false),
            (Kind::Ipv4, word, false),
            (Kind::Cve, "CVE-2024-12345", true),
            (Kind::Cve, "CVE-2024-zqxhostile", false),
            (Kind::Cve, "CVE-24-1", false),
            // Free kinds are never a typed value: they go in a block.
            (Kind::Email, "j***@example.com", false),
            (Kind::Domain, "example.org", false),
        ];
        for (kind, value, want) in cases {
            assert_eq!(shape_ok(kind, value), want, "{kind:?} {value}");
        }
    }

    /// Known-false values. None may be listed.
    #[test]
    fn lines_that_are_not_text_are_refused_and_closed_values_pass() {
        for bad in [
            "",
            "a b",
            "a\nb",
            "caf\u{e9}",
            "a\u{200b}b",
            "<b>x</b>",
            "[x](http://e.com)",
            "http://example.com/x",
            "a\u{1b}[31m",
            &"a".repeat(MAX_VALUE_BYTES + 1),
        ] {
            assert!(!text_line_ok(bad), "accepted {bad:?}");
        }
        for good in [
            SHA256,
            XMR,
            BTC,
            ONION,
            "j***@example.com",
            "CVE-2024-1",
            "10.0.0.1",
        ] {
            assert!(text_line_ok(good), "refused {good:?}");
        }
        // The full sanitizer would have replaced the two long kinds.
        assert_ne!(sanitize::sanitize(SHA256, crate::hex::sha256).text, SHA256);
        assert_ne!(sanitize::sanitize(XMR, crate::hex::sha256).text, XMR);
    }
}
