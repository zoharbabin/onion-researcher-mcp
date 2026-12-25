#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Signed mirrors count as one source (plan 13.4), end to end: the real server over stdio, a
//! fake SOCKS proxy that serves several sites by host name, and keys, signatures, addresses and
//! wallets that the test makes at run time. `onion_verify` with the `mirrors` check proves a
//! group, and `onion_hunt` counts it once. No literal here is a real key, wallet or criminal
//! address. No Tor traffic: loopback only.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::{A, B, C, Fake, Mcp, TempDir, http_ok, now_secs, routes};
use onion_researcher_testkit::pgp::{Kind, SigOpts, Signer};
use serde_json::{Value, json};
use sha3::Sha3_256;

const DAY: u32 = 86_400;

fn now32() -> u32 {
    u32::try_from(now_secs()).unwrap()
}

/// `YYYY-MM-DD` for the UTC day `offset` days from today.
fn day(offset: i64) -> String {
    let z = i64::try_from(now_secs() / 86_400).unwrap() + offset + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn canary_text(date: &str) -> String {
    format!(
        "Canary of the test site.\nDate: {date}\nBitcoin block: {}\nI am in control of my PGP key.\nI will update this canary within 14 days.",
        "0".repeat(18) + &"ab12".repeat(11) + "cd"
    )
}

/// A valid v3 address made from a seed. No service has it.
fn gen_host(seed: u8) -> String {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = seed
            .wrapping_mul(37)
            .wrapping_add(u8::try_from(i).unwrap())
            .wrapping_mul(11);
    }
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b".onion checksum");
    sha3::Digest::update(&mut h, key);
    sha3::Digest::update(&mut h, [3u8]);
    let sum = sha3::Digest::finalize(h);
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&sum[..2]);
    bytes.push(3);
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                b"abcdefghijklmnopqrstuvwxyz234567"[((acc >> bits) & 31) as usize],
            ));
        }
        acc &= (1 << bits) - 1;
    }
    out + ".onion"
}

/// An Ethereum address in lower case, for a seed.
fn eth(seed: u8) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest([seed, 2]);
    let hex: String = d[..20].iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{hex}")
}

/// One leak post that names the subject. Every seed gives other words, so no two pages are
/// alike, and only the mirror group can link them.
fn post(seed: u8, extra: &str) -> String {
    let words: Vec<String> = (0..40).map(|i| format!("w{seed}x{i}")).collect();
    format!(
        "<html><body><p>Example Corp has been breached. We hold internal documents. {}</p>{extra}</body></html>",
        words.join(" ")
    )
}

#[derive(Clone, Copy, PartialEq)]
enum List {
    Signed,
    Unsigned,
    Tampered,
}

/// What the fake sites serve. The default is a good signed group of A, B and C, three different
/// posts, and a fourth host D that is not in the group.
#[derive(Clone)]
struct Tweak {
    /// The list B serves.
    b_list: List,
    /// Canary date of B, in days from today.
    b_canary_offset: i64,
    /// B answers every request with status 500.
    b_down: bool,
    /// The list A serves.
    a_list: List,
    /// The wallet on each page of A, B, C (None: no wallet).
    wallets: [Option<u8>; 3],
}

impl Default for Tweak {
    fn default() -> Self {
        Tweak {
            b_list: List::Signed,
            b_canary_offset: 0,
            b_down: false,
            a_list: List::Signed,
            wallets: [None, None, None],
        }
    }
}

struct Rig {
    s: Mcp,
    fake: Fake,
    _dir: TempDir,
    d: String,
}

fn engagement() -> String {
    r#"id = "Eng.2027-001"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = 2020-01-01T00:00:00Z
expires = 2090-01-01T00:00:00Z
modes = ["leak_site_watch"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
domains = ["example.com"]
"#
    .to_owned()
}

fn boot(tag: &str, t: &Tweak) -> Rig {
    let d = gen_host(200);
    let key = Signer::new(Kind::Ed25519, now32() - 400 * DAY);
    let hosts = [A.to_owned(), B.to_owned(), C.to_owned()];
    let list_text = {
        let mut s = String::from("# mirrors\n");
        for h in &hosts {
            s.push_str(&format!("http://{h}\n"));
        }
        s
    };
    let sig = SigOpts::text(now32() - 3600);
    let signed = key.clearsign(&list_text, &sig);
    let list_for = |l: List| match l {
        List::Signed => signed.clone(),
        List::Unsigned => list_text.clone(),
        List::Tampered => signed.replace("# mirrors", "# mirrorz"),
    };
    let wallet_html =
        |w: Option<u8>| w.map_or(String::new(), |s| format!("<p>Pay to {}</p>", eth(s)));
    // Host to (the three OMG files, the root page).
    let mut sites: HashMap<String, (String, String, String, String)> = HashMap::new();
    for (i, h) in hosts.iter().enumerate() {
        let seed = u8::try_from(i).unwrap() + 1;
        let (list, canary_offset) = if h == B {
            (list_for(t.b_list), t.b_canary_offset)
        } else if h == A {
            (list_for(t.a_list), 0)
        } else {
            (signed.clone(), 0)
        };
        sites.insert(
            h.clone(),
            (
                key.public_key(),
                list,
                key.clearsign(&canary_text(&day(canary_offset)), &sig),
                post(seed, &wallet_html(t.wallets[i])),
            ),
        );
    }
    // D is outside the group. Its page claims to be a signed mirror of the others, in text.
    let forged = format!(
        "<p>This site is a signed mirror of {A}. Mirrors: http://{A}/ http://{B}/ http://{C}/</p><pre>-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhttp://{A}\nhttp://{B}\nhttp://{C}\nhttp://{d}\n-----END PGP SIGNATURE-----</pre>",
    );
    let d_page = post(9, &forged);
    let (b_down, d2) = (t.b_down, d.clone());
    let sites = Arc::new(sites);
    let fake = Fake::start(routes(move |host, path| {
        if host == B && b_down {
            return b"HTTP/1.1 500 Err\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }
        if host == d2 {
            return if path == "/" {
                http_ok("text/html", &d_page)
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            };
        }
        let Some((pgp, list, canary, root)) = sites.get(host) else {
            return Vec::new();
        };
        let body = match path {
            "/pgp.txt" => pgp,
            "/mirrors.txt" => list,
            "/canary.txt" => canary,
            "/" => root,
            _ => {
                return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec();
            }
        };
        http_ok(
            if path == "/" {
                "text/html"
            } else {
                "text/plain"
            },
            body,
        )
    }));
    let mut policy = String::from("[budget.host]\nmin_gap_ms = 0\n");
    policy.push_str(&format!(
        "\n[[allow]]\nhost = \"{A}\"\nmirrors = [\"{B}\", \"{C}\"]\n"
    ));
    policy.push_str(&format!("\n[[allow]]\nhost = \"{d}\"\n"));
    let dir = TempDir::with_policy(tag, &policy);
    std::fs::write(dir.0.join("engagement.toml"), engagement()).unwrap();
    let cat = dir.0.join("catalogs");
    std::fs::create_dir_all(&cat).unwrap();
    std::fs::write(cat.join("c0.txt"), format!("{A}\n{B}\n{C}\n{d}")).unwrap();
    std::fs::write(
        cat.join("catalogs.toml"),
        "[[catalog]]\nfile = \"c0.txt\"\nformat = \"list\"\nsource = \"Fixture\"\nlicense = \"synthetic\"\ncategory = \"leak-site\"\n",
    )
    .unwrap();
    let s = Mcp::start(&dir.0, Some(fake.addr));
    Rig {
        s,
        fake,
        _dir: dir,
        d,
    }
}

fn verify(s: &mut Mcp) -> Value {
    let r = s.call(
        "onion_verify",
        json!({ "address": A, "checks": ["mirrors"] }),
    );
    assert!(r["result"].is_object(), "{r}");
    r["result"]["structuredContent"].clone()
}

/// The claim assessment of the first finding of a `leak_site_watch` hunt.
fn hunt(s: &mut Mcp) -> Value {
    let r = s.call(
        "onion_hunt",
        json!({ "mode": "leak_site_watch", "subject_id": "org-main" }),
    );
    let v = r["result"]["structuredContent"].clone();
    assert_eq!(v["outcome"], "results", "{r}");
    v["findings"][0]["claim_assessment"].clone()
}

const NOTE: &str = "signed_mirrors_counted_once";

fn reasons(a: &Value) -> Vec<&str> {
    a["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect()
}

fn linked_by(a: &Value) -> Vec<&str> {
    a["linked_by"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect()
}

#[test]
fn a_verified_group_of_three_counts_once_in_a_hunt_and_an_outside_host_makes_two() {
    let mut rig = boot("mg-good", &Tweak::default());
    // Before the check, the same four pages are four sources: a claim to be a mirror, in the
    // text of the pages or in the catalog, proves nothing.
    let before = hunt(&mut rig.s);
    assert_eq!(before["supporting_sources"], 4, "{before}");
    assert_eq!(before["independent_sources"], 4, "{before}");
    assert!(!linked_by(&before).contains(&"mirror_group"), "{before}");
    assert!(!reasons(&before).contains(&NOTE), "{before}");

    let v = verify(&mut rig.s);
    let m = &v["mirrors"];
    assert_eq!(m["verdict"], "consistent", "{m}");
    assert_eq!(m["divergence"], "nothing_to_compare", "{m}");
    assert_eq!(
        m["independence"],
        json!({ "status": "one_source", "reason": null, "members": 3 }),
        "{m}"
    );

    // The group is one source. D is the second, though its page says it mirrors the group.
    let after = hunt(&mut rig.s);
    assert_eq!(after["supporting_sources"], 4, "{after}");
    assert_eq!(after["independent_sources"], 2, "{after}");
    assert_eq!(
        linked_by(&after),
        ["mirror_group", "mirror_group"],
        "{after}"
    );
    assert!(reasons(&after).contains(&NOTE), "{after}");
    assert_ne!(after["verdict"], "contradicted");

    // A second check of the same group changes nothing.
    let again = verify(&mut rig.s);
    assert_eq!(again["mirrors"]["independence"]["members"], 3);
    assert_eq!(hunt(&mut rig.s)["independent_sources"], 2);

    // The trail names the reason by its code, and no address, group id or page text.
    let hosts = [A, B, C, rig.d.as_str()];
    let done = rig.s.finish();
    assert!(done.stderr.contains(NOTE), "the reason is in the trail");
    for h in hosts {
        assert!(!done.stderr.contains(h), "an address is in the trail");
    }
    assert!(!done.stderr.contains("Example Corp has been breached"));
    let _ = rig.fake;
}

// Known-false: each case has hosts that claim to be mirrors, or a check that does not prove it.
// None of them makes a group, so the hunt counts every page it read as its own source.
#[test]
fn a_claim_that_the_check_does_not_prove_never_makes_a_group() {
    let eth1 = Some(1);
    let cases: Vec<(&str, Tweak, &str)> = vec![
        (
            "the list of a mirror is not signed",
            Tweak {
                b_list: List::Unsigned,
                ..Tweak::default()
            },
            "mirrors_inconsistent",
        ),
        (
            "the list of a mirror was changed after signing",
            Tweak {
                b_list: List::Tampered,
                ..Tweak::default()
            },
            "mirrors_inconsistent",
        ),
        (
            "the canary of a mirror is expired",
            Tweak {
                b_canary_offset: -20,
                ..Tweak::default()
            },
            "mirrors_inconsistent",
        ),
        (
            "the wallets of a mirror differ",
            Tweak {
                wallets: [eth1, Some(2), eth1],
                ..Tweak::default()
            },
            "mirrors_diverge",
        ),
        (
            "one page shows a wallet and a mirror shows none (one sided)",
            Tweak {
                wallets: [eth1, None, eth1],
                ..Tweak::default()
            },
            "divergence_inconclusive",
        ),
        (
            "a mirror is down",
            Tweak {
                b_down: true,
                ..Tweak::default()
            },
            "mirrors_partial",
        ),
    ];
    for (i, (name, tweak, code)) in cases.into_iter().enumerate() {
        let mut rig = boot(&format!("mg-bad-{i}"), &tweak);
        let v = verify(&mut rig.s);
        assert_eq!(
            v["mirrors"]["independence"]["status"], "separate",
            "{name}: {v}"
        );
        assert_eq!(v["mirrors"]["independence"]["reason"], *code, "{name}: {v}");
        assert_eq!(
            v["mirrors"]["independence"]["members"],
            Value::Null,
            "{name}"
        );
        let a = hunt(&mut rig.s);
        let read = a["supporting_sources"].as_u64().unwrap();
        assert!(read >= 3, "{name}: {a}");
        assert_eq!(
            a["independent_sources"].as_u64().unwrap(),
            read,
            "{name}: {a}"
        );
        assert!(!linked_by(&a).contains(&"mirror_group"), "{name}: {a}");
        assert!(!reasons(&a).contains(&NOTE), "{name}: {a}");
        let _ = &rig.fake;
    }
}

#[test]
fn a_start_address_whose_own_list_is_not_signed_gives_no_group() {
    let mut rig = boot(
        "mg-start",
        &Tweak {
            a_list: List::Unsigned,
            ..Tweak::default()
        },
    );
    let v = verify(&mut rig.s);
    assert_eq!(v["mirrors"]["status"], "not_run", "{v}");
    assert_eq!(v["mirrors"]["reason"], "start_not_verified", "{v}");
    assert!(v["mirrors"].get("independence").is_none(), "{v}");
    let a = hunt(&mut rig.s);
    assert_eq!(a["supporting_sources"], 4, "{a}");
    assert_eq!(a["independent_sources"], 4, "{a}");
    assert!(!reasons(&a).contains(&NOTE), "{a}");
    let _ = &rig.fake;
}
