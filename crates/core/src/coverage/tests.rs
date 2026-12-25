use super::*;
use crate::audit::AuditKey;
use crate::federation::{Coverage, EngineReport};
use crate::json::parse::{Value, parse};
use std::collections::HashMap;
use std::time::Instant;

fn host(n: usize) -> HostHash {
    HostHash::new(&AuditKey::from_bytes([9; 32]), &format!("host-{n}"))
}

const ANSWERED: SourceOutcome = SourceOutcome::Answered { parser_warnings: 0 };
const FAILED: SourceOutcome = SourceOutcome::Failed(FailReason::Status(Status::Timeout));

const OUTCOMES: [Outcome; 7] = [
    Outcome::Ok,
    Outcome::Empty,
    Outcome::Filtered,
    Outcome::ParserDegraded,
    Outcome::Timeout,
    Outcome::BreakerOpen,
    Outcome::Error,
];

fn engine(outcome: Outcome) -> EngineReport {
    EngineReport {
        engine: "vormweb",
        outcome,
        hits: 0,
        dropped: 0,
        elapsed_ms: None,
    }
}

fn engines(list: &[Outcome]) -> Coverage {
    Coverage {
        engines: list.iter().map(|&o| engine(o)).collect(),
    }
}

fn cov(catalogs: (usize, usize), sites: (usize, usize), eng: &[Outcome]) -> HuntCoverage {
    let mut c = HuntCoverage::new(engines(eng));
    for (kind, (ok, bad)) in [(SourceKind::Catalog, catalogs), (SourceKind::Site, sites)] {
        for n in 0..ok {
            c.record(kind, Some(host(n)), ANSWERED);
        }
        for n in 0..bad {
            c.record(kind, Some(host(100 + n)), FAILED);
        }
    }
    c
}

#[test]
fn verdict_table() {
    use Outcome::*;
    use Verdict::*;
    let rows = [
        (
            "nothing was tried",
            cov((0, 0), (0, 0), &[]),
            0,
            CouldNotLook,
        ),
        (
            "one catalog read",
            cov((1, 0), (0, 0), &[]),
            0,
            NothingFound,
        ),
        (
            "one catalog failed",
            cov((0, 1), (0, 0), &[]),
            0,
            CouldNotLook,
        ),
        (
            "one site answered",
            cov((0, 0), (1, 0), &[]),
            0,
            NothingFound,
        ),
        ("one site failed", cov((0, 0), (0, 1), &[]), 0, CouldNotLook),
        (
            "every site failed, a catalog was read",
            cov((1, 0), (0, 2), &[]),
            0,
            CouldNotLook,
        ),
        (
            "one site of two failed",
            cov((0, 0), (1, 1), &[]),
            0,
            NothingFound,
        ),
        (
            "an engine answered empty",
            cov((0, 0), (0, 0), &[Empty]),
            0,
            NothingFound,
        ),
        (
            "an engine was filtered",
            cov((0, 0), (0, 0), &[Filtered]),
            0,
            NothingFound,
        ),
        (
            "an engine timed out",
            cov((0, 0), (0, 0), &[Timeout]),
            0,
            CouldNotLook,
        ),
        (
            "an engine layout changed",
            cov((0, 0), (0, 0), &[ParserDegraded]),
            0,
            CouldNotLook,
        ),
        (
            "an engine breaker was open",
            cov((0, 0), (0, 0), &[BreakerOpen]),
            0,
            CouldNotLook,
        ),
        (
            "an engine errored",
            cov((0, 0), (0, 0), &[Error]),
            0,
            CouldNotLook,
        ),
        (
            "one engine of two answered",
            cov((0, 0), (0, 0), &[Timeout, Ok]),
            0,
            NothingFound,
        ),
        (
            "engine down, site answered",
            cov((0, 0), (1, 0), &[Error]),
            0,
            NothingFound,
        ),
        ("a finding wins", cov((0, 0), (0, 3), &[Error]), 1, Results),
    ];
    for (name, c, findings, want) in rows {
        assert_eq!(c.verdict(findings), want, "{name}");
    }
}

#[test]
fn remote_state_says_how_much_was_read() {
    use Outcome::*;
    assert_eq!(
        cov((1, 0), (0, 0), &[]).remote_state(),
        RemoteState::NotAsked
    );
    assert_eq!(
        cov((0, 0), (2, 0), &[]).remote_state(),
        RemoteState::AllRead
    );
    assert_eq!(
        cov((0, 0), (1, 1), &[]).remote_state(),
        RemoteState::PartlyRead
    );
    assert_eq!(
        cov((0, 0), (0, 2), &[]).remote_state(),
        RemoteState::NoneRead
    );
    assert_eq!(
        cov((0, 0), (0, 0), &[Ok, Timeout]).remote_state(),
        RemoteState::PartlyRead
    );
    // A read catalog does not hide a failed remote part.
    assert_eq!(
        cov((3, 0), (0, 1), &[]).remote_state(),
        RemoteState::NoneRead
    );
}

#[test]
fn counts_come_from_the_records() {
    let c = cov(
        (1, 1),
        (2, 3),
        &[Outcome::Ok, Outcome::Timeout, Outcome::BreakerOpen],
    );
    assert_eq!(c.tried(), 2 + 5 + 3);
    assert_eq!(c.answered(), 1 + 2 + 1);
    assert_eq!(c.failed(), 1 + 3 + 2);
    assert_eq!(c.answered() + c.failed(), c.tried());
    assert_eq!(c.sources().len(), 7);
    assert_eq!(c.engines().engines.len(), 3);
}

#[test]
fn a_fetched_status_is_not_a_failure() {
    let mut c = HuntCoverage::default();
    c.record(
        SourceKind::Site,
        Some(host(1)),
        SourceOutcome::Failed(FailReason::Status(Status::Fetched)),
    );
    assert_eq!((c.answered(), c.failed()), (1, 0));
    assert_eq!(c.verdict(0), Verdict::NothingFound);
    // A page that was fetched but not read is a failure.
    c.record(
        SourceKind::Site,
        Some(host(2)),
        SourceOutcome::Failed(FailReason::ParserDegraded),
    );
    assert_eq!((c.answered(), c.failed()), (1, 1));
}

#[test]
fn parser_warnings_add_up() {
    let mut c = HuntCoverage::new(engines(&[Outcome::ParserDegraded, Outcome::Ok]));
    c.record(
        SourceKind::Site,
        None,
        SourceOutcome::Answered { parser_warnings: 3 },
    );
    c.record(
        SourceKind::Catalog,
        None,
        SourceOutcome::Answered { parser_warnings: 4 },
    );
    c.record(SourceKind::Site, None, FAILED);
    assert_eq!(c.parser_warnings(), 3 + 4 + 1);
    assert_eq!(HuntCoverage::default().parser_warnings(), 0);
    // The largest count does not overflow.
    let mut big = HuntCoverage::default();
    for _ in 0..4 {
        big.record(
            SourceKind::Site,
            None,
            SourceOutcome::Answered {
                parser_warnings: u32::MAX,
            },
        );
    }
    assert_eq!(big.parser_warnings(), 4 * u32::MAX as usize);
}

#[test]
fn fail_reason_codes() {
    let all = [
        FailReason::ParserDegraded,
        FailReason::BreakerOpen,
        FailReason::Budget,
    ];
    let mut codes: Vec<&str> = all.iter().map(|r| r.code()).collect();
    codes.extend(Status::ALL.iter().map(|&s| FailReason::Status(s).code()));
    let n = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), n, "codes are distinct");
    assert_eq!(
        FailReason::Status(Status::RefusedDenylist).code(),
        "refused_denylist"
    );
}

/// Every small combination of catalogs, sites and engines, with and without a finding.
/// "Nothing found" and "could not look" must follow an oracle written without the code under
/// test, and no output text may belong to both.
#[test]
fn nothing_found_and_could_not_look_are_never_equal_for_any_small_input() {
    let mut engine_sets: Vec<Vec<Outcome>> = vec![vec![]];
    for a in OUTCOMES {
        engine_sets.push(vec![a]);
        for b in OUTCOMES {
            engine_sets.push(vec![a, b]);
        }
    }
    assert_eq!(engine_sets.len(), 1 + 7 + 49);
    let mut seen: HashMap<String, &'static str> = HashMap::new();
    let mut cases = 0;
    for (ca, cf) in (0..3).flat_map(|a| (0..3).map(move |f| (a, f))) {
        for (sa, sf) in (0..3).flat_map(|a| (0..3).map(move |f| (a, f))) {
            for eng in &engine_sets {
                for findings in [0usize, 1] {
                    let c = cov((ca, cf), (sa, sf), eng);
                    let looked =
                        |o: &Outcome| matches!(o, Outcome::Ok | Outcome::Empty | Outcome::Filtered);
                    let remote_tried = sa + sf + eng.len();
                    let remote_read = sa + eng.iter().filter(|o| looked(o)).count();
                    let local_read = ca;
                    let expect = if findings > 0 {
                        "results"
                    } else if remote_tried > 0 {
                        if remote_read > 0 {
                            "nothing_found"
                        } else {
                            "could_not_look"
                        }
                    } else if local_read > 0 {
                        "nothing_found"
                    } else {
                        "could_not_look"
                    };
                    let got = c.verdict(findings).code();
                    assert_eq!(got, expect, "{ca}/{cf} {sa}/{sf} {eng:?} {findings}");
                    // The hunt outcome is the search verdict, except that an empty result is
                    // `nothing_found` only when every source was read in full.
                    let whole = cf + sf == 0 && eng.iter().all(looked);
                    let shown = if expect == "nothing_found" && !whole {
                        "partly_read"
                    } else {
                        expect
                    };
                    assert_eq!(
                        c.outcome(findings).code(),
                        shown,
                        "{ca}/{cf} {sa}/{sf} {eng:?}"
                    );
                    let json = c.to_json(findings);
                    let v = parse(&json).expect("valid json");
                    assert_eq!(v.get("verdict").and_then(Value::str), Some(shown));
                    // The same text never stands for two outcomes.
                    if let Some(prev) = seen.insert(json, shown) {
                        assert_eq!(prev, shown);
                    }
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 9 * 9 * 57 * 2);
    let verdicts: Vec<&str> = seen.values().copied().collect();
    for v in ["results", "nothing_found", "partly_read", "could_not_look"] {
        assert!(verdicts.contains(&v), "{v} never came up");
    }
    // The empty verdicts never share an output: each text maps to exactly one.
    let nothing: Vec<&String> = seen
        .iter()
        .filter(|(_, v)| **v == "nothing_found")
        .map(|(k, _)| k)
        .collect();
    let could_not: Vec<&String> = seen
        .iter()
        .filter(|(_, v)| **v == "could_not_look")
        .map(|(k, _)| k)
        .collect();
    assert!(nothing.iter().all(|t| !could_not.contains(t)));
}

#[test]
fn json_shape() {
    let mut c = HuntCoverage::new(Coverage {
        engines: vec![
            EngineReport {
                hits: 4,
                ..engine(Outcome::Ok)
            },
            engine(Outcome::BreakerOpen),
        ],
    });
    c.record(
        SourceKind::Site,
        Some(host(7)),
        FailReason::Budget.into_outcome(),
    );
    c.record(
        SourceKind::Index,
        None,
        SourceOutcome::Failed(FailReason::Status(Status::TorUnavailable)),
    );
    c.record(SourceKind::Catalog, Some(host(8)), ANSWERED);
    let v = parse(&c.to_json(0)).unwrap();
    assert_eq!(
        v.keys(),
        [
            "verdict",
            "findings",
            "remote",
            "sources",
            "engines",
            "parser_warnings"
        ]
    );
    // Two sources failed, so an empty result is `partly_read`, not `nothing_found`.
    assert_eq!(v.get("verdict").and_then(Value::str), Some("partly_read"));
    assert_eq!(v.get("remote").and_then(Value::str), Some("partly_read"));
    let s = v.get("sources").unwrap();
    assert_eq!(
        s.keys(),
        ["tried", "answered", "failed", "not_tried", "failures"]
    );
    assert_eq!(s.get("not_tried").and_then(Value::num), Some(0));
    assert_eq!(s.get("tried").and_then(Value::num), Some(5));
    assert_eq!(s.get("answered").and_then(Value::num), Some(2));
    assert_eq!(s.get("failed").and_then(Value::num), Some(3));
    let f = s.get("failures").and_then(Value::arr).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].keys(), ["kind", "host", "reason"]);
    assert_eq!(f[0].get("kind").and_then(Value::str), Some("site"));
    assert_eq!(f[1].get("kind").and_then(Value::str), Some("index"));
    assert_eq!(
        f[0].get("reason").and_then(Value::str),
        Some("budget_exhausted")
    );
    assert_eq!(
        f[0].get("host").and_then(Value::str),
        Some(host(7).to_hex().as_str())
    );
    assert_eq!(f[1].get("host"), Some(&Value::Null));
    assert_eq!(
        f[1].get("reason").and_then(Value::str),
        Some("tor_unavailable")
    );
    let e = v.get("engines").and_then(Value::arr).unwrap();
    assert_eq!(e[0].get("hits").and_then(Value::num), Some(4));
    assert_eq!(
        e[1].get("outcome").and_then(Value::str),
        Some("breaker_open")
    );
    assert!(!c.to_json(0).contains('\n'));
}

impl FailReason {
    fn into_outcome(self) -> SourceOutcome {
        SourceOutcome::Failed(self)
    }
}

#[test]
fn a_hundred_thousand_sources_stay_cheap() {
    let start = Instant::now();
    let mut c = HuntCoverage::default();
    for n in 0..100_000 {
        let outcome = if n % 2 == 0 { ANSWERED } else { FAILED };
        c.record(SourceKind::Site, Some(host(n % 50)), outcome);
    }
    assert_eq!(
        (c.tried(), c.answered(), c.failed()),
        (100_000, 50_000, 50_000)
    );
    let json = c.to_json(0);
    assert!(parse(&json).is_some());
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
}

#[test]
fn the_report_holds_no_host_name_or_text() {
    let mut c = HuntCoverage::default();
    c.record(
        SourceKind::Site,
        Some(HostHash::new(
            &AuditKey::from_bytes([1; 32]),
            "evilhost.onion",
        )),
        FAILED,
    );
    let json = c.to_json(0);
    assert!(!json.contains("evilhost") && !json.contains(".onion"));
    assert!(!format!("{c:?}").contains("evilhost"));
}

// ---------------------------------------------------------------------------------------------
// The outcome of a hunt (D2): `nothing_found` means every listed source was read in full.

fn sites(answered: usize, failed: usize, warnings: u32) -> HuntCoverage {
    let mut c = HuntCoverage::new(Coverage::default());
    for i in 0..answered {
        c.record(
            SourceKind::Site,
            Some(host(i)),
            SourceOutcome::Answered {
                parser_warnings: if i == 0 { warnings } else { 0 },
            },
        );
    }
    for i in 0..failed {
        c.record(
            SourceKind::Site,
            Some(host(100 + i)),
            FailReason::Budget.into_outcome(),
        );
    }
    c
}

#[test]
fn an_empty_result_is_nothing_found_only_when_every_source_was_read_in_full() {
    let c = sites(3, 0, 0);
    assert_eq!(c.outcome(0), HuntOutcome::NothingFound);
    assert!(c.is_whole());
    assert_eq!(c.remote_state(), RemoteState::AllRead);
    // A failed source, a cut page, and a source that was never tried each make it partly read.
    for (c, why) in [
        (sites(2, 1, 0), "a failed source"),
        (sites(3, 0, 1), "a cut page"),
        (
            {
                let mut c = sites(3, 0, 0);
                c.set_not_tried(1);
                c
            },
            "a source that was not tried",
        ),
    ] {
        assert_eq!(c.outcome(0), HuntOutcome::PartlyRead, "{why}");
        assert!(!c.is_whole(), "{why}");
        assert_ne!(c.remote_state(), RemoteState::AllRead, "{why}");
    }
    // Findings win over everything.
    assert_eq!(sites(2, 1, 0).outcome(1), HuntOutcome::Results);
}

// Known-false: nothing read is never `nothing_found` or `partly_read`.
#[test]
fn a_hunt_that_read_nothing_could_not_look() {
    assert_eq!(sites(0, 0, 0).outcome(0), HuntOutcome::CouldNotLook);
    assert!(!sites(0, 0, 0).is_whole(), "no source at all is not whole");
    assert_eq!(sites(0, 3, 0).outcome(0), HuntOutcome::CouldNotLook);
    let mut c = sites(0, 0, 0);
    c.set_not_tried(5);
    assert_eq!(c.outcome(0), HuntOutcome::CouldNotLook);
    assert_eq!(c.remote_state(), RemoteState::NoneRead);
}

#[test]
fn sources_not_tried_are_counted_as_asked_and_never_all_read() {
    let mut c = sites(20, 0, 0);
    c.set_not_tried(10);
    assert_eq!(c.not_tried(), 10);
    assert_eq!(c.remote_state(), RemoteState::PartlyRead);
    assert_eq!(c.outcome(0), HuntOutcome::PartlyRead);
    // They are not "tried": the counts stay the number of dials.
    assert_eq!(c.tried(), 20);
    assert_eq!(c.failed(), 0);
    let v = parse(&c.to_json(0)).unwrap();
    let s = v.get("sources").unwrap();
    assert_eq!(s.get("not_tried").and_then(Value::num), Some(10));
    assert_eq!(v.get("verdict").and_then(Value::str), Some("partly_read"));
    assert_eq!(v.get("remote").and_then(Value::str), Some("partly_read"));
}

#[test]
fn source_kinds_have_fixed_codes_and_a_local_or_remote_side() {
    assert_eq!(SourceKind::Catalog.code(), "catalog");
    assert_eq!(SourceKind::Index.code(), "index");
    assert_eq!(SourceKind::Site.code(), "site");
    assert!(SourceKind::Catalog.is_local());
    assert!(SourceKind::Index.is_local());
    assert!(!SourceKind::Site.is_local());
}

#[test]
fn outcome_codes_are_fixed() {
    assert_eq!(HuntOutcome::Results.code(), "results");
    assert_eq!(HuntOutcome::NothingFound.code(), "nothing_found");
    assert_eq!(HuntOutcome::PartlyRead.code(), "partly_read");
    assert_eq!(HuntOutcome::CouldNotLook.code(), "could_not_look");
}
