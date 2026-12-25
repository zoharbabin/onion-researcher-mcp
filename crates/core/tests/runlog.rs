#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The stored form of monitor runs: codec, replay, history and crash consistency (plan 12, P5-2).
//!
//! Every address, name and value here is made up. No network.

mod common;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::{AuditKey, Digest};
use onion_researcher_core::coverage::FailReason;
use onion_researcher_core::diff::{Change, Item, MAX_FIELDS, MAX_ITEMS, RawItem};
use onion_researcher_core::engagement::{Engagement, HuntMode, Intent, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::monitor::{
    Event, Fetch, MAX_SOURCES, Monitor, Observation, Outcome, State, run,
};
use onion_researcher_core::runlog::{
    CodecError, MAX_EVENTS, Record, RunStart, SourceUpdate, VERSION, decode, encode, fold, history,
    replay, updates,
};
use onion_researcher_core::schedule::WINDOW_SECS;
use onion_researcher_core::state::{EngagementKeys, MAX_PAYLOAD, RootKey, Salt};
use onion_researcher_core::status::Status;

const NOW: u64 = 1_798_761_600 + 86_400;

fn id(s: &str) -> Id {
    Id::new(s).unwrap()
}

fn keys() -> EngagementKeys {
    EngagementKeys::derive(
        &RootKey::from_bytes([5; 32]),
        &Salt::from_bytes([6; 32]),
        &id("eng-1"),
    )
    .unwrap()
}

fn engagement() -> Engagement {
    Engagement::parse(
        br#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["leak_site_watch"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#,
        &SubjectKey::stable([7; 32]),
    )
    .unwrap()
}

fn addr(n: u32) -> OnionAddress {
    OnionAddress::parse(&common::onion(n)).unwrap()
}

fn monitor(name: &str, sources: &[u32]) -> Monitor {
    Monitor::new(
        id(name),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("org-main"),
        sources.iter().map(|n| addr(*n)).collect(),
    )
    .unwrap()
}

fn raw(key: &str, value: &str) -> RawItem {
    RawItem {
        key: key.as_bytes().to_vec(),
        fields: vec![
            (id("c1"), key.as_bytes().to_vec()),
            (id("c2"), value.as_bytes().to_vec()),
        ],
    }
}

fn page(n: u32, content: &str, items: Vec<RawItem>) -> Observation {
    Observation {
        source: addr(n),
        fetch: Fetch::Page {
            content: Digest::sha256(content.as_bytes()),
            items,
            parser_warnings: 0,
            intentionally_empty: false,
        },
    }
}

fn failed(n: u32, reason: FailReason) -> Observation {
    Observation {
        source: addr(n),
        fetch: Fetch::Failed(reason),
    }
}

fn one_run(
    m: &Monitor,
    prev: &State,
    obs: &[Observation],
    at: u64,
) -> (Outcome, Vec<SourceUpdate>) {
    let k = keys();
    let out = run(
        &engagement(),
        m,
        &k,
        &AuditKey::from_bytes([1; 32]),
        prev,
        obs,
        at,
    )
    .unwrap();
    let ups = updates(prev, &out, m, &k, at);
    (out, ups)
}

fn all_events() -> Vec<Event> {
    let k = keys();
    let m = monitor("mon-1", &[1]);
    let (out, _) = one_run(
        &m,
        &State::default(),
        &[page(1, "a", vec![raw("a", "1"), raw("b", "2")])],
        NOW,
    );
    let prev = out.state;
    let (out, _) = one_run(
        &m,
        &prev,
        &[page(1, "b", vec![raw("a", "9"), raw("c", "3")])],
        NOW + 10,
    );
    let mut ev = out.events;
    let h = monitor_source(&m, &k);
    ev.push(Event::SourceDown { source: h });
    ev.push(Event::SourceUp { source: h });
    ev.push(Event::ParserDegraded { source: h });
    ev
}

fn monitor_source(m: &Monitor, k: &EngagementKeys) -> [u8; 16] {
    onion_researcher_core::monitor::source_hash(k, &m.sources()[0])
}

fn sample_update() -> SourceUpdate {
    let k = keys();
    let m = monitor("mon-1", &[1]);
    let h = monitor_source(&m, &k);
    SourceUpdate {
        monitor: id("mon-1"),
        at: NOW,
        source: h,
        failures: 3,
        down: true,
        degraded: true,
        read: None,
        content: Some([9; 16]),
        events: all_events(),
    }
}

#[test]
fn every_record_kind_and_event_kind_round_trips() {
    let u = sample_update();
    let kinds: Vec<&str> = u.events.iter().map(Event::code).collect();
    for want in [
        "item_new",
        "item_changed",
        "item_removed",
        "source_down",
        "source_up",
        "parser_degraded",
    ] {
        assert!(kinds.contains(&want), "{want} not in {kinds:?}");
    }
    let records = [
        Record::SourceUpdate(u),
        Record::SourceUpdate(SourceUpdate {
            monitor: id("m"),
            at: 0,
            source: [0; 16],
            failures: 0,
            down: false,
            degraded: false,
            read: None,
            content: None,
            events: vec![],
        }),
        Record::SourceUpdate(SourceUpdate {
            monitor: id("m"),
            at: u64::MAX,
            source: [255; 16],
            failures: u32::MAX,
            down: false,
            degraded: true,
            read: None,
            content: Some([1; 16]),
            events: vec![],
        }),
        Record::RunStart(RunStart {
            monitor: id("mon-1"),
            at: NOW,
            skipped: 7,
            hosts: vec![[1; 16], [2; 16]],
        }),
        Record::RunStart(RunStart {
            monitor: id("a"),
            at: 1,
            skipped: 0,
            hosts: vec![],
        }),
    ];
    for r in records {
        let bytes = encode(&r).unwrap();
        assert_eq!(bytes[0], VERSION);
        assert_eq!(decode(&bytes).unwrap(), r);
        // Same record, same bytes: the codec has one spelling.
        assert_eq!(encode(&decode(&bytes).unwrap()).unwrap(), bytes);
    }
}

#[test]
fn a_cut_payload_is_always_refused_and_a_flipped_byte_never_panics() {
    let u = Record::SourceUpdate(sample_update());
    let bytes = encode(&u).unwrap();
    for n in 0..bytes.len() {
        assert!(decode(&bytes[..n]).is_err(), "prefix {n}");
    }
    let start = encode(&Record::RunStart(RunStart {
        monitor: id("mon-1"),
        at: NOW,
        skipped: 1,
        hosts: vec![[1; 16], [2; 16]],
    }))
    .unwrap();
    for n in 0..start.len() {
        assert!(decode(&start[..n]).is_err(), "run prefix {n}");
    }
    let mut changed = 0;
    for i in 0..bytes.len() {
        for bit in 0..8 {
            let mut b = bytes.clone();
            b[i] ^= 1 << bit;
            if let Ok(r) = decode(&b) {
                // A flip may give another valid record (a hash byte). Never the same one.
                assert_ne!(r, u, "byte {i} bit {bit}");
                changed += 1;
            }
        }
    }
    assert!(changed > 0, "some flips land in hashes and stay valid");
}

#[test]
fn the_decoder_refuses_what_the_encoder_never_writes() {
    let good = encode(&Record::RunStart(RunStart {
        monitor: id("mon-1"),
        at: NOW,
        skipped: 0,
        hosts: vec![[1; 16]],
    }))
    .unwrap();
    // Trailing byte.
    let mut b = good.clone();
    b.push(0);
    assert_eq!(decode(&b), Err(CodecError::TrailingBytes));
    // Version and kind.
    let mut b = good.clone();
    b[0] = 2;
    assert_eq!(decode(&b), Err(CodecError::BadVersion));
    let mut b = good.clone();
    b[1] = 3;
    assert_eq!(decode(&b), Err(CodecError::BadKind));
    let mut b = good.clone();
    b[1] = 0;
    assert_eq!(decode(&b), Err(CodecError::BadKind));
    assert_eq!(decode(&[]), Err(CodecError::Truncated));
    // A monitor name that is not an id: upper case, empty, a space, a leading dash.
    for name in [
        &b"Mon"[..],
        b"",
        b"a b",
        b"-a",
        b"a/b",
        "m\u{f6}".as_bytes(),
    ] {
        let mut b = vec![VERSION, 1, u8::try_from(name.len()).unwrap()];
        b.extend_from_slice(name);
        b.extend_from_slice(&[0; 8 + 4]);
        b.push(0);
        assert_eq!(decode(&b), Err(CodecError::BadValue), "{name:?}");
    }
    // More hosts than a monitor may list.
    let mut b = vec![VERSION, 1, 1, b'a'];
    b.extend_from_slice(&[0; 12]);
    b.push(u8::try_from(MAX_SOURCES + 1).unwrap());
    b.extend_from_slice(&vec![0; 16 * (MAX_SOURCES + 1)]);
    assert_eq!(decode(&b), Err(CodecError::TooMany));
    // An unknown flag bit on an update.
    let ok = encode(&Record::SourceUpdate(SourceUpdate {
        monitor: id("a"),
        at: 0,
        source: [0; 16],
        failures: 0,
        down: false,
        degraded: false,
        read: None,
        content: None,
        events: vec![],
    }))
    .unwrap();
    let flag_at = 4 + 8 + 16 + 4;
    for bit in [16u8, 32, 64, 128] {
        let mut b = ok.clone();
        b[flag_at] |= bit;
        assert_eq!(decode(&b), Err(CodecError::BadValue), "flag {bit}");
    }
    // An event tag that does not exist.
    let mut b = ok.clone();
    let n = b.len();
    b[n - 2..].copy_from_slice(&1u16.to_be_bytes());
    b.push(0);
    assert_eq!(decode(&b), Err(CodecError::BadTag));
    b[n] = 7;
    assert_eq!(decode(&b), Err(CodecError::BadTag));
}

#[test]
fn a_huge_declared_count_in_a_tiny_payload_allocates_nothing_and_is_refused() {
    let mut b = vec![VERSION, 2, 1, b'a'];
    b.extend_from_slice(&[0; 8 + 16 + 4]);
    b.push(0);
    b.extend_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(decode(&b), Err(CodecError::TooMany));
    let n = u16::try_from(MAX_EVENTS).unwrap();
    let mut b = vec![VERSION, 2, 1, b'a'];
    b.extend_from_slice(&[0; 8 + 16 + 4]);
    b.push(0);
    b.extend_from_slice(&n.to_be_bytes());
    assert_eq!(decode(&b), Err(CodecError::Truncated));
    // An item with more fields than the cap.
    let mut b = vec![VERSION, 2, 1, b'a'];
    b.extend_from_slice(&[0; 8 + 16 + 4]);
    b.push(0);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.push(1);
    b.extend_from_slice(&[0; 32]);
    b.push(u8::try_from(MAX_FIELDS + 1).unwrap());
    assert_eq!(decode(&b), Err(CodecError::TooMany));
}

#[test]
fn field_names_must_be_sorted_and_unique_in_a_stored_item() {
    let mk = |names: &[&str]| {
        let mut b = vec![VERSION, 2, 1, b'a'];
        b.extend_from_slice(&[0; 8 + 16 + 4]);
        b.push(0);
        b.extend_from_slice(&1u16.to_be_bytes());
        b.push(1);
        b.extend_from_slice(&[0; 32]);
        b.push(u8::try_from(names.len()).unwrap());
        for n in names {
            b.push(u8::try_from(n.len()).unwrap());
            b.extend_from_slice(n.as_bytes());
            b.extend_from_slice(&[0; 16]);
        }
        b
    };
    assert!(decode(&mk(&["c1", "c2"])).is_ok());
    for bad in [&["c2", "c1"][..], &["c1", "c1"], &["c1", "c2", "c1"]] {
        assert_eq!(decode(&mk(bad)), Err(CodecError::BadValue), "{bad:?}");
    }
}

#[test]
fn the_encoder_refuses_what_does_not_fit_a_record() {
    let item = |n: usize| Item {
        key: [n as u8; 16],
        digest: [0; 16],
        fields: vec![],
    };
    let ev = |i: Item| Event::Item {
        source: [0; 16],
        change: Change::New(i),
    };
    let base = |events: Vec<Event>| SourceUpdate {
        monitor: id("m"),
        at: 0,
        source: [0; 16],
        failures: 0,
        down: false,
        degraded: false,
        read: None,
        content: None,
        events,
    };
    // At the cap: fine. One more: refused.
    let at_cap: Vec<Event> = (0..MAX_EVENTS).map(|n| ev(item(n))).collect();
    assert!(encode(&Record::SourceUpdate(base(at_cap))).is_ok());
    let over: Vec<Event> = (0..=MAX_EVENTS).map(|n| ev(item(n))).collect();
    assert_eq!(
        encode(&Record::SourceUpdate(base(over))),
        Err(CodecError::TooMany)
    );
    // An item with too many fields.
    let wide = Item {
        key: [0; 16],
        digest: [0; 16],
        fields: (0..=MAX_FIELDS)
            .map(|i| (id(&format!("f{i}")), [0; 16]))
            .collect(),
    };
    assert_eq!(
        encode(&Record::SourceUpdate(base(vec![ev(wide)]))),
        Err(CodecError::TooMany)
    );
    // Long names push a full page over the 256 KiB record cap: refused, never cut.
    let long = |i: usize| Item {
        key: [i as u8; 16],
        digest: [0; 16],
        fields: (0..MAX_FIELDS)
            .map(|f| (id(&format!("{}{f}", "n".repeat(60))), [0; 16]))
            .collect(),
    };
    let heavy: Vec<Event> = (0..MAX_ITEMS).map(|i| ev(long(i))).collect();
    assert_eq!(
        encode(&Record::SourceUpdate(base(heavy))),
        Err(CodecError::TooLarge)
    );
    // The same page with the names the parsers use is far below the cap.
    let m = monitor("mon-1", &[1]);
    let items: Vec<RawItem> = (0..MAX_ITEMS)
        .map(|i| RawItem {
            key: format!("key {i}").into_bytes(),
            fields: (1..=MAX_FIELDS)
                .map(|c| (id(&format!("c{c}")), format!("value {i} {c}").into_bytes()))
                .collect(),
        })
        .collect();
    let (_, ups) = one_run(&m, &State::default(), &[page(1, "full", items)], NOW);
    let bytes = encode(&Record::SourceUpdate(ups[0].clone())).unwrap();
    assert!(bytes.len() < MAX_PAYLOAD / 2, "{}", bytes.len());
}

/// A small generator: a fixed seed, no clock.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn replaying_the_updates_of_every_run_gives_the_state_of_the_run() {
    let m = monitor("mon-1", &[1, 2]);
    let k = keys();
    let mut rng = Rng(0x00c0_ffee_1234_5678);
    let mut state = State::default();
    let mut records: Vec<Record> = Vec::new();
    for round in 0..300u64 {
        let at = NOW + round * 3600;
        let mut obs = Vec::new();
        for n in [1u32, 2] {
            let o = match rng.below(8) {
                0 => failed(n, FailReason::Status(Status::Timeout)),
                1 => failed(n, FailReason::Status(Status::ServiceUnreachable)),
                2 => failed(n, FailReason::ParserDegraded),
                _ => {
                    let items: Vec<RawItem> = (0..rng.below(12))
                        .map(|i| {
                            raw(
                                &format!("k{}", i + rng.below(3)),
                                &format!("v{}", rng.below(3)),
                            )
                        })
                        .fold(Vec::new(), |mut acc: Vec<RawItem>, it| {
                            if !acc.iter().any(|x| x.key == it.key) {
                                acc.push(it);
                            }
                            acc
                        });
                    page(n, &format!("page {}", rng.below(5)), items)
                }
            };
            obs.push(o);
        }
        records.push(Record::RunStart(RunStart {
            monitor: id("mon-1"),
            at,
            skipped: 0,
            hosts: m
                .sources()
                .iter()
                .map(|a| onion_researcher_core::monitor::source_hash(&k, a))
                .collect(),
        }));
        let (out, ups) = one_run(&m, &state, &obs, at);
        assert_eq!(ups.len(), 2);
        // The update of one run applied to the state before it is the state after it.
        let mut folded = state.clone();
        for u in &ups {
            folded = fold(&folded, u).unwrap();
        }
        assert_eq!(folded, out.state, "round {round}");
        // Through the stored form too.
        for u in ups {
            let bytes = encode(&Record::SourceUpdate(u)).unwrap();
            records.push(decode(&bytes).unwrap());
        }
        state = out.state;
        assert_eq!(
            replay(&records, &id("mon-1")).unwrap(),
            state,
            "round {round}"
        );
    }
    // A monitor with another id sees none of it.
    assert_eq!(replay(&records, &id("other")).unwrap(), State::default());
}

#[test]
fn a_crash_after_any_record_leaves_every_source_old_or_new_never_in_between() {
    let m = monitor("mon-1", &[1, 2, 3]);
    let k = keys();
    let first = [
        page(1, "p1", vec![raw("a", "1")]),
        page(2, "p2", vec![raw("b", "1")]),
        page(3, "p3", vec![raw("c", "1")]),
    ];
    let (out1, ups1) = one_run(&m, &State::default(), &first, NOW);
    let second = [
        page(1, "p1b", vec![raw("a", "2"), raw("x", "1")]),
        failed(2, FailReason::Status(Status::Timeout)),
        page(3, "p3", vec![raw("c", "1")]),
    ];
    let (out2, ups2) = one_run(&m, &out1.state, &second, NOW + 3600);
    let mut records: Vec<Record> = ups1.into_iter().map(Record::SourceUpdate).collect();
    let after_first = records.len();
    records.extend(ups2.into_iter().map(Record::SourceUpdate));
    for cut in after_first..=records.len() {
        let s = replay(&records[..cut], &id("mon-1")).unwrap();
        for src in m.sources() {
            let h = onion_researcher_core::monitor::source_hash(&k, src);
            let old = out1.state.sources().iter().find(|x| x.source == h);
            let new = out2.state.sources().iter().find(|x| x.source == h);
            let got = s.sources().iter().find(|x| x.source == h);
            assert!(
                got == old || got == new,
                "cut {cut}: a source is neither old nor new"
            );
        }
        // Sources are written in order, so the later ones are still old.
        if cut == after_first {
            assert_eq!(s, out1.state);
        }
        if cut == records.len() {
            assert_eq!(s, out2.state);
        }
    }
}

#[test]
fn an_update_with_item_changes_and_no_page_is_refused() {
    let m = monitor("mon-1", &[1]);
    let (_, ups) = one_run(
        &m,
        &State::default(),
        &[page(1, "a", vec![raw("a", "1")])],
        NOW,
    );
    let mut u = ups[0].clone();
    assert!(u.content.is_some() && !u.events.is_empty());
    u.content = None;
    assert_eq!(fold(&State::default(), &u), Err(CodecError::Inconsistent));
    // A flag-only update with no events is fine on an empty state: a failed first run.
    let (_, ups) = one_run(
        &m,
        &State::default(),
        &[failed(1, FailReason::Status(Status::Timeout))],
        NOW,
    );
    assert_eq!(ups[0].content, None);
    assert_eq!(ups[0].failures, 1);
    let s = fold(&State::default(), &ups[0]).unwrap();
    assert_eq!(s.sources().len(), 1);
    assert!(s.sources()[0].page.is_none());
}

#[test]
fn an_unchanged_page_costs_a_small_update_and_a_changed_page_names_the_change() {
    let m = monitor("mon-1", &[1]);
    let items: Vec<RawItem> = (0..200).map(|i| raw(&format!("k{i}"), "v")).collect();
    let (out1, ups1) = one_run(&m, &State::default(), &[page(1, "p", items.clone())], NOW);
    assert_eq!(ups1[0].events.len(), 200);
    let (out2, ups2) = one_run(&m, &out1.state, &[page(1, "p", items.clone())], NOW + 60);
    assert_eq!(out2.state, out1.state);
    assert_eq!(ups2[0].content, None);
    assert!(ups2[0].events.is_empty());
    let bytes = encode(&Record::SourceUpdate(ups2[0].clone())).unwrap();
    assert!(bytes.len() < 100, "{}", bytes.len());
    // One item changed: one event and the new content hash.
    let mut changed = items;
    changed[7] = raw("k7", "other");
    let (_, ups3) = one_run(&m, &out2.state, &[page(1, "p2", changed)], NOW + 120);
    assert!(ups3[0].content.is_some());
    assert_eq!(ups3[0].events.len(), 1);
    assert_eq!(ups3[0].events[0].code(), "item_changed");
}

#[test]
fn history_keeps_the_window_and_the_latest_run_of_each_monitor() {
    let start = |m: &str, at: u64| {
        Record::RunStart(RunStart {
            monitor: id(m),
            at,
            skipped: 0,
            hosts: vec![[1; 16]],
        })
    };
    let now = 10_000_000;
    let records = vec![
        start("a", 1_000),
        start("a", 2_000),
        start("b", 3_000),
        start("a", now - WINDOW_SECS + 1),
        start("b", now - WINDOW_SECS),
        start("c", now - 5),
    ];
    // An update record is not a run.
    let mut with_update = records.clone();
    with_update.push(Record::SourceUpdate(sample_update()));
    let h = history(&with_update, now);
    let got: Vec<(String, u64)> = h
        .iter()
        .map(|r| (r.monitor().as_str().to_owned(), r.at()))
        .collect();
    assert_eq!(
        got,
        [
            ("a".to_owned(), now - WINDOW_SECS + 1),
            // Just outside the window, and the latest run of b.
            ("b".to_owned(), now - WINDOW_SECS),
            ("c".to_owned(), now - 5),
        ]
    );
    assert!(history(&[], now).is_empty());
}

#[test]
fn a_long_history_is_read_in_linear_time() {
    let records: Vec<Record> = (0..200_000u64)
        .map(|i| {
            Record::RunStart(RunStart {
                monitor: id(&format!("m{}", i % 40)),
                at: i * 100,
                skipped: 0,
                hosts: vec![[0; 16]; 3],
            })
        })
        .collect();
    let t = std::time::Instant::now();
    let h = history(&records, 200_000 * 100);
    assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
    // The runs from 100 seconds apart that are less than a day old. The latest run of each of the
    // 40 monitors is among them.
    let now = 200_000u64 * 100;
    let in_window = (0..200_000u64)
        .filter(|i| i * 100 + WINDOW_SECS > now)
        .count();
    assert_eq!(h.len(), in_window);
    assert!(in_window > 800);
}

#[test]
fn the_payloads_hold_no_text() {
    // Hashes, ids and counts only. A page value that goes in must not come out in any byte.
    let m = monitor("mon-1", &[1]);
    let secret = "SECRETVALUE-do-not-store";
    let (_, ups) = one_run(
        &m,
        &State::default(),
        &[page(1, secret, vec![raw(secret, secret)])],
        NOW,
    );
    for u in ups {
        let bytes = encode(&Record::SourceUpdate(u)).unwrap();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        assert!(!bytes.windows(6).any(|w| w == b".onion"));
        let host = common::onion(1);
        assert!(!bytes.windows(host.len()).any(|w| w == host.as_bytes()));
    }
}

fn plain_update(events: Vec<Event>) -> SourceUpdate {
    SourceUpdate {
        monitor: id("m"),
        at: 0,
        source: [0; 16],
        failures: 0,
        down: false,
        degraded: false,
        read: None,
        content: None,
        events,
    }
}

fn new_item_event(names: &[String]) -> Event {
    let mut fields: Vec<(Id, [u8; 16])> = names.iter().map(|n| (id(n), [0; 16])).collect();
    fields.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    Event::Item {
        source: [0; 16],
        change: Change::New(Item {
            key: [1; 16],
            digest: [2; 16],
            fields,
        }),
    }
}

#[test]
fn the_caps_are_exact_on_both_sides_of_the_codec() {
    assert_eq!(MAX_EVENTS, 2 * MAX_ITEMS + 3);

    // Sources of a run start: the cap itself, and one over, in the encoder and in the decoder.
    let start = |n: usize| {
        Record::RunStart(RunStart {
            monitor: id("m"),
            at: 0,
            skipped: 0,
            hosts: vec![[7; 16]; n],
        })
    };
    let ok = encode(&start(MAX_SOURCES)).unwrap();
    assert_eq!(decode(&ok).unwrap(), start(MAX_SOURCES));
    assert_eq!(encode(&start(MAX_SOURCES + 1)), Err(CodecError::TooMany));
    // The host count byte: version, kind, id length, id, at (8), skipped (4).
    let at = 2 + 1 + 1 + 8 + 4;
    assert_eq!(usize::from(ok[at]), MAX_SOURCES);
    let mut over = ok.clone();
    over[at] = u8::try_from(MAX_SOURCES + 1).unwrap();
    assert_eq!(decode(&over), Err(CodecError::TooMany));

    // Fields of an item: the cap round-trips, one over is refused by the decoder before it reads.
    let names: Vec<String> = (0..MAX_FIELDS).map(|i| format!("f{i}")).collect();
    let full = Record::SourceUpdate(plain_update(vec![new_item_event(&names)]));
    let bytes = encode(&full).unwrap();
    assert_eq!(decode(&bytes).unwrap(), full);
    // Version, kind, id length, id, at, source, failures, flags, event count, tag, key, digest.
    let at = 2 + 1 + 1 + 8 + 16 + 4 + 1 + 2 + 1 + 16 + 16;
    assert_eq!(usize::from(bytes[at]), MAX_FIELDS);
    let mut wide = bytes.clone();
    wide[at] = u8::try_from(MAX_FIELDS + 1).unwrap();
    assert_eq!(decode(&wide), Err(CodecError::TooMany));

    // Names of the changed fields: at most the union of the old and the new fields.
    let cap = 2 * MAX_FIELDS;
    let changed = |n: usize| {
        let item = Item {
            key: [1; 16],
            digest: [2; 16],
            fields: vec![],
        };
        Record::SourceUpdate(plain_update(vec![Event::Item {
            source: [0; 16],
            change: Change::Changed {
                item,
                fields: (0..n)
                    .map(|i| id(&char::from(b'a' + u8::try_from(i).unwrap()).to_string()))
                    .collect(),
            },
        }]))
    };
    let bytes = encode(&changed(cap)).unwrap();
    assert_eq!(decode(&bytes).unwrap(), changed(cap));
    assert_eq!(encode(&changed(cap + 1)), Err(CodecError::TooMany));
    // The count byte comes after the item (no fields) and before the names (2 bytes each).
    let at = bytes.len() - 2 * cap - 1;
    assert_eq!(usize::from(bytes[at]), cap);
    let mut over = bytes.clone();
    over[at] = u8::try_from(cap + 1).unwrap();
    assert_eq!(decode(&over), Err(CodecError::TooMany));
}

#[test]
fn a_payload_of_exactly_the_record_cap_fits_and_one_byte_more_does_not() {
    // An event with eight field names that hold `len` characters in all.
    let wide = |len: usize| -> Event {
        let mut left = len;
        let names: Vec<String> = (0..MAX_FIELDS)
            .map(|i| {
                let take = (left / (MAX_FIELDS - i)).clamp(1, 64);
                left -= take;
                format!(
                    "{}{}",
                    char::from(b'a' + u8::try_from(i).unwrap()),
                    "x".repeat(take - 1)
                )
            })
            .collect();
        new_item_event(&names)
    };
    let size =
        |events: Vec<Event>| encode(&Record::SourceUpdate(plain_update(events))).map(|b| b.len());
    // An event takes 1 + 16 + 16 + 1 + 8 * (1 + 16) bytes and the characters of its names.
    let fixed = 34 + MAX_FIELDS * 17;
    let bulk_event = wide(MAX_FIELDS * 64);
    let none = size(vec![]).unwrap();
    let per = size(vec![bulk_event.clone()]).unwrap() - none;
    let mut n = (MAX_PAYLOAD - none) / per;
    // The rest must fit a last event of at least 8 characters and at most 512.
    while MAX_PAYLOAD - none - n * per < fixed + MAX_FIELDS {
        n -= 1;
    }
    let rest = MAX_PAYLOAD - none - n * per;
    assert!(rest - fixed <= MAX_FIELDS * 64);
    let mut events = vec![bulk_event; n];
    events.push(wide(rest - fixed));
    assert_eq!(size(events.clone()).unwrap(), MAX_PAYLOAD);
    // One more name character is one byte over the cap.
    events.pop();
    events.push(wide(rest - fixed + 1));
    assert_eq!(size(events), Err(CodecError::TooLarge));
}

#[test]
fn every_codec_error_has_its_own_fixed_code() {
    let all = [
        (CodecError::Truncated, "runlog_truncated"),
        (CodecError::BadVersion, "runlog_bad_version"),
        (CodecError::BadKind, "runlog_bad_kind"),
        (CodecError::BadTag, "runlog_bad_tag"),
        (CodecError::BadValue, "runlog_bad_value"),
        (CodecError::TooMany, "runlog_too_many"),
        (CodecError::TrailingBytes, "runlog_trailing_bytes"),
        (CodecError::TooLarge, "runlog_too_large"),
        (CodecError::Inconsistent, "runlog_inconsistent"),
    ];
    for (e, code) in all {
        assert_eq!(e.code(), code);
    }
}

fn read_update(read: Option<u32>, down: bool, degraded: bool) -> SourceUpdate {
    SourceUpdate {
        monitor: id("a"),
        at: 1,
        source: [3; 16],
        failures: 0,
        down,
        degraded,
        read,
        content: None,
        events: vec![],
    }
}

#[test]
fn the_read_field_round_trips_and_a_read_source_is_never_down_or_degraded() {
    for read in [None, Some(0), Some(7), Some(u32::MAX)] {
        let r = Record::SourceUpdate(read_update(read, false, false));
        assert_eq!(decode(&encode(&r).unwrap()).unwrap(), r, "{read:?}");
    }
    // A source that did not read may be down or degraded.
    for (down, degraded) in [(true, false), (false, true), (true, true)] {
        let r = Record::SourceUpdate(read_update(None, down, degraded));
        assert_eq!(decode(&encode(&r).unwrap()).unwrap(), r);
    }
    // Known-false: a payload that says read and down, or read and degraded, is damage.
    for (down, degraded) in [(true, false), (false, true), (true, true)] {
        let bytes = encode(&Record::SourceUpdate(read_update(Some(0), down, degraded))).unwrap();
        assert_eq!(
            decode(&bytes),
            Err(CodecError::BadValue),
            "{down} {degraded}"
        );
    }
    // Known-false: the read flag with its four bytes cut off.
    let good = encode(&Record::SourceUpdate(read_update(Some(5), false, false))).unwrap();
    let flag_at = 4 + 8 + 16 + 4;
    assert_eq!(good[flag_at] & 8, 8);
    for cut in 1..=6 {
        let mut b = good.clone();
        b.truncate(good.len() - cut);
        assert!(decode(&b).is_err(), "cut {cut}");
    }
}

#[test]
fn an_update_says_which_sources_this_run_read() {
    let m = monitor("mon-1", &[1, 2, 3]);
    let k = keys();
    let mut warn = page(2, "p2", vec![raw("a", "1")]);
    if let Fetch::Page {
        parser_warnings, ..
    } = &mut warn.fetch
    {
        *parser_warnings = 4;
    }
    let obs = [
        page(1, "p1", vec![raw("a", "1")]),
        warn,
        failed(3, FailReason::Budget),
    ];
    let (_, ups) = one_run(&m, &State::default(), &obs, NOW);
    let read_of = |n: u32| {
        let h = onion_researcher_core::monitor::source_hash(&k, &addr(n));
        ups.iter().find(|u| u.source == h).unwrap().read
    };
    assert_eq!(read_of(1), Some(0));
    assert_eq!(read_of(2), Some(4));
    // A failure on this side leaves the counters alone, so only `read` tells it from a read.
    assert_eq!(read_of(3), None);
    let degraded = [
        page(1, "p1", vec![raw("a", "1")]),
        page(2, "p2", vec![raw("a", "1")]),
        failed(3, FailReason::ParserDegraded),
    ];
    let (_, ups) = one_run(&m, &State::default(), &degraded, NOW);
    let h3 = onion_researcher_core::monitor::source_hash(&k, &addr(3));
    assert_eq!(ups.iter().find(|u| u.source == h3).unwrap().read, None);
}
