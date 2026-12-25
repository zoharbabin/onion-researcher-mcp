//! Tests of the tags of agent-declared subjects and person runs in the report and the STIX
//! bundle (task P8-4, controls ENG-07, LLM-09 and LLM-11).

use super::*;
use crate::json::parse::Value;
use crate::report::{MAX_DECLARED_LISTED, MAX_STIX_BYTES};

use crate::audit::{DeclaredFact, NoteMac};

const PARENT: &str = "s-0000000001";
/// Hunted in the first session, so the three ids sort the other way round from the trail.
const S1: &str = "s-cccccccccc";
const S2: &str = "s-bbbbbbbbbb";
const S3: &str = "s-aaaaaaaaaa";
const MAC1: &str = "00112233445566ff";
/// Text that must never appear in any output: the values and the note of the declares.
const VALUE: &str = "Quartz Zebra Widgets";
const NOTE: &str = "seen on the price list of the shop";

fn declared_fact(
    subject: &str,
    parent: &str,
    kind: &'static str,
    (depth, values): (u8, u8),
    why: &'static str,
    finding_ref: &'static str,
    mac: Option<&str>,
) -> DeclaredFact {
    DeclaredFact {
        subject: Label::new(subject).unwrap(),
        parent: Label::new(parent).unwrap(),
        kind: Reason::new(kind),
        depth,
        values,
        why: Reason::new(why),
        finding_ref: Reason::new(finding_ref),
        note_mac: mac.map(|m| NoteMac::from_hex(m).unwrap()),
    }
}

fn declare_event(t: u64, fact: DeclaredFact) -> Event {
    Event {
        tool: Some(Tool::Hunt),
        mode: Some(Mode::Strict),
        declared: Some(fact),
        ..Event::new(t, SESSION, Kind::SubjectDeclared)
    }
}

fn tagged_fact(
    run: u32,
    mode: &'static str,
    subject: &str,
    declared: bool,
    person_run: bool,
    result: Option<HuntResultFact>,
) -> HuntFact {
    HuntFact {
        mode: Reason::new(mode),
        subject: Label::new(subject).unwrap(),
        declared,
        person_run,
        ..hunt_fact(run, result)
    }
}

fn result_fact() -> HuntResultFact {
    HuntResultFact {
        outcome: Reason::new("nothing_found"),
        sources_tried: 0,
        sources_answered: 0,
        sources_not_tried: 0,
        pages_incomplete: 0,
        findings: 0,
        findings_listed: 0,
        pages_flagged: 0,
        regions_withheld: 0,
        complete: true,
        warnings: CodeList::new([]),
    }
}

fn hunt_event(t: u64, fact: HuntFact) -> Event {
    Event {
        tool: Some(Tool::Hunt),
        mode: Some(Mode::Strict),
        budget: Some(left(7)),
        hunt: Some(fact),
        ..Event::new(t, SESSION, Kind::ToolCall)
    }
}

/// A session with three declares (a chain of two and a person), a run on each, a run on a listed
/// person and a run on a listed organization.
fn declared_events() -> Vec<Event> {
    let mut t = 1_000_000_000_000u64;
    let mut next = || {
        t += 1_000;
        t
    };
    let mut v = vec![Event {
        mode: Some(Mode::Strict),
        ..Event::new(next(), SESSION, Kind::ConfigBound)
    }];
    v.push(declare_event(
        next(),
        declared_fact(
            S1,
            PARENT,
            "organization",
            (1, 3),
            "same_entity",
            "none",
            Some(MAC1),
        ),
    ));
    v.push(hunt_event(
        next(),
        tagged_fact(1, "brand_exposure", S1, true, false, Some(result_fact())),
    ));
    v.push(declare_event(
        next(),
        declared_fact(
            S2,
            S1,
            "domain",
            (2, 1),
            "related_entity",
            "this_session",
            None,
        ),
    ));
    v.push(hunt_event(
        next(),
        tagged_fact(2, "brand_exposure", S2, true, false, Some(result_fact())),
    ));
    v.push(declare_event(
        next(),
        declared_fact(
            S3,
            PARENT,
            "person",
            (1, 2),
            "person_linked",
            "unknown",
            None,
        ),
    ));
    v.push(hunt_event(
        next(),
        tagged_fact(3, "person_exposure", S3, true, true, Some(result_fact())),
    ));
    v.push(hunt_event(
        next(),
        tagged_fact(4, "person_exposure", "p1", false, true, Some(result_fact())),
    ));
    v.push(hunt_event(
        next(),
        tagged_fact(
            5,
            "brand_exposure",
            PARENT,
            false,
            false,
            Some(result_fact()),
        ),
    ));
    v.push(Event {
        mode: Some(Mode::Strict),
        ..Event::new(next(), SESSION, Kind::SessionEnd)
    });
    v
}

fn declared_report() -> Report {
    let (lines, head) = lines_of(&declared_events());
    report_of(&lines, Some(head))
}

/// The lines of `events` after the given replacements, with a chain that fits.
fn forged_events(events: &[Event], replacements: &[(&str, &str)]) -> Vec<String> {
    let (good, _) = lines_of(events);
    let mut out: Vec<String> = Vec::new();
    let mut prev = Digest::GENESIS;
    for (i, line) in good.iter().enumerate() {
        let body = line.split_once(",\"t\":").unwrap().1;
        let mut l = format!("{{\"seq\":{i},\"prev\":\"{}\",\"t\":{body}", prev.to_hex());
        for (from, to) in replacements {
            l = l.replace(from, to);
        }
        let mut d = prev.as_bytes().to_vec();
        d.extend_from_slice(l.as_bytes());
        prev = Digest::sha256(&d);
        out.push(l);
    }
    out
}

fn unreadable(r: &Report) -> bool {
    r.integrity
        .problems
        .iter()
        .any(|p| matches!(p, Problem::Unreadable(_)))
}

fn json_of(r: &Report) -> Value {
    parse(&r.to_json()).expect("the JSON report is JSON")
}

fn stix_objects(r: &Report) -> Vec<Value> {
    let text = r.to_stix().expect("a bundle");
    check_bundle(&text).expect("the bundle passes the strict check");
    parse(&text)
        .and_then(|v| v.get("objects").and_then(Value::arr).map(<[Value]>::to_vec))
        .expect("a bundle with objects")
}

fn declared_notes(all: &[Value]) -> Vec<&Value> {
    all.iter()
        .filter(|o| o.get("abstract").and_then(Value::str) == Some("Agent-declared subject"))
        .collect()
}

fn str_key<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::str).unwrap_or("<none>")
}

fn labels_of(v: &Value) -> Vec<&str> {
    v.get("labels")
        .and_then(Value::arr)
        .map(|a| a.iter().filter_map(Value::str).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// The section

#[test]
fn the_core_report_lists_every_declared_subject_with_parent_depth_why_and_finding_ref() {
    let r = declared_report();
    assert_eq!(r.integrity.trust, Trust::Intact, "{:?}", r.integrity);
    let d = &r.declared;
    assert_eq!((d.total, d.not_listed, d.without_line), (3, 0, 0));
    // The trail order, not the order of the ids.
    let ids: Vec<&str> = d.subjects.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, [S1, S2, S3]);
    let rec = |i: usize| d.subjects[i].record.as_ref().unwrap();
    assert_eq!(
        (
            rec(0).kind,
            rec(0).parent.as_str(),
            rec(0).depth,
            rec(0).why
        ),
        ("organization", PARENT, 1, "same_entity")
    );
    assert_eq!(rec(0).finding_ref, "none");
    assert_eq!(rec(0).note_mac.as_deref(), Some(MAC1));
    assert_eq!(
        (
            rec(1).kind,
            rec(1).parent.as_str(),
            rec(1).depth,
            rec(1).why
        ),
        ("domain", S1, 2, "related_entity")
    );
    assert_eq!(rec(1).finding_ref, "this_session");
    assert_eq!(rec(1).note_mac, None);
    assert_eq!(rec(2).finding_ref, "unknown");
    assert_eq!(
        d.subjects.iter().map(|s| s.hunts).collect::<Vec<_>>(),
        [1, 1, 1]
    );
    assert_eq!(
        d.subjects.iter().map(|s| s.person_runs).collect::<Vec<_>>(),
        [0, 0, 1]
    );
    assert!(d.subjects.iter().all(|s| s.notes.is_empty()));

    let md = r.to_markdown();
    assert!(md.contains("## Agent-declared subjects"), "{md}");
    assert!(md.contains(DECLARED_NOTICE_START), "{md}");
    assert!(
        md.contains("The note text is not stored, only its MAC prefix."),
        "{md}"
    );
    // One row per subject, in trail order, with every column.
    let row = |id: &str| {
        md.lines()
            .find(|l| l.contains(&format!("| `{id}` |")))
            .unwrap_or_else(|| panic!("no row for {id}: {md}"))
            .to_owned()
    };
    let r1 = row(S1);
    for want in [
        "`organization`",
        &format!("`{PARENT}`"),
        "| 1 |",
        "`same_entity`",
        "`none`",
        &format!("`{MAC1}`"),
        "`2001-09-09T01:46:42Z`",
        "| 1 (0) |",
    ] {
        assert!(r1.contains(want), "{want} not in {r1}");
    }
    let r2 = row(S2);
    for want in [
        "`domain`",
        &format!("`{S1}`"),
        "| 2 |",
        "`related_entity`",
        "`this_session`",
    ] {
        assert!(r2.contains(want), "{want} not in {r2}");
    }
    let r3 = row(S3);
    for want in ["`person`", "`person_linked`", "`unknown`", "| 1 (1) |"] {
        assert!(r3.contains(want), "{want} not in {r3}");
    }
    assert!(md.find(S1).unwrap() < md.rfind(S3).unwrap());

    let j = json_of(&r);
    let section = j.get("agent_declared").unwrap();
    assert_eq!(section.get("total").and_then(Value::num), Some(3));
    let list = section.get("list").and_then(Value::arr).unwrap();
    assert_eq!(list.len(), 3);
    let first = &list[0];
    assert_eq!(str_key(first, "id"), S1);
    assert_eq!(str_key(first, "parent"), PARENT);
    assert_eq!(first.get("depth").and_then(Value::num), Some(1));
    assert_eq!(str_key(first, "why"), "same_entity");
    assert_eq!(str_key(first, "finding_ref"), "none");
    assert_eq!(str_key(first, "note_mac"), MAC1);
    assert_eq!(str_key(first, "declared_at"), "2001-09-09T01:46:42Z");
    assert_eq!(first.get("hunts").and_then(Value::num), Some(1));
    assert_eq!(first.get("recorded").and_then(Value::bool), Some(true));
    assert!(matches!(list[1].get("note_mac"), Some(Value::Null)));
    // Every hunt row has its origin.
    let hunts = j
        .get("hunts")
        .and_then(|h| h.get("list"))
        .and_then(Value::arr)
        .unwrap();
    let origins: Vec<&str> = hunts.iter().map(|h| str_key(h, "subject_origin")).collect();
    assert_eq!(
        origins,
        [
            "agent_declared",
            "agent_declared",
            "agent_declared",
            "engagement",
            "engagement"
        ]
    );
    let md_origins = md.matches("| Subject origin | `agent_declared` |").count();
    assert_eq!(md_origins, 3, "{md}");
    assert_eq!(md.matches("| Subject origin | `engagement` |").count(), 2);
}

/// The first words of the notice, so a test can find it without pasting the whole text.
const DECLARED_NOTICE_START: &str =
    "why was chosen by the calling agent, which may have read scraped pages.";

#[test]
fn the_banner_is_in_the_first_lines_and_counts_declares_and_person_runs() {
    let r = declared_report();
    let md = r.to_markdown();
    let head: Vec<&str> = md.lines().take(12).collect();
    let text = head.join("\n");
    assert!(
        text.contains("**AGENT-DECLARED SUBJECTS: 3 in this trail."),
        "{text}"
    );
    assert!(
        text.contains(
            "**PERSON RUNS: 2 person_exposure hunt call(s), 1 of them on declared subjects."
        ),
        "{text}"
    );
    assert!(text.contains("decision of 2026-12-17"), "{text}");
    // The banner is before the first section.
    assert!(md.find("AGENT-DECLARED SUBJECTS").unwrap() < md.find("## Integrity").unwrap());
    let j = json_of(&r);
    let banners: Vec<&str> = j
        .get("tag_banners")
        .and_then(Value::arr)
        .unwrap()
        .iter()
        .filter_map(Value::str)
        .collect();
    assert_eq!(banners.len(), 2, "{banners:?}");
    assert!(banners[0].starts_with("AGENT-DECLARED SUBJECTS: 3"));
    assert!(banners[1].starts_with("PERSON RUNS: 2"));
    // The JSON key sits among the first keys.
    let json = r.to_json();
    assert!(json.find("\"tag_banners\"").unwrap() < json.find("\"integrity\"").unwrap());
}

#[test]
fn a_trail_with_no_declare_and_no_person_run_has_no_banner_and_no_section() {
    let (lines, head) = lines_of(&session_events());
    let r = report_of(&lines, Some(head));
    assert!(!r.declared.tagged());
    let md = r.to_markdown();
    assert!(
        !md.contains("AGENT-DECLARED") && !md.contains("PERSON RUNS"),
        "{md}"
    );
    assert!(!md.contains("## Agent-declared subjects"));
    let j = json_of(&r);
    assert_eq!(
        j.get("tag_banners")
            .and_then(Value::arr)
            .map(<[Value]>::len),
        Some(0)
    );
    assert_eq!(
        j.get("agent_declared")
            .and_then(|d| d.get("total"))
            .and_then(Value::num),
        Some(0)
    );
    // Every hunt says it came from the engagement, and that it is no person run.
    assert_eq!(md.matches("| Subject origin | `engagement` |").count(), 2);
    assert_eq!(md.matches("| Person run | `no` |").count(), 2);
    let all = stix_objects(&r);
    assert!(declared_notes(&all).is_empty());
    assert!(all.iter().all(|o| o.get("labels").is_none()));
    let report = all.iter().find(|o| str_key(o, "type") == "report").unwrap();
    assert!(report.get("x_onion_declared_subjects").is_none());
}

#[test]
fn only_a_person_run_gives_the_person_banner_and_no_section() {
    let mut events = declared_events();
    // Keep the listed person run (run 4), drop the declares and their hunts.
    events.retain(|e| {
        e.kind != Kind::SubjectDeclared && e.hunt.is_none_or(|h| h.run == 4 || h.run == 5)
    });
    let (lines, head) = lines_of(&events);
    let r = report_of(&lines, Some(head));
    let md = r.to_markdown();
    assert!(
        md.contains(
            "**PERSON RUNS: 1 person_exposure hunt call(s), 0 of them on declared subjects."
        ),
        "{md}"
    );
    assert!(!md.contains("AGENT-DECLARED SUBJECTS"));
    assert!(!md.contains("## Agent-declared subjects"));
}

// ---------------------------------------------------------------------------------------------
// A subject without its line, and other things the lines do not agree on

#[test]
fn a_declared_subject_without_its_subject_declared_line_is_flagged() {
    let mut events = declared_events();
    events.retain(|e| {
        !(e.kind == Kind::SubjectDeclared && e.declared.is_some_and(|d| d.subject.as_str() == S2))
    });
    let (lines, head) = lines_of(&events);
    let r = report_of(&lines, Some(head));
    let d = &r.declared;
    assert_eq!((d.total, d.without_line), (3, 1));
    let missing = d.subjects.iter().find(|s| s.id == S2).unwrap();
    assert!(missing.record.is_none() && missing.declared_at.is_none());
    assert_eq!(missing.notes, ["no_declared_line"]);
    assert_eq!(missing.hunts, 1);
    let md = r.to_markdown();
    assert!(
        md.contains("**DECLARED WITHOUT A RECORD: 1 subject(s) are tagged by hunt lines, and the trail has no subject_declared line for them.**"),
        "{md}"
    );
    let row = md
        .lines()
        .find(|l| l.contains(&format!("| `{S2}` |")))
        .unwrap();
    assert!(row.contains("`no_declared_line`"), "{row}");
    // No claim is made for what the trail does not say.
    assert!(
        !row.contains("related_entity") && !row.contains("`domain`"),
        "{row}"
    );
    let j = json_of(&r);
    let item = j
        .get("agent_declared")
        .and_then(|a| a.get("list"))
        .and_then(Value::arr)
        .unwrap()
        .iter()
        .find(|s| str_key(s, "id") == S2)
        .unwrap();
    assert_eq!(item.get("recorded").and_then(Value::bool), Some(false));
    assert!(matches!(item.get("why"), Some(Value::Null)));
    // STIX says it too.
    let all = stix_objects(&r);
    let note = declared_notes(&all)
        .into_iter()
        .find(|n| str_key(n, "x_onion_subject_id") == S2)
        .unwrap();
    assert_eq!(
        note.get("x_onion_recorded").and_then(Value::bool),
        Some(false)
    );
    assert!(str_key(note, "content").contains("no subject_declared line"));
    assert!(note.get("x_onion_why").is_none());
}

#[test]
fn a_hunt_of_a_recorded_subject_that_carries_no_tag_is_flagged_and_a_repeated_line_is_noted() {
    let mut events = declared_events();
    // The hunt of S1 loses its tag, and S3 is declared twice in the same session.
    for e in &mut events {
        if let Some(h) = &mut e.hunt
            && h.subject.as_str() == S1
        {
            h.declared = false;
        }
    }
    let again = events
        .iter()
        .find(|e| e.declared.is_some_and(|d| d.subject.as_str() == S3))
        .copied()
        .unwrap();
    let at = events.len() - 1;
    events.insert(at, again);
    let (lines, head) = lines_of(&events);
    let r = report_of(&lines, Some(head));
    let by = |id: &str| r.declared.subjects.iter().find(|s| s.id == id).unwrap();
    assert_eq!(by(S1).notes, ["hunt_without_tag"]);
    assert_eq!(by(S3).notes, ["declared_line_repeated"]);
    // The repeat is not a fourth subject.
    assert_eq!(r.declared.total, 3);
}

#[test]
fn the_same_id_in_two_sessions_is_two_subjects() {
    let other = SessionId::from_bytes([0x22; 8]);
    let mut events = declared_events();
    let mut second = events.clone();
    for e in &mut second {
        e.session = other;
    }
    // Both sessions start, and the second one ends the trail.
    let end = events.pop().unwrap();
    events.extend(second);
    events.insert(events.len() - 1, end);
    let (lines, _) = lines_of(&events);
    let r = report_of(&lines, None);
    assert_eq!(r.declared.total, 6, "{:?}", r.declared);
    let same: Vec<_> = r.declared.subjects.iter().filter(|s| s.id == S1).collect();
    assert_eq!(same.len(), 2);
    assert_ne!(same[0].session, same[1].session);
    assert!(r.declared.subjects.iter().all(|s| s.notes.is_empty()));
}

// ---------------------------------------------------------------------------------------------
// Known-false: text that no server writes

/// A raw string holds every character of `bad`: look in all three outputs.
fn shown_anywhere(r: &Report, bad: &str) -> bool {
    r.to_markdown().contains(bad)
        || r.to_json().contains(bad)
        || r.to_stix().is_ok_and(|s| s.contains(bad))
}

#[test]
fn a_forged_declared_line_with_a_value_shows_none_of_it() {
    // A line that carries the values and the note text under keys that no server writes, and under
    // the keys it does write. The chain is valid.
    let events = declared_events();
    let forged_keys = forged_events(
        &events,
        &[(
            "\"depth\":1,",
            &format!(
                "\"depth\":1,\"values\":[\"{VALUE}\"],\"note\":\"{NOTE}\",\"names\":[\"{VALUE}\"],"
            ),
        )],
    );
    assert!(forged_keys.iter().any(|l| l.contains(VALUE)));
    let r = report_of(&forged_keys, None);
    // The unknown keys are ignored, not read. The lines still count as subjects.
    assert_eq!(r.declared.total, 3, "{:?}", r.integrity.problems);
    for bad in [VALUE, NOTE, "Quartz", "price list"] {
        assert!(!shown_anywhere(&r, bad), "{bad} is shown");
    }
    // The same text in a field that is read is refused, and the line is not shown at all.
    let table: &[(&str, &str)] = &[
        ("\"why\":\"same_entity\"", &format!("\"why\":\"{NOTE}\"")),
        (
            "\"kind\":\"organization\"",
            &format!("\"kind\":\"{VALUE}\""),
        ),
        (
            "\"note_mac\":\"00112233445566ff\"",
            &format!("\"note_mac\":\"{NOTE}\""),
        ),
        (
            "\"parent\":\"s-0000000001\"",
            &format!("\"parent\":\"{VALUE}\""),
        ),
        (
            "\"finding_ref\":\"none\"",
            &format!("\"finding_ref\":\"{NOTE}\""),
        ),
    ];
    for (from, to) in table {
        let lines = forged_events(&events, &[(from, to)]);
        assert!(lines.iter().any(|l| l.contains(to)), "{from} -> {to}");
        let r = report_of(&lines, None);
        assert!(unreadable(&r), "{to}");
        for bad in [VALUE, NOTE, "Quartz", "price list"] {
            assert!(!shown_anywhere(&r, bad), "{bad} is shown for {to}");
        }
    }
}

#[test]
fn a_subject_declared_line_that_the_reader_cannot_trust_is_unreadable() {
    let events = declared_events();
    let table: &[(&str, &str)] = &[
        // A kind the agent may not declare, a kind that does not exist.
        ("\"kind\":\"organization\"", "\"kind\":\"own_onion\""),
        ("\"kind\":\"organization\"", "\"kind\":\"honeytoken\""),
        ("\"kind\":\"organization\"", "\"kind\":\"galaxy\""),
        // A depth outside 1 to 5.
        ("\"depth\":1,", "\"depth\":0,"),
        ("\"depth\":1,", "\"depth\":6,"),
        ("\"depth\":1,", "\"depth\":\"1\","),
        ("\"depth\":1,", "\"depth\":-1,"),
        // A count of values outside 1 to 10, or not a whole number.
        ("\"values\":3,", "\"values\":0,"),
        ("\"values\":3,", "\"values\":11,"),
        ("\"values\":3,", "\"values\":300,"),
        ("\"values\":3,", "\"values\":-3,"),
        ("\"values\":3,", "\"values\":99999999999999999999,"),
        ("\"values\":3,", "\"values\":\"3\","),
        ("\"values\":3,", "\"values\":[\"Quartz\"],"),
        // A subject or parent id that is not `s-` and ten lower case hex characters.
        (
            "\"declared\":{\"subject\":\"s-cccccccccc\"",
            "\"declared\":{\"subject\":\"Mira.Holloway\"",
        ),
        (
            "\"parent\":\"s-0000000001\"",
            "\"parent\":\"Mira.Holloway\"",
        ),
        ("\"parent\":\"s-0000000001\"", "\"parent\":\"s-000000000A\""),
        ("\"parent\":\"s-0000000001\"", "\"parent\":\"s-000000001\""),
        (
            "\"parent\":\"s-0000000001\"",
            "\"parent\":\"s-00000000011\"",
        ),
        ("\"parent\":\"s-0000000001\"", "\"parent\":\"org-main\""),
        // A why or a finding_ref outside its set.
        ("\"why\":\"same_entity\"", "\"why\":\"because\""),
        ("\"finding_ref\":\"none\"", "\"finding_ref\":\"maybe\""),
        // A MAC that is not 16 lower case hex characters.
        (
            "\"note_mac\":\"00112233445566ff\"",
            "\"note_mac\":\"00112233445566FF\"",
        ),
        (
            "\"note_mac\":\"00112233445566ff\"",
            "\"note_mac\":\"00112233445566f\"",
        ),
        // An id that is an address.
        (
            "\"parent\":\"s-0000000001\"",
            "\"parent\":\"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx\"",
        ),
        ("\"parent\":\"s-0000000001\"", "\"parent\":\"x.onion\""),
        // The origin tag of a hunt line takes one value, the person tag a bool.
        ("\"origin\":\"agent_declared\"", "\"origin\":\"engagement\""),
        ("\"origin\":\"agent_declared\"", "\"origin\":\"Quartz\""),
        ("\"person_run\":true", "\"person_run\":\"yes\""),
        ("\"person_run\":true", "\"person_run\":1"),
    ];
    for (from, to) in table {
        let lines = forged_events(&events, &[(from, to)]);
        assert!(lines.iter().any(|l| l.contains(to)), "{from} -> {to}");
        let r = report_of(&lines, None);
        assert!(unreadable(&r), "{from} -> {to}: {:?}", r.integrity.problems);
    }
    // A line of this kind with no `declared` object is unreadable too.
    let lines = forged_events(&events, &[("\"declared\":{", "\"x\":{")]);
    let r = report_of(&lines, None);
    assert!(unreadable(&r));
    // The hunts still say the subjects are declared, and the report flags the missing lines.
    assert_eq!((r.declared.total, r.declared.without_line), (3, 3));
}

/// The `sealed` field of P8-11 is read for its shape only. The report never shows it.
#[test]
fn a_sealed_field_is_checked_for_its_shape_and_never_shown() {
    let events = declared_events();
    let from = "\"note_mac\":\"00112233445566ff\"";
    let with = |v: &str| format!("{from},\"sealed\":{v}");
    let token = "ab".repeat(80);
    for good in [
        format!("\"{token}\""),
        "\"sealed_none\"".into(),
        "\"sealed_too_large\"".into(),
    ] {
        let lines = forged_events(&events, &[(from, &with(&good))]);
        let r = report_of(&lines, None);
        assert!(!unreadable(&r), "{good}: {:?}", r.integrity.problems);
        assert_eq!(r.declared.total, 3);
        let md = r.to_markdown();
        assert!(!md.contains(&token) && !md.contains("sealed"), "{md}");
    }
    // Known-false: each of these makes the line unreadable.
    let long = "ab".repeat(4000);
    for bad in [
        "7".to_owned(),
        "\"Quartz Zebra\"".into(),
        "\"sealed_other\"".into(),
        "\"ABCD\"".into(),
        "\"abc\"".into(),
        "\"\"".into(),
        format!("\"{long}\""),
    ] {
        let lines = forged_events(&events, &[(from, &with(&bad))]);
        let r = report_of(&lines, None);
        assert!(unreadable(&r), "{bad:.30}");
    }
}

#[test]
fn a_declared_object_on_a_line_of_another_kind_is_not_read_and_not_shown() {
    let events = declared_events();
    // The object moves to a hunt line: that line is a tool call, so the object is ignored.
    let decl = lines_of(&events).0[1].clone();
    let object = decl.split_once(",\"declared\":").unwrap().1;
    let object = object.strip_suffix('}').unwrap();
    let lines = forged_events(
        &events,
        &[(
            "\"kind\":\"config_bound\"",
            &format!("\"kind\":\"config_bound\",\"declared\":{object}"),
        )],
    );
    // The reader does not read it, and the report does not count it.
    assert!(lines[0].contains("\"kind\":\"config_bound\",\"declared\":{"));
    assert!(read_line(&lines[0]).unwrap().declared.is_none());
    let r = report_of(&lines, None);
    assert_eq!(r.declared.total, 3);
    assert_eq!(r.declared.subjects.len(), 3);
}

// ---------------------------------------------------------------------------------------------
// Before this change

/// Lines as the server wrote them before P8-4: a hunt line with no `origin` or `person_run`, and
/// no `subject_declared` kind. They are chained by hand, so the test does not depend on the writer.
fn old_trail() -> Vec<String> {
    let eh = engagement_hash().to_hex();
    let bodies = [
        "\"t\":1000,\"session\":\"1111111111111111\",\"kind\":\"config_bound\",\"mode\":\"strict\",\"config\":{\"policy\":\"absent\",\"manifest\":\"unknown\",\"image_mcp\":\"unknown\",\"image_arti\":\"unknown\",\"build_epoch\":\"unknown\",\"engagement\":\"absent\"}}".to_owned(),
        format!("\"t\":2000,\"session\":\"1111111111111111\",\"kind\":\"tool_call\",\"tool\":\"onion_hunt\",\"mode\":\"strict\",\"hunt\":{{\"mode\":\"brand_exposure\",\"engagement\":\"Eng.2027-001\",\"engagement_sha256\":\"{eh}\",\"subject\":\"org-main\",\"run\":1,\"outcome\":\"nothing_found\",\"sources_tried\":0,\"sources_answered\":0,\"sources_not_tried\":0,\"pages_incomplete\":0,\"findings\":0,\"findings_listed\":0,\"pages_flagged\":0,\"regions_withheld\":0,\"complete\":true,\"warnings\":[]}}}}"),
        "\"t\":3000,\"session\":\"1111111111111111\",\"kind\":\"session_end\",\"mode\":\"strict\"}".to_owned(),
    ];
    let mut prev = Digest::GENESIS;
    let mut out = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let l = format!("{{\"seq\":{i},\"prev\":\"{}\",{body}", prev.to_hex());
        let mut d = prev.as_bytes().to_vec();
        d.extend_from_slice(l.as_bytes());
        prev = Digest::sha256(&d);
        out.push(l);
    }
    out
}

#[test]
fn a_trail_from_before_declares_verifies_and_reads() {
    let lines = old_trail();
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("origin") || l.contains("person_run") || l.contains("declared"))
    );
    assert!(audit::verify(lines.iter().map(String::as_str)).is_ok());
    let r = report_of(&lines, None);
    assert!(
        r.integrity.problems.is_empty(),
        "{:?}",
        r.integrity.problems
    );
    assert_eq!(r.integrity.lines_used, 3);
    assert_eq!(r.hunts_total, 1);
    assert_eq!(r.hunts[0].subject, "org-main");
    assert!(!r.hunts[0].declared && !r.hunts[0].person_run);
    assert!(!r.declared.tagged());
    let md = r.to_markdown();
    assert!(
        !md.contains("AGENT-DECLARED") && !md.contains("PERSON RUNS"),
        "{md}"
    );
    assert!(md.contains("| Subject origin | `engagement` |"));
    let all = stix_objects(&r);
    assert!(declared_notes(&all).is_empty());
}

#[test]
fn a_trail_with_subject_declared_lines_passes_the_current_chain_check() {
    // This runs the chain check of the current build. An older build is not run here. By design
    // the check reads the prefix of a line only, so a line of a new kind does not change it.
    let (lines, _) = lines_of(&declared_events());
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"kind\":\"subject_declared\""))
    );
    assert!(audit::verify(lines.iter().map(String::as_str)).is_ok());
}

// ---------------------------------------------------------------------------------------------
// STIX

#[test]
fn a_person_run_is_labelled_in_the_markdown_the_json_and_the_stix_bundle() {
    let r = declared_report();
    let md = r.to_markdown();
    // Runs 3 and 4 are person runs, runs 1, 2 and 5 are not.
    assert_eq!(md.matches("| Person run | `yes` |").count(), 2, "{md}");
    assert_eq!(md.matches("| Person run | `no` |").count(), 3);
    let j = json_of(&r);
    let hunts = j
        .get("hunts")
        .and_then(|h| h.get("list"))
        .and_then(Value::arr)
        .unwrap();
    let flags: Vec<bool> = hunts
        .iter()
        .map(|h| h.get("person_run").and_then(Value::bool).unwrap())
        .collect();
    assert_eq!(flags, [false, false, true, true, false]);
    let all = stix_objects(&r);
    let note = |run: u64| {
        all.iter()
            .find(|o| {
                str_key(o, "abstract") == "Hunt"
                    && o.get("x_onion_run").and_then(Value::num) == Some(run)
            })
            .unwrap()
    };
    assert_eq!(labels_of(note(3)), ["agent_declared", "person_run"]);
    assert_eq!(labels_of(note(4)), ["person_run"]);
    assert_eq!(labels_of(note(1)), ["agent_declared"]);
    assert!(labels_of(note(5)).is_empty() && note(5).get("labels").is_none());
    assert_eq!(
        note(4).get("x_onion_person_run").and_then(Value::bool),
        Some(true)
    );
    assert!(note(1).get("x_onion_person_run").is_none());
    assert_eq!(str_key(note(4), "x_onion_subject_origin"), "engagement");
    assert_eq!(str_key(note(3), "x_onion_subject_origin"), "agent_declared");
    assert_eq!(str_key(note(1), "x_onion_subject_origin"), "agent_declared");
    assert!(str_key(note(4), "content").contains("Person run: nobody was asked before it."));
    let report = all.iter().find(|o| str_key(o, "type") == "report").unwrap();
    assert_eq!(
        report.get("x_onion_person_runs").and_then(Value::num),
        Some(2)
    );
    assert_eq!(
        report
            .get("x_onion_person_runs_on_declared")
            .and_then(Value::num),
        Some(1)
    );
}

#[test]
fn stix_has_one_labelled_note_per_declared_subject_with_the_claims_named_as_the_agents() {
    let r = declared_report();
    let all = stix_objects(&r);
    let notes = declared_notes(&all);
    assert_eq!(notes.len(), 3);
    let ids: Vec<&str> = notes
        .iter()
        .map(|n| str_key(n, "x_onion_subject_id"))
        .collect();
    assert_eq!(ids, [S1, S2, S3]);
    let n1 = notes[0];
    assert_eq!(labels_of(n1), ["agent_declared"]);
    assert_eq!(str_key(n1, "x_onion_subject_kind"), "organization");
    assert_eq!(str_key(n1, "x_onion_parent_id"), PARENT);
    assert_eq!(n1.get("x_onion_depth").and_then(Value::num), Some(1));
    assert_eq!(str_key(n1, "x_onion_why"), "same_entity");
    assert_eq!(str_key(n1, "x_onion_finding_ref"), "none");
    assert_eq!(str_key(n1, "x_onion_note_mac"), MAC1);
    assert_eq!(
        str_key(n1, "x_onion_declared_at"),
        "2001-09-09T01:46:42.000Z"
    );
    assert_eq!(n1.get("x_onion_hunts").and_then(Value::num), Some(1));
    assert_eq!(n1.get("x_onion_recorded").and_then(Value::bool), Some(true));
    let claims: Vec<&str> = n1
        .get("x_onion_agent_claims")
        .and_then(Value::arr)
        .unwrap()
        .iter()
        .filter_map(Value::str)
        .collect();
    assert_eq!(claims, ["why", "parent_id", "finding_ref"]);
    let text = str_key(n1, "content");
    assert!(text.contains("claims of the agent"), "{text}");
    assert!(
        text.contains("The values and the note text are not stored, only the count of values."),
        "{text}"
    );
    // The count of values is a typed integer, and the values are nowhere.
    assert_eq!(n1.get("x_onion_values").and_then(Value::num), Some(3));
    assert_eq!(notes[1].get("x_onion_values").and_then(Value::num), Some(1));
    assert!(text.contains("3 value(s)"), "{text}");
    // The note without a MAC says none, and the report object lists every note.
    assert!(notes[1].get("x_onion_note_mac").is_none());
    assert!(str_key(notes[1], "content").contains("note MAC prefix none"));
    let report = all.iter().find(|o| str_key(o, "type") == "report").unwrap();
    let refs: Vec<&str> = report
        .get("object_refs")
        .and_then(Value::arr)
        .unwrap()
        .iter()
        .filter_map(Value::str)
        .collect();
    for n in &notes {
        assert!(
            refs.contains(&str_key(n, "id")),
            "a declared note is not in object_refs"
        );
    }
    assert_eq!(
        report.get("x_onion_declared_subjects").and_then(Value::num),
        Some(3)
    );
}

#[test]
fn a_note_label_outside_the_two_it_makes_fails_the_strict_check() {
    let text = declared_report().to_stix().unwrap();
    check_bundle(&text).unwrap();
    for bad in [
        "\"labels\":[\"agent_declared\",\"Quartz Zebra\"]",
        "\"labels\":[\"agent_declared\",\"agent_declared\"]",
        "\"labels\":[\"sneaky\"]",
        "\"labels\":[]",
        "\"labels\":\"agent_declared\"",
        "\"labels\":[5]",
    ] {
        let broken = text.replacen("\"labels\":[\"agent_declared\"]", bad, 1);
        assert_ne!(broken, text);
        assert!(check_bundle(&broken).is_err(), "{bad}");
    }
    // A label on an object that is not a note.
    let on_report = text.replacen(
        "\"type\":\"report\",",
        "\"type\":\"report\",\"labels\":[\"agent_declared\"],",
        1,
    );
    assert!(check_bundle(&on_report).is_err());
}

// ---------------------------------------------------------------------------------------------
// The same bytes, caps and sizes

#[test]
fn a_session_with_declares_gives_the_same_report_and_stix_bytes_twice() {
    let (lines, head) = lines_of(&declared_events());
    let a = report_of(&lines, Some(head));
    let b = report_of(&lines, Some(head));
    assert_eq!(a.to_markdown(), b.to_markdown());
    assert_eq!(a.to_json(), b.to_json());
    assert_eq!(a.to_stix().unwrap(), b.to_stix().unwrap());
    // Five runs of the same bundle.
    let first = a.to_stix().unwrap();
    for _ in 0..4 {
        assert_eq!(first, report_of(&lines, Some(head)).to_stix().unwrap());
    }
    // One note id per subject: the ids are distinct and each names its subject.
    let objects = stix_objects(&a);
    let notes = declared_notes(&objects);
    let by_subject: BTreeSet<(&str, &str)> = notes
        .iter()
        .map(|o| (str_key(o, "x_onion_subject_id"), str_key(o, "id")))
        .collect();
    let subjects: Vec<&str> = by_subject.iter().map(|(s, _)| *s).collect();
    assert_eq!(subjects, [S3, S2, S1]);
    let ids: BTreeSet<&str> = by_subject.iter().map(|(_, i)| *i).collect();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|i| i.starts_with("note--")));
}

#[test]
fn the_report_id_changes_when_a_declare_or_a_person_run_is_added() {
    let base = declared_report();
    let id = |r: &Report| {
        stix_objects(r)
            .iter()
            .find(|o| str_key(o, "type") == "report")
            .map(|o| str_key(o, "id").to_owned())
            .unwrap()
    };
    let mut more_declared = base.clone();
    more_declared.declared.total += 1;
    assert_ne!(id(&more_declared), id(&base));
    let mut more_runs = base.clone();
    more_runs.declared.person_runs += 1;
    assert_ne!(id(&more_runs), id(&base));
    // The head is not what tells them apart in a trail that has none.
    let mut headless = base.clone();
    headless.integrity.head = None;
    let mut headless2 = headless.clone();
    headless2.declared.total += 1;
    assert_ne!(id(&headless), id(&headless2));
}

fn many_declares(n: usize) -> Vec<Event> {
    let mut events = vec![Event {
        mode: Some(Mode::Strict),
        ..Event::new(1_000, SESSION, Kind::ConfigBound)
    }];
    for i in 0..n {
        events.push(declare_event(
            2_000 + i as u64,
            declared_fact(
                &format!("s-{i:010x}"),
                PARENT,
                "brand",
                (1, 1),
                "other",
                "none",
                Some(MAC1),
            ),
        ));
    }
    events
}

#[test]
fn declared_subjects_past_the_cap_are_counted_and_the_bundle_still_fits() {
    let n = MAX_DECLARED_LISTED + 17;
    let (lines, _) = lines_of(&many_declares(n));
    let r = report_of(&lines, None);
    assert_eq!(r.declared.total, n);
    assert_eq!(r.declared.subjects.len(), MAX_DECLARED_LISTED);
    assert_eq!(r.declared.not_listed, 17);
    let md = r.to_markdown();
    assert!(
        md.contains(&format!("AGENT-DECLARED SUBJECTS: {n} in this trail")),
        "{md}"
    );
    assert!(md.contains("Not listed: 17."), "{md}");
    let text = r.to_stix().unwrap();
    check_bundle(&text).unwrap();
    assert!(text.len() <= MAX_STIX_BYTES, "{}", text.len());
    let all = stix_objects(&r);
    assert_eq!(declared_notes(&all).len(), MAX_DECLARED_LISTED);
    let limits = all
        .iter()
        .find(|o| str_key(o, "abstract") == "Limits of this bundle")
        .expect("a limits note");
    assert_eq!(
        limits
            .get("x_onion_declared_not_listed")
            .and_then(Value::num),
        Some(17)
    );
    assert_eq!(labels_of(limits), Vec::<&str>::new());
    let by: Vec<&str> = limits
        .get("x_onion_cut_by")
        .and_then(Value::arr)
        .unwrap()
        .iter()
        .filter_map(Value::str)
        .collect();
    assert_eq!(by, ["declared_cap"]);
    // At the cap exactly, nothing is left out and there is no limits note.
    let (lines, _) = lines_of(&many_declares(MAX_DECLARED_LISTED));
    let r = report_of(&lines, None);
    assert_eq!(r.declared.not_listed, 0);
    assert!(
        stix_objects(&r)
            .iter()
            .all(|o| str_key(o, "abstract") != "Limits of this bundle")
    );
}

#[test]
fn the_markdown_and_the_json_of_a_declared_trail_pass_the_sanitizer_unchanged() {
    let r = declared_report();
    for text in [r.to_markdown(), r.to_json()] {
        assert_eq!(crate::sanitize::sanitize_without_blobs(&text).text, text);
        assert!(!text.contains("http") && !text.contains("<img") && !text.contains("]("));
    }
}

#[test]
fn declared_hunts_beyond_the_hunt_cap_are_still_counted_for_their_subject() {
    let mut events = vec![Event {
        mode: Some(Mode::Strict),
        ..Event::new(1_000, SESSION, Kind::ConfigBound)
    }];
    events.push(declare_event(
        1_500,
        declared_fact(S1, PARENT, "brand", (1, 1), "other", "none", None),
    ));
    let runs = u32::try_from(MAX_HUNTS_LISTED).unwrap() + 5;
    for run in 1..=runs {
        events.push(hunt_event(
            2_000 + u64::from(run),
            tagged_fact(run, "person_exposure", S1, true, true, Some(result_fact())),
        ));
    }
    let (lines, _) = lines_of(&events);
    let r = report_of(&lines, None);
    assert_eq!(r.hunts.len(), MAX_HUNTS_LISTED);
    assert_eq!(r.declared.subjects[0].hunts, u64::from(runs));
    assert_eq!(r.declared.person_runs, u64::from(runs));
    assert_eq!(r.declared.person_runs_declared, u64::from(runs));
}

// ---------------------------------------------------------------------------------------------
// The count of values

#[test]
fn the_count_of_values_is_shown_in_every_form_and_the_values_are_not() {
    let r = declared_report();
    let counts: Vec<Option<u8>> = r
        .declared
        .subjects
        .iter()
        .map(|s| s.record.as_ref().and_then(|x| x.values))
        .collect();
    assert_eq!(counts, [Some(3), Some(1), Some(2)]);
    let md = r.to_markdown();
    assert!(md.contains("Values (count)"), "{md}");
    let j = json_of(&r);
    let list = j
        .get("agent_declared")
        .and_then(|a| a.get("list"))
        .and_then(Value::arr)
        .unwrap();
    let n: Vec<Option<u64>> = list
        .iter()
        .map(|o| o.get("values").and_then(Value::num))
        .collect();
    assert_eq!(n, [Some(3), Some(1), Some(2)]);
    let all = stix_objects(&r);
    let notes = declared_notes(&all);
    let n: Vec<Option<u64>> = notes
        .iter()
        .map(|o| o.get("x_onion_values").and_then(Value::num))
        .collect();
    assert_eq!(n, [Some(3), Some(1), Some(2)]);
}

#[test]
fn a_declared_line_with_no_count_reads_as_unknown_and_is_not_an_error() {
    let events = declared_events();
    let lines = forged_events(&events, &[("\"values\":3,", "")]);
    assert!(lines.iter().all(|l| !l.contains("\"values\":3,")));
    let r = report_of(&lines, None);
    assert!(!unreadable(&r), "{:?}", r.integrity.problems);
    assert_eq!(r.declared.total, 3);
    let first = r.declared.subjects[0].record.as_ref().unwrap();
    assert_eq!(first.values, None);
    let md = r.to_markdown();
    assert!(md.contains("`unknown`"), "{md}");
    let j = json_of(&r);
    let list = j
        .get("agent_declared")
        .and_then(|a| a.get("list"))
        .and_then(Value::arr)
        .unwrap();
    let v = list[0].get("values").expect("the key is there");
    assert!(v.num().is_none() && v.str().is_none());
    let all = stix_objects(&r);
    let notes = declared_notes(&all);
    assert!(notes[0].get("x_onion_values").is_none());
    assert!(str_key(notes[0], "content").contains("unknown value(s)"));
    assert_eq!(notes[1].get("x_onion_values").and_then(Value::num), Some(1));
}

// ---------------------------------------------------------------------------------------------
// The STIX version of a declared note

fn note_of<'a>(all: &'a [Value], subject: &str) -> &'a Value {
    declared_notes(all)
        .into_iter()
        .find(|n| str_key(n, "x_onion_subject_id") == subject)
        .expect("a note of the subject")
}

fn with_extra_hunt(subject: &str, mode: &'static str, person: bool) -> Report {
    let mut events = declared_events();
    let extra = hunt_event(
        1_000_000_100_000,
        tagged_fact(6, mode, subject, true, person, Some(result_fact())),
    );
    events.insert(events.len() - 1, extra);
    let (lines, head) = lines_of(&events);
    report_of(&lines, Some(head))
}

/// STIX 2.1 names one version by id and `modified`. A note whose counts grow must move `modified`,
/// and a note that did not change must keep both.
#[test]
fn one_more_hunt_on_a_subject_moves_the_modified_time_of_its_note_and_of_no_other() {
    // What the version of a note is made of: all its keys but `object_refs`, which names the
    // report and so differs in any two bundles.
    let version = |n: &Value| -> Vec<String> {
        n.keys()
            .into_iter()
            .filter(|k| *k != "object_refs")
            .map(|k| format!("{k}={:?}", n.get(k).unwrap()))
            .collect()
    };
    let base = stix_objects(&declared_report());
    let more = stix_objects(&with_extra_hunt(S1, "brand_exposure", false));
    let (a, b) = (note_of(&base, S1), note_of(&more, S1));
    assert_eq!(str_key(a, "id"), str_key(b, "id"));
    assert_ne!(str_key(a, "modified"), str_key(b, "modified"));
    assert_eq!(str_key(a, "created"), str_key(b, "created"));
    // `created` is the time of the declare line, and `modified` is the time of the last hunt.
    assert_eq!(str_key(b, "created"), "2001-09-09T01:46:42.000Z");
    assert_eq!(str_key(b, "modified"), "2001-09-09T01:48:20.000Z");
    assert_eq!(b.get("x_onion_hunts").and_then(Value::num), Some(2));
    // A hunt on another subject changes the other notes and leaves this one as it was.
    for other in [S2, S3] {
        assert_eq!(
            version(note_of(&base, other)),
            version(note_of(&more, other))
        );
    }
    let more_s2 = stix_objects(&with_extra_hunt(S2, "brand_exposure", false));
    assert_eq!(version(note_of(&base, S1)), version(note_of(&more_s2, S1)));
    let (c, d) = (note_of(&base, S2), note_of(&more_s2, S2));
    assert_ne!(version(c), version(d));
    assert_eq!(str_key(c, "id"), str_key(d, "id"));
    assert_ne!(str_key(c, "modified"), str_key(d, "modified"));
}

#[test]
fn a_note_never_has_a_modified_time_before_its_created_time() {
    let all = stix_objects(&declared_report());
    for n in declared_notes(&all) {
        assert!(str_key(n, "modified") >= str_key(n, "created"));
    }
    // A subject that hunt lines tag and no line records is versioned by its hunts.
    let events = declared_events();
    let lines = forged_events(
        &events,
        &[("\"kind\":\"subject_declared\"", "\"kind\":\"tool_call\"")],
    );
    let r = report_of(&lines, None);
    let all = stix_objects(&r);
    for n in declared_notes(&all) {
        assert!(str_key(n, "modified") >= str_key(n, "created"));
    }
}

// ---------------------------------------------------------------------------------------------
// What counts as a person run

fn person_banner(r: &Report) -> String {
    r.to_markdown()
        .lines()
        .find(|l| l.starts_with("**PERSON RUNS: "))
        .unwrap_or("")
        .to_owned()
}

/// A refused `person_exposure` call that has a hunt object counts, and a refused call with no
/// hunt object has nothing to count.
#[test]
fn a_refused_person_call_with_a_hunt_object_counts_as_a_person_run() {
    let base = declared_report();
    assert_eq!(base.declared.person_runs, 2);
    let mut events = declared_events();
    events.insert(
        events.len() - 1,
        Event {
            tool: Some(Tool::Hunt),
            mode: Some(Mode::Strict),
            status: Some(Status::RefusedScope),
            reason: Some(Reason::new("mode_not_allowed")),
            budget: Some(left(6)),
            hunt: Some(tagged_fact(6, "person_exposure", S3, true, true, None)),
            ..Event::new(1_000_000_100_000, SESSION, Kind::Refusal)
        },
    );
    let (lines, head) = lines_of(&events);
    let r = report_of(&lines, Some(head));
    let refused = r.hunts.iter().find(|h| h.run == 6).unwrap();
    assert_eq!(refused.state.code(), "refused");
    assert!(refused.person_run);
    assert_eq!(
        (r.declared.person_runs, r.declared.person_runs_declared),
        (3, 2)
    );
    assert!(
        person_banner(&r).starts_with("**PERSON RUNS: 3 person_exposure hunt call(s), 2 of them"),
        "{}",
        person_banner(&r)
    );
    assert!(person_banner(&r).contains("Only calls whose line has a hunt record are counted."));
    // The subject counts it as well.
    let s3 = r.declared.subjects.iter().find(|s| s.id == S3).unwrap();
    assert_eq!((s3.hunts, s3.person_runs), (2, 2));
}

/// The tag counts only on a `person_exposure` hunt. A forged tag on another mode is not a person
/// run, and a `person_exposure` hunt without the tag is shown as no person run and is noted.
#[test]
fn a_person_run_is_counted_by_mode_and_tag_together() {
    // The tag on a brand_exposure hunt.
    let r = with_extra_hunt(S2, "brand_exposure", true);
    assert_eq!(r.declared.person_runs, 2);
    let h = r.hunts.iter().find(|h| h.run == 6).unwrap();
    assert!(!h.person_run);
    assert!(!h.notes.contains(&"person_run_untagged"));
    let all = stix_objects(&r);
    let n = note_of(&all, S2);
    assert_eq!(n.get("x_onion_person_runs").and_then(Value::num), Some(0));
    assert!(
        !all.iter()
            .any(|o| labels_of(o).contains(&"person_run") && str_key(o, "x_onion_run") == "6"),
    );
    // A person_exposure hunt with no tag.
    let r = with_extra_hunt(S3, "person_exposure", false);
    assert_eq!(r.declared.person_runs, 2);
    let h = r.hunts.iter().find(|h| h.run == 6).unwrap();
    assert!(!h.person_run);
    assert!(h.notes.contains(&"person_run_untagged"));
    let md = r.to_markdown();
    assert_eq!(md.matches("| Person run | `yes` |").count(), 2, "{md}");
    assert_eq!(md.matches("| Person run | `no` |").count(), 4, "{md}");
    assert!(md.contains("person_run_untagged"), "{md}");
}

/// A second `subject_declared` line of one subject is a repeat. The server writes none, so it is
/// a forged or copied line. It is noted, it is not a second subject, and it is the last line
/// about the subject, so the note of the subject is a later version.
#[test]
fn a_repeated_declared_line_is_noted_and_moves_the_last_time_of_its_subject() {
    let base = declared_report();
    let mut events = declared_events();
    let repeat_at = 1_000_000_100_000;
    events.insert(
        events.len() - 1,
        declare_event(
            repeat_at,
            declared_fact(
                S1,
                PARENT,
                "organization",
                (1, 3),
                "same_entity",
                "none",
                Some(MAC1),
            ),
        ),
    );
    let (lines, head) = lines_of(&events);
    let r = report_of(&lines, Some(head));
    assert_eq!(r.declared.total, 3);
    let s1 = r.declared.subjects.iter().find(|s| s.id == S1).unwrap();
    assert!(s1.notes.contains(&"declared_line_repeated"));
    // `declared_at` stays the first line, and the last time is the repeat.
    assert_eq!(s1.declared_at, Some(s1.first_ms));
    assert_eq!(s1.last_ms, repeat_at);
    let before = stix_objects(&base);
    let after = stix_objects(&r);
    let (a, b) = (note_of(&before, S1), note_of(&after, S1));
    assert_eq!(str_key(a, "id"), str_key(b, "id"));
    assert_eq!(str_key(a, "created"), str_key(b, "created"));
    assert_ne!(str_key(a, "modified"), str_key(b, "modified"));
    assert_eq!(str_key(b, "modified"), "2001-09-09T01:48:20.000Z");
}
