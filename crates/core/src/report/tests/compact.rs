//! The short form of the source and finding tables: a value that every row has is written once,
//! alike rows share a table row, and every value of every row can still be read back.

use std::collections::BTreeMap;

use super::*;
use crate::grading::claims::CheckKind;

const SOURCE: &str = "Source (keyed host hash)";
const SOURCE_COLUMNS: [&str; 6] = [
    "Read",
    "Fetch status",
    "Grade",
    "Catalogs",
    "Injection",
    "Notes",
];
const FINDING_COLUMNS: [&str; 9] = [
    "Host",
    "Severity",
    "Match",
    "Source grade",
    "Claim assessment",
    "Checks run",
    "Checks not run",
    "Next check",
    "Excerpt",
];
const LIST_COLUMNS: [&str; 3] = ["Notes", "Checks run", "Checks not run"];

const REASONS: [&str; 7] = [
    "address_pinned_match",
    "catalogs_listed_by_one",
    "canary_unknown",
    "uptime_unknown",
    "mirrors_unknown",
    "content_unknown",
    "attestation_not_checked",
];

/// The values of one row, by column. A list column holds its codes in sorted order.
type Row = BTreeMap<String, Vec<String>>;

fn cell(column: &str, text: &str) -> Vec<String> {
    if !LIST_COLUMNS.contains(&column) {
        return vec![text.to_owned()];
    }
    let mut codes: Vec<String> = text
        .split(' ')
        .filter(|c| *c != "`none`")
        .map(str::to_owned)
        .collect();
    codes.sort();
    codes
}

/// Reads the table of `key` back to one [`Row`] per key, from the line of the shared values, the
/// table or the line of keys. This is what a person does with the short form.
fn read_back(md: &str, key: &str, columns: &[&str]) -> BTreeMap<String, Row> {
    let lines: Vec<&str> = md.lines().collect();
    let head = format!("| {key} |");
    let flat = format!("{key}: ");
    let at = lines
        .iter()
        .position(|l| l.starts_with(&head) || l.starts_with(&flat))
        .unwrap_or_else(|| panic!("no table of {key} in {md}"));
    let mut shared = Row::new();
    let above = at.checked_sub(2).map_or("", |i| lines[i]);
    if let Some(text) = above.strip_prefix("Same for every row: ") {
        for part in text.strip_suffix('.').unwrap().split(". ") {
            let column = columns
                .iter()
                .find(|c| part.starts_with(&format!("{c} ")))
                .unwrap_or_else(|| panic!("no column for {part:?}"));
            shared.insert(
                (*column).to_owned(),
                cell(column, &part[column.len() + 1..]),
            );
        }
    }
    let mut out = BTreeMap::new();
    let mut add = |keys: &str, own: &Row| {
        for k in keys.split(' ') {
            let mut row = shared.clone();
            for (column, value) in own {
                let all = row.entry(column.clone()).or_default();
                all.extend(value.iter().cloned());
                all.sort();
            }
            assert_eq!(row.len(), columns.len(), "a value of {k} is lost: {md}");
            assert!(out.insert(k.to_owned(), row).is_none(), "{k} twice");
        }
    };
    if let Some(keys) = lines[at].strip_prefix(&flat) {
        add(keys, &Row::new());
        return out;
    }
    let cells = |l: &'_ str| -> Vec<String> {
        l.strip_prefix("| ")
            .and_then(|l| l.strip_suffix(" |"))
            .unwrap()
            .split(" | ")
            .map(str::to_owned)
            .collect()
    };
    let headers = cells(lines[at]);
    for line in lines[at + 2..].iter().take_while(|l| !l.is_empty()) {
        let values = cells(line);
        assert_eq!(values.len(), headers.len(), "{line}");
        let own: Row = headers
            .iter()
            .zip(&values)
            .skip(1)
            .map(|(h, v)| {
                let column = columns
                    .iter()
                    .find(|c| h == *c || *h == format!("Other {}", c.to_lowercase()))
                    .unwrap_or_else(|| panic!("no column for {h:?}"));
                ((*column).to_owned(), cell(column, v))
            })
            .collect();
        add(&values[0], &own);
    }
    out
}

/// A report with one finished hunt that holds these sources and findings.
fn report_with(sources: Vec<HuntSource>, findings: Vec<FindingRow>) -> Report {
    let (lines, head) = lines_of(&session_events());
    let mut r = report_of(&lines, Some(head));
    r.hunts.truncate(1);
    r.hunts[0].sources = sources;
    r.hunts[0].findings = findings;
    r
}

fn source(n: u64) -> HuntSource {
    HuntSource {
        host: format!("{n:016x}"),
        fetch_status: Some("fetched"),
        fetch_reason: None,
        fetch_bytes: Some(500),
        detail: Some(SourceRow {
            answered: true,
            failure: None,
            incomplete: false,
            reliability: "c",
            grade_confidence: "medium",
            grade_reasons: REASONS.map(str::to_owned).to_vec(),
            catalogs: 1,
            injection: Some("clean"),
            regions_withheld: 0,
        }),
    }
}

fn detail(s: &mut HuntSource) -> &mut SourceRow {
    s.detail.as_mut().unwrap()
}

fn failed_source(n: u64) -> HuntSource {
    let mut s = source(n);
    s.fetch_status = Some("timeout");
    let d = detail(&mut s);
    d.answered = false;
    d.failure = Some("timeout".to_owned());
    d.injection = None;
    s
}

fn span(s: &str) -> String {
    format!("`{}`", render::safe(s))
}

/// What the report must say about a source, written out here on its own.
fn expected_source(s: &HuntSource) -> Row {
    let d = s.detail.as_ref();
    let none = || "`none`".to_owned();
    let mut notes = Vec::new();
    if let Some(d) = d {
        if let Some(f) = &d.failure {
            notes.push(span(&format!("failed: {f}")));
        }
        if d.incomplete {
            notes.push(span("cut"));
        }
        if d.regions_withheld > 0 {
            notes.push(span(&format!("regions withheld: {}", d.regions_withheld)));
        }
        notes.extend(d.grade_reasons.iter().map(|c| span(c)));
    }
    notes.sort();
    let values = [
        d.map_or_else(
            || span("unknown"),
            |d| span(if d.answered { "yes" } else { "no" }),
        ),
        format!(
            "{} {}",
            s.fetch_status.map_or_else(none, span),
            s.fetch_reason.as_deref().map_or_else(none, span)
        ),
        d.map_or_else(none, |d| {
            format!(
                "{} (inputs known: {})",
                span(&d.reliability.to_uppercase()),
                span(d.grade_confidence)
            )
        }),
        d.map_or_else(none, |d| d.catalogs.to_string()),
        d.and_then(|d| d.injection).map_or_else(none, span),
    ];
    let mut row: Row = SOURCE_COLUMNS
        .iter()
        .zip(values)
        .map(|(c, v)| ((*c).to_owned(), vec![v]))
        .collect();
    row.insert("Notes".to_owned(), notes);
    row
}

fn assert_sources_read_back(sources: Vec<HuntSource>) -> String {
    let md = report_with(sources.clone(), Vec::new()).to_markdown();
    let read = read_back(&md, SOURCE, &SOURCE_COLUMNS);
    let want: BTreeMap<String, Row> = sources
        .iter()
        .map(|s| (span(&s.host), expected_source(s)))
        .collect();
    assert_eq!(read, want, "{md}");
    md
}

/// The line that starts with `start`.
fn line_of<'a>(md: &'a str, start: &str) -> &'a str {
    md.lines()
        .find(|l| l.starts_with(start))
        .unwrap_or_else(|| panic!("no line {start:?} in {md}"))
}

#[test]
fn a_mixed_source_table_keeps_every_value_and_lists_the_sources_not_read_first() {
    let mut cut = source(2);
    detail(&mut cut).incomplete = true;
    detail(&mut cut).regions_withheld = 3;
    let mut graded = source(3);
    detail(&mut graded).reliability = "b";
    detail(&mut graded).catalogs = 2;
    let mut unrecorded = source(5);
    unrecorded.detail = None;
    let md = assert_sources_read_back(vec![
        source(1),
        cut,
        graded,
        failed_source(4),
        unrecorded,
        source(6),
    ]);
    assert!(
        md.contains("Sources listed: 6. **Of these, not read: 1.** Read state unknown: 1."),
        "{md}"
    );
    // The two that were not read, then the others in trail order. Alike rows share a row.
    let rows: Vec<&str> = md
        .lines()
        .skip_while(|l| !l.starts_with(&format!("| {SOURCE} |")))
        .skip(2)
        .take_while(|l| !l.is_empty())
        .map(|l| l.split(" | ").next().unwrap())
        .collect();
    assert_eq!(
        rows,
        [
            "| `0000000000000004`",
            "| `0000000000000005`",
            "| `0000000000000001` `0000000000000006`",
            "| `0000000000000002`",
            "| `0000000000000003`",
        ],
        "{md}"
    );
}

#[test]
fn sources_that_are_all_alike_are_one_line_of_hosts() {
    let md = assert_sources_read_back((1..=20).map(source).collect());
    let shared = line_of(&md, "Same for every row: ");
    for want in SOURCE_COLUMNS {
        assert!(shared.contains(want), "{want} not in {shared}");
    }
    assert!(!md.contains(&format!("| {SOURCE} |")), "{md}");
    assert_eq!(line_of(&md, SOURCE).matches('`').count(), 40);
    assert!(
        md.contains("Sources listed: 20. Of these, not read: 0.\n"),
        "{md}"
    );
    for code in REASONS {
        assert_eq!(md.matches(code).count(), 1, "{code} in {md}");
    }
}

#[test]
fn one_source_is_written_as_it_is() {
    let md = assert_sources_read_back(vec![source(1)]);
    assert!(!md.contains("Same for every row"), "{md}");
    let row = line_of(&md, "| `0000000000000001` |");
    assert_eq!(row.split(" | ").count(), 7, "{row}");
    for code in REASONS {
        assert!(row.contains(code), "{code} not in {row}");
    }
}

#[test]
fn a_row_that_differs_in_one_note_is_not_folded_into_the_shared_line() {
    // One source has one note more than the others.
    let mut more = source(2);
    detail(&mut more)
        .grade_reasons
        .push("denylisted_host".to_owned());
    let md = assert_sources_read_back(vec![source(1), more, source(3)]);
    assert!(
        !line_of(&md, "Same for every row: ").contains("denylisted_host"),
        "{md}"
    );
    assert!(
        line_of(&md, "| `0000000000000002` |").contains("`denylisted_host`"),
        "{md}"
    );
    assert!(
        line_of(&md, "| `0000000000000001` `0000000000000003` |").ends_with("| `none` |"),
        "{md}"
    );
    // One source lacks one note that the others have.
    let mut less = source(2);
    detail(&mut less)
        .grade_reasons
        .retain(|c| c != "canary_unknown");
    let md = assert_sources_read_back(vec![source(1), less, source(3)]);
    assert!(
        !line_of(&md, "Same for every row: ").contains("canary_unknown"),
        "{md}"
    );
    assert!(
        !line_of(&md, "| `0000000000000002` |").contains("canary_unknown"),
        "{md}"
    );
    assert!(
        line_of(&md, "| `0000000000000001` `0000000000000003` |").contains("`canary_unknown`"),
        "{md}"
    );
}

/// A small fixed sequence, so the generated tables are the same in every run.
struct Seq(u64);

impl Seq {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

#[test]
fn any_mix_of_sources_reads_back_row_for_row() {
    let mut seq = Seq(7);
    for _ in 0..200 {
        let rows = 1 + seq.next(8);
        // How often a row differs from the usual one: never in some tables, often in others.
        let spread = 1 + seq.next(12);
        let mut sources = Vec::new();
        for n in 0..rows {
            let mut s = if seq.next(spread + 3) == 1 {
                failed_source(n)
            } else {
                source(n)
            };
            if seq.next(spread + 5) == 1 {
                s.fetch_reason = Some("host_breaker_open".to_owned());
            }
            let d = detail(&mut s);
            if seq.next(spread + 2) == 1 {
                d.reliability = "d";
            }
            if seq.next(spread + 2) == 1 {
                d.grade_confidence = "low";
            }
            if seq.next(spread + 2) == 1 {
                d.catalogs = 3;
            }
            if seq.next(spread + 2) == 1 {
                d.incomplete = true;
            }
            if seq.next(spread + 2) == 1 {
                d.regions_withheld = 1 + seq.next(3);
            }
            if seq.next(spread) == 1 {
                let keep = seq.next(8) as usize;
                d.grade_reasons.truncate(keep);
            }
            if seq.next(spread + 4) == 1 {
                s.detail = None;
            }
            sources.push(s);
        }
        assert_sources_read_back(sources);
    }
}

fn finding(seed: u8) -> FindingRow {
    let (lines, head) = lines_of(&session_events());
    let mut f = report_of(&lines, Some(head)).hunts[0].findings[0].clone();
    f.id = format!("{seed:02x}").repeat(16);
    f
}

#[test]
fn any_mix_of_findings_reads_back_row_for_row() {
    let mut seq = Seq(11);
    for _ in 0..100 {
        let rows = 1 + seq.next(6);
        let spread = 1 + seq.next(8);
        let mut findings = Vec::new();
        for n in 0..rows {
            let mut f = finding(u8::try_from(n).unwrap());
            if seq.next(spread + 2) == 1 {
                f.severity = "low";
            }
            if seq.next(spread + 2) == 1 {
                f.host = Some("00000000000000aa".to_owned());
            }
            if seq.next(spread + 2) == 1 {
                f.verdict = None;
            }
            if seq.next(spread + 2) == 1 {
                f.excerpt_withheld = false;
            }
            if seq.next(spread) == 1 {
                f.checks_ran = vec![];
            }
            if seq.next(spread + 2) == 1 {
                f.checks_ran = CheckKind::ALL.iter().map(|k| k.code()).collect();
            }
            findings.push(f);
        }
        // The one-row form of a finding is the whole of it, so it is the oracle of its row.
        let want: BTreeMap<String, Row> = findings
            .iter()
            .flat_map(|f| {
                let md = report_with(Vec::new(), vec![f.clone()]).to_markdown();
                assert!(!md.contains("Same for every row"), "{md}");
                read_back(&md, "Finding", &FINDING_COLUMNS)
            })
            .collect();
        let md = report_with(Vec::new(), findings).to_markdown();
        assert_eq!(read_back(&md, "Finding", &FINDING_COLUMNS), want, "{md}");
    }
}

#[test]
fn a_hunt_with_the_very_section_of_an_earlier_hunt_names_it() {
    let base = report_with(vec![source(1), failed_source(2)], vec![finding(1)]);
    let twice = |change: &dyn Fn(&mut Hunt)| {
        let mut r = base.clone();
        let mut second = r.hunts[0].clone();
        second.run = 2;
        change(&mut second);
        r.hunts.push(second);
        r.to_markdown()
    };
    let md = twice(&|_| {});
    assert_eq!(md.matches(&format!("| {SOURCE} |")).count(), 1, "{md}");
    assert_eq!(md.matches("| Finding |").count(), 1, "{md}");
    assert!(md.contains("Sources: the same as in Hunt 1."), "{md}");
    assert!(md.contains("Findings: the same as in Hunt 1."), "{md}");
    // The count of the sources that were not read is said for each hunt.
    assert_eq!(md.matches("**Of these, not read: 1.**").count(), 2, "{md}");

    // One value of one row differs: the hunt is written in full.
    let md = twice(&|h| detail(&mut h.sources[0]).catalogs = 2);
    assert_eq!(md.matches(&format!("| {SOURCE} |")).count(), 2, "{md}");
    assert!(!md.contains("Sources: the same"), "{md}");
    assert!(md.contains("Findings: the same as in Hunt 1."), "{md}");
    // A change that leaves the length as it was.
    let md = twice(&|h| h.sources.iter_mut().for_each(|s| detail(s).catalogs = 2));
    assert!(!md.contains("Sources: the same"), "{md}");
    let md = twice(&|h| h.sources_not_listed = 4);
    assert!(!md.contains("Sources: the same"), "{md}");
    let md = twice(&|h| h.findings[0].severity = "low");
    assert!(!md.contains("Findings: the same"), "{md}");

    // Two sessions with one run number: the number names no hunt, so nothing points at it.
    let md = twice(&|h| h.run = 1);
    assert!(!md.contains("the same as in Hunt"), "{md}");
    assert_eq!(md.matches(&format!("| {SOURCE} |")).count(), 2, "{md}");
}

#[test]
fn the_sources_a_call_did_not_try_are_counted_next_to_the_listed_ones() {
    // A catalog of 35 and a batch of 20, from the lines of a trail.
    let mut events = session_events();
    for e in &mut events {
        if let Some(res) = e.hunt.as_mut().and_then(|h| h.result.as_mut()) {
            res.sources_not_tried = 15;
        }
    }
    let (lines, head) = lines_of(&events);
    let md = report_of(&lines, Some(head)).to_markdown();
    assert_eq!(
        line_of(&md, "Sources listed: "),
        "Sources listed: 2. **Of these, not read: 1.** Not tried in this call, and not listed: 15.",
        "{md}"
    );
    // Every listed source was read, and others were not tried: the zero is of the listed ones.
    let mut r = report_with(vec![source(1), source(2)], Vec::new());
    r.hunts[0].result.as_mut().unwrap().sources_not_tried = 15;
    // The row cap leaves listed out sources too.
    r.hunts[0].sources_not_listed = 5;
    let md = r.to_markdown();
    assert_eq!(
        line_of(&md, "Sources listed: "),
        "Sources listed: 2. Of these, not read: 0. Not tried in this call, and not listed: 15.",
        "{md}"
    );
    assert!(
        md.contains("Cap: 30 sources are listed. Not listed: 5."),
        "{md}"
    );
    // Nothing left to try: no such sentence.
    let md = report_with(vec![source(1)], Vec::new()).to_markdown();
    assert!(!md.contains("Not tried in this call"), "{md}");
}

#[test]
fn an_unfinished_hunt_never_says_that_no_source_was_not_read() {
    // The fetch lines are there, and the hunt ended before its source and result lines.
    let mut events = session_events();
    events.retain(|e| {
        e.kind == Kind::ConfigBound
            || e.hunt
                .is_some_and(|h| h.run == 1 && h.result.is_none() && e.source.is_none())
                && e.finding.is_none()
    });
    let (lines, head) = lines_of(&events);
    let r = report_of(&lines, Some(head));
    assert_eq!(r.hunts[0].state, HuntState::Unfinished);
    let md = r.to_markdown();
    assert_eq!(
        line_of(&md, "Sources listed: "),
        "Sources listed: 2. Read state unknown: 2.",
        "{md}"
    );
    assert!(!md.contains("not read: 0"), "{md}");
    assert!(md.contains("`timeout` `none`"), "{md}");
}

#[test]
fn redaction_counts_are_named_one_by_one() {
    let mut r = report_with(Vec::new(), Vec::new());
    r.policy.redactions = [0, 0, 0, 0, 0, 84, 2];
    let md = r.to_markdown();
    assert!(
        md.contains(
            "| Redactions by class | `secret` 0, `card` 0, `gov_id` 0, `phone` 0, `address` 0, `email` 84, `special` 2 |"
        ),
        "{md}"
    );
}

/// Four hunts of 20 sources, two of them not read in each. Written in full, row by row, this
/// report is over 20 KB.
#[test]
fn a_report_of_four_hunts_of_twenty_sources_stays_small() {
    let mut events = vec![session_events()[0]];
    let mut t = 2_000u64;
    for run in 1..=4u32 {
        for n in 0..20u32 {
            let answered = n % 10 != 3;
            let h = HostHash::new(&KEY, &format!("b{run}-{n}"));
            t += 2;
            events.push(Event {
                tool: Some(Tool::Hunt),
                host: Some(h),
                status: Some(if answered {
                    Status::Fetched
                } else {
                    Status::Timeout
                }),
                hunt: Some(hunt_fact(run, None)),
                ..Event::new(t, SESSION, Kind::ToolCall)
            });
            events.push(Event {
                tool: Some(Tool::Hunt),
                host: Some(h),
                hunt: Some(hunt_fact(run, None)),
                source: Some(SourceFact {
                    grade_reasons: CodeList::new(REASONS.map(Reason::new)),
                    ..source_fact(answered)
                }),
                ..Event::new(t + 1, SESSION, Kind::HuntSource)
            });
        }
    }
    let (lines, head) = lines_of(&events);
    let md = report_of(&lines, Some(head)).to_markdown();
    assert!(md.len() < 10_000, "{} bytes", md.len());
}
