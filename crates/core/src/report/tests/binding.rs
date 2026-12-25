//! The start event binds the monitors and catalogs files, and the report shows them (plan 14,
//! control AUD-04).

use super::*;

fn monitors_hash() -> String {
    Digest::sha256(b"monitors").to_hex()
}

/// The first line of the sample session, changed by `edit`. It is the only line, so the chain
/// check has nothing to compare it with.
fn one_start_line(edit: impl Fn(&str) -> String) -> Vec<String> {
    let events = session_events();
    let mut chain = Chain::new();
    vec![edit(&chain.append(&events[0]))]
}

#[test]
fn the_report_shows_the_monitors_and_catalogs_hashes_of_the_start_event() {
    let (lines, head) = lines_of(&session_events());
    let r = report_of(&lines, Some(head));
    let config = r.config.as_ref().expect("config");
    assert_eq!(config.monitors, monitors_hash());
    // No catalogs file: the word the writer uses. It is not a hash and not `not_recorded`.
    assert_eq!(config.catalogs, "absent");

    let md = r.to_markdown();
    assert!(
        md.contains(&format!(
            "| Monitors file SHA-256 | `{}` |",
            monitors_hash()
        )),
        "{md}"
    );
    assert!(md.contains("| Catalogs digest | `absent` |"), "{md}");

    let json = r.to_json();
    assert!(
        json.contains(&format!("\"monitors\":\"{}\"", monitors_hash())),
        "{json}"
    );
    assert!(json.contains("\"catalogs\":\"absent\""), "{json}");

    let stix = r.to_stix().expect("stix");
    assert!(stix.contains(&format!("\"monitors_sha256\":\"{}\"", monitors_hash())));
    assert!(stix.contains("\"catalogs_digest\":\"absent\""));
}

#[test]
fn a_trail_from_before_the_fields_says_not_recorded_and_never_absent() {
    let lines = one_start_line(|l| {
        let cut = l.find(",\"monitors\":").expect("field in line");
        let end = l.rfind("}}").expect("end of config");
        format!("{}{}", &l[..cut], &l[end..])
    });
    assert!(!lines[0].contains("monitors"), "{}", lines[0]);
    let r = report_of(&lines, None);
    let config = r.config.expect("an old start event is still read");
    assert_eq!(config.monitors, "not_recorded");
    assert_eq!(config.catalogs, "not_recorded");
    assert_eq!(config.engagement, engagement_hash().to_hex());
}

#[test]
fn a_value_that_is_not_a_digest_or_absent_in_the_new_fields_is_not_read() {
    let good = monitors_hash();
    for bad in [
        good.to_uppercase(),
        good[..63].to_owned(),
        "unknown".to_owned(),
        "not_recorded".to_owned(),
        "relative/path".to_owned(),
    ] {
        let lines = one_start_line(|l| l.replace(&good, &bad));
        assert!(lines[0].contains(&bad), "{}", lines[0]);
        let r = report_of(&lines, None);
        assert!(
            r.config.is_none(),
            "{bad:?} was read as a monitors hash: {:?}",
            r.config
        );
    }
}
