//! A strict structural check of a STIX 2.1 bundle, for the shapes this server makes.
//!
//! It follows the JSON schemas of `oasis-open/cti-stix2-json-schemas` (branch `master`, the STIX
//! 2.1 files `common/core.json`, `common/identifier.json`, `common/timestamp.json`, `sdos/*.json`)
//! and the TLP 2.0 marking definitions of `oasis-open/cti-stix-common-objects`
//! (`extension-definition-specifications/tlp-2.0`). It is stricter than those schemas in three
//! ways, all on purpose: ids are lower case, the object types and the properties are a fixed list
//! (a property outside it must be named `x_onion_*`), and no value is null, an empty string, an
//! empty list or an empty object (STIX 2.1 does not allow them for optional properties).
//!
//! Builds run this on their own output before it leaves the server, so a bug here fails closed.
//! An error names an id or a property name and a fixed reason, never a value.

use std::collections::BTreeMap;

use crate::json::parse::{Value, parse};

use super::{EXTENSION_ID, MARKING_CREATED, MARKINGS};

/// Properties every object of the five types may have.
const COMMON: [&str; 7] = [
    "type",
    "spec_version",
    "id",
    "created_by_ref",
    "object_marking_refs",
    "created",
    "labels",
];

/// The labels this server puts on a note (control ENG-07). A note with any other label fails the
/// check, so a label cannot carry text.
const LABELS: [&str; 2] = ["agent_declared", "person_run"];

/// `(type, required, optional)`. `created` and `modified` are required for all but the marking
/// definition, which is checked on its own.
const TYPES: [(&str, &[&str], &[&str]); 4] = [
    ("identity", &["name", "identity_class"], &[]),
    ("report", &["name", "published", "object_refs"], &[]),
    ("note", &["content", "object_refs"], &["abstract"]),
    ("grouping", &["context", "object_refs"], &["name"]),
];

const GROUPING_CONTEXT: [&str; 3] = ["suspicious-activity", "malware-analysis", "unspecified"];

type R = Result<(), String>;

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `type--uuid`, lower case, UUID version 1 to 5, variant 1. Gives the type.
fn id_type(id: &str) -> Option<&str> {
    let (kind, uuid) = id.split_once("--")?;
    let k = kind.as_bytes();
    let kind_ok = k.len() >= 3
        && k.first().is_some_and(u8::is_ascii_lowercase)
        && k.last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && k.iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    let parts: Vec<&str> = uuid.split('-').collect();
    let uuid_ok = matches!(parts.as_slice(), [a, b, c, d, e]
        if is_hex(a, 8)
            && is_hex(b, 4)
            && is_hex(c, 4)
            && c.starts_with(['1', '2', '3', '4', '5'])
            && is_hex(d, 4)
            && d.starts_with(['8', '9', 'a', 'b'])
            && is_hex(e, 12));
    (kind_ok && uuid_ok).then_some(kind)
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`: a real date, exactly three digits of fraction, zone `Z`.
fn timestamp_ok(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 24 {
        return false;
    }
    let digits = |from: usize, to: usize| -> Option<u32> {
        let part = s.get(from..to)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se), Some(_)) = (
        digits(0, 4),
        digits(5, 7),
        digits(8, 10),
        digits(11, 13),
        digits(14, 16),
        digits(17, 19),
        digits(20, 23),
    ) else {
        return false;
    };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':')
        && b.get(19) == Some(&b'.')
        && b.get(23) == Some(&b'Z')
        && (1..=days).contains(&d)
        && h < 24
        && mi < 60
        && se < 60
}

/// No null, empty string, empty list or empty object anywhere.
fn no_empty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Str(s) => !s.is_empty(),
        Value::Arr(a) => !a.is_empty() && a.iter().all(no_empty),
        Value::Obj(o) => !o.is_empty() && o.iter().all(|(_, v)| no_empty(v)),
        _ => true,
    }
}

fn custom_name_ok(k: &str) -> bool {
    k.len() <= 250
        && k.strip_prefix("x_onion_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn str_of<'a>(o: &'a Value, key: &str) -> Option<&'a str> {
    o.get(key).and_then(Value::str)
}

fn strings(v: &Value) -> Option<Vec<&str>> {
    v.arr()?.iter().map(Value::str).collect()
}

/// The bundle is one object `{type, id, objects}` and every object passes its type's check.
pub fn check_bundle(text: &str) -> R {
    let root = parse(text).ok_or("not JSON")?;
    let Value::Obj(top) = &root else {
        return Err("bundle is not an object".into());
    };
    if top
        .iter()
        .any(|(k, _)| !matches!(k.as_str(), "type" | "id" | "objects"))
    {
        return Err("bundle has a property other than type, id and objects".into());
    }
    if str_of(&root, "type") != Some("bundle") {
        return Err("bundle type is not bundle".into());
    }
    if str_of(&root, "id").and_then(id_type) != Some("bundle") {
        return Err("bundle id is not bundle--uuid".into());
    }
    let objects = root
        .get("objects")
        .and_then(Value::arr)
        .filter(|a| !a.is_empty())
        .ok_or("bundle has no objects")?;

    let mut kinds: BTreeMap<&str, &str> = BTreeMap::new();
    for o in objects {
        let id = str_of(o, "id").ok_or("an object has no id")?;
        let kind = str_of(o, "type").ok_or_else(|| format!("{id}: no type"))?;
        if id_type(id) != Some(kind) {
            return Err(format!("{id}: id is not {kind}--uuid"));
        }
        if kinds.insert(id, kind).is_some() {
            return Err(format!("{id}: id used twice"));
        }
    }
    for o in objects {
        check_object(o, &kinds)?;
    }
    Ok(())
}

fn check_object(o: &Value, kinds: &BTreeMap<&str, &str>) -> R {
    let Value::Obj(props) = o else {
        return Err("an object is not an object".into());
    };
    let id = str_of(o, "id").unwrap_or_default();
    let kind = str_of(o, "type").unwrap_or_default();
    if kind == "marking-definition" {
        return check_marking(o, id);
    }
    let Some((_, required, optional)) = TYPES.iter().find(|(t, _, _)| *t == kind) else {
        return Err(format!("{id}: type {kind} is not one this server makes"));
    };
    if str_of(o, "spec_version") != Some("2.1") {
        return Err(format!("{id}: spec_version is not 2.1"));
    }
    for (k, v) in props {
        let known = COMMON.contains(&k.as_str())
            || k == "modified"
            || required.contains(&k.as_str())
            || optional.contains(&k.as_str());
        if !known && !custom_name_ok(k) {
            return Err(format!("{id}: property {k} is not allowed"));
        }
        if !no_empty(v) {
            return Err(format!("{id}: property {k} is null or empty"));
        }
    }
    for k in required.iter().chain(&["created", "modified"]) {
        if o.get(k).is_none() {
            return Err(format!("{id}: missing {k}"));
        }
    }
    for k in ["created", "modified"] {
        if !str_of(o, k).is_some_and(timestamp_ok) {
            return Err(format!(
                "{id}: {k} is not a millisecond timestamp ending in Z"
            ));
        }
    }
    // Both are fixed width, so the text order is the time order.
    if str_of(o, "modified") < str_of(o, "created") {
        return Err(format!("{id}: modified is before created"));
    }
    if let Some(p) = o.get("published")
        && !p.str().is_some_and(timestamp_ok)
    {
        return Err(format!(
            "{id}: published is not a millisecond timestamp ending in Z"
        ));
    }
    for k in ["name", "content", "identity_class", "abstract"] {
        if o.get(k).is_some_and(|v| v.str().is_none()) {
            return Err(format!("{id}: {k} is not a string"));
        }
    }
    if let Some(v) = o.get("labels") {
        let labels = strings(v).ok_or_else(|| format!("{id}: labels is not a list of strings"))?;
        for (i, l) in labels.iter().enumerate() {
            if !LABELS.contains(l) || labels[..i].contains(l) {
                return Err(format!(
                    "{id}: labels holds a label this server does not make or a repeat"
                ));
            }
        }
        if kind != "note" {
            return Err(format!("{id}: only a note may carry labels"));
        }
    }
    if let Some(c) = str_of(o, "context")
        && !GROUPING_CONTEXT.contains(&c)
    {
        return Err(format!("{id}: context is not in the grouping vocabulary"));
    }
    if let Some(by) = o.get("created_by_ref") {
        match by.str().and_then(|r| kinds.get(r)) {
            Some(&"identity") => {}
            _ => {
                return Err(format!(
                    "{id}: created_by_ref does not name an identity of the bundle"
                ));
            }
        }
    }
    for (key, want) in [
        ("object_marking_refs", Some("marking-definition")),
        ("object_refs", None),
    ] {
        let Some(v) = o.get(key) else { continue };
        let refs = strings(v).ok_or_else(|| format!("{id}: {key} is not a list of strings"))?;
        for r in refs {
            match (kinds.get(r), want) {
                (None, _) => {
                    return Err(format!("{id}: {key} holds an id that is not in the bundle"));
                }
                (Some(&k), Some(w)) if k != w => {
                    return Err(format!("{id}: {key} names a {k}, not a {w}"));
                }
                (Some(&"marking-definition"), None) => {
                    return Err(format!("{id}: object_refs names a marking definition"));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// A TLP 2.0 marking definition has exactly the form of the official examples.
fn check_marking(o: &Value, id: &str) -> R {
    let Value::Obj(props) = o else {
        return Err("a marking is not an object".into());
    };
    let Some((_, _, name, tlp)) = MARKINGS.iter().find(|m| m.1 == id) else {
        return Err(format!("{id}: not a TLP 2.0 marking definition id"));
    };
    if props.len() != 6 || str_of(o, "spec_version") != Some("2.1") {
        return Err(format!(
            "{id}: marking has other properties or spec_version is not 2.1"
        ));
    }
    if str_of(o, "created") != Some(MARKING_CREATED) || str_of(o, "name") != Some(name) {
        return Err(format!(
            "{id}: marking name or created differs from the TLP 2.0 definition"
        ));
    }
    let ext = o.get("extensions").and_then(|e| e.get(EXTENSION_ID));
    let one_key = matches!(o.get("extensions"), Some(Value::Obj(e)) if e.len() == 1);
    let ok = one_key
        && ext.is_some_and(|x| {
            matches!(x, Value::Obj(p) if p.len() == 2)
                && str_of(x, "extension_type") == Some("property-extension")
                && str_of(x, "tlp_2_0") == Some(tlp)
        });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{id}: marking extension differs from the TLP 2.0 definition"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timestamp_has_exactly_three_decimals_and_a_z() {
        for (s, ok) in [
            ("2001-09-09T01:46:41.000Z", true),
            ("2000-02-29T23:59:59.999Z", true),
            ("2001-09-09T01:46:41.000X", false),
            ("2001-09-09T01:46:41.000z", false),
            ("2001-09-09T01:46:41.000", false),
            ("2001-09-09T01:46:41.000Zx", false),
            ("2001-09-09T01:46:41.0000Z", false),
            ("2001-09-09T01:46:41.00Z", false),
            ("2001-09-09T01:46:41Z", false),
            ("2001-09-09 01:46:41.000Z", false),
            ("2001-09-09T01:46:41,000Z", false),
            ("2001-09-09T24:00:00.000Z", false),
            ("2001-09-09T01:60:00.000Z", false),
            ("2001-09-09T01:00:60.000Z", false),
            ("2001-00-09T01:46:41.000Z", false),
            ("2001-13-09T01:46:41.000Z", false),
            ("2001-09-00T01:46:41.000Z", false),
            ("2001-09-31T01:46:41.000Z", false),
            ("2001-02-29T01:46:41.000Z", false),
            ("1900-02-29T01:46:41.000Z", false),
            ("+001-09-09T01:46:41.000Z", false),
            ("", false),
        ] {
            assert_eq!(timestamp_ok(s), ok, "{s}");
        }
    }

    #[test]
    fn an_id_is_a_type_and_a_lower_case_uuid_of_version_1_to_5() {
        let uuid = "86a7b702-11bf-5cfe-8079-e6b3570faf44";
        assert_eq!(id_type(&format!("note--{uuid}")), Some("note"));
        assert_eq!(
            id_type(&format!("marking-definition--{uuid}")),
            Some("marking-definition")
        );
        for bad in [
            format!("note-{uuid}"),
            format!("Note--{uuid}"),
            format!("n--{uuid}"),
            format!("-note--{uuid}"),
            format!("note---{uuid}"),
            format!("--{uuid}"),
            "note--86a7b702-11bf-6cfe-8079-e6b3570faf44".to_owned(),
            "note--86a7b702-11bf-0cfe-8079-e6b3570faf44".to_owned(),
            "note--86a7b702-11bf-5cfe-7079-e6b3570faf44".to_owned(),
            "note--86A7B702-11BF-5CFE-8079-E6B3570FAF44".to_owned(),
            "note--86a7b702-11bf-5cfe-8079-e6b3570faf4".to_owned(),
            "note--86a7b70211bf5cfe8079e6b3570faf44".to_owned(),
            "note--".to_owned(),
        ] {
            assert_eq!(id_type(&bad), None, "{bad}");
        }
    }

    #[test]
    fn custom_names_need_the_prefix_and_a_small_alphabet() {
        assert!(custom_name_ok("x_onion_trust"));
        assert!(custom_name_ok("x_onion_a1_b"));
        for bad in [
            "x_onion_",
            "x_onion",
            "onion_trust",
            "x_onion_Trust",
            "x_onion_a-b",
            "x_other_a",
        ] {
            assert!(!custom_name_ok(bad), "{bad}");
        }
        assert!(!custom_name_ok(&format!("x_onion_{}", "a".repeat(250))));
    }
}
