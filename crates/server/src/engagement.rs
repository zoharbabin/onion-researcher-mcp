//! The engagement file, read once at start (plan 8.2, controls ENG-01 and ENG-02).
//!
//! `<config>/engagement.toml` is mounted read-only. The server reads it once and never writes it
//! (invariant 10). A tool cannot change it (invariant 18): `onion_hunt` takes a subject id and,
//! optionally, a `declare` object. A declared subject lives in memory for the session
//! ([`crate::session_scope`]) and never touches this file.
//!
//! | Case | State | What `onion_hunt` does |
//! |---|---|---|
//! | no file | `absent` | refuses every hunt with `refused_scope`, reason `no_engagement` |
//! | file unreadable, too big, or not valid | `invalid` with a fixed code | refuses every hunt with reason `engagement_invalid` |
//! | file valid | `loaded` | checks scope, dates, mode, subject and intent on every call |
//!
//! A bad file does not stop the server: the other tools do not need it. The start prints one line
//! with the fixed code and, for a parse error, the field path and line number the parser gives
//! (never text from the file), and `onion_status` shows the state.

use std::path::Path;

use onion_researcher_core::audit::Digest;
use onion_researcher_core::engagement::{
    Engagement, HuntMode, MAX_FILE_BYTES, Origin, SubjectKey, Validity,
};
use onion_researcher_core::hunt::modes_for_subject;
use onion_researcher_core::report::MAX_LIST;
use onion_researcher_core::sanitize::sanitize_without_blobs;
use serde_json::{Value, json};

use crate::catalogs::{ReadFail, read_capped};
use crate::hex::random_array;
use crate::monitor_tool::key_file_from_env;

/// `onion_status` warns when less than this is left of the window, so the operator can renew
/// before hunts and monitors stop.
const EXPIRES_SOON_SECS: u64 = 14 * 86_400;
const WARN_EXPIRES_SOON: &str = "engagement_expires_soon";
use crate::session_scope::SessionKeys;
use crate::state_store::load_root_key;

/// The file name under the config folder.
pub const FILE: &str = "engagement.toml";

/// What the server knows about its engagement.
#[derive(Debug)]
pub enum EngagementState {
    Absent,
    /// A fixed code, and the field path and line the parser reported. Neither holds file text.
    Invalid {
        code: &'static str,
        at: String,
    },
    Loaded(Box<Engagement>),
}

/// The code of [`EngagementState::Invalid`] as a start refusal prints it, with one
/// `engagement_` prefix. Codes of the parser have it, codes of the loader do not.
pub fn engagement_code(code: &str) -> String {
    let bare = code.strip_prefix("engagement_").unwrap_or(code);
    format!("engagement_{bare}")
}

/// The key of the opaque subject ids: derived from the state key, so the ids are the same in
/// every run and in `mcp` and `watch`. With no readable state key it is random bytes for this
/// start, and the ids differ per start (the status says so). Never an error: the engagement
/// loads either way. `None` only if the system gives no random bytes.
pub fn subject_key(key_file: &Path) -> Option<SubjectKey> {
    subject_key_stable(key_file).or_else(|| random_array::<32>().ok().map(SubjectKey::per_start))
}

/// The stable key from the state key file, or `None` when it cannot be read.
pub fn subject_key_stable(key_file: &Path) -> Option<SubjectKey> {
    load_root_key(key_file)
        .ok()
        .and_then(|root| SubjectKey::from_root(&root))
}

impl EngagementState {
    /// Reads `engagement.toml` of `config_dir`. The ids of its subjects are keyed by the state
    /// key file (`ONION_STATE_KEY_FILE`, else `state.key` in `config_dir`), see [`subject_key`].
    pub fn load(config_dir: &Path) -> Self {
        match subject_key(&key_file_from_env(config_dir)) {
            Some(key) => Self::load_with(config_dir, &key),
            // The audit log needs the same source at start, so the server cannot get here.
            None => Self::Invalid {
                code: "no_random_bytes",
                at: String::new(),
            },
        }
    }

    /// As [`EngagementState::load`], and the keys of the session that made the ids, so a declare
    /// of this session makes ids with the same key. `None` for the keys only if the system gives
    /// no random bytes, and then the state is invalid.
    pub fn load_session(config_dir: &Path) -> (Self, Option<SessionKeys>) {
        match SessionKeys::load(&key_file_from_env(config_dir)) {
            Some(keys) => (Self::load_with(config_dir, &keys.subject), Some(keys)),
            None => (
                Self::Invalid {
                    code: "no_random_bytes",
                    at: String::new(),
                },
                None,
            ),
        }
    }

    /// As [`EngagementState::load`], with the key of the subject ids given.
    pub fn load_with(config_dir: &Path, key: &SubjectKey) -> Self {
        let bytes = match read_capped(&config_dir.join(FILE), MAX_FILE_BYTES) {
            Ok(b) => b,
            Err(ReadFail::Missing) => return Self::Absent,
            Err(ReadFail::TooLarge) => {
                return Self::Invalid {
                    code: "too_large",
                    at: String::new(),
                };
            }
            Err(ReadFail::Other) => {
                return Self::Invalid {
                    code: "unreadable",
                    at: String::new(),
                };
            }
        };
        match Engagement::parse(&bytes, key) {
            Ok(e) => Self::Loaded(Box::new(e)),
            Err(e) => Self::Invalid {
                code: e.code(),
                at: match e.line() {
                    Some(line) if !e.path().is_empty() => format!("{} line {line}", e.path()),
                    Some(line) => format!("line {line}"),
                    None => e.path().to_owned(),
                },
            },
        }
    }

    pub fn engagement(&self) -> Option<&Engagement> {
        match self {
            Self::Loaded(e) => Some(e),
            _ => None,
        }
    }

    /// SHA-256 of the file bytes, for the config binding of the audit trail.
    pub fn file_hash(&self) -> Option<Digest> {
        self.engagement().map(Engagement::file_hash)
    }

    /// One line for stderr at start, or `None` when there is nothing to say.
    pub fn startup_notice(&self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Invalid { code, at } if at.is_empty() => {
                Some(format!("engagement.toml not loaded: {code}"))
            }
            Self::Invalid { code, at } => {
                Some(format!("engagement.toml not loaded: {code} at {at}"))
            }
            Self::Loaded(_) => None,
        }
    }

    /// [`EngagementState::status_json_with`] for a session that declared nothing and has the
    /// full room of a fresh one. Used where no session exists.
    pub fn status_json(&self, now: u64) -> Value {
        self.status_json_with(now, &DeclaredView::default())
    }

    /// The `engagement` object of `onion_status`. Ids, dates, hunt mode codes, subject kinds and
    /// counts only: no term, no owner, no approver, no basis text, no subject label.
    ///
    /// `subjects` lists at most [`MAX_LIST`] subjects as `{id, kind, modes, origin}`, the file's
    /// first and then the declared ones, so a caller that used a wrong id can read the right one.
    /// The id is the opaque one. `subjects_not_listed` counts the rest. `declared_left` is how
    /// many more subjects a declare could add now. `warnings` holds fixed codes about the ids and
    /// the end of the window.
    pub fn status_json_with(&self, now: u64, declared: &DeclaredView) -> Value {
        let Some(e) = self.engagement() else {
            let (state, error) = match self {
                Self::Invalid { code, .. } => ("invalid", json!(code)),
                _ => ("absent", Value::Null),
            };
            return json!({
                "state": state,
                "error": error,
                "id": null,
                "sha256": null,
                "validity": null,
                "expires_in_secs": null,
                "purpose": null,
                "modes": [],
                "subjects": [],
                "subjects_not_listed": 0,
                "declared_left": 0,
                "warnings": [],
            });
        };
        let mut warnings = e.id_warnings();
        let (validity, expires_in) = match e.check(now) {
            Validity::Active { expires_in_secs } => {
                if expires_in_secs < EXPIRES_SOON_SECS {
                    warnings.push(WARN_EXPIRES_SOON);
                }
                ("active", json!(expires_in_secs))
            }
            Validity::NotStarted { .. } => ("not_started", Value::Null),
            Validity::Expired { .. } => ("expired", Value::Null),
        };
        let (subjects, not_listed) = list_subjects(e, &declared.entries);
        json!({
            "state": "loaded",
            "error": null,
            "id": e.id(),
            "sha256": e.file_hash().to_hex(),
            "validity": validity,
            "expires_in_secs": expires_in,
            "purpose": e.purpose().code(),
            "modes": e.modes().iter().map(|m: &HuntMode| m.code()).collect::<Vec<_>>(),
            "subjects": subjects,
            "subjects_not_listed": not_listed,
            "declared_left": declared.left.unwrap_or_else(|| fresh_room(e)),
            "warnings": warnings,
        })
    }
}

/// What a session adds to the status: its declared subjects, as they are listed, and the room.
#[derive(Debug, Default)]
pub struct DeclaredView {
    pub entries: Vec<Value>,
    /// `None` when there is no session: the room of a fresh one.
    pub left: Option<usize>,
}

/// The room of a session that declared nothing: the smaller of the two caps, or 0 when the
/// engagement turns declares off.
fn fresh_room(e: &Engagement) -> usize {
    let scope = e.agent_scope();
    if scope.enabled() {
        scope.max_subjects().min(scope.max_per_24h()) as usize
    } else {
        0
    }
}

/// The listed subjects and the count the cap left out. Each entry is a validated id, the code of
/// a kind, the codes of modes and where the subject came from.
fn list_subjects(e: &Engagement, declared: &[Value]) -> (Vec<Value>, usize) {
    let list: Vec<Value> = e
        .subjects()
        .iter()
        .map(|s| {
            json!({
                "id": s.id(),
                "kind": s.kind().code(),
                "modes": modes_for_subject(e, s).iter().map(|m| m.code()).collect::<Vec<_>>(),
                "origin": Origin::Engagement.code(),
            })
        })
        .chain(declared.iter().cloned())
        .collect();
    let total = list.len();
    seal_list(list.into_iter().take(MAX_LIST).collect(), total)
}

/// The list passes the output sanitizer as one text. A list that it would change is dropped whole
/// and counted as not listed: nothing that is not an id or a code reaches the caller.
fn seal_list(list: Vec<Value>, total: usize) -> (Vec<Value>, usize) {
    let sealed = serde_json::to_string(&list)
        .ok()
        .map(|text| sanitize_without_blobs(&text).text)
        .and_then(|clean| serde_json::from_str::<Vec<Value>>(&clean).ok())
        .filter(|clean| *clean == list);
    match sealed {
        Some(list) => {
            let not_listed = total.saturating_sub(list.len());
            (list, not_listed)
        }
        None => (Vec::new(), total),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `s-` and 10 lower case hex characters.
    fn is_opaque(id: &str) -> bool {
        id.len() == 12
            && id.starts_with("s-")
            && id[2..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn dir_with(name: &str, content: Option<&[u8]>) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("onion-engagement-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(c) = content {
            std::fs::write(dir.join(FILE), c).unwrap();
        }
        dir
    }

    const GOOD: &str = r#"
id = "eng-1"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "own_org_threat_intel"
basis = "Ticket EXAMPLE-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["brand_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#;

    #[test]
    fn no_file_is_absent_and_a_good_file_loads() {
        let d = dir_with("absent", None);
        assert!(matches!(EngagementState::load(&d), EngagementState::Absent));
        assert_eq!(EngagementState::load(&d).status_json(0)["state"], "absent");
        let d = dir_with("good", Some(GOOD.as_bytes()));
        let s = EngagementState::load(&d);
        let v = s.status_json(1_800_000_000);
        assert_eq!(v["state"], "loaded");
        assert_eq!(v["id"], "eng-1");
        assert_eq!(v["validity"], "active");
        assert_eq!(v["modes"], json!(["brand_exposure"]));
        assert!(s.file_hash().is_some());
        let text = v.to_string();
        for private in ["Example Corp", "owner@example.com", "EXAMPLE-1"] {
            assert!(!text.contains(private), "{private}");
        }
        let _ = std::fs::remove_dir_all(d);
    }

    // Known-false: a bad file is never "loaded", and its code holds no file text.
    #[test]
    fn a_bad_file_is_invalid_with_a_fixed_code_and_no_text() {
        let secret = "Secret Corp Name";
        for (name, bytes) in [
            ("junk", format!("this is not toml {secret}").into_bytes()),
            (
                "unknown",
                format!("{GOOD}\nextra_key = \"{secret}\"\n").into_bytes(),
            ),
            ("binary", vec![0xff, 0xfe, 0x00]),
            ("big", vec![b'#'; MAX_FILE_BYTES + 1]),
        ] {
            let d = dir_with(name, Some(&bytes));
            let s = EngagementState::load(&d);
            let v = s.status_json(0);
            assert_eq!(v["state"], "invalid", "{name}");
            assert!(v["error"].is_string(), "{name}");
            assert!(!v.to_string().contains(secret), "{name}");
            assert!(!s.startup_notice().unwrap_or_default().contains(secret));
            assert!(s.engagement().is_none() && s.file_hash().is_none());
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn expired_and_not_started_say_so_without_a_countdown() {
        let d = dir_with("dates", Some(GOOD.as_bytes()));
        let s = EngagementState::load(&d);
        assert_eq!(s.status_json(1_000)["validity"], "not_started");
        assert_eq!(s.status_json(2_000_000_000)["validity"], "expired");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn an_engagement_near_its_end_is_warned_and_no_other() {
        let d = dir_with("soon", Some(GOOD.as_bytes()));
        let s = EngagementState::load(&d);
        // 2027-04-01T00:00:00Z, the `expires` of the file.
        let end: u64 = 1_806_537_600;
        for (now, validity, warned) in [
            (end - EXPIRES_SOON_SECS - 1, "active", false),
            (end - EXPIRES_SOON_SECS, "active", false),
            (end - EXPIRES_SOON_SECS + 1, "active", true),
            (end - 1, "active", true),
            (end, "expired", false),
            (1_000, "not_started", false),
        ] {
            let v = s.status_json(now);
            assert_eq!(v["validity"], validity, "{now}");
            let listed = v["warnings"].as_array().unwrap();
            assert_eq!(
                listed.contains(&json!(WARN_EXPIRES_SOON)),
                warned,
                "{now}: {listed:?}"
            );
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_list_that_the_sanitizer_would_change_is_dropped_and_counted() {
        let clean = vec![json!({ "id": "s-001", "kind": "brand", "modes": ["brand_exposure"] })];
        assert_eq!(seal_list(clean.clone(), 3), (clean, 2));
        // Known-false: an id with a zero-width character or markup is not passed on.
        for bad in ["s\u{200b}-001", "<b>s-001</b>", "s-001\u{202e}"] {
            let list = vec![json!({ "id": bad, "kind": "brand", "modes": [] })];
            assert_eq!(seal_list(list, 4), (Vec::new(), 4), "{bad:?}");
        }
    }

    const MANY: &str = r#"
id = "eng-1"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "own_org_threat_intel"
basis = "Ticket EXAMPLE-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["brand_exposure", "clone_hunt"]
"#;

    #[test]
    fn the_list_stops_at_the_cap_and_counts_the_rest() {
        let mut text = MANY.to_owned();
        for i in 0..MAX_LIST + 7 {
            text.push_str(&format!(
                "\n[[subject]]\nid = \"s-{i:03}\"\nkind = \"brand\"\nnames = [\"Quartz Zebra {i:03}\"]\n"
            ));
        }
        let d = dir_with("many", Some(text.as_bytes()));
        let v = EngagementState::load(&d).status_json(1_800_000_000);
        let list = v["subjects"].as_array().unwrap();
        assert_eq!(list.len(), MAX_LIST);
        assert_eq!(v["subjects_not_listed"], 7);
        // The ids are opaque: none is the label of the file.
        for (i, item) in list.iter().enumerate() {
            let id = item["id"].as_str().unwrap();
            assert!(is_opaque(id), "{id}");
            assert_ne!(id, format!("s-{i:03}"));
        }
        assert_eq!(list[0]["modes"], json!(["brand_exposure", "clone_hunt"]));
        assert!(!v.to_string().contains("Quartz Zebra"));
        // The cap is the one of the report.
        assert_eq!(MAX_LIST, 50);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn absent_and_invalid_have_an_empty_list() {
        let d = dir_with("none", None);
        let v = EngagementState::load(&d).status_json(0);
        assert_eq!(
            (&v["subjects"], &v["subjects_not_listed"]),
            (&json!([]), &json!(0))
        );
        let d = dir_with("junk-list", Some(b"not toml"));
        let v = EngagementState::load(&d).status_json(0);
        assert_eq!(v["state"], "invalid");
        assert_eq!(
            (&v["subjects"], &v["subjects_not_listed"]),
            (&json!([]), &json!(0))
        );
    }

    // ------------------------------------------------------------ opaque ids

    fn key_file(dir: &std::path::Path, name: &str, hex_byte: char) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("{}\n", hex_byte.to_string().repeat(64))).unwrap();
        path
    }

    fn first_id(v: &Value) -> String {
        v["subjects"][0]["id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn the_status_shows_the_opaque_id_and_never_the_label() {
        let d = dir_with("opaque", Some(GOOD.as_bytes()));
        let key = subject_key_stable(&key_file(&d, "k1", 'a')).unwrap();
        let v = EngagementState::load_with(&d, &key).status_json(1_800_000_000);
        let id = first_id(&v);
        assert!(is_opaque(&id), "{id}");
        let text = v.to_string();
        // Known-false: the label of the file is never shown.
        for private in ["org-main", "Example Corp"] {
            assert!(!text.contains(private), "{private}");
        }
        assert_eq!(v["warnings"], json!([]));
        // The label and the id reach the same subject.
        let s = EngagementState::load_with(&d, &key);
        let e = s.engagement().unwrap();
        assert_eq!(e.subject("org-main").unwrap().id(), id);
        assert_eq!(e.subject(&id).unwrap().label(), "org-main");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn the_same_state_key_gives_the_same_ids_in_every_run_and_another_key_does_not() {
        let d = dir_with("stable", Some(GOOD.as_bytes()));
        let a = key_file(&d, "ka", 'a');
        let b = key_file(&d, "kb", 'b');
        let ids = |f: &std::path::Path| {
            let key = subject_key(f).unwrap();
            assert!(key.is_stable());
            first_id(&EngagementState::load_with(&d, &key).status_json(1_800_000_000))
        };
        assert_eq!(ids(&a), ids(&a));
        // Known-false: a key that is ignored gives the same id for both.
        assert_ne!(ids(&a), ids(&b));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn with_no_readable_key_the_ids_are_random_per_start_and_the_status_says_so() {
        let d = dir_with("random", Some(GOOD.as_bytes()));
        let missing = d.join("no-such-key");
        let junk = d.join("junk");
        std::fs::write(&junk, "not a key").unwrap();
        for file in [&missing, &junk] {
            assert!(subject_key_stable(file).is_none());
            let one = subject_key(file).unwrap();
            let two = subject_key(file).unwrap();
            assert!(!one.is_stable());
            let a = EngagementState::load_with(&d, &one).status_json(1_800_000_000);
            let b = EngagementState::load_with(&d, &two).status_json(1_800_000_000);
            // The engagement loads and lists its subject. The warning is a fixed code.
            assert_eq!(a["state"], "loaded");
            assert_eq!(a["warnings"], json!(["subject_ids_change_on_restart"]));
            assert!(is_opaque(&first_id(&a)));
            assert_ne!(first_id(&a), first_id(&b));
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_label_like_a_term_is_a_fixed_code_in_the_status_and_loads() {
        let text = GOOD.replace("org-main", "example-corp");
        let d = dir_with("like-term", Some(text.as_bytes()));
        let key = subject_key_stable(&key_file(&d, "k", 'c')).unwrap();
        let v = EngagementState::load_with(&d, &key).status_json(1_800_000_000);
        assert_eq!(v["state"], "loaded");
        assert_eq!(v["warnings"], json!(["subject_label_like_term"]));
        assert!(!v.to_string().contains("example-corp"));
        assert!(!v.to_string().contains("Example Corp"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn absent_and_invalid_have_no_warnings() {
        let d = dir_with("nowarn", None);
        assert_eq!(
            EngagementState::load(&d).status_json(0)["warnings"],
            json!([])
        );
        let d = dir_with("nowarn-bad", Some(b"not toml"));
        assert_eq!(
            EngagementState::load(&d).status_json(0)["warnings"],
            json!([])
        );
    }
}
