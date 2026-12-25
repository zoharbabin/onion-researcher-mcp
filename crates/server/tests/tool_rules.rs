#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Rules that hold for every tool (control POL-05): no tool changes policy,
//! engagements, monitors or catalogs.
//!
//! A tool added later must be listed here, so its author has to decide whether
//! it is read-only.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::{A, Fake, Mcp, TempDir, html, invalid_arguments, policy};
use serde_json::json;

/// Every tool this server offers. Adding a tool fails the first test until it is added here.
const TOOLS: [&str; 7] = [
    "onion_status",
    "onion_fetch",
    "onion_verify",
    "onion_search",
    "onion_hunt",
    "onion_report",
    "onion_monitor_findings",
];

/// An input key that holds one of the banned words and is still allowed, with the reason. The
/// hunt `mode` picks one of the 14 fixed hunt modes. It is not the access mode of `policy.toml`,
/// and the engagement file decides whether the mode may run (`hunt_input_has_only_ids_and_codes`
/// in the manifest tests pins the schema to ids and codes). The monitor tool names the engagement
/// and the monitor it reads by id. It reads a log and changes neither one
/// (`monitor_findings_input_has_only_ids_and_small_numbers` pins the schema).
const ALLOWED_KEYS: [(&str, &str); 3] = [
    ("onion_hunt", "mode"),
    ("onion_monitor_findings", "engagement_id"),
    ("onion_monitor_findings", "monitor_id"),
];

#[test]
fn all_tools_are_read_only_and_non_destructive() {
    let dir = TempDir::new("rules-annotations");
    let mut s = Mcp::start(&dir.0, None);
    let tools = s.tools();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, TOOLS, "a tool was added or removed: review POL-05");
    for t in &tools {
        let name = t["name"].as_str().unwrap();
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{name}");
        assert_eq!(t["annotations"]["destructiveHint"], false, "{name}");
        // No input field can carry a policy, engagement, monitor or catalog change.
        let props = t["inputSchema"]["properties"].as_object();
        for key in props.into_iter().flat_map(|p| p.keys()) {
            for banned in [
                "policy",
                "allow",
                "mode",
                "engagement",
                "monitor",
                "catalog",
                "approve",
                "config",
            ] {
                if ALLOWED_KEYS.contains(&(name, key.as_str())) {
                    continue;
                }
                assert!(!key.contains(banned), "{name} takes {key}");
            }
        }
        assert_eq!(t["inputSchema"]["additionalProperties"], false, "{name}");
    }
    s.finish();
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        let bytes = std::fs::read(&p).unwrap();
        out.insert(p, bytes);
    }
    out
}

#[test]
fn calling_every_tool_changes_neither_policy_nor_the_config_folder() {
    let text = policy(&[A], "");
    let dir = TempDir::with_policy("rules-unchanged", &text);
    let fake = Fake::start(html("<p>page</p>"));
    let before = snapshot(&dir.0);
    let mut s = Mcp::start(&dir.0, Some(fake.addr));
    let status_before = s.call("onion_status", json!({}))["result"]["structuredContent"].clone();

    s.call("onion_verify", json!({ "address": A }));
    s.fetch(json!({ "url": format!("http://{A}/") }));
    s.fetch(json!({ "url": "http://example.com/" }));
    // Attempts to pass policy changes as arguments are refused as unknown fields.
    for args in [
        json!({ "url": format!("http://{A}/"), "allow": [A] }),
        json!({ "url": format!("http://{A}/"), "mode": "open" }),
        json!({ "url": format!("http://{A}/"), "policy": "mode = \"open\"" }),
    ] {
        let resp = s.call("onion_fetch", args);
        assert_eq!(invalid_arguments(&resp), "unknown argument", "{resp}");
    }
    let resp = s.call("onion_verify", json!({ "address": A, "allow": true }));
    assert_eq!(invalid_arguments(&resp), "unknown argument", "{resp}");
    // A report reads the trail and changes nothing. A path or a trail as an argument is refused.
    let resp = s.call("onion_report", json!({}));
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let resp = s.call("onion_report", json!({ "source": "file" }));
    assert_eq!(
        resp["result"]["isError"], true,
        "no audit-trail.log in this folder: {resp}"
    );
    for args in [
        json!({ "path": "/etc/passwd" }),
        json!({ "source": "../policy.toml" }),
        json!({ "trail": "x" }),
    ] {
        let resp = s.call("onion_report", args);
        let _ = invalid_arguments(&resp);
    }

    // The monitor tool reads a log that is not here. It refuses, and arguments that would name a
    // path, a key or a state folder are invalid.
    let resp = s.call(
        "onion_monitor_findings",
        json!({ "engagement_id": "eng-1" }),
    );
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    assert_eq!(
        resp["result"]["structuredContent"]["reason"],
        "no_engagement"
    );
    for args in [
        json!({}),
        json!({ "engagement_id": "eng-1", "path": "/etc/passwd" }),
        json!({ "engagement_id": "eng-1", "state_dir": "/state" }),
        json!({ "engagement_id": "eng-1", "key": "00" }),
    ] {
        let resp = s.call("onion_monitor_findings", args);
        let _ = invalid_arguments(&resp);
    }

    let status_after = s.call("onion_status", json!({}))["result"]["structuredContent"].clone();
    // The audit head and the budget move with a session. Policy facts must not.
    for key in ["server", "policy", "manifest_sha256"] {
        assert_eq!(status_before[key], status_after[key], "{key} changed");
    }
    assert_eq!(status_after["policy"]["allowlist_size"], 1);
    s.finish();
    assert_eq!(before, snapshot(&dir.0), "the config folder changed");
}

#[test]
fn a_declare_changes_neither_policy_nor_the_config_folder() {
    let text = policy(&[A], "");
    let dir = TempDir::with_policy("rules-declare", &text);
    std::fs::write(
        dir.0.join("engagement.toml"),
        r#"id = "eng-rules"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-3"
starts = 2020-01-01T00:00:00Z
expires = 2099-01-01T00:00:00Z
modes = ["brand_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#,
    )
    .unwrap();
    let fake = Fake::start(html("<p>page</p>"));
    let before = snapshot(&dir.0);
    let mut s = Mcp::start(&dir.0, Some(fake.addr));
    let status_before = s.call("onion_status", json!({}))["result"]["structuredContent"].clone();
    let resp = s.call(
        "onion_hunt",
        json!({
            "mode": "brand_exposure", "subject_id": "org-main",
            "declare": { "kind": "organization", "values": ["Quartz Zebra Widgets"], "why": "same_entity" }
        }),
    );
    assert_eq!(
        resp["result"]["structuredContent"]["subject_origin"], "agent_declared",
        "{resp}"
    );
    // The declare is a session subject in memory: a second server on the same folder knows
    // nothing of it, and a declare cannot name a policy, an engagement or a path.
    for extra in ["allow", "policy", "engagement", "path", "config"] {
        let resp = s.call(
            "onion_hunt",
            json!({
                "mode": "brand_exposure", "subject_id": "org-main",
                "declare": {
                    "kind": "organization", "values": ["Other Marigold Traders"],
                    "why": "same_entity", extra: "x"
                }
            }),
        );
        assert_eq!(invalid_arguments(&resp), "unknown declare key", "{resp}");
    }
    let status_after = s.call("onion_status", json!({}))["result"]["structuredContent"].clone();
    for key in ["server", "policy", "manifest_sha256"] {
        assert_eq!(status_before[key], status_after[key], "{key} changed");
    }
    s.finish();
    assert_eq!(before, snapshot(&dir.0), "the config folder changed");
    let again = Mcp::start(&dir.0, Some(fake.addr));
    let st = {
        let mut a = again;
        let st = a.call("onion_status", json!({}))["result"]["structuredContent"].clone();
        a.finish();
        st
    };
    assert_eq!(st["engagement"]["declared_left"], 25, "{st}");
    assert_eq!(
        st["engagement"]["subjects"].as_array().unwrap().len(),
        1,
        "{st}"
    );
}

/// Path forms that write, change a file or run a program. Matched as text, in code only.
const WRITE_PATHS: [&str; 10] = [
    "fs::write",
    "fs::copy",
    "fs::rename",
    "File::create",
    "File::options",
    "tokio::fs",
    "async_std::fs",
    "process::Command",
    "Command::new",
    "fs as ",
];

/// Names that write or change a file. Matched as whole words, so they also catch an imported
/// function that is called without its path.
const WRITE_WORDS: [&str; 22] = [
    "OpenOptions",
    "OpenOptionsExt",
    "DirBuilderExt",
    "FileExt",
    "chown",
    "lchown",
    "fchown",
    "DirBuilder",
    "create_new",
    "create_dir",
    "create_dir_all",
    "remove_file",
    "remove_dir",
    "remove_dir_all",
    "hard_link",
    "symlink",
    "symlink_dir",
    "symlink_file",
    "set_permissions",
    "set_len",
    "set_modified",
    "set_times",
];

/// Function names too common to ban as words. They are banned only when a `use` of `fs`
/// imports them.
const FS_IMPORTS: [&str; 3] = ["write", "copy", "rename"];

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// The source with comments and the inside of string and char literals blanked. A brace or a
/// call name in a comment or a string is not code.
fn code_only(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let blank = |ch: char| if ch == '\n' { '\n' } else { ' ' };
    while i < c.len() {
        if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c[i] == '/' && c.get(i + 1) == Some(&'*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(c[i]));
                    i += 1;
                }
            }
        } else if let Some((quote, hashes)) = raw_string_start(&c, i) {
            out.extend(std::iter::repeat_n(' ', quote - i));
            out.push('"');
            i = quote + 1;
            while i < c.len() {
                if c[i] == '"' && (1..=hashes).all(|k| c.get(i + k) == Some(&'#')) {
                    out.push('"');
                    out.extend(std::iter::repeat_n(' ', hashes));
                    i += 1 + hashes;
                    break;
                }
                out.push(blank(c[i]));
                i += 1;
            }
        } else if c[i] == '"' {
            out.push('"');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    out.push(' ');
                    i += 1;
                }
                out.push(blank(c[i]));
                i += 1;
            }
            out.push('"');
            i += 1;
        } else if c[i] == '\'' {
            // A char literal ('x' or '\n'), not a lifetime ('a).
            let end = if c.get(i + 1) == Some(&'\\') {
                (i + 2..c.len().min(i + 12)).find(|&k| c[k] == '\'')
            } else {
                (c.get(i + 2) == Some(&'\'')).then_some(i + 2)
            };
            if let Some(end) = end {
                out.push('\'');
                out.extend(std::iter::repeat_n(' ', end - i - 1));
                out.push('\'');
                i = end + 1;
            } else {
                out.push('\'');
                i += 1;
            }
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

/// At `i`, the index of the opening quote and the number of `#` of a raw string (`r"`, `r#"`,
/// `br"`), when one starts there.
fn raw_string_start(c: &[char], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_ident(c[i - 1]) {
        return None;
    }
    let mut k = i;
    if c[k] == 'b' {
        k += 1;
    }
    if c.get(k) != Some(&'r') {
        return None;
    }
    k += 1;
    let hashes = c[k..].iter().take_while(|&&h| h == '#').count();
    (c.get(k + hashes) == Some(&'"')).then_some((k + hashes, hashes))
}

/// The index just after the bracket or brace that closes the one at `open`.
fn matching(c: &[char], open: usize) -> Option<usize> {
    let (o, close) = if c[open] == '[' {
        ('[', ']')
    } else {
        ('{', '}')
    };
    let mut depth = 0usize;
    for (k, &ch) in c.iter().enumerate().skip(open) {
        if ch == o {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(k + 1);
            }
        }
    }
    None
}

/// Removes every `#[cfg(test)] mod name { ... }` (matched by braces) and `#[cfg(test)] mod
/// name;`. A `#[cfg(test)]` on any other item removes nothing: that code stays in the scan, so a
/// stray attribute cannot hide what follows it.
fn strip_test_modules(code: &str) -> String {
    let c: Vec<char> = code.chars().collect();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < c.len() {
        if c[i] == '#'
            && c.get(i + 1) == Some(&'[')
            && let Some(end) = test_module_end(&c, i)
        {
            out.push(' ');
            i = end;
            continue;
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// When the item that starts at `start` (a `#`) is a test module, the index just after it.
fn test_module_end(c: &[char], start: usize) -> Option<usize> {
    let attr_end = matching(c, start + 1)?;
    let attr: String = c[start..attr_end]
        .iter()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    if attr != "#[cfg(test)]" {
        return None;
    }
    let skip_ws = |mut k: usize| {
        while c.get(k).is_some_and(|ch| ch.is_whitespace()) {
            k += 1;
        }
        k
    };
    let mut k = skip_ws(attr_end);
    // More attributes, such as `#[path = "..."]`.
    while c.get(k) == Some(&'#') && c.get(k + 1) == Some(&'[') {
        k = skip_ws(matching(c, k + 1)?);
    }
    // An optional `pub` or `pub(crate)`.
    if c[k..].starts_with(&['p', 'u', 'b']) {
        k = skip_ws(k + 3);
        if c.get(k) == Some(&'(') {
            k = skip_ws((k..c.len()).find(|&p| c[p] == ')')? + 1);
        }
    }
    if !c[k..].starts_with(&['m', 'o', 'd']) || !c.get(k + 3).is_some_and(|ch| ch.is_whitespace()) {
        return None;
    }
    let stop = (k..c.len()).find(|&p| c[p] == ';' || c[p] == '{')?;
    if c[stop] == ';' {
        Some(stop + 1)
    } else {
        matching(c, stop)
    }
}

/// Code of a production file: no comments, no literal contents, no test modules.
fn production_part(text: &str) -> String {
    strip_test_modules(&code_only(text))
}

fn writes_files(code: &str) -> Vec<&'static str> {
    let mut hits: Vec<&'static str> = WRITE_PATHS
        .iter()
        .chain(WRITE_WORDS.iter())
        .copied()
        .filter(|w| {
            if w.chars().all(is_ident) {
                has_word(code, w)
            } else {
                code.contains(w)
            }
        })
        .collect();
    let imports_a_writer = code
        .split(';')
        .map(str::trim_start)
        .filter(|st| st.starts_with("use ") || st.starts_with("pub use "))
        .any(|st| has_word(st, "fs") && FS_IMPORTS.iter().any(|f| has_word(st, f)));
    if imports_a_writer {
        hits.push("use std::fs::{write, copy, rename}");
    }
    if renames_a_file_api(code) {
        hits.push("use of fs, File or Command under an alias");
    }
    if sets_a_write_flag(code) {
        hits.push("open flag write, append, create or truncate set to true");
    }
    hits
}

/// Names that an alias must not hide (`OpenOptions` is not here: it is banned as a word, so a
/// rename of it fails the word rule already): `use std::fs::File as F; F::create(p)` has no banned path.
const ALIASED_NAMES: [&str; 3] = ["fs", "File", "Command"];

/// A `use` that renames `fs`, `File` or `Command`, also inside a function. `use`
/// may be followed by any white space, and the names are matched as words, so a path without
/// `fs` in it (`some::reexport::File as F`) is caught too.
fn renames_a_file_api(code: &str) -> bool {
    code.match_indices("use").any(|(i, _)| {
        let before = code[..i].chars().next_back();
        let after = code[i + 3..].chars().next();
        if before.is_some_and(is_ident) || !after.is_some_and(char::is_whitespace) {
            return false;
        }
        let st = code[i..].split(';').next().unwrap_or("");
        has_word(st, "as") && ALIASED_NAMES.iter().any(|n| has_word(st, n))
    })
}

/// `.write(true)` and its kin, whatever the receiver is called. This holds even when the
/// options value came from a path the other rules do not name. Spaces and line breaks are
/// ignored. `Vec::truncate(n)` and `Write::write(buf)` take other arguments and pass.
fn sets_a_write_flag(code: &str) -> bool {
    let squeezed: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    [
        ".write(true)",
        ".append(true)",
        ".create(true)",
        ".truncate(true)",
    ]
    .iter()
    .any(|f| squeezed.contains(f))
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// What the scan reports for a production file with this text.
fn scan(text: &str) -> Vec<&'static str> {
    writes_files(&production_part(text))
}

#[test]
fn the_write_detector_catches_known_bad_text() {
    for bad in [
        "std::fs::write(p, b)",
        "File::create(p)",
        "std::fs::OpenOptions::new()",
        "fs::create_dir_all(p)",
        "fs::remove_file(p)",
        "tokio::fs::write(p, b)",
        // Evasions that the first version of the scan missed.
        "File::options().append(true).create(true).open(p)",
        "std::fs::hard_link(a, b)",
        "std::os::unix::fs::symlink(a, b)",
        "use std::os::unix::fs::OpenOptionsExt;",
        "use std::os::unix::fs::FileExt;",
        "std::os::unix::fs::chown(p, a, b)",
        "use std::os::unix::fs::DirBuilderExt;",
        "std::process::Command::new(\"rm\")",
        "f.set_len(0)",
        "use std::fs::{write};\nwrite(p, b);",
        "use std::fs::copy;",
        "use std::fs as f;",
        "fs::remove_dir_all(p)",
        "std::fs::DirBuilder::new()",
    ] {
        assert!(!scan(bad).is_empty(), "missed {bad}");
    }
    assert!(scan("std::fs::read(p)").is_empty());
    assert!(scan("File::open(p)").is_empty());
    // Read-only parts of the unix extensions are fine.
    assert!(scan("use std::os::unix::fs::{MetadataExt, PermissionsExt};").is_empty());
    assert!(scan("use std::fs::{self, File};\nfs::read(p)").is_empty());
    assert!(scan("out.write(b); io::copy(a, b); s.rename_all();").is_empty());
}

#[test]
fn the_open_scan_rejects_every_write_open_and_accepts_a_read_open() {
    // Known-false cases for the read-only rule on `File` opens (control DAT-01, invariant 10).
    // `OpenOptions` is banned by name even for `.read(true)`: no MCP file needs it, so there is
    // no read-only exception to keep safe.
    for (bad, why) in [
        (
            "std::fs::OpenOptions::new().write(true).open(p)",
            "write(true)",
        ),
        (
            "std::fs::OpenOptions::new().append(true).open(p)",
            "append(true)",
        ),
        (
            "std::fs::OpenOptions::new().create(true).open(p)",
            "create(true)",
        ),
        (
            "std::fs::OpenOptions::new().truncate(true).open(p)",
            "truncate(true)",
        ),
        ("std::fs::File::create(p)", "File::create"),
        ("std::fs::write(p, b)", "fs::write"),
        (
            "use std::fs::OpenOptions as O;\nO::new().read(true)",
            "OpenOptions under an alias",
        ),
        (
            "use std::fs::{OpenOptions as O};",
            "OpenOptions alias in braces",
        ),
        (
            "use std::fs::File as F;\nF::create(p)",
            "File under an alias",
        ),
        (
            "use std::fs::{self as f};\nf::write(p, b)",
            "fs renamed through self",
        ),
        (
            "fn go() { use std::fs::File as F; F::create(p) }",
            "alias inside a function",
        ),
        ("use std::process::Command as C;", "Command under an alias"),
        (
            "use std::process::{Command as C};",
            "Command alias in braces",
        ),
        (
            "use some::reexport::File as F;",
            "File alias with no fs in the path",
        ),
        (
            "use some::reexport::OpenOptions as O;",
            "OpenOptions alias with no fs in the path",
        ),
        ("use\tstd::fs::File as F;", "tab after use"),
        ("use\nstd::fs::File as F;", "line break after use"),
        (
            "fn go() {\n    use\n        std::fs::File as F;\n}",
            "line break inside a function",
        ),
        (
            "std::fs::File::options().write(true).open(p)",
            "File::options with write",
        ),
        (
            "let o = opts();\no.write(true);",
            "flag on a value from elsewhere",
        ),
        ("o . append( true )", "flag with spaces"),
        ("o\n    .create(true)", "flag on the next line"),
        ("o.truncate(true)", "truncate(true)"),
    ] {
        assert!(!scan(bad).is_empty(), "missed {why}: {bad}");
    }
    for (fine, why) in [
        ("std::fs::File::open(p)", "File::open"),
        ("use std::fs::File;\nFile::open(p)", "imported File::open"),
        (
            "let f = std::fs::File::open(p)?; f.take(9).read_to_end(&mut b)",
            "bounded read",
        ),
        (
            "v.truncate(n); out.write(buf); out.write_all(b)",
            "other write and truncate calls",
        ),
        (
            "use std::os::unix::fs::MetadataExt;",
            "read-only unix extension",
        ),
        ("use std::io::Read as _;", "unrelated alias"),
        (
            "use std::collections::HashMap as M;",
            "alias of an unrelated name",
        ),
        ("let used = 1; reuse as x;", "use inside a longer word"),
    ] {
        assert!(scan(fine).is_empty(), "flagged {why}: {fine}");
    }
    // The rule is not met by luck: `OpenOptions::new().read(true)` is rejected as well.
    assert!(!scan("std::fs::OpenOptions::new().read(true).open(p)").is_empty());
}

#[test]
fn files_that_open_a_file_are_scanned_and_open_it_to_read() {
    // Some of the MCP-side files that open a file (not all of them). Each must stay in the scan
    // (not in `WRITER_FILES`), call `File::open` and nothing that writes. The scan itself
    // walks every source file. This list only pins these files, so none is exempted by mistake.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for f in [
        "server/src/report_tool.rs",
        "server/src/catalogs.rs",
        "server/src/denylist.rs",
        "server/src/audit_verify.rs",
    ] {
        assert!(
            !WRITER_FILES.contains(&f),
            "{f} is exempt from the write rule"
        );
        let text = std::fs::read_to_string(crates.join(f)).unwrap();
        let code = production_part(&text);
        assert!(code.contains("File::open"), "{f} no longer opens a file");
        assert!(
            writes_files(&code).is_empty(),
            "{f} calls {:?}",
            writes_files(&code)
        );
    }
}

#[test]
fn a_cfg_test_attribute_on_a_plain_item_does_not_hide_what_follows() {
    // The first scan cut the file at the first `#[cfg(test)]`, whatever it marked.
    let text = "#[cfg(test)]\nconst _T: () = ();\nfn go() { std::fs::write(p, b); fs::remove_dir_all(p); }";
    assert!(scan(text).contains(&"fs::write"));
    assert!(scan(text).contains(&"remove_dir_all"));
    let on_fn = "#[cfg(test)]\nfn helper() {}\nfn go() { fs::remove_file(p); }";
    assert!(scan(on_fn).contains(&"remove_file"));
    // Only a whole test module is cut. A single test-only function stays in the scan, so the
    // rule stays simple: move such a helper into a test module.
    let helper = "#[cfg(test)]\nfn helper() { fs::write(p, b); }";
    assert_eq!(scan(helper), vec!["fs::write"]);
    let import = "#[cfg(test)]\nuse std::fs::copy;";
    assert!(!scan(import).is_empty());
}

#[test]
fn test_modules_are_cut_by_brace_matching_and_code_after_them_is_scanned() {
    // Writes inside a test module are fine.
    let inside = "#[cfg(test)]\nmod tests { fn t() { std::fs::write(p, b); } }";
    assert!(scan(inside).is_empty());
    let semicolon = "#[cfg(test)]\n#[path = \"x_tests.rs\"]\nmod tests;";
    assert!(scan(semicolon).is_empty());
    // Writes after it are not. Braces in strings, chars and comments do not end the module early.
    let after = "#[cfg(test)]\nmod tests {\n const S: &str = \"}\";\n const C: char = '}';\n // }\n /* } */\n const R: &str = r#\"} \"}\"#;\n fn t() { fs::write(p, b); }\n}\nfn go() { fs::remove_file(p); }";
    assert_eq!(scan(after), vec!["remove_file"]);
    let nested = "#[cfg(test)]\nmod tests { mod inner { fn t() { fs::write(p, b); } } }\nfn go() { File::create(p); }";
    assert_eq!(scan(nested), vec!["File::create"]);
    // `pub(crate)` and a loose layout.
    let spaced = "#[cfg( test )]\npub(crate) mod t {\n fn t() { fs::write(p, b); }\n}\nfn go() { OpenOptions::new(); }";
    assert_eq!(scan(spaced), vec!["OpenOptions"]);
}

#[test]
fn comments_and_literals_are_not_code() {
    for fine in [
        "// fs::write(p, b)",
        "/* fs::remove_file(p) /* nested */ OpenOptions */",
        "/// Uses `create_new` for the salt.",
        "let s = \"fs::write remove_file OpenOptions\";",
        "let s = r#\"File::create(p)\"#;",
        "let b = b\"set_len\";",
        "let s = \"quote \\\" fs::write\";",
    ] {
        assert!(scan(fine).is_empty(), "flagged {fine}");
    }
    // A lifetime is not a char literal, so code after it is still code.
    assert_eq!(
        scan("fn f<'a>(x: &'a str) { fs::write(p, b); }"),
        vec!["fs::write"]
    );
}

#[test]
fn production_code_never_writes_a_file() {
    // Invariant 10: the MCP server writes nothing to disk. Test modules are cut off.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for name in ["core", "net", "server"] {
        rust_sources(&crates.join(name).join("src"), &mut files);
    }
    assert!(files.len() >= 10, "scan found too few files");
    for path in files {
        if WRITER_FILES.iter().any(|f| path.ends_with(f)) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let hits = writes_files(&production_part(&text));
        assert!(hits.is_empty(), "{} calls {hits:?}", path.display());
    }
}

/// The files that may write. The state store of the `watch` container (plan 12): the MCP server
/// never names its type (`state_store_writer_is_named_only_here` in `source_rules.rs`), and
/// `compose.yaml` mounts the volume read-only for `mcp` (P5-4). And `net_serve.rs`, the `net`
/// service (P7-1): it removes a stale socket of its own before it binds. It writes no data, and
/// `net_serve_only_removes_a_stale_socket` limits it to that one call.
const WRITER_FILES: [&str; 2] = ["server/src/state_writer.rs", "server/src/net_serve.rs"];

#[test]
fn net_serve_only_removes_a_stale_socket() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = std::fs::read_to_string(crates.join("server/src/net_serve.rs")).unwrap();
    assert_eq!(writes_files(&production_part(&text)), vec!["remove_file"]);
    // The same text with one more write call is caught by the same scan.
    let more = format!(
        "{}\nfn x() {{ std::fs::write(p, b); }}",
        production_part(&text)
    );
    assert_eq!(writes_files(&more), vec!["fs::write", "remove_file"]);
}

#[test]
fn only_the_listed_writers_are_exempt_from_the_write_rule() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for f in WRITER_FILES {
        let text = std::fs::read_to_string(crates.join(f)).unwrap();
        assert!(
            !writes_files(&production_part(&text)).is_empty(),
            "{f} no longer writes: drop the exemption"
        );
    }
    // The reader file is not exempt and must stay clean.
    let reader = std::fs::read_to_string(crates.join("server/src/state_store.rs")).unwrap();
    assert!(writes_files(&production_part(&reader)).is_empty());
}
