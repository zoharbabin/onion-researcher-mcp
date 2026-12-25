//! LLM-13: every call that frames network text names its `source=` code. `frame` and `frame_opt`
//! take a `Source`, so a call without one does not compile. This test adds a source scan, so a
//! wrapper that hides the argument (the way `framed` passes it on) is found too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// A call is the name, qualified or not, so `frame(` also finds `frame::frame(` and a bare use.
const CALLS: [&str; 3] = ["frame(", "frame_opt(", "framed("];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The calls of `src` that frame text, each as the text from the name to the matching `)`.
/// A call whose name is the definition (`fn framed(`) is skipped.
fn calls(src: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for name in CALLS {
        for (at, _) in src.match_indices(name) {
            let before = src[..at].trim_end();
            let prev = src[..at].chars().next_back();
            // A definition, a longer name (`to_json_framed(`) or a method (`body.frame()`).
            if before.ends_with("fn")
                || prev.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
            {
                continue;
            }
            let mut depth = 0usize;
            let mut end = None;
            for (i, c) in src[at..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(at + i + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            found.push(&src[at..end.unwrap_or(src.len())]);
        }
    }
    found
}

#[test]
fn a_call_site_cannot_frame_text_without_a_source_code() {
    // Known-false: the scan finds a call with no code, a call with a plain string and a call in
    // a wrapper, and passes a call that names a `Source`.
    let bad = [
        "let b = frame::frame(&text, nonce)?;",
        "let b = frame::frame_opt(&text, nonce, \"title\")?;",
        "crate::fetch_tool::framed(p, nonce)?",
        "let b = frame(&text, nonce)?;",
        "let b = frame_opt(&text, nonce, source)?;",
        "let b = frame::frame(&text, nonce, source)?;",
    ];
    for src in bad {
        assert!(
            calls(src).iter().all(|c| !c.contains("Source::")) && !calls(src).is_empty(),
            "{src}"
        );
    }
    assert!(
        calls("fn framed(text: &str, source: Source) {}\nframe::frame(&t, n, Source::Title)?")
            .iter()
            .all(|c| c.contains("Source::"))
    );
    assert!(calls("let n = body.frame().await;\nx.to_json_framed(&n)?").is_empty());

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in ["core", "net", "server"] {
        rust_files(&root.join(krate).join("src"), &mut files);
    }
    let mut seen = 0;
    for f in files {
        // The module that defines `frame` and its own tests.
        if f.ends_with("core/src/frame.rs") {
            continue;
        }
        let src = fs::read_to_string(&f).unwrap();
        for c in calls(&src) {
            seen += 1;
            // One wrapper passes the code on: `framed` of the fetch tool.
            let passes_on = f.ends_with("server/src/fetch_tool.rs") && c.ends_with(", source)");
            assert!(
                c.contains("Source::") || passes_on,
                "{}: a framing call without a source code: {c}",
                f.display()
            );
        }
    }
    // The call sites of design (f) exist: the scan reads them, so it did not go quiet.
    assert!(seen >= 12, "{seen}");
}
