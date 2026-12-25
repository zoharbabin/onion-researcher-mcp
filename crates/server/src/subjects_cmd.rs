//! `subjects`: the operator's view of the opaque subject ids. Read only.
//!
//! ```text
//! onion-researcher-mcp subjects
//! ```
//!
//! Prints one line per subject of `engagement.toml`, in file order, tab separated: the opaque
//! id, the kind, the label and a note. The label is the operator's own `id` of the file (or `-`
//! when the subject has none). The note is `label_like_term` when the label equals or holds one
//! of the subject's terms (such a label is no name for a hunt), else `-`.
//!
//! This is for a person at a terminal. The label is the operator's own text, so the output must
//! not be pasted into a model, and no tool, log line or result carries it. The ids are keyed by
//! the state key. Without a readable key file they would differ from the ids of the running
//! server, so the command refuses instead of printing others.
//!
//! | Exit | Meaning |
//! |---|---|
//! | 0 | The list was printed. |
//! | 1 | No readable state key, no engagement file, or the file is not valid. A fixed code is printed. |
//! | 2 | Bad usage. |
//!
//! # `subjects promote`
//!
//! ```text
//! onion-researcher-mcp subjects promote [<file>|-]
//! ```
//!
//! Reads an audit trail (a file, or stdin; lines that are not audit lines are skipped), opens the
//! sealed copy of every `subject_declared` line with the state key (task P8-11) and prints one
//! `[[subject]]` block per declared subject, for the operator to review and paste into
//! `engagement.toml`. The same terms in the same lists give the same subject id. A person needs a
//! `person_basis` that the operator sets.
//!
//! This prints the values an agent declared. It is for a person at a terminal: never paste the
//! output into a model. It does not check the hash chain (use `audit-verify`): each copy is bound
//! to its own session, subject id and chain position, so a copy that was moved or changed does
//! not open. The first copy that does not open stops the command with no output on stdout.
//!
//! | Exit | Meaning |
//! |---|---|
//! | 0 | The blocks were printed. A count line is printed on stderr. A trail with audit lines and no `subject_declared` line prints nothing and exits 0. |
//! | 1 | No readable state key. An unreadable or too long audit line. A copy that does not open. A trail with no audit line (`no_audit_lines`: wrong file, or a prefix on every line). A trail whose `subject_declared` lines had no copy that opened (`no_sealed_copy`: every line says `sealed_none`, `sealed_too_large` or predates the field). A fixed code, and the number of the input line when one is to blame, are printed on stderr. |
//! | 2 | Bad usage. |

use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use onion_researcher_core::engagement::{Engagement, LineSeal, SealKey};
use onion_researcher_core::report::MAX_LINE_BYTES;

use crate::audit::LINE_PREFIX;
use crate::config;
use crate::engagement::EngagementState;
use crate::engagement::{engagement_code, subject_key_stable};
use crate::monitor_tool::key_file_from_env;
use crate::state_store::load_root_key;

const USAGE: &str = "usage: onion-researcher-mcp subjects [promote [<file>|-]]";
pub const HELP: &str = "subjects\n  Prints the opaque id, kind, label and note of every subject of engagement.toml (read only).\n  The label is your own text from the file: do not paste this output into a model.\n  Needs the state key file, so the ids match the server. Exit 0: printed. 1: no key, no file or invalid file. 2: usage.\nsubjects promote [<file>|-]\n  Opens the sealed copy of every declared subject in an audit trail (a file, or stdin) with the state key\n  and prints [[subject]] blocks to review and paste into engagement.toml (read only). The output holds the\n  values an agent declared: do not paste it into a model. Does not check the chain: use audit-verify.\n  Prints a count line on stderr. Exit 0: printed. 1: no key, a bad or too long line, a copy that does not open,\n  no audit line at all, or declared subjects and no copy that opened. 2: usage.";
const EXIT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;

/// The text to print, or the fixed code of what stopped it.
pub fn render(config_dir: &Path, key_file: &Path) -> Result<String, String> {
    let key = subject_key_stable(key_file).ok_or("state_key_unreadable")?;
    match EngagementState::load_with(config_dir, &key) {
        EngagementState::Loaded(e) => Ok(table(&e)),
        EngagementState::Absent => Err("no_engagement".to_owned()),
        EngagementState::Invalid { code, .. } => Err(engagement_code(code)),
    }
}

fn table(e: &Engagement) -> String {
    let mut out = String::new();
    for s in e.subjects() {
        let label = if s.has_explicit_label() {
            s.label()
        } else {
            "-"
        };
        let note = if s.label_reveals_term() {
            "label_like_term"
        } else {
            "-"
        };
        out.push_str(&format!(
            "{}\t{}\t{label}\t{note}\n",
            s.id(),
            s.kind().code()
        ));
    }
    out
}

/// What `subjects promote` saw in a trail. Printed on stderr as one line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// `subject_declared` lines whose copy opened.
    pub opened: usize,
    /// `subject_declared` lines that say `sealed_none`.
    pub sealed_none: usize,
    /// `subject_declared` lines that say `sealed_too_large`.
    pub sealed_too_large: usize,
    /// `subject_declared` lines from before the `sealed` field.
    pub no_sealed_field: usize,
    /// Audit lines of other kinds.
    pub other_audit_lines: usize,
    /// Lines that do not start like an audit line (diagnostics, or a prefix such as the one that
    /// `docker compose logs` adds).
    pub skipped_lines: usize,
}

impl Counts {
    fn declared(&self) -> usize {
        self.opened + self.sealed_none + self.sealed_too_large + self.no_sealed_field
    }

    fn audit_lines(&self) -> usize {
        self.declared() + self.other_audit_lines
    }

    /// The line for stderr.
    pub fn summary(&self) -> String {
        format!(
            "subjects: opened {}, sealed_none {}, sealed_too_large {}, no_sealed_field {}, other_audit_lines {}, skipped_lines {}",
            self.opened,
            self.sealed_none,
            self.sealed_too_large,
            self.no_sealed_field,
            self.other_audit_lines,
            self.skipped_lines
        )
    }
}

/// The blocks to print and what was seen.
#[derive(Debug, PartialEq, Eq)]
pub struct Promoted {
    pub text: String,
    pub counts: Counts,
}

/// Why `promote` stopped: a fixed code, the number of the input line to blame (0 for none) and
/// what was seen up to then.
#[derive(Debug, PartialEq, Eq)]
pub struct Stopped {
    pub code: &'static str,
    pub line: usize,
    pub counts: Counts,
}

/// The `[[subject]]` blocks of the sealed copies in `input`. It stops at the first copy that does
/// not open, at a line that is too long or unreadable, at a trail with no audit line
/// (`no_audit_lines`), and at a trail whose `subject_declared` lines had none that opened
/// (`no_sealed_copy`).
pub fn promote<R: BufRead>(mut input: R, key: &SealKey) -> Result<Promoted, Stopped> {
    let mut out = String::new();
    let mut counts = Counts::default();
    let mut buf = Vec::new();
    let mut number = 0usize;
    let stop = |code, line, counts| Stopped { code, line, counts };
    // A line of exactly `MAX_LINE_BYTES` plus its line feed is read whole. One byte more is not.
    let cap = u64::try_from(MAX_LINE_BYTES + 1).unwrap_or(u64::MAX);
    loop {
        buf.clear();
        match (&mut input).take(cap).read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return Err(stop("input_unreadable", 0, counts)),
        }
        number += 1;
        if buf.last() == Some(&b'\n') {
            buf.pop();
        } else if buf.len() > MAX_LINE_BYTES {
            if buf.starts_with(LINE_PREFIX.as_bytes()) {
                return Err(stop("line_too_long", number, counts));
            }
            // A long diagnostic line: read to its end and skip it.
            loop {
                buf.clear();
                match (&mut input).take(cap).read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) if buf.last() == Some(&b'\n') => break,
                    Ok(_) => {}
                    Err(_) => return Err(stop("input_unreadable", 0, counts)),
                }
            }
            counts.skipped_lines += 1;
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        if !text.starts_with(LINE_PREFIX) {
            counts.skipped_lines += 1;
            continue;
        }
        match key.open_line(&text) {
            Ok(LineSeal::Opened(p)) => {
                counts.opened += 1;
                out.push_str(&format!(
                    "# {} declared in session {}, audit line {}\n",
                    p.subject, p.session, p.seq
                ));
                out.push_str(&p.plain.to_toml());
                out.push('\n');
            }
            Ok(LineSeal::None) => counts.sealed_none += 1,
            Ok(LineSeal::TooLarge) => counts.sealed_too_large += 1,
            Ok(LineSeal::NoField) => counts.no_sealed_field += 1,
            Ok(LineSeal::Other) => counts.other_audit_lines += 1,
            Err(e) => return Err(stop(e.code(), number, counts)),
        }
    }
    if counts.audit_lines() == 0 {
        return Err(stop("no_audit_lines", 0, counts));
    }
    if counts.declared() > 0 && counts.opened == 0 {
        return Err(stop("no_sealed_copy", 0, counts));
    }
    Ok(Promoted { text: out, counts })
}

fn run_promote(args: &[String]) -> ExitCode {
    if args.len() > 1 {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    }
    let dir = config::config_dir(std::env::var_os(config::CONFIG_DIR_ENV));
    let Some(key) = load_root_key(&key_file_from_env(&dir))
        .ok()
        .and_then(|root| SealKey::from_root(&root))
    else {
        eprintln!("subjects: state_key_unreadable");
        return ExitCode::from(EXIT_FAILED);
    };
    let result = match args.first().map(String::as_str) {
        None | Some("-") => promote(std::io::stdin().lock(), &key),
        Some(path) => match std::fs::File::open(path) {
            Ok(f) => promote(std::io::BufReader::new(f), &key),
            Err(_) => {
                eprintln!("subjects: input_unreadable");
                return ExitCode::from(EXIT_FAILED);
            }
        },
    };
    match result {
        Ok(done) => {
            eprintln!("{}", done.counts.summary());
            match std::io::stdout().write_all(done.text.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(EXIT_FAILED),
            }
        }
        Err(s) => {
            eprintln!("{}", s.counts.summary());
            if s.line == 0 {
                eprintln!("subjects: {}", s.code);
            } else {
                eprintln!("subjects: {} at input line number {}", s.code, s.line);
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

pub fn run(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) == Some("promote") {
        return run_promote(&args[1..]);
    }
    if !args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    }
    let dir = config::config_dir(std::env::var_os(config::CONFIG_DIR_ENV));
    match render(&dir, &key_file_from_env(&dir)) {
        Ok(text) => match std::io::stdout().write_all(text.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(EXIT_FAILED),
        },
        Err(code) => {
            eprintln!("subjects: {code}");
            ExitCode::from(EXIT_FAILED)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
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
kind = "brand"
names = ["Quartz Zebra"]

[[subject]]
kind = "brand"
names = ["Maple Fox"]

[[subject]]
id = "maple-fox-two"
kind = "brand"
names = ["Maple Fox Two"]
"#;

    fn setup(name: &str, key: Option<&str>) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("onion-subjects-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("engagement.toml"), FILE).unwrap();
        let key_file = dir.join("state.key");
        if let Some(k) = key {
            std::fs::write(&key_file, format!("{}\n", k.repeat(64))).unwrap();
        }
        (dir, key_file)
    }

    #[test]
    fn it_prints_id_kind_label_and_note_in_file_order() {
        let (dir, key) = setup("table", Some("a"));
        let text = render(&dir, &key).unwrap();
        let rows: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 3);
        for r in &rows {
            assert_eq!(r.len(), 4);
            assert!(r[0].len() == 12 && r[0].starts_with("s-"), "{r:?}");
            assert_eq!(r[1], "brand");
        }
        // The label of the file, a dash for a subject with none, and the tag for a label that
        // holds the subject's own term.
        assert_eq!((rows[0][2], rows[0][3]), ("org-main", "-"));
        assert_eq!((rows[1][2], rows[1][3]), ("-", "-"));
        assert_eq!(
            (rows[2][2], rows[2][3]),
            ("maple-fox-two", "label_like_term")
        );
        // The ids are the ones of the server for this key: the status shows the same.
        let k = subject_key_stable(&key).unwrap();
        let status = EngagementState::load_with(&dir, &k).status_json(1_800_000_000);
        for (i, r) in rows.iter().enumerate() {
            assert_eq!(status["subjects"][i]["id"], r[0]);
        }
        // No term text in the output.
        assert!(!text.contains("Quartz") && !text.contains("Maple Fox"));
        let _ = std::fs::remove_dir_all(dir);
    }

    // Known-false: ids made with a random key would differ from the server's, so the command
    // refuses and prints nothing.
    #[test]
    fn it_refuses_without_a_readable_key_and_without_a_good_file() {
        let (dir, key) = setup("nokey", None);
        assert_eq!(render(&dir, &key).unwrap_err(), "state_key_unreadable");
        let (dir2, key2) = setup("nofile", Some("b"));
        std::fs::remove_file(dir2.join("engagement.toml")).unwrap();
        assert_eq!(render(&dir2, &key2).unwrap_err(), "no_engagement");
        std::fs::write(dir2.join("engagement.toml"), "not toml").unwrap();
        assert!(render(&dir2, &key2).unwrap_err().starts_with("engagement_"));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn another_key_gives_other_ids() {
        let (dir, key_a) = setup("keys", Some("a"));
        let key_b = dir.join("other.key");
        std::fs::write(&key_b, format!("{}\n", "b".repeat(64))).unwrap();
        let a = render(&dir, &key_a).unwrap();
        let b = render(&dir, &key_b).unwrap();
        assert_ne!(a, b);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_argument_is_a_usage_error() {
        assert_eq!(
            format!("{:?}", run(&["extra".to_owned()])),
            format!("{:?}", ExitCode::from(EXIT_USAGE))
        );
    }
}
