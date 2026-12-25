//! `audit-verify`: checks the hash chain of an audit trail. Plan section 14.
//!
//! ```text
//! onion-researcher-mcp audit-verify [--head <64 hex>] [<file>|-]
//! ```
//!
//! Reads a file, or stdin when no file or `-` is given. The input may be the
//! whole stderr of a session: lines that do not start with the audit prefix
//! are diagnostics and are skipped. A line that starts with the prefix is an
//! audit line and must verify, so a line cut in the middle fails.
//!
//! | Exit | Meaning |
//! |---|---|
//! | 0 | The chain is intact and the session ended cleanly. The head is printed. |
//! | 1 | The chain or a head check failed. The input line is named. |
//! | 2 | Bad usage, or the input could not be read. |
//! | 3 | The chain is intact but has no `session_end` line: the session did not end cleanly, or the log was cut. |
//!
//! The first audit line must be the start event (`config_bound`). A chain that
//! starts anywhere else was cut at the front, or was built by hand.
//!
//! Without `--head` from an outside source (a copy of the head line, saved
//! away from the log) a pass proves that the lines agree with each
//! other. It does not prove they are the lines the server wrote: anyone who can
//! write the log can write a whole new chain. The output says so.
//!
//! A change to a line is found at the next audit line. A removed line is found
//! at the line after the gap. The last line has no next line, so a change or
//! cut there is found only by comparing the head: with the head line the server
//! writes at a clean shutdown (checked here when present), or with `--head`
//! (that head, saved elsewhere). The head `onion_status` shows is not the final
//! one: its own audit line and every later line change it.
//!
//! One session per input. Two sessions in one input fail at the second start.

use std::io::{BufRead, Write};
use std::process::ExitCode;

use onion_researcher_core::audit::{self, Digest, VerifyReason};

use crate::audit::{LINE_PREFIX, parse_head_line};

const USAGE: &str = "usage: onion-researcher-mcp audit-verify [--head <64 hex>] [<file>|-]";
/// Shown by `--help`. Keep in step with the exit table above.
pub const HELP: &str = "audit-verify [--head <64 hex>] [<file>|-]\n  Checks the hash chain of an audit trail (a file, or stdin). Lines that are not\n  audit lines are skipped. Use the stderr of one run.\n  --head  A copy of the last stderr line of the run (audit chain head <hex>),\n          saved away from the log. Without it a pass proves consistency only, not authenticity.\n  Exit 0: intact, session ended cleanly.  1: broken.  2: bad usage or unreadable input.\n  Exit 3: intact, but no session_end line (the session did not end cleanly, or the log was cut).";
const EXIT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_ENDED: u8 = 3;
const AUTHENTICITY_NOTE: &str = "Without --head from a trusted source (a saved copy of the last stderr line, audit chain head <hex>) this proves the lines agree with each other, not that the server wrote them.";

/// A verified trail.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub events: usize,
    pub head: Digest,
    /// The last audit line is `session_end`.
    pub ended: bool,
}

/// Why verification failed. `line` counts input lines from 1.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The input holds no audit line at all.
    NoAuditLines,
    /// An audit line did not verify.
    Chain { line: usize, reason: VerifyReason },
    /// The first audit line is not a `config_bound` event.
    NotAStart { line: usize },
    /// The head line is not a valid digest.
    HeadLineMalformed { line: usize },
    /// The head line differs from the head of the chain.
    HeadLineMismatch { line: usize },
    /// `--head` differs from the head of the chain.
    HeadMismatch,
    /// The input could not be read.
    Read,
}

impl Failure {
    fn message(&self) -> String {
        match self {
            Failure::NoAuditLines => {
                "no audit lines found. The input is the wrong file, or every audit line was removed."
                    .into()
            }
            Failure::Chain { line, reason } => {
                let why = match reason {
                    VerifyReason::BadShape => "this is not a valid audit line",
                    VerifyReason::BadSequence => {
                        "the sequence number is wrong: an audit line was removed, added or moved"
                    }
                    VerifyReason::PrevMismatch => {
                        "the previous-hash does not match: an earlier audit line was edited, removed or moved"
                    }
                };
                format!(
                    "FAILED at input line {line}: {why}. The damage is in this line or just before it."
                )
            }
            Failure::NotAStart { line } => format!(
                "FAILED at input line {line}: the first audit line is not the start event (config_bound). The log was cut at the front, or was not written by the server."
            ),
            Failure::HeadLineMalformed { line } => {
                format!("FAILED at input line {line}: the chain head line is not a valid digest.")
            }
            Failure::HeadLineMismatch { line } => format!(
                "FAILED at input line {line}: the chain head line does not match the audit lines. The last audit line was changed or cut."
            ),
            Failure::HeadMismatch => {
                "FAILED: the head of the chain differs from --head. The last audit line was changed or cut, or the log is from another session."
                    .into()
            }
            Failure::Read => "the input could not be read.".into(),
        }
    }
}

/// Verifies the audit lines in `input`.
pub fn verify_reader<R: BufRead>(
    mut input: R,
    expected_head: Option<&Digest>,
) -> Result<Report, Failure> {
    // (input line number, text) of audit lines, and of head lines.
    let mut audit_lines: Vec<(usize, String)> = Vec::new();
    let mut head_lines: Vec<(usize, Option<Digest>)> = Vec::new();
    let mut buf = Vec::new();
    let mut number = 0usize;
    loop {
        buf.clear();
        match input.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return Err(Failure::Read),
        }
        number += 1;
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        // Not UTF-8 text becomes U+FFFD, which an audit line never contains.
        let text = String::from_utf8_lossy(&buf);
        if text.starts_with(LINE_PREFIX) {
            audit_lines.push((number, text.into_owned()));
        } else if let Some(head) = parse_head_line(&text) {
            head_lines.push((number, head));
        }
    }
    if audit_lines.is_empty() {
        return Err(Failure::NoAuditLines);
    }
    let head = audit::verify(audit_lines.iter().map(|(_, l)| l.as_str())).map_err(|e| {
        let line = audit_lines
            .get(e.line.saturating_sub(1))
            .map_or(0, |(n, _)| *n);
        Failure::Chain {
            line,
            reason: e.reason,
        }
    })?;
    if let Some((line, text)) = audit_lines.first()
        && kind_of(text) != Some("config_bound")
    {
        return Err(Failure::NotAStart { line: *line });
    }
    for (line, digest) in head_lines {
        match digest {
            None => return Err(Failure::HeadLineMalformed { line }),
            Some(d) if d != head => return Err(Failure::HeadLineMismatch { line }),
            Some(_) => {}
        }
    }
    if expected_head.is_some_and(|want| *want != head) {
        return Err(Failure::HeadMismatch);
    }
    let ended = audit_lines
        .last()
        .is_some_and(|(_, l)| l.contains("\"kind\":\"session_end\""));
    Ok(Report {
        events: audit_lines.len(),
        head,
        ended,
    })
}

/// The `kind` value of an audit line. Every value in a line comes from a closed
/// set, so the first `,"kind":"` is the real field.
fn kind_of(line: &str) -> Option<&str> {
    let rest = line.split_once(",\"kind\":\"")?.1;
    rest.split_once('"').map(|(kind, _)| kind)
}

/// Entry point for the subcommand. `args` are the arguments after `audit-verify`.
pub fn run(args: &[String]) -> ExitCode {
    let mut expected: Option<Digest> = None;
    let mut path: Option<&str> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--head" => match it.next().and_then(|v| Digest::from_hex(v)) {
                Some(d) => expected = Some(d),
                None => return usage("--head needs 64 lowercase hex characters"),
            },
            "--help" | "-h" => {
                eprintln!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "-" => path = Some("-"),
            flag if flag.starts_with("--") => return usage("unknown option"),
            file => {
                if path.is_some() {
                    return usage("only one input is allowed");
                }
                path = Some(file);
            }
        }
    }
    let result = match path {
        None | Some("-") => verify_reader(std::io::stdin().lock(), expected.as_ref()),
        Some(file) => match std::fs::File::open(file) {
            Ok(f) => verify_reader(std::io::BufReader::new(f), expected.as_ref()),
            Err(e) => {
                eprintln!("audit-verify: cannot open the input ({})", e.kind());
                return ExitCode::from(EXIT_USAGE);
            }
        },
    };
    match result {
        Ok(report) => {
            let end = if report.ended {
                "The session ended cleanly."
            } else {
                "No session_end line: the session did not end cleanly, or the log was cut."
            };
            let anchor = if expected.is_some() {
                "The head matches --head."
            } else {
                AUTHENTICITY_NOTE
            };
            let text = format!(
                "audit-verify: ok. {} audit lines, head {}. {end}\n{anchor}\n",
                report.events,
                report.head.to_hex()
            );
            match std::io::stdout().write_all(text.as_bytes()) {
                Ok(()) if report.ended => ExitCode::SUCCESS,
                Ok(()) => ExitCode::from(EXIT_NOT_ENDED),
                Err(_) => ExitCode::FAILURE,
            }
        }
        Err(Failure::Read) => {
            eprintln!("audit-verify: {}", Failure::Read.message());
            ExitCode::from(EXIT_USAGE)
        }
        Err(f) => {
            eprintln!("audit-verify: {}", f.message());
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn usage(problem: &str) -> ExitCode {
    eprintln!("audit-verify: {problem}\n{USAGE}");
    ExitCode::from(EXIT_USAGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::testing::{SharedBuf, fixed_clock, log};
    use onion_researcher_core::audit::{ConfigBinding, Tool};
    use onion_researcher_core::policy::Mode;
    use onion_researcher_core::status::Status;
    use std::io::Cursor;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    /// A finished session: start, three calls, end, head line. 6 audit lines.
    fn session() -> Vec<String> {
        let buf = SharedBuf::default();
        let l = log(&buf, fixed_clock(Arc::new(AtomicU64::new(1_000))));
        l.config_bound(Mode::Strict, ConfigBinding::default());
        for bytes in [100, 200, 300] {
            l.call(
                Tool::Fetch,
                Mode::Strict,
                crate::audit::Facts {
                    host: Some("a.onion".into()),
                    status: Some(Status::Fetched),
                    bytes: Some(bytes),
                    ..crate::audit::Facts::default()
                },
            );
        }
        l.end(Mode::Strict);
        buf.lines()
    }

    fn check(lines: &[String]) -> Result<Report, Failure> {
        let text = lines.join("\n");
        verify_reader(Cursor::new(text.into_bytes()), None)
    }

    fn chain_err(line: usize, reason: VerifyReason) -> Result<Report, Failure> {
        Err(Failure::Chain { line, reason })
    }

    #[test]
    fn an_intact_session_verifies_and_reports_a_clean_end() {
        let lines = session();
        assert_eq!(lines.len(), 6);
        let r = check(&lines).unwrap();
        assert_eq!(r.events, 5);
        assert!(r.ended);
        assert_eq!(parse_head_line(&lines[5]), Some(Some(r.head)));
    }

    #[test]
    fn diagnostic_lines_are_skipped_wherever_they_are() {
        let mut lines = session();
        lines.insert(0, "onion-researcher-mcp: starting".into());
        lines.insert(3, "some other diagnostic".into());
        lines.insert(4, String::new());
        assert!(check(&lines).is_ok());
    }

    #[test]
    fn an_edited_line_fails_at_the_next_audit_line_by_input_line_number() {
        let mut lines = session();
        lines.insert(0, "onion-researcher-mcp: starting".into());
        // Audit event 2 is input line 3. Its edit shows at input line 4.
        lines[2] = lines[2].replace("\"bytes\":100", "\"bytes\":101");
        assert_ne!(lines[2], session()[1]);
        assert_eq!(check(&lines), chain_err(4, VerifyReason::PrevMismatch));
    }

    #[test]
    fn a_removed_line_fails_at_the_line_after_the_gap() {
        for gone in 0..4 {
            let mut lines = session();
            lines.remove(gone);
            assert_eq!(
                check(&lines),
                chain_err(gone + 1, VerifyReason::BadSequence),
                "removed {gone}"
            );
        }
    }

    #[test]
    fn reordered_lines_fail() {
        let mut lines = session();
        lines.swap(1, 2);
        assert_eq!(check(&lines), chain_err(2, VerifyReason::BadSequence));
    }

    #[test]
    fn a_line_cut_in_the_middle_fails() {
        let mut lines = session();
        let cut = lines[2].len() / 2;
        lines[2].truncate(cut);
        assert_eq!(check(&lines), chain_err(3, VerifyReason::BadShape));
    }

    #[test]
    fn a_hole_in_the_middle_fails() {
        let mut lines = session();
        lines.drain(1..3);
        assert_eq!(check(&lines), chain_err(2, VerifyReason::BadSequence));
    }

    #[test]
    fn an_edit_or_cut_at_the_end_is_caught_by_the_head_line() {
        let mut lines = session();
        // Edit the last audit line (session_end, input line 5).
        lines[4] = lines[4].replace("\"t\":1000", "\"t\":1001");
        assert_eq!(check(&lines), Err(Failure::HeadLineMismatch { line: 6 }));
        // Cut the last audit line. The head line stays.
        let mut lines = session();
        lines.remove(4);
        assert_eq!(check(&lines), Err(Failure::HeadLineMismatch { line: 5 }));
        // The head line is cut too: only `--head` can tell.
        let mut lines = session();
        let head = check(&lines).unwrap().head;
        lines.truncate(4);
        let text = lines.join("\n").into_bytes();
        assert!(verify_reader(Cursor::new(text.clone()), None).is_ok());
        assert_eq!(
            verify_reader(Cursor::new(text), Some(&head)),
            Err(Failure::HeadMismatch)
        );
    }

    #[test]
    fn a_malformed_head_line_fails() {
        let mut lines = session();
        let keep = lines[5].len() - 1;
        lines[5].truncate(keep);
        assert_eq!(check(&lines), Err(Failure::HeadLineMalformed { line: 6 }));
    }

    #[test]
    fn matching_head_is_accepted() {
        let lines = session();
        let head = check(&lines).unwrap().head;
        let text = lines.join("\n").into_bytes();
        assert!(verify_reader(Cursor::new(text), Some(&head)).is_ok());
    }

    #[test]
    fn input_with_no_audit_line_fails_instead_of_passing() {
        for text in ["", "onion-researcher-mcp: starting\n", "\n\n"] {
            assert_eq!(
                verify_reader(Cursor::new(text.as_bytes().to_vec()), None),
                Err(Failure::NoAuditLines),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bytes_that_are_not_utf8_in_an_audit_line_fail() {
        let lines = session();
        let mut bytes = lines[0].clone().into_bytes();
        bytes.insert(10, 0xff);
        assert_eq!(
            verify_reader(Cursor::new(bytes), None),
            chain_err(1, VerifyReason::BadShape)
        );
    }

    #[test]
    fn a_chain_that_does_not_start_with_config_bound_fails() {
        // A chain built by hand from genesis, or a start cut off: seq 0 is not a start event.
        let buf = SharedBuf::default();
        let l = log(&buf, fixed_clock(Arc::new(AtomicU64::new(1_000))));
        l.call(
            Tool::Fetch,
            Mode::Strict,
            crate::audit::Facts {
                status: Some(Status::Fetched),
                ..crate::audit::Facts::default()
            },
        );
        l.end(Mode::Strict);
        let lines = buf.lines();
        assert_eq!(check(&lines), Err(Failure::NotAStart { line: 1 }));
        // Known-false twin: the same call after a start event passes.
        assert!(check(&session()).is_ok());
    }

    #[test]
    fn kind_is_read_from_the_kind_field_only() {
        let lines = session();
        assert_eq!(kind_of(&lines[0]), Some("config_bound"));
        assert_eq!(kind_of(&lines[1]), Some("tool_call"));
        assert_eq!(kind_of("{\"seq\":0}"), None);
    }

    #[test]
    fn a_session_without_end_verifies_with_a_note() {
        let mut lines = session();
        lines.truncate(3);
        let r = check(&lines).unwrap();
        assert!(!r.ended);
    }
}
