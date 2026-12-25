//! `onion_report`. Plan 13.7, task P4-7, control LLM-09.
//!
//! Builds a report of the audit trail with [`onion_researcher_core::report`]. The tool has no
//! free-text input: two choices, each a fixed word. Nothing a model writes can change what the
//! report says, and no page text can reach it, because the trail holds none.
//!
//! Where the trail comes from (`source`):
//!
//! | Source | Input | Notes |
//! |---|---|---|
//! | `session` (default) | The lines this server run kept in memory ([`AuditLog::trail`]) | The first [`MAX_KEPT_LINES`](crate::audit::MAX_KEPT_LINES) lines. The report is checked against the live chain head. |
//! | `file` | `audit-trail.log` in the config folder, read-only | The stderr of an earlier run, saved by the operator. The same input as `audit-verify`. At most [`MAX_TRAIL_FILE_BYTES`] bytes. |
//!
//! The report also shows the subjects that the calling agent declared and the person runs, from
//! the `subject_declared` lines and the tags of the hunt lines (control ENG-07). The values and the
//! note text are not in the trail, so they are not in the report.
//!
//! The server writes no file (invariant 10) and stdout is the MCP channel, so these are the only
//! two inputs that need no new mount and no new write path. The file name is fixed. A tool call
//! cannot name a path.
//!
//! What a file can claim is not trusted. The report checks the chain, the start event and the head
//! line first, says in its first lines which part of the trail it does not use, and reads every
//! value strictly (`core::report`). A file that someone rebuilt end to end passes the chain check,
//! and the report says so: without a head from outside, a pass shows only that the lines agree
//! with each other.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde_json::{Value, json};

use crate::audit::{AuditLog, Facts, LINE_PREFIX, parse_head_line};
use crate::engagement::EngagementState;
use onion_researcher_core::next_step;
use onion_researcher_core::report::{self, Origin, Scope, StixError, TrailInput};

/// The saved trail, under the config folder.
pub const TRAIL_FILE: &str = "audit-trail.log";
/// Most bytes of the saved trail that are read. A longer file is cut and the report says so.
pub const MAX_TRAIL_FILE_BYTES: usize = 4 * 1024 * 1024;

const ERR_MISSING: &str = "trail_file_missing";
const ERR_UNREADABLE: &str = "trail_file_unreadable";

pub struct ReportTool {
    audit: Arc<AuditLog>,
    engagement: Arc<EngagementState>,
    dir: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Markdown,
    Json,
    Stix,
}

struct Args {
    origin: Origin,
    format: Format,
}

/// Fixed messages only. A message never holds a key or a value of the request.
fn parse_args(args: Option<&JsonObject>) -> Result<Args, &'static str> {
    let mut out = Args {
        origin: Origin::Session,
        format: Format::Markdown,
    };
    let Some(args) = args else {
        return Ok(out);
    };
    for (key, v) in args {
        match key.as_str() {
            "source" => {
                out.origin = match v.as_str() {
                    Some("session") => Origin::Session,
                    Some("file") => Origin::File,
                    _ => return Err("source must be \"session\" or \"file\""),
                };
            }
            "format" => {
                out.format = match v.as_str() {
                    Some("markdown") => Format::Markdown,
                    Some("json") => Format::Json,
                    Some("stix") => Format::Stix,
                    _ => return Err("format must be \"markdown\", \"json\" or \"stix\""),
                };
            }
            _ => return Err("unknown argument"),
        }
    }
    Ok(out)
}

/// The saved trail: audit lines and head lines, as text.
struct FileTrail {
    text: String,
    cut: bool,
}

/// Reads at most [`MAX_TRAIL_FILE_BYTES`] of the file. Only a regular file is opened (a FIFO
/// would block, and a link or a device is not what an operator puts in this folder). A file that
/// is longer is cut at its last whole line.
fn read_trail_file(path: &Path) -> Result<FileTrail, &'static str> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ERR_MISSING
        } else {
            ERR_UNREADABLE
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(ERR_UNREADABLE);
    }
    let file = std::fs::File::open(path).map_err(|_| ERR_UNREADABLE)?;
    let limit = u64::try_from(MAX_TRAIL_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| ERR_UNREADABLE)?;
    let cut = buf.len() > MAX_TRAIL_FILE_BYTES;
    if cut {
        buf.truncate(MAX_TRAIL_FILE_BYTES);
        // The last line may be half. Drop it.
        let keep = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        buf.truncate(keep);
    }
    // Bytes that are not UTF-8 become U+FFFD, which no audit line holds, so the chain check
    // names the line.
    Ok(FileTrail {
        text: String::from_utf8_lossy(&buf).into_owned(),
        cut,
    })
}

impl ReportTool {
    pub fn new(audit: Arc<AuditLog>, engagement: Arc<EngagementState>, dir: PathBuf) -> Self {
        ReportTool {
            audit,
            engagement,
            dir,
        }
    }

    fn scope(&self) -> Option<Scope> {
        let e = self.engagement.engagement()?;
        Some(Scope {
            engagement_sha256: e.file_hash(),
            purpose: e.purpose().code(),
        })
    }

    /// Builds the report. The result and the facts for the audit line of this call. The call's
    /// own line is written after the report is built, so it is not in the report.
    pub fn call(&self, args: Option<&JsonObject>) -> Result<(CallToolResult, Facts), McpError> {
        let a = parse_args(args).map_err(|m| McpError::invalid_params(m, None))?;
        let built = match a.origin {
            Origin::Session => {
                let trail = self.audit.trail();
                let lines: Vec<&str> = trail.lines.iter().map(String::as_str).collect();
                report::build(&TrailInput {
                    origin: Origin::Session,
                    lines,
                    head_lines: Vec::new(),
                    expected_head: Some(trail.head),
                    lines_not_read: trail.not_kept,
                    input_cut: false,
                    scope: self.scope(),
                })
            }
            Origin::File => {
                let file = match read_trail_file(&self.dir.join(TRAIL_FILE)) {
                    Ok(f) => f,
                    Err(code) => return Ok(error_result(code)),
                };
                let mut lines: Vec<&str> = Vec::new();
                let mut head_lines = Vec::new();
                for line in file.text.lines() {
                    if line.starts_with(LINE_PREFIX) {
                        lines.push(line);
                    } else if let Some(head) = parse_head_line(line) {
                        head_lines.push(head);
                    }
                }
                report::build(&TrailInput {
                    origin: Origin::File,
                    lines,
                    head_lines,
                    expected_head: None,
                    lines_not_read: 0,
                    input_cut: file.cut,
                    scope: self.scope(),
                })
            }
        };
        let integrity = &built.integrity;
        let summary = json!({
            "kind": "onion_report",
            "source": a.origin.code(),
            "trust": integrity.trust.code(),
            "anchor": integrity.anchor.code(),
            "lines_read": integrity.lines_read,
            "lines_used": integrity.lines_used,
            "hunts": built.hunts_total,
            "findings": built.findings_total,
        });
        let result = match a.format {
            Format::Markdown => {
                let mut value = summary;
                value["format"] = json!("markdown");
                text_result(value, built.to_markdown())
            }
            Format::Json => {
                let report: Value = serde_json::from_str(&built.to_json())
                    .map_err(|_| McpError::internal_error("the report is not valid JSON", None))?;
                let mut value = summary;
                value["format"] = json!("json");
                value["view_json"] = report;
                CallToolResult::structured(value)
            }
            Format::Stix => match built.to_stix() {
                Ok(bundle) => {
                    let mut value = summary;
                    value["format"] = json!("stix");
                    value["bundle_bytes"] = json!(bundle.len());
                    text_result(value, bundle)
                }
                Err(e) => return Ok(stix_error(e, summary)),
            },
        };
        Ok((result, Facts::default()))
    }
}

/// A report that is text. Some clients show the model only `structuredContent` when a result has
/// both, others only `content`. So the text is in both. A client may also show only the start of
/// a large result, and the keys are sent sorted: `view` and `view_json` sort after `trust`, so
/// the trust values come before the report.
fn text_result(mut value: Value, text: String) -> CallToolResult {
    value["view"] = json!(text);
    let mut r = CallToolResult::success(vec![ContentBlock::text(text)]);
    r.structured_content = Some(value);
    r
}

/// A report that has no STIX form. The text holds the trust values, so the caller sees why the
/// trail gave nothing.
fn stix_error(e: StixError, summary: Value) -> (CallToolResult, Facts) {
    let mut value = summary;
    value["error"] = json!(e.code());
    value["detail"] = json!(e.detail());
    value["retryable"] = json!(false);
    value["next_step"] = json!(next_step::for_result(None, Some(e.code())).code());
    (
        CallToolResult::structured_error(value),
        Facts {
            reason: Some(e.code()),
            ..Facts::default()
        },
    )
}

/// A tool error with a fixed code. It holds no path.
fn error_result(code: &'static str) -> (CallToolResult, Facts) {
    let detail = match code {
        ERR_MISSING => "no audit-trail.log in the config folder",
        _ => "audit-trail.log is not a readable regular file",
    };
    let value = json!({
        "kind": "onion_report",
        "error": code,
        "detail": detail,
        "retryable": false,
        "next_step": next_step::for_result(None, Some(code)).code(),
    });
    (
        CallToolResult::structured_error(value),
        Facts {
            reason: Some(code),
            ..Facts::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_researcher_core::report::InvalidCause;

    fn args(v: Value) -> JsonObject {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn arguments_are_two_fixed_words() {
        let a = parse_args(None).unwrap();
        assert!(a.origin == Origin::Session && a.format == Format::Markdown);
        let a = parse_args(Some(&args(json!({ "source": "file", "format": "json" })))).unwrap();
        assert!(a.origin == Origin::File && a.format == Format::Json);
        let a = parse_args(Some(&args(json!({ "format": "stix" })))).unwrap();
        assert!(a.format == Format::Stix);
    }

    #[test]
    fn stix_invalid_says_whether_the_cap_or_the_check_failed() {
        let mut details = Vec::new();
        for cause in [InvalidCause::TooBig, InvalidCause::Check] {
            let (result, facts) =
                stix_error(StixError::Invalid(cause), json!({ "kind": "onion_report" }));
            assert_eq!(facts.reason, Some("stix_invalid"));
            assert_eq!(result.is_error, Some(true));
            let shown = serde_json::to_value(&result).unwrap();
            let body: Value =
                serde_json::from_str(shown["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(body["error"], "stix_invalid");
            details.push(body["detail"].as_str().unwrap().to_owned());
        }
        assert!(details[0].contains("size cap"), "{details:?}");
        assert!(details[1].contains("structure check"), "{details:?}");
    }

    /// A scratch folder with one file. It is removed when the value is dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn with_file(name: &str, bytes: &[u8]) -> Scratch {
            let dir =
                std::env::temp_dir().join(format!("report-tool-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(TRAIL_FILE), bytes).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_of_exactly_the_cap_is_read_whole_and_one_byte_more_is_cut() {
        // 4096 lines of 1024 bytes each are exactly 4 MiB.
        let line = format!("{}\n", "x".repeat(1023));
        let exact = line.repeat(MAX_TRAIL_FILE_BYTES / line.len());
        assert_eq!(exact.len(), MAX_TRAIL_FILE_BYTES);
        let dir = Scratch::with_file("exact", exact.as_bytes());
        let t = read_trail_file(&dir.0.join(TRAIL_FILE)).unwrap();
        assert!(!t.cut);
        assert_eq!(t.text.len(), MAX_TRAIL_FILE_BYTES);

        let one_more = format!("{exact}y");
        let dir = Scratch::with_file("one-more", one_more.as_bytes());
        let t = read_trail_file(&dir.0.join(TRAIL_FILE)).unwrap();
        assert!(t.cut);
        // The half line at the end is dropped.
        assert_eq!(t.text.len(), MAX_TRAIL_FILE_BYTES);
        assert!(t.text.ends_with('\n'));

        let short = &exact[..MAX_TRAIL_FILE_BYTES - 1];
        let dir = Scratch::with_file("short", short.as_bytes());
        let t = read_trail_file(&dir.0.join(TRAIL_FILE)).unwrap();
        assert!(!t.cut);
        assert_eq!(t.text.len(), MAX_TRAIL_FILE_BYTES - 1);
    }

    #[test]
    fn a_session_over_the_line_cap_hands_the_missed_lines_to_the_report() {
        use crate::audit::MAX_KEPT_LINES;
        use crate::audit::testing::{SharedBuf, fixed_clock, log};
        use onion_researcher_core::audit::ConfigBinding;
        use onion_researcher_core::audit::Tool;
        use onion_researcher_core::policy::Mode;
        use std::sync::atomic::AtomicU64;

        let buf = SharedBuf::default();
        let l = log(&buf, fixed_clock(Arc::new(AtomicU64::new(5_000))));
        l.config_bound(Mode::Strict, ConfigBinding::default());
        // The start event and the refusals are MAX_KEPT_LINES + 7 lines in all.
        for _ in 0..(MAX_KEPT_LINES + 6) {
            l.refused(Some(Tool::Fetch), Mode::Strict, "bad_arguments");
        }
        let nowhere = PathBuf::from("/nonexistent-report-tool-test");
        let tool = ReportTool::new(
            Arc::new(l),
            Arc::new(EngagementState::load(&nowhere)),
            nowhere,
        );
        let (result, _) = tool.call(Some(&args(json!({ "format": "json" })))).unwrap();
        let v = result.structured_content.unwrap();
        assert_eq!(v["trust"], "incomplete", "{v}");
        assert_eq!(v["lines_read"], MAX_KEPT_LINES);
        let effect = v["view_json"]["integrity"]["problems"][0]["effect"]
            .as_str()
            .unwrap();
        assert!(
            effect.starts_with("7 audit lines after line 10000 were not read"),
            "{effect}"
        );
        // The live head is the head of the whole chain, and the kept lines stop before it, so
        // nothing is compared.
        assert_eq!(v["anchor"], "none");
    }

    /// True when a client that reads only `content` and a client that reads only
    /// `structuredContent` both get `needle`.
    fn both_clients_get(result: &CallToolResult, needle: &str) -> bool {
        let shown = serde_json::to_value(result).unwrap();
        let content = shown["content"][0]["text"].as_str();
        // A JSON report is an object under `view_json`. Text is one string under `view`.
        let structured = &shown["structuredContent"];
        let structured = match structured["view"].as_str() {
            Some(t) => t.to_owned(),
            None => structured["view_json"].to_string(),
        };
        content.is_some_and(|t| t.contains(needle)) && structured.contains(needle)
    }

    #[test]
    fn every_format_reaches_a_client_that_reads_only_one_of_the_two_fields() {
        use crate::audit::testing::{SharedBuf, fixed_clock, log};
        use onion_researcher_core::audit::ConfigBinding;
        use onion_researcher_core::policy::Mode;
        use std::sync::atomic::AtomicU64;

        let buf = SharedBuf::default();
        let l = log(&buf, fixed_clock(Arc::new(AtomicU64::new(5_000))));
        l.config_bound(Mode::Strict, ConfigBinding::default());
        let nowhere = PathBuf::from("/nonexistent-report-tool-test");
        let tool = ReportTool::new(
            Arc::new(l),
            Arc::new(EngagementState::load(&nowhere)),
            nowhere,
        );
        // A word that only the report itself holds, never the summary.
        for (format, needle) in [
            ("markdown", "## "),
            ("json", "integrity"),
            ("stix", "\"bundle\""),
        ] {
            let (result, _) = tool.call(Some(&args(json!({ "format": format })))).unwrap();
            assert!(both_clients_get(&result, needle), "{format}: {result:?}");
            // A client may keep only the start of a large result: `trust` is sent before the text.
            let key = if format == "json" {
                "\"view_json\":"
            } else {
                "\"view\":"
            };
            let sent = serde_json::to_string(&result.structured_content).unwrap();
            let trust = sent.find("\"trust\":").unwrap();
            assert!(trust < sent.find(key).unwrap(), "{format}: {sent}");
        }
        // Known-false: the old shape, with the text in `content` only, fails the check.
        let mut old = CallToolResult::success(vec![ContentBlock::text("## Report")]);
        old.structured_content = Some(json!({ "kind": "onion_report", "trust": "intact" }));
        assert!(!both_clients_get(&old, "## "));
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            json!({ "source": "/etc/passwd" }),
            json!({ "source": "audit-trail.log" }),
            json!({ "source": 1 }),
            json!({ "format": "html" }),
            json!({ "format": "STIX" }),
            json!({ "path": "x" }),
            json!({ "source": "file", "trail": "{}" }),
            json!({ "head": "00" }),
        ] {
            assert!(parse_args(Some(&args(bad.clone()))).is_err(), "{bad}");
        }
    }
}
