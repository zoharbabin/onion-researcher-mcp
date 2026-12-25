//! `onion-researcher-mcp` binary.
//!
//! One binary, several modes:
//!
//! | Subcommand | Purpose | Plan section |
//! |---|---|---|
//! | `mcp` | MCP server over stdio | 17 |
//! | `watch` | headless monitor runner (`--once <id>` or scheduler) | 12 |
//! | `net-serve` | the `net` service: the one process with a route to Arti, serves `mcp` and `watch` over a Unix socket | 18 |
//! | `net-check` | the health check of the `net` container: exit 0 when `net` answers and Arti answers its greeting | 18 |
//! | `audit-verify` | verify a hash-chained audit log file | 14 |
//! | `evidence-verify` | check an evidence record, its signature and its body file | 13.5 |
//! | `subjects` | prints the opaque id, kind and label of every subject of the engagement file, for the operator. `subjects promote` prints the sealed values of declared subjects from a trail | 8.2 |
//! | `selftest` | route check and canary fetch with timings, to stderr | 18 |
//! | `denylist-check` | read-only check of a denylist snapshot, prints counts and the file hash | 8.1 |
//!
//! stdout belongs to the MCP JSON-RPC stream in `mcp` mode. Everything else
//! (logs, audit lines, diagnostics) goes to stderr.

use std::io::Write;
use std::process::ExitCode;

use onion_researcher_mcp::{
    audit_verify, config, crash, denylist, evidence_verify, mcp, net_serve, selftest, subjects_cmd,
    watch,
};

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Version,
    Help,
    Mcp,
    Watch,
    NetServe,
    NetCheck,
    AuditVerify,
    EvidenceVerify,
    Subjects,
    Selftest,
    DenylistCheck,
    Unknown,
}

/// Maps the first argument to a [`Command`]. No argument means help.
fn parse_command(first_arg: Option<&str>) -> Command {
    match first_arg {
        None | Some("help" | "--help" | "-h") => Command::Help,
        Some("--version" | "-V") => Command::Version,
        Some("mcp") => Command::Mcp,
        Some("watch") => Command::Watch,
        Some("net-serve") => Command::NetServe,
        Some("net-check") => Command::NetCheck,
        Some("audit-verify") => Command::AuditVerify,
        Some("evidence-verify") => Command::EvidenceVerify,
        Some("subjects") => Command::Subjects,
        Some("selftest") => Command::Selftest,
        Some("denylist-check") => Command::DenylistCheck,
        Some(_) => Command::Unknown,
    }
}

const USAGE: &str = "usage: onion-researcher-mcp <mcp|watch|net-serve|net-check|audit-verify|evidence-verify|subjects|selftest|denylist-check|--version|--help>";

fn main() -> ExitCode {
    crash::install();
    let first = std::env::args().nth(1);
    match parse_command(first.as_deref()) {
        Command::Version => {
            // Not `println!`: the workspace denies `print_stdout` so nothing
            // can write to the MCP channel by accident.
            let line = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n");
            match std::io::stdout().write_all(line.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        Command::Selftest => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            selftest::run(&rest)
        }
        Command::DenylistCheck => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            denylist_check(&rest)
        }
        Command::Help => {
            eprintln!(
                "{USAGE}\n\n{}\n\n{}",
                audit_verify::HELP,
                evidence_verify::HELP
            );
            eprintln!("\n{}", subjects_cmd::HELP);
            ExitCode::SUCCESS
        }
        Command::Mcp => mcp::run(),
        Command::AuditVerify => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            audit_verify::run(&rest)
        }
        Command::EvidenceVerify => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            evidence_verify::run(&rest)
        }
        Command::Subjects => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            subjects_cmd::run(&rest)
        }
        Command::Watch => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            watch::run(&rest)
        }
        Command::NetServe => net_serve::run(),
        Command::NetCheck => net_serve::check(),
        Command::Unknown => {
            eprintln!("unknown command\n{USAGE}");
            ExitCode::from(64)
        }
    }
}

/// What `denylist-check` was asked to look at.
#[derive(Debug, PartialEq, Eq)]
struct CheckArgs {
    min_entries: usize,
    list: std::path::PathBuf,
    meta: std::path::PathBuf,
}

/// `[--min-entries <n>] [<denylist.txt> <denylist.meta>]`. With no files, the snapshot the server
/// would read: `ONION_DENYLIST_DIR`, else `denylist` in the config folder. `n` is plain digits, 1 to 10 million, and cannot lower the server's own floor.
fn parse_check_args(args: &[String]) -> Option<CheckArgs> {
    let (min_entries, files) = match args {
        [flag, n, rest @ ..] if flag == "--min-entries" => {
            if n.is_empty() || n.len() > 8 || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: usize = n.parse().ok()?;
            if !(1..=10_000_000).contains(&n) {
                return None;
            }
            (n, rest)
        }
        _ => (0, args),
    };
    let (list, meta) = match files {
        [] => {
            let dir = denylist::dir(
                std::env::var_os(denylist::DIR_ENV),
                &config::config_dir(std::env::var_os(config::CONFIG_DIR_ENV)),
            );
            (dir.join(denylist::LIST_FILE), dir.join(denylist::META_FILE))
        }
        [list, meta] => (list.into(), meta.into()),
        _ => return None,
    };
    Some(CheckArgs {
        min_entries,
        list,
        meta,
    })
}

/// `denylist-check [--min-entries <n>] [<denylist.txt> <denylist.meta>]`. Exit 0: the snapshot
/// loads and has at least the floor in entries (the server's own floor, or `n` when higher).
/// Exit 1: it does not. Exit 2: usage. Prints counts, the time and the SHA-256 of the whole list
/// file. Never prints a list entry.
fn denylist_check(args: &[String]) -> ExitCode {
    let Some(a) = parse_check_args(args) else {
        eprintln!(
            "usage: onion-researcher-mcp denylist-check [--min-entries <n>] [<denylist.txt> <denylist.meta>]"
        );
        return ExitCode::from(2);
    };
    match denylist::check(&a.list, &a.meta, a.min_entries) {
        Err(e) => {
            eprintln!("denylist-check: failed: {}", e.code());
            ExitCode::FAILURE
        }
        Ok(r) => {
            let line = format!(
                "entries={} lines={} blank={} duplicates={} fetched_at={} sha256={} trusted={}\n",
                r.entries,
                r.lines,
                r.blank,
                r.duplicates,
                r.fetched_at,
                r.sha256.to_hex(),
                r.trusted
            );
            if std::io::stdout().write_all(line.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            if r.trusted {
                ExitCode::SUCCESS
            } else {
                eprintln!("denylist-check: failed: the list has too few entries to rely on");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CheckArgs, Command, parse_check_args, parse_command};

    #[test]
    fn no_argument_shows_help() {
        assert_eq!(parse_command(None), Command::Help);
    }

    #[test]
    fn known_commands_parse() {
        let cases = [
            ("--version", Command::Version),
            ("-V", Command::Version),
            ("--help", Command::Help),
            ("mcp", Command::Mcp),
            ("watch", Command::Watch),
            ("net-serve", Command::NetServe),
            ("net-check", Command::NetCheck),
            ("audit-verify", Command::AuditVerify),
            ("evidence-verify", Command::EvidenceVerify),
            ("subjects", Command::Subjects),
            ("selftest", Command::Selftest),
            ("denylist-check", Command::DenylistCheck),
        ];
        for (arg, want) in cases {
            assert_eq!(parse_command(Some(arg)), want, "arg {arg}");
        }
    }

    #[test]
    fn a_word_that_is_no_command_is_unknown() {
        assert_eq!(parse_command(Some("serve")), Command::Unknown);
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn denylist_check_arguments() {
        let good = parse_check_args(&strs(&["--min-entries", "30000", "a.txt", "a.meta"]));
        assert_eq!(
            good,
            Some(CheckArgs {
                min_entries: 30_000,
                list: "a.txt".into(),
                meta: "a.meta".into(),
            })
        );
        // No files: the snapshot the server would read. No flag: no extra floor.
        let own = parse_check_args(&[]).unwrap();
        assert_eq!(own.min_entries, 0);
        assert!(own.list.ends_with("denylist.txt"), "{:?}", own.list);
        assert!(own.meta.ends_with("denylist.meta"));
        assert_eq!(
            parse_check_args(&strs(&["--min-entries", "5"]))
                .unwrap()
                .min_entries,
            5
        );
        // Known-false: each is a usage error.
        for bad in [
            vec!["a.txt"],
            vec!["a.txt", "a.meta", "c"],
            vec!["--min-entries"],
            vec!["--min-entries", "a.txt", "a.meta"],
            vec!["--min-entries", "", "a.txt", "a.meta"],
            vec!["--min-entries", "0", "a.txt", "a.meta"],
            vec!["--min-entries", "-1", "a.txt", "a.meta"],
            vec!["--min-entries", "+5", "a.txt", "a.meta"],
            vec!["--min-entries", "1e5", "a.txt", "a.meta"],
            vec!["--min-entries", "10000001", "a.txt", "a.meta"],
            vec!["--min-entries", "123456789", "a.txt", "a.meta"],
            vec!["--min-entries", "1", "a.txt"],
            vec!["--min", "5", "a.txt", "a.meta"],
        ] {
            assert_eq!(parse_check_args(&strs(&bad)), None, "{bad:?}");
        }
    }
}
