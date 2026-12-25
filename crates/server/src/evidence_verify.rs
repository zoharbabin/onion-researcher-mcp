//! `evidence-verify`: checks an evidence record offline. Plan 13.5, task P6-4.
//!
//! ```text
//! onion-researcher-mcp evidence-verify [--key <64 hex>] [--body <file.gz>] [<file>|-]
//! ```
//!
//! The input is the `evidence` object of an `onion_fetch` result, or the whole result (the first
//! entry of `results` is used). It reads a file, or stdin when no file or `-` is given.
//!
//! | Exit | Meaning |
//! |---|---|
//! | 0 | The record is valid and signed, and the signature checks. With `--key` the signer is that key. With `--body` the body file matches the record. |
//! | 1 | A check failed. The fixed code of the failure is printed. |
//! | 2 | Bad usage, or the input could not be read. |
//! | 3 | The record is valid, but it has no signature, so nothing shows where it came from. |
//!
//! Without `--key` from a source you trust (the line the server wrote to stderr at start, or a
//! copy kept apart), a pass shows only that the record fits the key it names. Anyone can make a
//! record with a key of their own. The output says so. The program prints no URL and no header
//! of the record.

use std::io::{Read, Write};
use std::process::ExitCode;

use serde_json::Value;

use crate::evidence::{self, VerifyError};
use crate::hex;

const USAGE: &str =
    "usage: onion-researcher-mcp evidence-verify [--key <64 hex>] [--body <file.gz>] [<file>|-]";
/// Shown by `--help`. Keep in step with the exit table above.
pub const HELP: &str = "evidence-verify [--key <64 hex>] [--body <file.gz>] [<file>|-]\n  Checks the evidence object of an onion_fetch result (a file, or stdin).\n  --key   The public key you trust (the ed25519 key the server printed at start).\n          Without it a pass shows only that the record fits the key it names.\n  --body  The raw body saved from the evidence resource (gzip). Its hash must match.\n  Exit 0: valid and signed.  1: a check failed.  2: bad usage or unreadable input.\n  Exit 3: the record is valid but not signed.";
const EXIT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_UNSIGNED: u8 = 3;
/// Largest record file.
const MAX_RECORD_BYTES: u64 = 1024 * 1024;
/// Largest body file: the compressed cap of the store.
const MAX_BODY_FILE_BYTES: u64 = evidence::MAX_ITEM_BYTES as u64;
const COVERED_NOTE: &str = "The signature covers the record only. The resource, resource_omitted and headers_dropped fields are not signed. A comparison field, when there is one, is not signed either, but it was recomputed from the record and matches.";
const KEY_NOTE: &str = "Without --key from a source you trust this shows only that the record fits the key it names, not that this install made it.";

fn usage(why: &str) -> ExitCode {
    eprintln!("evidence-verify: {why}\n{USAGE}");
    ExitCode::from(EXIT_USAGE)
}

/// At most `max` bytes of `reader`. One more is read, to tell "exactly `max`" from "more".
fn read_capped(reader: impl Read, max: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(max + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= max).then_some(out)
}

/// The `evidence` object of `input`: the object itself, or the first result of a fetch.
fn evidence_of(input: &Value) -> &Value {
    input
        .get("results")
        .and_then(|r| r.get(0))
        .and_then(|r| r.get("evidence"))
        .unwrap_or(input)
}

/// The checks. `Ok(Some(key))` is a signed record, `Ok(None)` an unsigned one.
pub fn check(
    input: &Value,
    trusted: Option<&[u8; 32]>,
    body_gz: Option<&[u8]>,
) -> Result<Option<[u8; 32]>, VerifyError> {
    let verified = evidence::verify(evidence_of(input), trusted)?;
    if let Some(gz) = body_gz {
        evidence::check_body(&verified.record, gz)?;
    }
    Ok(verified.key)
}

pub fn run(args: &[String]) -> ExitCode {
    let mut key: Option<[u8; 32]> = None;
    let mut body: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--key" => match it.next().and_then(|v| hex::decode::<32>(v)) {
                Some(k) => key = Some(k),
                None => return usage("--key needs 64 lowercase hex characters"),
            },
            "--body" => match it.next() {
                Some(f) => body = Some(f),
                None => return usage("--body needs a file"),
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
    let raw = match path {
        None | Some("-") => read_capped(std::io::stdin().lock(), MAX_RECORD_BYTES),
        Some(f) => std::fs::File::open(f)
            .ok()
            .and_then(|f| read_capped(f, MAX_RECORD_BYTES)),
    };
    let Some(input) = raw.and_then(|r| serde_json::from_slice::<Value>(&r).ok()) else {
        eprintln!("evidence-verify: the input could not be read as JSON (or is over 1 MiB)");
        return ExitCode::from(EXIT_USAGE);
    };
    let body_gz = match body {
        None => None,
        Some(f) => match std::fs::File::open(f)
            .ok()
            .and_then(|f| read_capped(f, MAX_BODY_FILE_BYTES))
        {
            Some(b) => Some(b),
            None => {
                eprintln!("evidence-verify: the body file could not be read (or is too large)");
                return ExitCode::from(EXIT_USAGE);
            }
        },
    };
    let (text, code) = match check(&input, key.as_ref(), body_gz.as_deref()) {
        Ok(Some(signer)) => {
            let body_note = if body_gz.is_some() {
                " The body file matches the record."
            } else {
                ""
            };
            let trust = if key.is_some() {
                "The signer is the key given with --key."
            } else {
                KEY_NOTE
            };
            (
                format!(
                    "evidence-verify: ok. Signed with ed25519 key {}.{body_note}\n{trust}\n{COVERED_NOTE}\n",
                    hex::encode(&signer)
                ),
                ExitCode::SUCCESS,
            )
        }
        Ok(None) => (
            format!(
                "evidence-verify: the record is valid but not signed, so nothing shows where it came from.{}\n{COVERED_NOTE}\n",
                if body_gz.is_some() {
                    " The body file matches the record."
                } else {
                    ""
                }
            ),
            ExitCode::from(EXIT_UNSIGNED),
        ),
        Err(e) => {
            eprintln!("evidence-verify: failed: {}", e.code());
            return ExitCode::from(EXIT_FAILED);
        }
    };
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => code,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests;
