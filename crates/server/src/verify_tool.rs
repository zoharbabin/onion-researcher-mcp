//! `onion_verify`: the checks of plan 13.1. The offline ones always run. The checks that need the
//! network, `https_certificate` and `omg_files`, run only when the call asks for them.
//!
//! The certificate check goes through `FetchTool::look_at_certificates`, so it meets the gates
//! of a fetch (policy, denylist, Tor health, budget) and the one network path. Its facts are
//! codes, numbers and hashes. The names and distinguished names of the certificates are network
//! text: they stand only inside one untrusted block, already sanitized by `core::cert`.
//!
//! The OMG check reads three files through `FetchTool::fetch_raw` (same gates, no redirect, raw
//! bytes) and hands them to `core::omg`. Its result holds no text of any file: only codes,
//! numbers, fingerprints that the reader computed and onion addresses that were parsed.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde_json::{Map, Value, json};

use crate::audit::{AuditLog, Facts};
use crate::build_info::{STALE_DETAIL, STALE_REASON};
use crate::denylist::Snapshot;
use crate::fetch_tool::{FetchTool, RawFetch, RawPage};
use crate::hex::random_hex;
use crate::manifest::{MAX_ADDRESS_INPUT, MAX_VERIFY_CHECKS};
use crate::mirror_groups::MirrorGroups;
use onion_researcher_core::address::{AddressError, OnionAddress};
use onion_researcher_core::audit::Tool as AuditTool;
use onion_researcher_core::cert::{self, CertReport};
use onion_researcher_core::denylist::REFUSAL_CODE;
use onion_researcher_core::frame::{self, Source};
use onion_researcher_core::mirrors::{self, Compared, Diff, Page, PageFacts, Selection};
use onion_researcher_core::next_step;
use onion_researcher_core::omg::{self, Fetched};
use onion_researcher_core::policy::{Mode, Policy, Redaction as PolicyRedaction};
use onion_researcher_core::present;
use onion_researcher_core::status::Status;
use onion_researcher_core::verify::{self, Verification};
use onion_researcher_net::tls::Probe;

/// Reason code of a denylist refusal.
const DENYLIST_REASON: &str = "denylist_hit";
/// `block` mode with no list to rely on: no address can be checked against it.
const UNTRUSTED_REASON: &str = "denylist_untrusted";

/// The name of the one network check that is built. It is also an entry of `checks_not_run`.
const CHECK_HTTPS: &str = "https_certificate";

/// The name of the OMG check. Finishing it removes `omg` and `key_continuity` from
/// `checks_not_run`.
const CHECK_OMG: &str = "omg_files";

/// The name of the mirror check. It needs the OMG check, so it runs that first.
const CHECK_MIRRORS: &str = "mirrors";

/// The `status` of an `https_certificate`, `omg_files` or `mirrors` object that holds a report.
const REPORTED_STATUS: &str = "reported";

/// The files of the Onion Mirror Guidelines and the most bytes read of each. The transport reads
/// up to its own cap of 5 MiB before these apply, and the rest is dropped.
const OMG_FILES: [(&str, usize); 3] = [
    ("pgp.txt", omg::MAX_PGP_BYTES),
    ("mirrors.txt", omg::MAX_MIRRORS_BYTES),
    ("canary.txt", omg::MAX_CANARY_BYTES),
];

/// The most bytes read from the root page of a site, for its wallets and contacts. A larger page
/// is not read.
const MAX_ROOT_BYTES: usize = 2 * 1024 * 1024;

/// What a mirror is asked for: the three OMG files, then the root page.
const MIRROR_FILES: [(&str, usize); 4] = [
    OMG_FILES[0],
    OMG_FILES[1],
    OMG_FILES[2],
    ("", MAX_ROOT_BYTES),
];

/// The root page of the start address, which the mirrors are compared with.
const ROOT_ONLY: [(&str, usize); 1] = [("", MAX_ROOT_BYTES)];

/// A file is fetched only if the call is no older than this. A fetch can take the whole request
/// deadline, so the last file that starts ends by `FILE_FETCH_LATEST` plus that deadline. That
/// sum, with `CALL_MARGIN`, stays inside the 90 second limit of a tool call (plan 7.2). The
/// clock is the clock of the call, so a slow certificate check that came first is counted too.
pub(crate) const FILE_FETCH_LATEST: Duration = Duration::from_secs(20);
/// The limit of a tool call (plan 7.2).
pub(crate) const CALL_LIMIT: Duration = Duration::from_secs(90);
/// Room kept for the work around the fetches (the report, the audit line, the answer).
#[cfg(test)]
const CALL_MARGIN: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct Args<'a> {
    address: &'a str,
    /// The call asked for the certificate check.
    https: bool,
    /// The call asked for the OMG check, or for the mirror check, which needs it.
    omg: bool,
    /// The call asked for the mirror check.
    mirrors: bool,
}

/// Runs the tool. Bad arguments give a fixed message that never echoes input.
/// The facts hold the normalized address (for the keyed hash) and the error code.
/// A check that fails is a result, not a refusal: it has no status. A valid address on the
/// denylist is refused before the result is built, with the same text-only error result as a
/// stale build, and the audit line holds the keyed host hash only.
///
/// With `checks: ["https_certificate"]` the call also looks at the certificates of the host on
/// port 443, and the result has an `https_certificate` object. A look that gets no answer (a
/// refusal by policy, Tor not ready, the service down) is described in that object. The offline
/// answer is returned in every case, and the audit line then carries the status of the look.
///
/// With `checks: ["omg_files"]` the call reads `/pgp.txt`, `/mirrors.txt` and `/canary.txt` of
/// the host and the result has an `omg_files` object and the level of the OMG report. Each file
/// fetch writes its own audit line. The audit line of the call then carries `fetched` when the
/// check finished, or the status of the first fetch that gave no page. With both checks the
/// line of the call carries the status of `omg_files`.
///
/// A `mirrors` check that proves a group of signed mirrors records it in `groups`, so that
/// `onion_hunt` counts the hosts as one source (plan 13.4). The `mirrors` object says so in
/// `independence`.
/// `now` is Unix seconds.
#[allow(clippy::too_many_arguments)]
pub async fn call(
    policy: &Policy,
    denylist: &Snapshot,
    fetch: &FetchTool,
    audit: &AuditLog,
    groups: &MirrorGroups,
    mode: Mode,
    args: Option<&JsonObject>,
    now: u64,
) -> Result<(CallToolResult, Facts), McpError> {
    let call_started = Instant::now();
    let a = parse_args(args).map_err(|m| McpError::invalid_params(m, None))?;
    let v = verify::verify(a.address, policy);
    let refused = v
        .address
        .as_deref()
        .and_then(|a| OnionAddress::parse(a).ok())
        .and_then(|a| {
            if denylist.blocks_all() {
                Some((Status::RefusedPolicy, UNTRUSTED_REASON, refuse_untrusted()))
            } else if denylist.enforce(&a).is_err() {
                Some((Status::RefusedDenylist, DENYLIST_REASON, refuse_denylist()))
            } else {
                None
            }
        });
    if let Some((status, reason, result)) = refused {
        let facts = Facts {
            host: v.address.clone(),
            status: Some(status),
            reason: Some(reason),
            attempts: Some(0),
            ..Facts::default()
        };
        return Ok((result, facts));
    }
    // In `tag` mode a listed address is not refused: the result and the audit line say so.
    let tagged = v
        .address
        .as_deref()
        .and_then(|a| OnionAddress::parse(a).ok())
        .is_some_and(|a| denylist.tagged(&a));
    let mut facts = Facts {
        host: v.address.clone(),
        reason: v.error.map(error_code),
        // The dials of this line only. The file reads of the other checks write their own
        // `onion_fetch` lines with their own `attempts`. Only the certificate look sets it.
        attempts: Some(0),
        denylisted: if tagged {
            v.address.clone().into_iter().collect()
        } else {
            Vec::new()
        },
        ..Facts::default()
    };
    let mut value = render(&v);
    if tagged {
        value["denylisted"] = json!(true);
    }
    if a.https {
        let section = https_section(fetch, &v, now, &mut facts).await?;
        if section["status"] == REPORTED_STATUS {
            value["checks_not_run"] = json!(
                v.checks_not_run
                    .iter()
                    .filter(|c| **c != CHECK_HTTPS)
                    .collect::<Vec<_>>()
            );
        }
        value[CHECK_HTTPS] = section;
    }
    if a.omg {
        let (section, report) = omg_section(
            policy,
            fetch,
            audit,
            mode,
            &v,
            now,
            call_started,
            &mut facts,
        )
        .await?;
        if let Some(r) = &report {
            value["level"] = json!(r.level.as_str());
            if r.complete
                && let Some(list) = value["checks_not_run"].as_array_mut()
            {
                list.retain(|c| c != "omg" && c != "key_continuity");
            }
        }
        value[CHECK_OMG] = section;
        if a.mirrors {
            let section = match (&report, v.address.as_deref().map(OnionAddress::parse)) {
                (Some(r), Some(Ok(addr))) => {
                    let (mut section, judged) = mirrors_section(
                        policy,
                        fetch,
                        audit,
                        mode,
                        &addr,
                        r,
                        now,
                        call_started,
                        &mut facts,
                    )
                    .await?;
                    if let Some(m) = &judged {
                        section["independence"] = groups.record(audit, addr.host(), m).to_json();
                        // A finding lowers the level. Nothing here raises it.
                        value["level"] = json!(m.apply(r.level).as_str());
                        if m.complete()
                            && let Some(list) = value["checks_not_run"].as_array_mut()
                        {
                            list.retain(|c| c != "mirrors");
                        }
                    }
                    section
                }
                _ => not_run("invalid_address"),
            };
            value[CHECK_MIRRORS] = section;
        }
    }
    Ok((CallToolResult::structured(value), facts))
}

/// The `https_certificate` object, and the audit facts of the look.
async fn https_section(
    fetch: &FetchTool,
    v: &Verification,
    now: u64,
    facts: &mut Facts,
) -> Result<Value, McpError> {
    let Some(addr) = v
        .address
        .as_deref()
        .and_then(|a| OnionAddress::parse(a).ok())
    else {
        return Ok(not_run("invalid_address"));
    };
    let look = fetch.look_at_certificates(&addr, now).await;
    facts.budget = Some(fetch.budget_left());
    facts.attempts = Some(look.attempts);
    let mut warnings: Vec<&str> = look.warning.into_iter().collect();
    match look.probe {
        Err((status, reason)) => {
            facts.status = Some(status);
            facts.reason = Some(reason);
            Ok(json!({
                "status": status.code(),
                "reason": reason,
                "detail": next_step::reason_detail(reason).unwrap_or_else(|| status.detail()),
                "next_step": next_step::for_status_reason(status, Some(reason)).code(),
                "warnings": warnings,
            }))
        }
        Ok(probe) => {
            let report = report_of(&probe, addr.host(), now);
            facts.status = Some(Status::Fetched);
            facts.reason = Some(CHECK_HTTPS);
            facts.bytes = Some(
                probe
                    .chain
                    .iter()
                    .map(|c| u64::try_from(c.len()).unwrap_or(u64::MAX))
                    .sum(),
            );
            warnings.extend(report.warnings.iter().copied());
            let nonce = random_hex(16).map_err(|_| {
                McpError::internal_error("the random source is not available", None)
            })?;
            render_report(&report, &warnings, &nonce)
                .map_err(|_| McpError::internal_error("the certificates could not be shown", None))
        }
    }
}

fn report_of(p: &Probe, host: &str, now: u64) -> CertReport {
    let now = i64::try_from(now).unwrap_or(i64::MAX);
    cert::report(&p.chain, p.chain_len, p.trust, p.complete, host, now)
}

/// Structured fields stand outside the frame: codes, numbers and hashes. The names of the
/// certificates stand in one block.
fn render_report(
    r: &CertReport,
    warnings: &[&str],
    nonce: &str,
) -> Result<Value, frame::FrameError> {
    let certificates: Vec<Value> = r
        .certs
        .iter()
        .enumerate()
        .map(|(i, c)| match c {
            Ok(f) => json!({
                "position": i + 1,
                "ok": true,
                "version": f.version,
                "self_issued": f.self_issued,
                "not_before": f.not_before,
                "not_after": f.not_after,
                "validity": f.validity.code(),
                "names_total": f.names_total,
                "names_shown": f.names.len(),
                "covers_host": f.covers_host,
                "ca": f.ca,
                "key_algorithm": f.key_algorithm,
                "key_bits": f.key_bits,
                "signature_algorithm": f.signature_algorithm,
                "sha256": f.sha256.to_hex(),
            }),
            Err(e) => json!({ "position": i + 1, "ok": false, "error": e.code() }),
        })
        .collect();
    let mut out = Map::new();
    out.insert("status".into(), json!(REPORTED_STATUS));
    out.insert("reason".into(), Value::Null);
    out.insert("trust".into(), json!(r.trust.code()));
    out.insert("handshake_complete".into(), json!(r.handshake_complete));
    out.insert("chain_len".into(), json!(r.chain_len));
    out.insert("certificates".into(), Value::Array(certificates));
    out.insert("warnings".into(), json!(warnings));
    let text = r.text();
    if !text.is_empty() {
        out.insert(
            "text".into(),
            crate::fetch_tool::block(&frame::frame(&text, nonce, Source::Certificate)?),
        );
    }
    Ok(Value::Object(out))
}

/// The result for a call that is refused because the build is too old. The tool's
/// output schema has no place for a status, so this is a text-only error result
/// with the same fixed fields that `onion_fetch` shows. No input text.
pub fn refuse_stale() -> CallToolResult {
    let value = json!({
        "status": Status::RefusedPolicy.code(),
        "detail": STALE_DETAIL,
        "retryable": false,
        "reason": STALE_REASON,
        "next_step": next_step::for_status_reason(Status::RefusedPolicy, Some(STALE_REASON)).code(),
    });
    CallToolResult::error(vec![ContentBlock::text(value.to_string())])
}

/// The result for an address on the denylist. The tool's output schema has no place for a
/// status, so this is a text-only error result with the fixed fields `onion_fetch` shows.
/// It holds no address and no input text.
fn refuse_denylist() -> CallToolResult {
    let value = json!({
        "status": REFUSAL_CODE,
        "detail": Status::RefusedDenylist.detail(),
        "retryable": false,
        "reason": DENYLIST_REASON,
        "next_step": next_step::for_result(Some(REFUSAL_CODE), Some(DENYLIST_REASON)).code(),
    });
    CallToolResult::error(vec![ContentBlock::text(value.to_string())])
}

/// The result in `block` mode with no list to rely on. Text only, like [`refuse_denylist`].
fn refuse_untrusted() -> CallToolResult {
    let status = Status::RefusedPolicy;
    let value = json!({
        "status": status.code(),
        "detail": next_step::reason_detail(UNTRUSTED_REASON).unwrap_or_else(|| status.detail()),
        "retryable": status.retryable(),
        "reason": UNTRUSTED_REASON,
        "next_step": next_step::for_status_reason(status, Some(UNTRUSTED_REASON)).code(),
    });
    CallToolResult::error(vec![ContentBlock::text(value.to_string())])
}

fn parse_args(args: Option<&JsonObject>) -> Result<Args<'_>, &'static str> {
    let args = args.ok_or("address is required")?;
    if args.keys().any(|k| k != "address" && k != "checks") {
        return Err("unknown argument");
    }
    let address = args
        .get("address")
        .ok_or("address is required")?
        .as_str()
        .ok_or("address must be a string")?;
    if address.len() > MAX_ADDRESS_INPUT {
        return Err("address is too long");
    }
    let mut https = false;
    let mut omg = false;
    let mut mirrors = false;
    if let Some(checks) = args.get("checks") {
        let list = checks.as_array().ok_or("checks must be an array")?;
        if list.len() > MAX_VERIFY_CHECKS {
            return Err("too many checks");
        }
        for c in list {
            match c.as_str() {
                Some(CHECK_HTTPS) => https = true,
                Some(CHECK_OMG) => omg = true,
                Some(CHECK_MIRRORS) => mirrors = true,
                _ => return Err("unknown check"),
            }
        }
    }
    Ok(Args {
        address,
        https,
        omg: omg || mirrors,
        mirrors,
    })
}

/// What one file or page came back as, with the bytes owned. A body keeps its `charset`.
enum Got {
    Body(Vec<u8>, Option<String>),
    Absent,
    Failed(&'static str),
    NotTried(&'static str),
}

impl Got {
    fn as_fetched(&self) -> Fetched<'_> {
        match self {
            Self::Body(b, _) => Fetched::Body(b),
            Self::Absent => Fetched::Absent,
            Self::Failed(r) => Fetched::Failed(r),
            Self::NotTried(r) => Fetched::NotTried(r),
        }
    }
}

/// Reads the answer of one raw fetch. The second value is true when no later file should be
/// tried: the site gave no HTTP answer (a refusal by a gate, Tor not ready, the service down).
fn classify(
    status: Option<Status>,
    reason: Option<&'static str>,
    page: Option<RawPage>,
) -> (Got, bool) {
    if let Some(p) = page {
        let g = match p.status {
            200..=299 if p.other_type => Got::Failed("content_type"),
            200..=299 if p.truncated => Got::Failed("too_large"),
            200..=299 => Got::Body(p.body, p.charset),
            404 | 410 => Got::Absent,
            _ => Got::Failed("http_status"),
        };
        return (g, false);
    }
    let reason = reason.unwrap_or("failed");
    match status {
        Some(
            Status::RefusedPolicy
            | Status::RefusedDenylist
            | Status::RefusedOutboundSecret
            | Status::RefusedScope
            | Status::ApprovalRequired,
        ) => (Got::NotTried(reason), true),
        // The site answered with a type this check does not read. The other files may be fine.
        Some(Status::UnsupportedContent) => (Got::Failed(reason), false),
        _ => (Got::Failed(reason), true),
    }
}

/// What a run of fetches from one host gave.
struct Set {
    got: Vec<Got>,
    /// The status and reason of each fetch that was made, for the audit line of the call.
    seen: Vec<(Option<Status>, Option<&'static str>)>,
    bytes: u64,
    warnings: Vec<&'static str>,
}

impl Set {
    /// A run that made no request: every file has `reason`.
    fn not_tried(reason: &'static str, files: usize) -> Self {
        Self {
            got: (0..files).map(|_| Got::NotTried(reason)).collect(),
            seen: Vec::new(),
            bytes: 0,
            warnings: Vec::new(),
        }
    }
}

/// Fetches `files` (a path without the leading slash, and its byte cap) from `host`, one after the
/// other, each through the gates of `onion_fetch` (see `FetchTool::fetch_raw`). Each fetch writes
/// its own audit line. A fetch starts only if the call is under `FILE_FETCH_LATEST` old, so the
/// last one ends inside the 90 second limit of a tool call (plan 7.2). When a fetch gets no HTTP
/// answer (a gate refused it, Tor is not ready, the service is down) the rest are not tried.
async fn fetch_set(
    fetch: &FetchTool,
    audit: &AuditLog,
    mode: Mode,
    host: &str,
    files: &[(&str, usize)],
    now: u64,
    call_started: Instant,
) -> Result<Set, McpError> {
    let mut set = Set {
        got: Vec::with_capacity(files.len()),
        seen: Vec::new(),
        bytes: 0,
        warnings: Vec::new(),
    };
    let mut stopped: Option<&'static str> = None;
    for (name, cap) in files {
        if let Some(reason) = stopped {
            set.got.push(Got::NotTried(reason));
            continue;
        }
        if call_started.elapsed() > FILE_FETCH_LATEST {
            set.got.push(Got::NotTried("time_budget"));
            continue;
        }
        let url = format!("http://{host}/{name}");
        let RawFetch {
            facts,
            page,
            warning,
        } = fetch.fetch_raw(&url, now, *cap).await?;
        if let Some(w) = warning
            && !set.warnings.contains(&w)
        {
            set.warnings.push(w);
        }
        set.seen.push((facts.status, facts.reason));
        set.bytes = set.bytes.saturating_add(facts.bytes.unwrap_or(0));
        let (status, reason) = (facts.status, facts.reason);
        audit.call(AuditTool::Verify, mode, facts);
        let (one, stop) = classify(status, reason, page);
        if stop {
            stopped = Some(reason.unwrap_or("failed"));
        }
        set.got.push(one);
    }
    Ok(set)
}

/// The `omg_files` object and the report behind it. The three files are fetched one after the
/// other, each through the gates of `onion_fetch` (see `FetchTool::fetch_raw`), and each one
/// writes its own audit line. A file starts only if the call is under `FILE_FETCH_LATEST` old, so
/// the last one ends inside the 90 second limit of a tool call (plan 7.2). `call_started` is when
/// the call began, so the certificate check, when asked for, uses up the same time.
#[allow(clippy::too_many_arguments)]
async fn omg_section(
    policy: &Policy,
    fetch: &FetchTool,
    audit: &AuditLog,
    mode: Mode,
    v: &Verification,
    now: u64,
    call_started: Instant,
    facts: &mut Facts,
) -> Result<(Value, Option<omg::Report>), McpError> {
    let Some(addr) = v
        .address
        .as_deref()
        .and_then(|a| OnionAddress::parse(a).ok())
    else {
        return Ok((not_run("invalid_address"), None));
    };
    let Set {
        got,
        seen,
        bytes,
        warnings,
    } = fetch_set(
        fetch,
        audit,
        mode,
        addr.host(),
        &OMG_FILES,
        now,
        call_started,
    )
    .await?;
    let pins = policy.pins_for(addr.host());
    let report = omg::evaluate(&omg::Input {
        host: &addr,
        pins,
        now,
        lookalike: v.lookalike_of.is_some(),
        pgp: got[0].as_fetched(),
        mirrors: got[1].as_fetched(),
        canary: got[2].as_fetched(),
    });
    facts.budget = Some(fetch.budget_left());
    facts.bytes = Some(bytes);
    // A finished check is a fetched result. Otherwise the first fetch that did not give a page
    // says why.
    let first_problem = seen.iter().find(|(s, _)| *s != Some(Status::Fetched));
    if report.complete {
        facts.status = Some(Status::Fetched);
        facts.reason = Some(CHECK_OMG);
    } else if let Some((s, r)) = first_problem {
        facts.status = *s;
        facts.reason = *r;
    }
    let value = render_omg(&report, &warnings);
    Ok((value, Some(report)))
}

fn signature_json(s: &omg::Signature) -> Value {
    match s {
        omg::Signature::Verified { signer, created } => {
            json!({ "state": "verified", "signer": signer.to_hex(), "created": created })
        }
        omg::Signature::Refused(code) => json!({ "state": "refused", "code": code }),
        omg::Signature::NotChecked(code) => json!({ "state": "not_checked", "code": code }),
    }
}

/// What the check proves and what it does not. Fixed text.
const OMG_NOTE: &str = "A verified signature shows that whoever serves this address holds the private key it names, and that the signed mirror list names this address. It does not show who runs the site. Only a fingerprint you pinned in policy.toml from a source outside this site does that, and then it shows the key, not the operator. The site serves its own key file: it can leave out a revocation of its key, and designated revokers are not read. The canary does not name the address and the mirror list has no age, so an old list and a canary signed by the operator can be replayed for up to 14 days. A first sight is unpinned. Nothing here is a statement by an organization (attested is not built).";

/// The `omg_files` object. Only codes, numbers, fingerprints computed by the reader and onion
/// addresses that were parsed: no text of any file reaches it.
fn render_omg(r: &omg::Report, warnings: &[&str]) -> Value {
    let keys: Vec<Value> = r
        .pgp
        .keys
        .iter()
        .map(|k| {
            json!({
                "fingerprint": k.fingerprint.to_hex(),
                "algorithm": k.algorithm,
                "bits": k.bits,
                "created": k.created,
                "self_signed": k.self_signed,
                "state": k.state,
                "expires_at": k.expires_at,
            })
        })
        .collect();
    json!({
        "status": REPORTED_STATUS,
        "reason": Value::Null,
        "complete": r.complete,
        "level": r.level.as_str(),
        "level_reason": r.level_reason,
        "note": OMG_NOTE,
        "files": {
            "pgp": {
                "status": r.pgp.status.code(),
                "reason": r.pgp.reason,
                "next_step": file_step(r.pgp.status.code(), r.pgp.reason),
                "blocks": r.pgp.blocks,
                "rejected": r.pgp.rejected,
                "truncated": r.pgp.truncated,
                "keys": keys,
            },
            "mirrors": {
                "status": r.mirrors.status.code(),
                "reason": r.mirrors.reason,
                "next_step": file_step(r.mirrors.status.code(), r.mirrors.reason),
                "signature": signature_json(&r.mirrors.signature),
                "entries": r.mirrors.entries,
                "invalid_entries": r.mirrors.invalid_entries,
                "lists_this_address": r.mirrors.lists_this_address,
                "truncated": r.mirrors.truncated,
                "mirrors": r.mirrors.mirrors,
            },
            "canary": {
                "status": r.canary.status.code(),
                "reason": r.canary.reason,
                "next_step": file_step(r.canary.status.code(), r.canary.reason),
                "signature": signature_json(&r.canary.signature),
                "date": r.canary.date,
                "age_days": r.canary.age_days,
                "phrases": r.canary.phrases,
                "block_hash_form": r.canary.block_hash_form,
                "problem": r.canary.problem,
                "fresh": r.canary.fresh,
            },
        },
        "key_continuity": {
            "pin": r.key.pin.code(),
            "signers": r.key.signers.iter().map(|s| s.to_hex()).collect::<Vec<_>>(),
            "pins": r.key.pins,
        },
        "warnings": warnings,
    })
}

/// What the mirror check proves and what it does not. Fixed text.
const MIRRORS_NOTE: &str = "Only the mirrors of a signed list that passed the OMG check of this address are fetched, at most 4, in sorted order, each through the gates of onion_fetch. A mirror that policy.toml does not list (as an entry or as a mirror of an entry) and that no person approved is not dialed in any mode, and neither is one that a gate refuses (the denylist, a port, the budget). None of them counts as consistent. The list is the site's own claim and it can name an address the site does not control. A mirror of a mirror is never followed. consistent means that every mirror served the same key, the same signed list (after sorting its addresses) and a fresh canary. It does not show that one operator runs them: a site that holds one key and lists addresses it also runs passes, and so does a full copy of the files. An address that is down or refused is partial, never consistent. A finding (inconsistent) or a divergence of wallets or emails (differs) lowers the level to unverified. Wallets and emails come from the root page, can rotate for the same operator, and a clone that copies them looks the same: a difference is a signal, not proof. No text of any page is in the result.";

/// A future that borrows from the caller and can move between threads.
type Job<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Runs the futures together and gives their outputs in order. They borrow from the caller, so
/// nothing is spawned and no crate is needed. Each future is polled again only while it has not
/// finished.
async fn join_all<'a, T>(mut futures: Vec<Job<'a, T>>) -> Vec<T> {
    let mut done: Vec<Option<T>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, slot) in futures.iter_mut().zip(done.iter_mut()) {
            if slot.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *slot = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    done.into_iter().flatten().collect()
}

/// The root page of a run of fetches (its last file), read in memory for wallets and contacts.
fn root_page(set: &Set) -> Page {
    match set.got.last() {
        // The transport cuts a body at the cap plus one byte, and it flags a cut only for the size
        // on the wire. A compressed page of a few hundred KB can be megabytes long, so the length
        // of what was read is checked here. A mirror chooses its own page: see `mirrors`.
        Some(Got::Body(b, _)) if b.len() > MAX_ROOT_BYTES => Page::NotRead(mirrors::PAGE_TOO_LARGE),
        Some(Got::Body(b, charset)) => {
            let s = present::page_signals(b, charset.as_deref());
            Page::Read(PageFacts::new(&s.indicators, s.truncated, &s.scan))
        }
        Some(Got::Absent) => Page::NotRead("absent"),
        Some(Got::Failed(r) | Got::NotTried(r)) => Page::NotRead(r),
        None => Page::NotRead("not_tried"),
    }
}

/// The `mirrors` object and the report behind it. The mirrors come from the signed list of the
/// start address, at most `mirrors::MAX_MIRRORS_CHECKED` of them, and only when that list passed
/// the OMG check. Each mirror is fetched one file after the other (its three OMG files and its
/// root page), all mirrors at the same time, and so is the root page of the start address. Every
/// fetch goes through the gates of `onion_fetch` and writes its own audit line. The fetches of
/// one call start only while the call is under `FILE_FETCH_LATEST` old, as for the OMG files.
#[allow(clippy::too_many_arguments)]
async fn mirrors_section(
    policy: &Policy,
    fetch: &FetchTool,
    audit: &AuditLog,
    mode: Mode,
    addr: &OnionAddress,
    start: &omg::Report,
    now: u64,
    call_started: Instant,
    facts: &mut Facts,
) -> Result<(Value, Option<mirrors::Report>), McpError> {
    let (selected, listed) = match mirrors::select(addr, start) {
        Selection::NotRun(reason) => {
            return Ok((with_note(not_run(reason), MIRRORS_NOTE), None));
        }
        Selection::Run { selected, listed } => (selected, listed),
    };
    // The site names the mirrors, the operator allows them. A mirror that policy.toml does not
    // list (as an entry or as a mirror of an entry) and that no person approved is not dialed in
    // any mode, `open` included: the list of a site is never enough to follow an address.
    let allowed: Vec<bool> = selected
        .iter()
        .map(|h| fetch.is_listed(h) || fetch.is_approved(h))
        .collect();
    // The root page of the start address is only needed to compare it with a mirror.
    let mut jobs: Vec<(&str, &[(&str, usize)])> = Vec::new();
    if allowed.contains(&true) {
        jobs.push((addr.host(), &ROOT_ONLY));
    }
    jobs.extend(
        selected
            .iter()
            .zip(&allowed)
            .filter(|(_, ok)| **ok)
            .map(|(h, _)| (h.as_str(), &MIRROR_FILES[..])),
    );
    let futures: Vec<Job<'_, Result<Set, McpError>>> = jobs
        .iter()
        .map(|(host, files)| {
            let f: Job<'_, Result<Set, McpError>> = Box::pin(fetch_set(
                fetch,
                audit,
                mode,
                host,
                files,
                now,
                call_started,
            ));
            f
        })
        .collect();
    let mut sets = join_all(futures)
        .await
        .into_iter()
        .collect::<Result<Vec<Set>, McpError>>()?
        .into_iter();
    let mut bytes = 0u64;
    let start_page = if !allowed.contains(&true) {
        Page::NotRead("not_needed")
    } else {
        let set = sets.next();
        bytes = set.as_ref().map_or(0, |s| s.bytes);
        set.as_ref().map_or(Page::NotRead("not_tried"), root_page)
    };
    let mut warnings: Vec<&'static str> = Vec::new();
    let mut checked: Vec<mirrors::Checked> = Vec::new();
    for (host, ok) in selected.iter().zip(&allowed) {
        let set = if *ok {
            let Some(set) = sets.next() else { break };
            set
        } else {
            Set::not_tried("mirror_not_listed", MIRROR_FILES.len())
        };
        bytes = bytes.saturating_add(set.bytes);
        for w in &set.warnings {
            if !warnings.contains(w) {
                warnings.push(w);
            }
        }
        // A refused mirror (`block`) and a tagged one (`tag`) both raise the same warning.
        if (set
            .seen
            .iter()
            .any(|(s, _)| *s == Some(Status::RefusedDenylist))
            || (*ok && fetch.is_denylisted(host)))
            && !warnings.contains(&"mirror_on_denylist")
        {
            warnings.push("mirror_on_denylist");
        }
        let Ok(mirror) = OnionAddress::parse(host) else {
            continue;
        };
        let lookalike = verify::verify(host, policy).lookalike_of.is_some();
        let (Some(pgp), Some(list), Some(canary)) =
            (set.got.first(), set.got.get(1), set.got.get(2))
        else {
            continue;
        };
        let report = omg::evaluate(&omg::Input {
            host: &mirror,
            // The pins of a mirror change only its own level, which `mirrors::judge` never reads.
            pins: &[],
            now,
            lookalike,
            pgp: pgp.as_fetched(),
            mirrors: list.as_fetched(),
            canary: canary.as_fetched(),
        });
        checked.push(mirrors::Checked {
            host: host.clone(),
            lookalike,
            omg: report,
            page: root_page(&set),
        });
    }
    facts.budget = Some(fetch.budget_left());
    facts.bytes = Some(facts.bytes.unwrap_or(0).saturating_add(bytes));
    let report = mirrors::judge(&mirrors::Input {
        start,
        start_page: &start_page,
        listed,
        mirrors: &checked,
    });
    let show_contacts = policy.output().redaction != PolicyRedaction::Strict;
    let nonce = random_hex(16)
        .map_err(|_| McpError::internal_error("the random source is not available", None))?;
    let value = render_mirrors(&report, &selected, &warnings, show_contacts, &nonce)
        .map_err(|_| McpError::internal_error("the mirror comparison could not be shown", None))?;
    Ok((value, Some(report)))
}

fn file_json(f: &mirrors::FileState) -> Value {
    json!({
        "status": f.status.code(),
        "reason": f.reason,
        "next_step": file_step(f.status.code(), f.reason),
    })
}

/// A check that did not run: the next step comes from the one table in core.
fn not_run(reason: &str) -> Value {
    let mut v = json!({
        "status": "not_run",
        "reason": reason,
        "next_step": next_step::for_result(Some("not_run"), Some(reason)).code(),
    });
    if let Some(d) = next_step::reason_detail(reason) {
        v["detail"] = json!(d);
    }
    v
}

fn with_note(mut v: Value, note: &str) -> Value {
    v["note"] = json!(note);
    v
}

/// The next step of one file of a check. A file that was read or is absent has nothing to do
/// (`none`). A file that failed or was not tried takes its step from its reason.
fn file_step(status: &str, reason: Option<&str>) -> &'static str {
    match status {
        "read" | "absent" => next_step::NextStep::Done.code(),
        _ => next_step::for_result(Some(status), reason).code(),
    }
}

fn page_json(p: &Result<PageFacts, &'static str>) -> Value {
    match p {
        Ok(f) => json!({
            "status": "read",
            "wallets": f.wallet_count(),
            "contacts": f.contact_count(),
            "truncated": f.truncated,
            "injection": f.injection.name(),
            "injection_signals": f.injection_signals,
        }),
        Err(why) => json!({ "status": "not_read", "reason": why }),
    }
}

/// A comparison of one class. A wallet is a typed value that has the exact shape of its kind. The
/// emails are masked, and their domain part is text, so they stand in one block. At redaction
/// level `strict` no value is listed.
fn diff_json(d: &Diff, show_values: bool, nonce: &str) -> Result<Value, frame::FrameError> {
    let values: Vec<Value> = if show_values {
        crate::extract_view::list_values(&d.only_here, nonce)?
    } else {
        Vec::new()
    };
    Ok(json!({
        "state": d.state.code(),
        "here": d.here,
        "on_start": d.on_start,
        "common": d.common,
        "only_here": values,
        "only_here_total": d.only_here_total,
        "only_on_start_total": d.only_on_start_total,
    }))
}

/// The `mirrors` object. Codes, counts, digests, fingerprints, parsed onion addresses and the
/// typed wallet values and, in one block, the masked emails of `diff_json`. No other text of any
/// page or file.
fn render_mirrors(
    r: &mirrors::Report,
    selected: &[String],
    warnings: &[&str],
    show_contacts: bool,
    nonce: &str,
) -> Result<Value, frame::FrameError> {
    let mirrors_json: Vec<Value> = r
        .mirrors
        .iter()
        .map(|m| {
            let divergence = match &m.divergence {
                Compared::Not(why) => json!({ "status": "not_compared", "reason": why }),
                Compared::Done {
                    state,
                    wallets,
                    contacts,
                } => json!({
                    "status": "compared",
                    "state": state.code(),
                    "wallets": diff_json(wallets, true, nonce)?,
                    "contacts": diff_json(contacts, show_contacts, nonce)?,
                }),
            };
            Ok(json!({
                "host": m.host,
                "verdict": m.verdict.code(),
                "reasons": m.reasons,
                "files": {
                    "pgp": file_json(&m.pgp),
                    "mirrors": file_json(&m.mirrors),
                    "canary": file_json(&m.canary),
                },
                "signers": m.signers,
                "list_digest": m.list_digest,
                "list_created": m.list_created,
                "canary_date": m.canary_date,
                "canary_fresh": m.canary_fresh,
                "page": page_json(&m.page),
                "divergence": divergence,
            }))
        })
        .collect::<Result<_, frame::FrameError>>()?;
    Ok(json!({
        "status": REPORTED_STATUS,
        "reason": Value::Null,
        "verdict": r.verdict.code(),
        "complete": r.complete(),
        "reasons": r.reasons,
        "divergence": r.divergence.code(),
        "level_cap": r.level_cap.map(verify::Level::as_str),
        "level_reason": r.level_reason,
        "plan": {
            "cap": mirrors::MAX_MIRRORS_CHECKED,
            "listed": r.listed,
            "selected": selected,
            "not_selected": r.not_selected,
            "unchecked_entries": r.unchecked_entries,
        },
        "start": {
            "signers": r.start.signers,
            "list_digest": r.start.list_digest,
            "list_created": r.start.list_created,
            "page": page_json(&r.start.page),
        },
        "mirrors": mirrors_json,
        "note": MIRRORS_NOTE,
        "warnings": warnings,
    }))
}

/// Fixed code for each refusal reason. No input text.
fn error_code(e: AddressError) -> &'static str {
    match e {
        AddressError::Empty => "empty",
        AddressError::NonAscii => "non_ascii",
        AddressError::Idn => "idn",
        AddressError::Userinfo => "userinfo",
        AddressError::PercentEncoded => "percent_encoded",
        AddressError::InvalidCharacter => "invalid_character",
        AddressError::TrailingDot => "trailing_dot",
        AddressError::NotOnion => "not_onion",
        AddressError::Subdomain => "subdomain",
        AddressError::V2 => "v2",
        AddressError::BadLength => "bad_length",
        AddressError::BadBase32 => "bad_base32",
        AddressError::BadVersion => "bad_version",
        AddressError::BadChecksum => "bad_checksum",
    }
}

fn render(v: &Verification) -> Value {
    let mut out = json!({
        "address": v.address,
        "syntax_valid": v.syntax_valid,
        "version": v.version,
        "checksum_valid": v.checksum_valid,
        "allowlisted": v.allowlisted,
        "lookalike_of": v.lookalike_of,
        "level": v.level.as_str(),
        "checks_not_run": v.checks_not_run,
        "error": v.error.map(error_code),
    });
    // An address that does not parse is the caller's to fix.
    if let Some(code) = v.error.map(error_code) {
        out["next_step"] = json!(next_step::for_result(None, Some(code)).code());
        if let Some(d) = next_step::reason_detail(code) {
            out["detail"] = json!(d);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The last file starts by `FILE_FETCH_LATEST` and can run for the whole request deadline.
    #[test]
    fn the_last_file_ends_inside_the_call_limit_with_room_to_spare() {
        let deadline = onion_researcher_net::client::Limits::default().deadline;
        assert!(
            FILE_FETCH_LATEST + deadline + CALL_MARGIN <= CALL_LIMIT,
            "{FILE_FETCH_LATEST:?} + {deadline:?} + {CALL_MARGIN:?} must fit in {CALL_LIMIT:?}"
        );
    }

    /// A wallet is listed only with the exact shape of its kind. An email is masked text, so it
    /// is listed only inside one block. Anything else is not listed.
    #[test]
    fn a_value_is_listed_typed_or_in_a_block_and_nothing_else() {
        const NONCE: &str = "0123456789abcdef0123456789abcdef";
        const BTC: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let d = Diff {
            state: mirrors::State::Differs,
            here: 6,
            on_start: 0,
            common: 0,
            only_here: vec![
                ("bitcoin", BTC.to_owned()),
                ("bitcoin", "1abc".to_owned()),
                ("bitcoin", "line\nbreak".to_owned()),
                ("email", "j***@example.com".to_owned()),
                ("email", "j\u{202e}***@example.com".to_owned()),
                ("email", "k***@zqx.example".to_owned()),
                ("domain", "words.example".to_owned()),
                ("unknown", "x".to_owned()),
            ],
            only_here_total: 8,
            only_on_start_total: 0,
        };
        let shown = diff_json(&d, true, NONCE).unwrap();
        let list = shown["only_here"].as_array().unwrap();
        assert_eq!(list.len(), 3, "{shown}");
        assert_eq!(list[0], json!({ "kind": "bitcoin", "value": BTC }));
        let (kind, block) = (&list[1], &list[2]);
        assert_eq!(
            (kind["kind"].as_str(), kind["distinct"].as_u64()),
            (Some("email"), Some(2)),
            "{shown}"
        );
        assert_eq!(
            kind["values"].as_str().unwrap(),
            format!(
                "<<<UNTRUSTED_CONTENT nonce={NONCE} source=indicator_values>>>\nj***@example.com\nk***@zqx.example\n<<<END_UNTRUSTED_CONTENT nonce={NONCE}>>>"
            )
        );
        assert_eq!(block["kind"], "domain");
        assert_eq!(diff_json(&d, false, NONCE).unwrap()["only_here"], json!([]));
    }

    /// The futures run together (the time is the longest, not the sum), the outputs come back in
    /// the order of the futures, and each one is polled to the end exactly once.
    #[test]
    fn join_all_runs_together_and_keeps_the_order() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let polls = std::sync::atomic::AtomicUsize::new(0);
            let started = tokio::time::Instant::now();
            let one = |secs: u64, tag: &'static str| -> Job<'_, (u64, &'static str)> {
                let polls = &polls;
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (secs, tag)
                })
            };
            let out = join_all(vec![one(30, "a"), one(10, "b"), one(20, "c")]).await;
            assert_eq!(out, vec![(30, "a"), (10, "b"), (20, "c")]);
            assert_eq!(started.elapsed(), Duration::from_secs(30));
            assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 3);
            // No future: nothing to wait for.
            let none: Vec<Job<'_, u8>> = Vec::new();
            assert!(join_all(none).await.is_empty());
        });
    }

    fn args(v: Value) -> JsonObject {
        match v {
            Value::Object(m) => m,
            _ => JsonObject::new(),
        }
    }

    #[test]
    fn bad_arguments_get_fixed_messages_without_echo() {
        let long = "a".repeat(MAX_ADDRESS_INPUT + 1);
        let cases = [
            (None, "address is required"),
            (Some(json!({})), "address is required"),
            (Some(json!({ "address": 5 })), "address must be a string"),
            (Some(json!({ "address": null })), "address must be a string"),
            (Some(json!({ "address": long })), "address is too long"),
            (
                Some(json!({ "address": "x.onion", "SECRET-KEY": 1 })),
                "unknown argument",
            ),
            (
                Some(json!({ "address": "x.onion", "checks": "https_certificate" })),
                "checks must be an array",
            ),
            (
                Some(json!({ "address": "x.onion", "checks": ["omg"] })),
                "unknown check",
            ),
            (
                Some(json!({ "address": "x.onion", "checks": [5] })),
                "unknown check",
            ),
            (
                Some(json!({ "address": "x.onion", "checks": ["HTTPS_CERTIFICATE"] })),
                "unknown check",
            ),
            (
                Some(json!({ "address": "x.onion", "checks": vec!["https_certificate"; 5] })),
                "too many checks",
            ),
        ];
        for (input, want) in cases {
            let input = input.map(args);
            let err = parse_args(input.as_ref()).unwrap_err();
            assert_eq!(err, want);
            assert!(!err.contains("SECRET"));
        }
    }

    /// From the TLS probe through the core report to the JSON: a server that replays a chain it
    /// holds no key for is `chain_only`, never `trusted`. The roots are the throwaway CA of the
    /// test, because the stdio server trusts the Mozilla roots only.
    #[test]
    fn a_chain_without_the_key_is_chain_only_and_a_proven_chain_is_trusted() {
        use onion_researcher_net::client::Fetcher;
        use onion_researcher_net::isolation::IsolationBook;
        use onion_researcher_net::limiter::{Limiter, LimiterConfig};
        use onion_researcher_net::session::{Session, SessionConfig};
        use onion_researcher_testkit::pki::{self, Pki};
        use onion_researcher_testkit::{FakeSocks, Script};

        const H: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ca = Pki::new();
            let cases = [
                (
                    pki::server_config_with_foreign_key(ca.leaf(H), &ca.leaf(H)),
                    "chain_only",
                    false,
                    json!(["handshake_incomplete"]),
                ),
                (pki::server_config(ca.leaf(H)), "trusted", true, json!([])),
            ];
            for (config, trust, complete, warnings) in cases {
                let fake = FakeSocks::start(Script::Https {
                    config,
                    body: vec![],
                })
                .await;
                let session = Session::new(
                    Fetcher::with_roots(fake.addr, ca.roots()).unwrap(),
                    Limiter::new(LimiterConfig::new(2, std::time::Duration::ZERO)),
                    IsolationBook::new("n".to_owned()),
                    std::sync::Arc::new(|_| true),
                    SessionConfig::default(),
                );
                let probe = session.probe_certificates(H, false).await.unwrap();
                let report = report_of(&probe, H, 1_800_000_000);
                let v = render_report(&report, &report.warnings, &"0".repeat(32)).unwrap();
                assert_eq!(v["trust"], trust);
                assert_eq!(v["handshake_complete"], complete);
                assert_eq!(v["warnings"], warnings);
            }
        });
    }

    #[test]
    fn an_unreadable_chain_that_was_cut_shows_what_the_probe_saw() {
        let junk = vec![0x30u8, 0x03, 0x01, 0x01, 0xFF];
        let chain = vec![junk; 3];
        let r = cert::report(&chain, 12, cert::Trust::Invalid, false, "x.onion", 0);
        let v = render_report(&r, &["a_warning"], &"0".repeat(32)).unwrap();
        assert_eq!(v["handshake_complete"], false);
        assert_eq!(v["chain_len"], 12);
        assert_eq!(v["trust"], "invalid");
        assert_eq!(v["warnings"], json!(["a_warning"]));
        let certs = v["certificates"].as_array().unwrap();
        let shown: Vec<_> = certs
            .iter()
            .map(|c| (c["position"].as_u64().unwrap(), c["ok"].as_bool().unwrap()))
            .collect();
        assert_eq!(shown, [(1, false), (2, false), (3, false)]);
        assert_eq!(certs[0]["error"], "bad_tag");
    }

    #[test]
    fn every_error_code_matches_its_schema_pattern() {
        let all = [
            AddressError::Empty,
            AddressError::NonAscii,
            AddressError::Idn,
            AddressError::Userinfo,
            AddressError::PercentEncoded,
            AddressError::InvalidCharacter,
            AddressError::TrailingDot,
            AddressError::NotOnion,
            AddressError::Subdomain,
            AddressError::V2,
            AddressError::BadLength,
            AddressError::BadBase32,
            AddressError::BadVersion,
            AddressError::BadChecksum,
        ];
        let mut seen = std::collections::HashSet::new();
        for e in all {
            let c = error_code(e);
            assert!(!c.is_empty() && c.len() <= 40, "{c}");
            assert!(
                c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            );
            assert!(seen.insert(c), "duplicate {c}");
        }
    }
}
