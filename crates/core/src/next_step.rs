//! What an agent should do next after a typed refusal or error.
//!
//! One table maps every status code and every top-level reason code to a fixed `next_step`.
//! The servers read this table and nothing else. The values are a closed set, so a client can
//! branch on them with no text parsing, and no network text can reach them.
//!
//! | Value | Meaning |
//! |---|---|
//! | `none` | Nothing to do. The call worked. |
//! | `fix_arguments` | The arguments are the problem. Change them as `detail` says and send one new call. |
//! | `wait_and_retry` | A short wait fixes it. The only status with `retryable: true`, and a hunt whose call deadline left nothing read. |
//! | `ask_operator` | Only the operator can fix it: a file, a limit, the Tor stack or an approval. |
//! | `stop` | Report the status and do not try again. The refusal is final or a retry does not help. |
//!
//! There is no `retry` value: nothing in this server is safe to repeat at once. `wait_and_retry`
//! holds exactly the statuses whose `retryable` is true (a test keeps the two in step).
//!
//! A code with no entry gets `stop`. That is the fail-closed answer. Tests keep the table
//! complete for every status and for every reason that the core types can produce.

use crate::address::AddressError;
use crate::status::Status;
use crate::url::UrlError;

/// The closed set of next steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextStep {
    Done,
    FixArguments,
    WaitAndRetry,
    AskOperator,
    Stop,
}

impl NextStep {
    /// Every value, for schemas and tests.
    pub const ALL: [NextStep; 5] = [
        NextStep::Done,
        NextStep::FixArguments,
        NextStep::WaitAndRetry,
        NextStep::AskOperator,
        NextStep::Stop,
    ];

    /// Stable snake_case code. Part of the tool output.
    pub const fn code(self) -> &'static str {
        match self {
            NextStep::Done => "none",
            NextStep::FixArguments => "fix_arguments",
            NextStep::WaitAndRetry => "wait_and_retry",
            NextStep::AskOperator => "ask_operator",
            NextStep::Stop => "stop",
        }
    }
}

impl NextStep {
    /// What the agent does for this value. One text, read by the `onion://reasons` resource, so
    /// the rule is written once. It matches the table of the analyst agent and the tool reference.
    pub const fn action(self) -> &'static str {
        match self {
            NextStep::Done => "The call worked. Nothing to do.",
            NextStep::FixArguments => {
                "Change the arguments as detail says and send one new call. A second fix_arguments for the same task: stop and report it."
            }
            NextStep::WaitAndRetry => {
                "Wait, then send one new call. If that call also says wait_and_retry, stop and report it."
            }
            NextStep::AskOperator => {
                "Only the operator can fix it: a file, a limit, the Tor stack or an approval. Report the status and reason and stop. Do not try another route."
            }
            NextStep::Stop => {
                "Final, or a retry does not help. Report the status and reason and stop. Do not try another route."
            }
        }
    }
}

use NextStep::{AskOperator, Done, FixArguments, Stop, WaitAndRetry};

/// The default step of each status. Every `Status` code is here, plus the codes that only some
/// tools use: `ok`, `invalid_arguments`, `state_unavailable` and the outcome `could_not_look`.
pub const STATUS_STEPS: &[(&str, NextStep)] = &[
    ("fetched", Done),
    ("not_modified", Done),
    ("ok", Done),
    ("bot_wall", Stop),
    ("login_wall", Stop),
    ("queue_or_pow_page", Stop),
    ("service_unreachable", Stop),
    ("descriptor_not_found", Stop),
    ("timeout", Stop),
    ("http_error", Stop),
    ("refused_policy", AskOperator),
    ("refused_denylist", Stop),
    ("refused_outbound_secret", Stop),
    ("refused_scope", AskOperator),
    ("unsupported_content", Stop),
    ("too_large", Stop),
    ("tor_bootstrapping", WaitAndRetry),
    ("tor_unavailable", AskOperator),
    ("approval_required", AskOperator),
    ("invalid_arguments", FixArguments),
    ("state_unavailable", AskOperator),
    ("could_not_look", Stop),
    // States of one check or one file inside an `onion_verify` result. The reason decides. A page
    // that was not read and a comparison that was not made are gaps in a report, not failed checks,
    // so they carry no `next_step`.
    ("not_run", Stop),
    ("failed", Stop),
    ("not_tried", Stop),
];

/// The step of a reason code. A reason wins over the default of its status.
pub const REASON_STEPS: &[(&str, NextStep)] = &[
    // The arguments are wrong or break a limit the caller can meet.
    ("invalid_arguments", FixArguments),
    ("invalid_url", FixArguments),
    ("invalid_address", FixArguments),
    ("query_string_not_allowed", FixArguments),
    ("query_too_long", FixArguments),
    ("query_too_short", FixArguments),
    ("redaction_off_not_permitted", FixArguments),
    ("intent_not_allowed", FixArguments),
    // The caller can read these ids and modes in `onion_status`: `engagement.id`, and per subject
    // `engagement.subjects` with its kind and the modes that can run on it. So a wrong one is the
    // caller's to fix. The scope check is the same: only the choice of an id or mode changes.
    ("unknown_engagement", FixArguments),
    ("unknown_subject", FixArguments),
    ("mode_not_allowed", FixArguments),
    ("subject_kind_not_allowed", FixArguments),
    // A declared value breaks a term rule. The caller wrote the value, so it changes it. The text
    // never echoes the value.
    ("declared_bad_value", FixArguments),
    ("declared_bad_indicator", FixArguments),
    ("declared_card_number", FixArguments),
    ("declared_not_normalized", FixArguments),
    // The address does not parse (`onion_verify` error codes). The caller wrote it, so it fixes it.
    ("empty", FixArguments),
    ("non_ascii", FixArguments),
    ("idn", FixArguments),
    ("userinfo", FixArguments),
    ("percent_encoded", FixArguments),
    ("invalid_character", FixArguments),
    ("trailing_dot", FixArguments),
    ("not_onion", FixArguments),
    ("subdomain", FixArguments),
    ("v2", FixArguments),
    ("bad_length", FixArguments),
    ("bad_base32", FixArguments),
    ("bad_version", FixArguments),
    ("bad_checksum", FixArguments),
    // A short wait fixes it.
    ("canary_pending", WaitAndRetry),
    // The deadline of a hunt call cut the batch before a source was read. The next call reads on.
    ("call_deadline", WaitAndRetry),
    // Only the operator can change this: policy.toml, engagement.toml, the stack or a limit.
    ("host_not_allowed", AskOperator),
    ("approval_required", AskOperator),
    ("agent_scope_off", AskOperator),
    ("agent_scope_full", AskOperator),
    ("port_not_allowed", AskOperator),
    ("mirror_not_listed", AskOperator),
    ("redirect_not_allowed", AskOperator),
    ("build_stale", AskOperator),
    ("denylist_untrusted", AskOperator),
    ("search_off_in_strict", AskOperator),
    ("budget_requests", AskOperator),
    ("budget_new_hosts", AskOperator),
    ("budget_bytes", AskOperator),
    ("budget_searches", AskOperator),
    ("budget_approvals", AskOperator),
    ("budget_exhausted", AskOperator),
    ("no_elicitation", AskOperator),
    ("elicitation_error", AskOperator),
    ("elicitation_timeout", AskOperator),
    ("prompt_interrupted", AskOperator),
    ("canary_failed", AskOperator),
    ("proxy_not_configured", AskOperator),
    ("proxy_breaker_open", AskOperator),
    ("no_engagement", AskOperator),
    ("engagement_invalid", AskOperator),
    ("engagement_not_started", AskOperator),
    ("engagement_expired", AskOperator),
    ("engagement_not_monitorable", AskOperator),
    ("term_shape_not_allowed", AskOperator),
    ("subject_incomplete", AskOperator),
    ("person_basis_missing", AskOperator),
    ("subject_has_no_matchable_term", AskOperator),
    ("term_not_matchable", AskOperator),
    ("no_organization_subject", AskOperator),
    ("trail_file_missing", AskOperator),
    ("trail_file_unreadable", AskOperator),
    ("state_dir_missing", AskOperator),
    ("state_key_file_missing", AskOperator),
    ("state_key_file_unreadable", AskOperator),
    ("state_bad_key", AskOperator),
    ("state_key_file_writable", AskOperator),
    ("state_not_regular_file", AskOperator),
    ("state_authentication_failed", AskOperator),
    ("state_malformed", AskOperator),
    ("state_bad_version", AskOperator),
    ("state_out_of_sequence", AskOperator),
    ("state_broken_chain", AskOperator),
    ("state_key_missing", AskOperator),
    ("state_salt_damaged", AskOperator),
    ("state_too_large", AskOperator),
    ("state_io", AskOperator),
    ("state_torn_tail", AskOperator),
    ("state_locked", AskOperator),
    ("state_entropy", AskOperator),
    ("state_behind_anchor", AskOperator),
    ("state_anchor_mismatch", AskOperator),
    ("state_payload_too_large", AskOperator),
    ("state_seq_exhausted", AskOperator),
    ("runlog_truncated", AskOperator),
    ("runlog_bad_version", AskOperator),
    ("runlog_bad_kind", AskOperator),
    ("runlog_bad_tag", AskOperator),
    ("runlog_bad_value", AskOperator),
    ("runlog_too_many", AskOperator),
    ("runlog_trailing_bytes", AskOperator),
    ("runlog_too_large", AskOperator),
    ("runlog_inconsistent", AskOperator),
    // Final. A retry or a rewrite does not help, or must not be tried.
    ("approval_declined", Stop),
    ("denylist_hit", Stop),
    ("protected_term", Stop),
    // A declare that a retry with another kind, parent or value would only be a way around.
    ("kind_not_declarable", Stop),
    ("mode_not_declarable", Stop),
    ("depth_exceeded", Stop),
    ("declared_secret", Stop),
    ("declared_duplicate_term", Stop),
    ("secret_format", Stop),
    ("hex_run", Stop),
    ("base64_run", Stop),
    ("high_entropy", Stop),
    ("mode_not_built", Stop),
    ("fixed_limit_person_location", Stop),
    ("fixed_limit_scoring", Stop),
    ("fixed_limit_images", Stop),
    ("fixed_limit_full_credentials", Stop),
    ("redirect_loop", Stop),
    ("redirect_refused", Stop),
    ("redirect_clearnet", Stop),
    ("redirect_unresolved", Stop),
    ("too_many_redirects", Stop),
    // Failures on the way to a site and back. Each one ends the call and a retry is the person's
    // call, so none is `wait_and_retry`.
    ("proxy_unreachable", AskOperator),
    ("proxy_protocol", AskOperator),
    ("proxy_io", Stop),
    ("host_breaker_open", Stop),
    ("connect_deadline", Stop),
    ("read_timeout", Stop),
    ("tls_failed", Stop),
    ("bad_argument", Stop),
    ("malformed_response", Stop),
    ("compression_ratio", Stop),
    ("redirect_bad_location", Stop),
    ("general_failure", Stop),
    ("not_allowed", Stop),
    ("network_unreachable", Stop),
    ("host_unreachable", Stop),
    ("connection_refused", Stop),
    ("ttl_expired", Stop),
    ("command_not_supported", Stop),
    ("address_type_not_supported", Stop),
    ("descriptor_not_found", Stop),
    ("descriptor_invalid", Stop),
    ("introduction_failed", Stop),
    ("rendezvous_failed", Stop),
    ("client_auth_missing", Stop),
    ("client_auth_wrong", Stop),
    ("invalid_onion_address", Stop),
    ("introduction_timed_out", Stop),
    ("unknown_reply_code", Stop),
    ("http_status", Stop),
    ("content_type", Stop),
    ("content_encoding", Stop),
    ("too_large", Stop),
    ("deadline", Stop),
    ("time_budget", Stop),
    ("start_not_verified", Stop),
    ("stix_invalid", Stop),
    ("stix_no_usable_lines", Stop),
    ("stix_time_out_of_range", Stop),
];

/// The shared text for an address that does not parse. An `onion_verify` error code gets it
/// unless [`reason_detail`] has its own text.
const ADDRESS_DETAIL: &str = "The address is not a bare v3 onion host. Use 56 characters of a-z and 2-7 followed by .onion, with no scheme, path, port or credentials.";

/// The fixed `detail` of a reason that needs more than the generic text of its status. For
/// `fix_arguments` it says what to change, so the rule "change the arguments as detail says" has
/// something to follow. The session budgets, the denylist and a declined approval say who acts.
/// A reason that is not here keeps the generic text of its status. `invalid_arguments` is not here: its detail
/// names the rule that broke and comes from the handler.
pub fn reason_detail(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "invalid_url" => {
            "The url is not valid. Send a full URL with a scheme: http://<address>.onion/ or https://<address>.onion/."
        }
        "invalid_address" => ADDRESS_DETAIL,
        "query_string_not_allowed" => {
            "A query string is not allowed for this host. Send the URL without the part from the ? on."
        }
        "query_too_long" => {
            "The query is too long or holds a control character. Use at most 120 characters and 256 bytes of plain text."
        }
        "query_too_short" => {
            "The query has no word that is long enough for the search engines. Add a longer word."
        }
        "redaction_off_not_permitted" => {
            "The redact value off is not permitted by policy. Use strict or standard, or leave redact out."
        }
        "intent_not_allowed" => {
            "This intent does not belong to the mode. Leave intent out: it defaults to the one intent of the mode."
        }
        "no_engagement" => {
            "There is no engagement.toml. Ask the operator to add it to the config folder, then start a new session."
        }
        "engagement_invalid" => {
            "engagement.toml did not load. Ask the operator to fix it (see engagement.error in onion_status), then start a new session."
        }
        "engagement_not_started" => {
            "The engagement has not started. Ask the operator to check starts in engagement.toml. An edit needs a new session."
        }
        "engagement_expired" => {
            "The engagement has expired. Ask the operator to set a later expires in engagement.toml, then start a new session."
        }
        "unknown_engagement" => "Use engagement.id from onion_status.",
        "unknown_subject" => {
            "No subject has this id. Use an id from onion_status engagement.subjects. If none fits the task, report that."
        }
        "mode_not_allowed" => {
            "The engagement does not list this mode. Use a mode from onion_status engagement.modes that fits the task. If none does, report that."
        }
        "subject_kind_not_allowed" => {
            "This mode does not take this kind of subject. Use an id whose modes include this mode in onion_status engagement.subjects. If none does, report that."
        }
        "budget_requests" => {
            "The session has no requests left. Ask the operator to raise the budget or start a new session."
        }
        "budget_new_hosts" => {
            "The session has no new hosts left. Ask the operator to raise the budget or start a new session."
        }
        "budget_bytes" => {
            "The session has no bytes left. Ask the operator to raise the budget or start a new session."
        }
        "budget_searches" => {
            "The session has no searches left. Ask the operator to raise the budget or start a new session."
        }
        "budget_approvals" => {
            "The session has no approvals left. Ask the operator to raise the budget or start a new session."
        }
        "budget_exhausted" => {
            "The session budget ran out before every source was read. Ask the operator to raise it or start a new session."
        }
        "declared_bad_value" => {
            "A declared value breaks a term rule: 2 to 120 characters, trimmed, and one the kind takes. Send 1 to 10 values that fit the kind."
        }
        "declared_bad_indicator" => {
            "A declared indicator is not a whole indicator that the server recognises. Send one onion address, wallet, hash, CVE id, domain, card prefix or handle per value."
        }
        "declared_card_number" => {
            "A declared value holds a card number. Send no card number. A prefix of 6 to 8 digits is an indicator of kind indicator."
        }
        "declared_not_normalized" => {
            "A declared value holds a hidden or combining character, or text that the output sanitizer would change. Send plain, precomposed text."
        }
        "denylist_untrusted" => {
            "No usable abuse denylist is loaded, so nothing is requested. Ask the operator to set it up (README, \"Denylist setup\"), then start a new session."
        }
        "approval_declined" => {
            "A person declined this host, so it was not requested. Do not ask for it again."
        }
        // Length and characters are right for these two, so the shared text would mislead.
        "bad_version" => {
            "The address version is not 3, so it is mistyped or not v3. A v3 address ends in d.onion, so check the end first. Copy it again from its source. Do not guess."
        }
        "bad_checksum" => {
            "The address checksum does not match, so at least one character is wrong. Copy the address again from its source. Do not guess."
        }
        "term_shape_not_allowed" => {
            "This mode does not take a value of this shape. onion_status lists the modes each subject can run."
        }
        r if ADDRESS_ERRORS.contains(&r) => ADDRESS_DETAIL,
        _ => return None,
    })
}

/// The text for a full URL whose host is mistyped or is not a v3 address. [`ADDRESS_DETAIL`]
/// would be wrong there: it says to send no scheme.
const URL_HOST_DETAIL: &str = "The host in the url is not a v3 onion address. A v3 address has 56 characters of a-z and 2-7, then .onion. Copy the address again from its source. Do not guess.";

/// The `detail` of an `invalid_url` refusal that names what is wrong with the host. `None` keeps
/// the general text of `invalid_url`: a URL problem, or a host that does not end in `.onion`.
/// `url` is the refused URL and `error` what [`OnionUrl::parse`](crate::url::OnionUrl::parse) said
/// of it. The text is fixed and holds nothing of the URL.
pub fn url_detail(url: &str, error: UrlError) -> Option<&'static str> {
    let UrlError::Host(e) = error else {
        return None;
    };
    match e {
        AddressError::BadChecksum => reason_detail("bad_checksum"),
        AddressError::BadVersion => reason_detail("bad_version"),
        _ => ends_in_onion(url).then_some(URL_HOST_DETAIL),
    }
}

/// True when the host of `url` ends in `.onion`, in any case, with or without trailing dots.
fn ends_in_onion(url: &str) -> bool {
    let rest = url.split_once("//").map_or("", |(_, rest)| rest);
    let end = rest.find(['/', '?', '#', ':']).unwrap_or(rest.len());
    let host = rest[..end].trim_end_matches('.').to_ascii_lowercase();
    host.ends_with(".onion")
}

/// The error codes of an address that does not parse.
const ADDRESS_ERRORS: [&str; 14] = [
    "empty",
    "non_ascii",
    "idn",
    "userinfo",
    "percent_encoded",
    "invalid_character",
    "trailing_dot",
    "not_onion",
    "subdomain",
    "v2",
    "bad_length",
    "bad_base32",
    "bad_version",
    "bad_checksum",
];

fn find(table: &[(&str, NextStep)], code: &str) -> Option<NextStep> {
    table.iter().find(|(c, _)| *c == code).map(|(_, s)| *s)
}

/// The step for a status code.
pub fn for_status(status: &str) -> Option<NextStep> {
    find(STATUS_STEPS, status)
}

/// The step for a reason code.
pub fn for_reason(reason: &str) -> Option<NextStep> {
    find(REASON_STEPS, reason)
}

/// The step of a result: its reason if the table knows it, else its status, else `stop`.
/// Both inputs are fixed codes. A code that the table does not know cannot raise the answer
/// above `stop`.
pub fn for_result(status: Option<&str>, reason: Option<&str>) -> NextStep {
    reason
        .and_then(for_reason)
        .or_else(|| status.and_then(for_status))
        .unwrap_or(Stop)
}

/// The step for a status of the core `Status` type with an optional reason.
pub fn for_status_reason(status: Status, reason: Option<&str>) -> NextStep {
    for_result(Some(status.code()), reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget;
    use crate::engagement::{FixedLimit, Refusal as ScopeRefusal};
    use crate::hunt::PlanError;
    use crate::outbound;
    use crate::policy::Refusal as PolicyRefusal;

    #[test]
    fn every_status_has_an_entry() {
        for s in Status::ALL {
            assert!(
                for_status(s.code()).is_some(),
                "no next_step for {}",
                s.code()
            );
        }
        for extra in [
            "ok",
            "invalid_arguments",
            "state_unavailable",
            "could_not_look",
        ] {
            assert!(for_status(extra).is_some(), "{extra}");
        }
    }

    /// `wait_and_retry` is the one step that says a retry works, so it must be exactly the
    /// statuses that the core calls retryable.
    #[test]
    fn wait_and_retry_is_exactly_the_retryable_statuses() {
        for s in Status::ALL {
            let step = for_status(s.code()).unwrap_or(Stop);
            assert_eq!(
                step == WaitAndRetry,
                s.retryable(),
                "{} disagrees with retryable()",
                s.code()
            );
        }
    }

    #[test]
    fn the_success_statuses_are_none_and_nothing_else_is() {
        for (code, step) in STATUS_STEPS {
            let ok = matches!(*code, "fetched" | "not_modified" | "ok");
            assert_eq!(*step == Done, ok, "{code}");
        }
        for (code, step) in REASON_STEPS {
            assert_ne!(*step, Done, "a reason is never a success: {code}");
        }
    }

    /// Every reason that a core type can produce has an entry. The servers add their own
    /// literals to the same table, and the stdio tests check every typed result they see.
    #[test]
    fn every_reason_the_core_can_produce_has_an_entry() {
        let mut codes: Vec<&str> = Vec::new();
        codes.extend(
            [
                budget::Refusal::Requests,
                budget::Refusal::NewHosts,
                budget::Refusal::Bytes,
                budget::Refusal::Searches,
                budget::Refusal::Approvals,
            ]
            .map(budget::Refusal::code),
        );
        codes.extend(
            [
                PolicyRefusal::HostNotAllowed,
                PolicyRefusal::ApprovalRequired,
                PolicyRefusal::PortNotAllowed,
            ]
            .map(PolicyRefusal::code),
        );
        codes.extend(
            [
                outbound::Refusal::SecretFormat,
                outbound::Refusal::HexRun,
                outbound::Refusal::Base64Run,
                outbound::Refusal::HighEntropy,
                outbound::Refusal::QueryTooLong,
            ]
            .map(outbound::Refusal::code),
        );
        codes.push(crate::privacy::PROTECTED_TERM);
        codes.extend(
            [
                crate::runlog::CodecError::Truncated,
                crate::runlog::CodecError::BadVersion,
                crate::runlog::CodecError::BadKind,
                crate::runlog::CodecError::BadTag,
                crate::runlog::CodecError::BadValue,
                crate::runlog::CodecError::TooMany,
                crate::runlog::CodecError::TrailingBytes,
                crate::runlog::CodecError::TooLarge,
                crate::runlog::CodecError::Inconsistent,
            ]
            .map(crate::runlog::CodecError::code),
        );
        codes.extend(
            [
                crate::state::ErrorKind::Malformed,
                crate::state::ErrorKind::BadVersion,
                crate::state::ErrorKind::OutOfSequence,
                crate::state::ErrorKind::BrokenChain,
                crate::state::ErrorKind::Authentication,
                crate::state::ErrorKind::BehindAnchor,
                crate::state::ErrorKind::AnchorMismatch,
                crate::state::ErrorKind::PayloadTooLarge,
                crate::state::ErrorKind::SeqExhausted,
                crate::state::ErrorKind::BadKey,
            ]
            .map(crate::state::ErrorKind::code),
        );
        codes.extend(FixedLimit::ALL.map(FixedLimit::code));
        codes.extend(
            [
                ScopeRefusal::NotStarted,
                ScopeRefusal::Expired,
                ScopeRefusal::ModeNotAllowed,
                ScopeRefusal::UnknownSubject,
                ScopeRefusal::IntentNotAllowed,
                ScopeRefusal::SubjectKindNotAllowed,
                ScopeRefusal::TermShapeNotAllowed,
                ScopeRefusal::SubjectIncomplete,
                ScopeRefusal::PersonBasisMissing,
            ]
            .map(ScopeRefusal::code),
        );
        codes.extend(
            crate::engagement::DeclareRefusal::NEW.map(crate::engagement::DeclareRefusal::code),
        );
        codes.extend(
            [
                PlanError::ModeNotBuilt,
                PlanError::NoTerms,
                PlanError::TermNotMatchable,
                PlanError::NoOrganization,
            ]
            .map(PlanError::code),
        );
        for code in codes {
            assert!(for_reason(code).is_some(), "no next_step for reason {code}");
        }
    }

    #[test]
    fn the_tables_have_no_duplicates_and_use_the_closed_alphabet() {
        for table in [STATUS_STEPS, REASON_STEPS] {
            let mut seen = std::collections::HashSet::new();
            for (code, _) in table {
                assert!(seen.insert(*code), "duplicate {code}");
                assert!(
                    !code.is_empty()
                        && code.len() <= 40
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "{code}"
                );
            }
        }
    }

    #[test]
    fn a_reason_wins_over_its_status_and_an_unknown_code_is_stop() {
        assert_eq!(
            for_result(Some("refused_policy"), Some("approval_declined")),
            Stop
        );
        assert_eq!(
            for_result(Some("refused_policy"), Some("invalid_url")),
            FixArguments
        );
        assert_eq!(
            for_result(Some("refused_policy"), Some("not_a_known_reason")),
            AskOperator
        );
        assert_eq!(
            for_result(Some("tor_bootstrapping"), Some("canary_pending")),
            WaitAndRetry
        );
        assert_eq!(for_result(Some("fetched"), None), Done);
        // Known-false: a code the table does not know never gives an easier answer than stop.
        assert_eq!(for_result(Some("made_up"), None), Stop);
        assert_eq!(for_result(None, Some("made_up")), Stop);
        assert_eq!(for_result(None, None), Stop);
    }

    /// The rule says: change the arguments as `detail` says. So every reason with `fix_arguments`
    /// has its own text, and no text is the generic one of a status.
    #[test]
    fn every_fix_arguments_reason_says_what_to_change() {
        for (reason, step) in REASON_STEPS {
            if *step != FixArguments || *reason == "invalid_arguments" {
                continue;
            }
            let d = reason_detail(reason).unwrap_or_else(|| panic!("{reason} has no detail"));
            assert!(
                d.is_ascii() && d.len() <= 200 && !d.contains(" - "),
                "{reason}: {d}"
            );
            for s in Status::ALL {
                assert_ne!(d, s.detail(), "{reason} has the generic text");
            }
        }
        // Known-false: a reason that is not a fix has no text, so nothing is invented.
        for r in [
            "denylist_hit",
            "subject_incomplete",
            "made_up",
            "invalid_arguments",
        ] {
            assert_eq!(reason_detail(r), None, "{r}");
        }
        for r in ADDRESS_ERRORS {
            assert_eq!(for_reason(r), Some(FixArguments), "{r}");
        }
    }

    #[test]
    fn a_url_with_a_bad_host_says_what_is_wrong_with_the_host() {
        use AddressError as A;
        let onion = "http://name.onion/";
        for (url, e, want) in [
            (onion, A::BadChecksum, reason_detail("bad_checksum")),
            (onion, A::BadVersion, reason_detail("bad_version")),
            (onion, A::V2, Some(URL_HOST_DETAIL)),
            (onion, A::BadLength, Some(URL_HOST_DETAIL)),
            (onion, A::BadBase32, Some(URL_HOST_DETAIL)),
            (
                "HTTP://A_B.ONION.:80/x",
                A::InvalidCharacter,
                Some(URL_HOST_DETAIL),
            ),
            (
                "http://a,b.onion?q=1",
                A::InvalidCharacter,
                Some(URL_HOST_DETAIL),
            ),
            (
                "http://www.name.onion/",
                A::Subdomain,
                Some(URL_HOST_DETAIL),
            ),
            // Known false: a host that does not end in `.onion` keeps the general text.
            ("http://example.com/", A::NotOnion, None),
            ("http://a_b.example/x.onion", A::InvalidCharacter, None),
            ("http://name,onion/", A::InvalidCharacter, None),
            ("http://name.onion.example/", A::NotOnion, None),
        ] {
            assert_eq!(url_detail(url, UrlError::Host(e)), want, "{url} {e:?}");
        }
        assert_eq!(url_detail(onion, UrlError::MissingScheme), None);
        assert!(URL_HOST_DETAIL.is_ascii() && URL_HOST_DETAIL.len() <= 200);
    }

    /// The exact texts that an agent reads. A change here is a change of what the agent is told.
    #[test]
    fn the_fixed_details_are_pinned() {
        for (reason, want) in [
            (
                "bad_length",
                "The address is not a bare v3 onion host. Use 56 characters of a-z and 2-7 followed by .onion, with no scheme, path, port or credentials.",
            ),
            (
                "bad_version",
                "The address version is not 3, so it is mistyped or not v3. A v3 address ends in d.onion, so check the end first. Copy it again from its source. Do not guess.",
            ),
            (
                "bad_checksum",
                "The address checksum does not match, so at least one character is wrong. Copy the address again from its source. Do not guess.",
            ),
            (
                "term_shape_not_allowed",
                "This mode does not take a value of this shape. onion_status lists the modes each subject can run.",
            ),
            (
                "intent_not_allowed",
                "This intent does not belong to the mode. Leave intent out: it defaults to the one intent of the mode.",
            ),
            (
                "unknown_subject",
                "No subject has this id. Use an id from onion_status engagement.subjects. If none fits the task, report that.",
            ),
            (
                "mode_not_allowed",
                "The engagement does not list this mode. Use a mode from onion_status engagement.modes that fits the task. If none does, report that.",
            ),
            (
                "subject_kind_not_allowed",
                "This mode does not take this kind of subject. Use an id whose modes include this mode in onion_status engagement.subjects. If none does, report that.",
            ),
            (
                "query_string_not_allowed",
                "A query string is not allowed for this host. Send the URL without the part from the ? on.",
            ),
            (
                "query_too_short",
                "The query has no word that is long enough for the search engines. Add a longer word.",
            ),
            (
                "budget_requests",
                "The session has no requests left. Ask the operator to raise the budget or start a new session.",
            ),
            (
                "budget_exhausted",
                "The session budget ran out before every source was read. Ask the operator to raise it or start a new session.",
            ),
            (
                "denylist_untrusted",
                "No usable abuse denylist is loaded, so nothing is requested. Ask the operator to set it up (README, \"Denylist setup\"), then start a new session.",
            ),
            (
                "approval_declined",
                "A person declined this host, so it was not requested. Do not ask for it again.",
            ),
        ] {
            assert_eq!(reason_detail(reason), Some(want), "{reason}");
        }
        for r in [
            "budget_requests",
            "budget_new_hosts",
            "budget_bytes",
            "budget_searches",
            "budget_approvals",
            "budget_exhausted",
            "denylist_untrusted",
            "approval_declined",
            "term_shape_not_allowed",
            "no_engagement",
            "engagement_invalid",
            "engagement_not_started",
            "engagement_expired",
        ] {
            let d = reason_detail(r).unwrap();
            assert!(d.is_ascii() && d.len() <= 200 && !d.contains(" - "), "{r}");
            assert_ne!(for_reason(r), Some(FixArguments), "{r}");
        }
    }

    /// `onion_status` shows the engagement id, the subject ids with their kinds and the modes that
    /// can run on each. So the caller fixes a wrong id, mode or kind. What the status cannot show
    /// stays with the operator: the shape of a term, a missing term or basis.
    #[test]
    fn what_onion_status_shows_the_caller_fixes_and_the_rest_is_the_operators() {
        for r in [
            "unknown_engagement",
            "unknown_subject",
            "mode_not_allowed",
            "subject_kind_not_allowed",
        ] {
            assert_eq!(for_reason(r), Some(FixArguments), "{r}");
            assert!(reason_detail(r).unwrap().contains("onion_status"), "{r}");
        }
        for r in [
            "term_shape_not_allowed",
            "subject_incomplete",
            "person_basis_missing",
            "subject_has_no_matchable_term",
            "term_not_matchable",
            "no_organization_subject",
            "engagement_expired",
        ] {
            assert_eq!(for_reason(r), Some(AskOperator), "{r}");
        }
    }

    #[test]
    fn a_failed_check_takes_its_step_from_its_reason() {
        for (status, reason, want) in [
            ("refused_policy", "host_not_allowed", AskOperator),
            ("refused_policy", "budget_requests", AskOperator),
            ("approval_required", "no_elicitation", AskOperator),
            ("tor_unavailable", "proxy_not_configured", AskOperator),
            ("tor_bootstrapping", "canary_pending", WaitAndRetry),
            ("timeout", "deadline", Stop),
            ("could_not_look", "call_deadline", WaitAndRetry),
            ("not_run", "invalid_address", FixArguments),
            ("not_run", "start_not_verified", Stop),
            ("not_tried", "time_budget", Stop),
        ] {
            assert_eq!(
                for_result(Some(status), Some(reason)),
                want,
                "{status} {reason}"
            );
        }
    }

    #[test]
    fn every_value_has_its_own_ascii_action() {
        let mut seen = std::collections::HashSet::new();
        for s in NextStep::ALL {
            let a = s.action();
            assert!(a.is_ascii() && !a.contains(" - ") && a.len() < 200, "{a}");
            assert!(seen.insert(a), "{a}");
        }
        // The text of the two values with a second step says what the second step is.
        assert!(FixArguments.action().contains("stop and report it"));
        assert!(WaitAndRetry.action().contains("stop and report it"));
    }

    #[test]
    fn codes_are_unique_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for s in NextStep::ALL {
            assert!(seen.insert(s.code()), "{}", s.code());
            assert!(
                s.code()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
        }
    }
}
