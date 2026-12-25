//! The status of a request. Every request ends in exactly one value (plan §17).
//!
//! A bot wall or an error page is a status, never site content. `detail()` is
//! fixed text chosen here, so it can never carry text from the network.
//!
//! Left out until their phase, because nothing in phase 2 can produce them:
//!
//! | Status | Why not yet | Task |
//! |---|---|---|
//! | `parser_degraded` | needs search engine adapters | P3-2 |
//!
//! `refused_scope` is the answer of `onion_hunt` when the engagement does not allow the request:
//! no engagement file, a closed window, a mode or subject the file does not list, or a fixed
//! limit.

/// One value per request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Fetched,
    /// `if_changed_from` matched the hash of the new text. The page was fetched in full, so
    /// this costs the same as `fetched`, but no text is returned.
    NotModified,
    BotWall,
    LoginWall,
    QueueOrPowPage,
    ServiceUnreachable,
    DescriptorNotFound,
    Timeout,
    HttpError,
    RefusedPolicy,
    RefusedDenylist,
    RefusedOutboundSecret,
    RefusedScope,
    UnsupportedContent,
    TooLarge,
    TorBootstrapping,
    TorUnavailable,
    /// `discover` mode: a human has to approve the host and the server could not ask (no
    /// elicitation, an error or a timeout). The result carries the `policy.toml` entry that
    /// allows the host for good.
    ApprovalRequired,
}

impl Status {
    /// Every value, for tests and docs. The test `all_lists_every_variant` keeps it complete.
    pub const ALL: [Status; 18] = [
        Status::Fetched,
        Status::NotModified,
        Status::BotWall,
        Status::LoginWall,
        Status::QueueOrPowPage,
        Status::ServiceUnreachable,
        Status::DescriptorNotFound,
        Status::Timeout,
        Status::HttpError,
        Status::RefusedPolicy,
        Status::RefusedDenylist,
        Status::RefusedOutboundSecret,
        Status::RefusedScope,
        Status::UnsupportedContent,
        Status::TooLarge,
        Status::TorBootstrapping,
        Status::TorUnavailable,
        Status::ApprovalRequired,
    ];

    /// Stable snake_case code. Part of the tool output and the audit trail.
    pub const fn code(self) -> &'static str {
        match self {
            Status::Fetched => "fetched",
            Status::NotModified => "not_modified",
            Status::BotWall => "bot_wall",
            Status::LoginWall => "login_wall",
            Status::QueueOrPowPage => "queue_or_pow_page",
            Status::ServiceUnreachable => "service_unreachable",
            Status::DescriptorNotFound => "descriptor_not_found",
            Status::Timeout => "timeout",
            Status::HttpError => "http_error",
            Status::RefusedPolicy => "refused_policy",
            Status::RefusedDenylist => "refused_denylist",
            Status::RefusedOutboundSecret => "refused_outbound_secret",
            Status::RefusedScope => "refused_scope",
            Status::UnsupportedContent => "unsupported_content",
            Status::TooLarge => "too_large",
            Status::TorBootstrapping => "tor_bootstrapping",
            Status::TorUnavailable => "tor_unavailable",
            Status::ApprovalRequired => "approval_required",
        }
    }

    /// Fixed text for the `detail` field of a refused or failed result.
    pub const fn detail(self) -> &'static str {
        match self {
            Status::Fetched => "The page was fetched.",
            Status::NotModified => {
                "The page text has the hash given in if_changed_from. No text is returned."
            }
            Status::BotWall => "The site served a bot check instead of its content.",
            Status::LoginWall => "The site asks for a login.",
            Status::QueueOrPowPage => "The site served a queue or proof-of-work page.",
            Status::ServiceUnreachable => "The onion service did not answer.",
            Status::DescriptorNotFound => "No descriptor was found for this onion address.",
            Status::Timeout => "The request ran out of time.",
            Status::HttpError => "The site answered with an HTTP error.",
            Status::RefusedPolicy => "Policy does not allow this address.",
            Status::RefusedDenylist => {
                "The address is on the abuse denylist, so it was not requested."
            }
            Status::RefusedOutboundSecret => {
                "The request looks like it carries a secret or a protected term, so it was not sent."
            }
            Status::RefusedScope => "The engagement does not allow this request.",
            Status::UnsupportedContent => "The content type is not supported.",
            Status::TooLarge => "The response is larger than the size limit.",
            Status::TorBootstrapping => "Tor is still starting. Try again soon.",
            Status::TorUnavailable => "Tor is not available.",
            Status::ApprovalRequired => {
                "A person has to approve this host first, and the server could not ask. Add the entry in policy_entry to policy.toml to allow it."
            }
        }
    }

    /// True only where the plan says a retry is the right answer (§20: Tor still starting).
    pub const fn retryable(self) -> bool {
        match self {
            Status::TorBootstrapping => true,
            Status::Fetched
            | Status::NotModified
            | Status::BotWall
            | Status::LoginWall
            | Status::QueueOrPowPage
            | Status::ServiceUnreachable
            | Status::DescriptorNotFound
            | Status::Timeout
            | Status::HttpError
            | Status::RefusedPolicy
            | Status::RefusedDenylist
            | Status::RefusedOutboundSecret
            | Status::RefusedScope
            | Status::UnsupportedContent
            | Status::TooLarge
            | Status::TorUnavailable
            | Status::ApprovalRequired => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No wildcard arm: adding a variant breaks the build here until `ALL` is updated.
    fn position(s: Status) -> usize {
        match s {
            Status::Fetched => 0,
            Status::NotModified => 1,
            Status::BotWall => 2,
            Status::LoginWall => 3,
            Status::QueueOrPowPage => 4,
            Status::ServiceUnreachable => 5,
            Status::DescriptorNotFound => 6,
            Status::Timeout => 7,
            Status::HttpError => 8,
            Status::RefusedPolicy => 9,
            Status::RefusedDenylist => 10,
            Status::RefusedOutboundSecret => 11,
            Status::RefusedScope => 12,
            Status::UnsupportedContent => 13,
            Status::TooLarge => 14,
            Status::TorBootstrapping => 15,
            Status::TorUnavailable => 16,
            Status::ApprovalRequired => 17,
        }
    }

    #[test]
    fn all_lists_every_variant() {
        for (i, s) in Status::ALL.iter().enumerate() {
            assert_eq!(position(*s), i, "ALL is out of order at {}", s.code());
        }
    }

    #[test]
    fn status_codes_are_unique_snake_case() {
        let mut seen = std::collections::HashSet::new();
        for s in Status::ALL {
            let c = s.code();
            assert!(!c.is_empty() && c.len() <= 32, "{c}");
            assert!(
                c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{c} is not snake_case"
            );
            assert!(
                !c.starts_with('_') && !c.ends_with('_') && !c.contains("__"),
                "{c}"
            );
            assert!(seen.insert(c), "duplicate code {c}");
        }
    }

    #[test]
    fn status_codes_match_the_plan() {
        let codes: Vec<&str> = Status::ALL.iter().map(|s| s.code()).collect();
        let plan = "fetched not_modified bot_wall login_wall queue_or_pow_page service_unreachable \
                    descriptor_not_found timeout http_error refused_policy \
                    refused_denylist refused_outbound_secret refused_scope unsupported_content too_large \
                    tor_bootstrapping tor_unavailable approval_required";
        assert_eq!(codes, plan.split(' ').collect::<Vec<_>>());
    }

    #[test]
    fn status_detail_is_fixed_plain_text() {
        for s in Status::ALL {
            let d = s.detail();
            assert!(d.ends_with('.'), "{d}");
            assert!(d.is_ascii() && !d.contains('\n') && !d.contains('{'), "{d}");
            assert!(!d.contains("://") && !d.contains(".onion"), "{d}");
        }
    }

    #[test]
    fn only_tor_bootstrapping_is_retryable() {
        for s in Status::ALL {
            assert_eq!(s.retryable(), s == Status::TorBootstrapping, "{}", s.code());
        }
    }
}
