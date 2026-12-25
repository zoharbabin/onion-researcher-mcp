//! Session counters for the budgets in `policy.toml` (plan 8.1, control POL-03).
//!
//! The limits come from [`SessionBudget`]. This type only counts. It reads no
//! clock and does no I/O. The caller keeps one per session and guards it with a
//! lock. Per-host limits (concurrency, gap) are not here: the `net` limiter owns them.
//!
//! | Limit | Checked | Counted |
//! |---|---|---|
//! | `max_requests` | before a request starts | once at `reserve`, plus extra tries and redirect hops at `settle` |
//! | `max_new_hosts` | before a request starts, and before each redirect hop, for a host not yet reached | every host dialed, at `reserve` and `reserve_host` |
//! | `max_bytes` | before a request starts | a worst case at `reserve`, the real body size at `settle` |
//! | `max_search_queries` | before a search starts | once at `reserve_search`, whatever the search then does (a local catalog search counts too). 0 refuses every search. |
//! | `max_approval_prompts` | before an approval prompt is shown | once at `reserve_approval`. A prompt that is declined, cancelled or times out stays counted. 0 refuses every prompt. |
//!
//! Bytes are reserved up front, so parallel calls cannot all pass the check
//! before any of them has read a byte. A call reserves what is left, up to the
//! caller's worst case, and `settle` swaps the reservation for the real size.
//! `left` therefore counts bytes still in flight as used. A body bigger than
//! its reservation (only when less than one response cap is left) overshoots
//! by the difference.
//!
//! A request that was reserved but never dialed still counts as a request. The
//! count errs on the side of refusing. One call can overshoot `max_requests` by
//! its own extra tries and redirect hops (at most 3 redirects and 3 tries each).

use std::collections::BTreeSet;

use crate::policy::SessionBudget;

/// Which limit refused the request. Carries no text from the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Requests,
    NewHosts,
    Bytes,
    /// `max_search_queries` is used up.
    Searches,
    /// `max_approval_prompts` is used up.
    Approvals,
}

impl Refusal {
    /// Stable code, safe to show.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Requests => "budget_requests",
            Refusal::NewHosts => "budget_new_hosts",
            Refusal::Bytes => "budget_bytes",
            Refusal::Searches => "budget_searches",
            Refusal::Approvals => "budget_approvals",
        }
    }
}

/// What is left. Never below zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    pub requests: u32,
    pub new_hosts: u32,
    pub bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Tracker {
    limits: SessionBudget,
    requests: u32,
    searches: u32,
    approvals: u32,
    hosts: BTreeSet<String>,
    /// Settled bytes plus bytes reserved by calls still in flight.
    bytes: u64,
}

impl Tracker {
    pub fn new(limits: SessionBudget) -> Self {
        Self {
            limits,
            requests: 0,
            searches: 0,
            approvals: 0,
            hosts: BTreeSet::new(),
            bytes: 0,
        }
    }

    /// What [`Tracker::reserve`] would decide for a request to `host` right now, in the same
    /// order, and counts nothing. A caller that must ask a person first uses it so a call the
    /// budget would refuse never asks. Another call can still use the budget before the
    /// reservation, so `reserve` stays the check that counts.
    pub fn check(&self, host: &str) -> Result<(), Refusal> {
        if self.requests >= self.limits.max_requests {
            return Err(Refusal::Requests);
        }
        if self.limits.max_bytes.saturating_sub(self.bytes) == 0 {
            return Err(Refusal::Bytes);
        }
        self.check_host(host)
    }

    /// Refuses when a limit is used up. Otherwise counts one request and the
    /// host, reserves up to `worst_case_bytes` of what is left, and returns the
    /// amount reserved. A refusal changes nothing.
    pub fn reserve(&mut self, host: &str, worst_case_bytes: u64) -> Result<u64, Refusal> {
        self.check(host)?;
        let remaining = self.limits.max_bytes.saturating_sub(self.bytes);
        let reserved = worst_case_bytes.min(remaining);
        self.requests = self.requests.saturating_add(1);
        self.hosts.insert(host.to_owned());
        self.bytes = self.bytes.saturating_add(reserved);
        Ok(reserved)
    }

    /// Counts one search query, or refuses when `max_search_queries` is used up. A refusal
    /// changes nothing.
    pub fn reserve_search(&mut self) -> Result<(), Refusal> {
        if self.searches >= self.limits.max_search_queries {
            return Err(Refusal::Searches);
        }
        self.searches = self.searches.saturating_add(1);
        Ok(())
    }

    /// Search queries still allowed. Never below zero.
    pub fn searches_left(&self) -> u32 {
        self.limits.max_search_queries.saturating_sub(self.searches)
    }

    /// Counts one approval prompt, or refuses when `max_approval_prompts` is used up. A refusal
    /// changes nothing. The caller counts a prompt when it is shown, and a prompt that is
    /// declined or times out stays counted.
    pub fn reserve_approval(&mut self) -> Result<(), Refusal> {
        if self.approvals >= self.limits.max_approval_prompts {
            return Err(Refusal::Approvals);
        }
        self.approvals = self.approvals.saturating_add(1);
        Ok(())
    }

    /// Approval prompts still allowed this session. Never below zero.
    pub fn approvals_left(&self) -> u32 {
        self.limits
            .max_approval_prompts
            .saturating_sub(self.approvals)
    }

    /// A redirect hop to `host`. Refuses a new host when `max_new_hosts` is
    /// used up. Otherwise counts the host. A refusal changes nothing.
    pub fn reserve_host(&mut self, host: &str) -> Result<(), Refusal> {
        self.check_host(host)?;
        self.hosts.insert(host.to_owned());
        Ok(())
    }

    fn check_host(&self, host: &str) -> Result<(), Refusal> {
        if !self.hosts.contains(host) && self.hosts.len() >= self.limits.max_new_hosts as usize {
            return Err(Refusal::NewHosts);
        }
        Ok(())
    }

    /// After the request, on every path, failures included. `extra_requests` is
    /// the tries and redirect hops beyond the first, `reserved` what `reserve`
    /// returned, `bytes` the body size actually read.
    pub fn settle(&mut self, extra_requests: u32, reserved: u64, bytes: u64) {
        self.requests = self.requests.saturating_add(extra_requests);
        self.bytes = self.bytes.saturating_sub(reserved).saturating_add(bytes);
    }

    pub fn left(&self) -> Left {
        Left {
            requests: self.limits.max_requests.saturating_sub(self.requests),
            new_hosts: u32::try_from(self.hosts.len())
                .map_or(0, |n| self.limits.max_new_hosts.saturating_sub(n)),
            bytes: self.limits.max_bytes.saturating_sub(self.bytes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "a.onion";
    const B: &str = "b.onion";
    const WORST: u64 = 1_000_000;

    fn limits(requests: u32, hosts: u32, bytes: u64) -> SessionBudget {
        SessionBudget {
            max_requests: requests,
            max_new_hosts: hosts,
            max_bytes: bytes,
            max_search_queries: 0,
            max_approval_prompts: 0,
        }
    }

    #[test]
    fn requests_run_out() {
        let mut t = Tracker::new(limits(2, 10, 1_000_000_000));
        assert!(t.reserve(A, WORST).is_ok());
        assert!(t.reserve(A, WORST).is_ok());
        assert_eq!(t.reserve(A, WORST), Err(Refusal::Requests));
        assert_eq!(t.left().requests, 0);
    }

    #[test]
    fn a_known_host_is_not_new_but_a_second_host_is() {
        let mut t = Tracker::new(limits(10, 1, 1_000_000_000));
        assert!(t.reserve(A, WORST).is_ok());
        assert!(t.reserve(A, WORST).is_ok());
        assert_eq!(t.reserve(B, WORST), Err(Refusal::NewHosts));
        assert_eq!(t.left().new_hosts, 0);
    }

    #[test]
    fn zero_new_hosts_refuses_the_first_host() {
        let mut t = Tracker::new(limits(10, 0, 1000));
        assert_eq!(t.reserve(A, WORST), Err(Refusal::NewHosts));
    }

    #[test]
    fn a_redirect_hop_counts_its_host_and_is_refused_when_none_are_left() {
        let mut t = Tracker::new(limits(10, 2, 1000));
        assert!(t.reserve(A, 10).is_ok());
        assert_eq!(t.reserve_host(B), Ok(()));
        // The same host again is free. A third host is refused and not counted.
        assert_eq!(t.reserve_host(B), Ok(()));
        assert_eq!(t.reserve_host("c.onion"), Err(Refusal::NewHosts));
        assert_eq!(t.left().new_hosts, 0);
        // B is counted: a later request to it is not a new host.
        assert!(t.reserve(B, 10).is_ok());
        assert_eq!(t.reserve("c.onion", 10), Err(Refusal::NewHosts));
    }

    #[test]
    fn the_whole_remainder_is_reserved_so_parallel_calls_cannot_overspend() {
        let mut t = Tracker::new(limits(10, 10, 1000));
        // A worst case above what is left takes what is left.
        assert_eq!(t.reserve(A, WORST), Ok(1000));
        assert_eq!(t.left().bytes, 0);
        assert_eq!(t.reserve(A, WORST), Err(Refusal::Bytes));
        // A smaller worst case leaves room for another call.
        let mut t = Tracker::new(limits(10, 10, 1000));
        assert_eq!(t.reserve(A, 400), Ok(400));
        assert_eq!(t.reserve(A, 400), Ok(400));
        assert_eq!(t.reserve(A, 400), Ok(200));
        assert_eq!(t.reserve(A, 400), Err(Refusal::Bytes));
    }

    #[test]
    fn settle_refunds_the_difference_also_for_a_failed_call() {
        let mut t = Tracker::new(limits(10, 10, 1000));
        let r = t.reserve(A, 600).unwrap();
        t.settle(0, r, 100);
        assert_eq!(t.left().bytes, 900);
        // A call that read nothing gives everything back.
        let r = t.reserve(A, 600).unwrap();
        t.settle(0, r, 0);
        assert_eq!(t.left().bytes, 900);
        // A body above its reservation is charged in full.
        let r = t.reserve(A, 50).unwrap();
        t.settle(0, r, 300);
        assert_eq!(t.left().bytes, 600);
    }

    #[test]
    fn a_refusal_changes_nothing() {
        let mut t = Tracker::new(limits(1, 10, 1000));
        assert!(t.reserve(A, 10).is_ok());
        let before = t.left();
        assert_eq!(t.reserve(B, 10), Err(Refusal::Requests));
        assert_eq!(t.left(), before);
        // B was not recorded as a reached host.
        assert_eq!(t.left().new_hosts, 9);
    }

    #[test]
    fn settle_counts_extra_requests() {
        let mut t = Tracker::new(limits(10, 10, 1000));
        let r = t.reserve(A, 10).unwrap();
        t.settle(2, r, 10);
        assert_eq!(
            t.left(),
            Left {
                requests: 7,
                new_hosts: 9,
                bytes: 990
            }
        );
    }

    #[test]
    fn counters_never_wrap() {
        let mut t = Tracker::new(limits(u32::MAX, 10, u64::MAX));
        t.settle(u32::MAX, u64::MAX, u64::MAX);
        t.settle(u32::MAX, u64::MAX, u64::MAX);
        assert_eq!(t.left().requests, 0);
        assert_eq!(t.left().bytes, 0);
        assert_eq!(t.reserve(A, 1), Err(Refusal::Requests));
    }

    #[test]
    fn codes_are_fixed() {
        assert_eq!(Refusal::Requests.code(), "budget_requests");
        assert_eq!(Refusal::NewHosts.code(), "budget_new_hosts");
        assert_eq!(Refusal::Bytes.code(), "budget_bytes");
        assert_eq!(Refusal::Searches.code(), "budget_searches");
        assert_eq!(Refusal::Approvals.code(), "budget_approvals");
    }

    #[test]
    fn searches_run_out_and_a_refusal_changes_nothing() {
        let mut t = Tracker::new(SessionBudget {
            max_search_queries: 2,
            ..limits(10, 10, 1000)
        });
        assert_eq!(t.reserve_search(), Ok(()));
        assert_eq!(t.reserve_search(), Ok(()));
        assert_eq!(t.reserve_search(), Err(Refusal::Searches));
        assert_eq!(t.searches_left(), 0);
        assert_eq!(t.reserve_search(), Err(Refusal::Searches));
        // The other counters are not touched.
        assert_eq!(t.left().requests, 10);
    }

    #[test]
    fn approval_prompts_run_out_and_a_refusal_changes_nothing() {
        let mut t = Tracker::new(SessionBudget {
            max_approval_prompts: 2,
            ..limits(10, 10, 1000)
        });
        assert_eq!(t.approvals_left(), 2);
        assert_eq!(t.reserve_approval(), Ok(()));
        assert_eq!(t.reserve_approval(), Ok(()));
        assert_eq!(t.reserve_approval(), Err(Refusal::Approvals));
        assert_eq!(t.reserve_approval(), Err(Refusal::Approvals));
        assert_eq!(t.approvals_left(), 0);
        // The other counters are not touched, and a search is not a prompt.
        assert_eq!(t.left().requests, 10);
        assert_eq!(t.left().new_hosts, 10);
        assert_eq!(t.searches_left(), 0);
    }

    // `check` says what `reserve` would say, in the same order, and counts nothing.
    #[test]
    fn check_agrees_with_reserve_and_charges_nothing() {
        let host = "a.onion";
        // (name, limits, wanted)
        let rows = [
            ("ok", limits(1, 1, 100), Ok(())),
            ("no requests", limits(0, 1, 100), Err(Refusal::Requests)),
            ("no new hosts", limits(1, 0, 100), Err(Refusal::NewHosts)),
            ("no bytes", limits(1, 1, 0), Err(Refusal::Bytes)),
            // Two limits at once: the first in the order of `reserve` is reported.
            ("requests first", limits(0, 0, 0), Err(Refusal::Requests)),
            ("bytes before hosts", limits(1, 0, 0), Err(Refusal::Bytes)),
        ];
        for (name, l, want) in rows {
            let mut t = Tracker::new(l);
            for _ in 0..3 {
                assert_eq!(t.check(host), want, "{name}");
            }
            // Nothing was counted by the checks.
            assert_eq!(t.left().requests, l.max_requests, "{name}");
            assert_eq!(t.left().new_hosts, l.max_new_hosts, "{name}");
            assert_eq!(t.left().bytes, l.max_bytes, "{name}");
            assert_eq!(t.reserve(host, 10).map(|_| ()), want, "{name}");
        }
        // A host already reached is not new.
        let mut t = Tracker::new(limits(5, 1, 100));
        assert_eq!(t.reserve(host, 10).map(|_| ()), Ok(()));
        assert_eq!(t.check(host), Ok(()));
        assert_eq!(t.check("b.onion"), Err(Refusal::NewHosts));
    }

    #[test]
    fn zero_approval_prompts_refuses_the_first_prompt() {
        let mut t = Tracker::new(limits(10, 10, 1000));
        assert_eq!(t.reserve_approval(), Err(Refusal::Approvals));
    }

    #[test]
    fn zero_search_queries_refuses_the_first_search() {
        let mut t = Tracker::new(limits(10, 10, 1000));
        assert_eq!(t.searches_left(), 0);
        assert_eq!(t.reserve_search(), Err(Refusal::Searches));
    }

    #[test]
    fn a_search_does_not_spend_requests_hosts_or_bytes() {
        let mut t = Tracker::new(SessionBudget {
            max_search_queries: 5,
            ..limits(3, 3, 1000)
        });
        let before = t.left();
        assert_eq!(t.reserve_search(), Ok(()));
        assert_eq!(t.left(), before);
        assert_eq!(t.searches_left(), 4);
    }
}
