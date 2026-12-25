//! Signed mirrors count as one source (plan 13.4), the server side.
//!
//! `onion_verify` with the `mirrors` check records a group here when `core::mirrors::groups`
//! says the report proves one. `onion_hunt` reads the group of each page host when it counts
//! independent sources. The store lives in memory for the life of the process, so invariant 10
//! holds, and it is shared by the two tools through one `Arc`.
//!
//! The group of a host comes only from a mirror check that this process ran. No page text, no
//! tool argument and no file on disk can add a host to a group. Nothing here refuses or blocks a
//! page: a group only changes how many independent sources a claim has.

use std::sync::{Mutex, MutexGuard, PoisonError};

use onion_researcher_core::audit::HostHash;
use onion_researcher_core::mirrors::{Report, groups};

use crate::audit::AuditLog;

/// What a mirror check did to the groups. Fixed codes and a count: the `independence` object of
/// the `mirrors` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The hosts count as one source. `members` is the size of the whole group, which can be
    /// larger than this check when it joined an earlier group.
    OneSource { members: usize },
    /// No group. The code says which rule failed (`core::mirrors::groups::members`).
    Separate(&'static str),
}

/// The proven groups of one process run.
#[derive(Default)]
pub struct MirrorGroups {
    inner: Mutex<groups::Groups>,
}

impl MirrorGroups {
    fn lock(&self) -> MutexGuard<'_, groups::Groups> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the group that `report` proves, if it proves one. `start` is the normalized
    /// address the check was about.
    pub fn record(&self, audit: &AuditLog, start: &str, report: &Report) -> Outcome {
        let hosts = match groups::members(report, start) {
            Ok(h) => h,
            Err(code) => return Outcome::Separate(code),
        };
        let hashes: Vec<HostHash> = hosts.iter().map(|h| audit.host_hash(h)).collect();
        match self.lock().record(&hashes, |m| audit.mirror_group_id(m)) {
            Some(r) => Outcome::OneSource { members: r.size },
            None => Outcome::Separate("no_mirrors"),
        }
    }

    /// The group id of a host, if a check of this process proved it a signed mirror.
    pub fn group_of(&self, host: HostHash) -> Option<HostHash> {
        self.lock().group_of(host)
    }
}

impl Outcome {
    /// The `independence` object of the `mirrors` result. Codes and a count only.
    pub fn to_json(self) -> serde_json::Value {
        match self {
            Outcome::OneSource { members } => serde_json::json!({
                "status": "one_source",
                "reason": serde_json::Value::Null,
                "members": members,
            }),
            Outcome::Separate(code) => serde_json::json!({
                "status": "separate",
                "reason": code,
                "members": serde_json::Value::Null,
            }),
        }
    }
}
