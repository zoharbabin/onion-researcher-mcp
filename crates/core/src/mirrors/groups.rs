//! Signed mirrors count as one source (plan 13.4).
//!
//! The mirror check proves that hosts are mirrors of each other, and this module keeps that
//! fact so the grading can use it. The server holds one [`Groups`] for the life of the process.
//! `onion_verify` with the `mirrors` check records a group, and `onion_hunt` reads it when it
//! counts independent sources ([`crate::grading::independence`]). Nothing is written to disk.
//!
//! # What proves a group
//!
//! [`members`] says yes only when all of these hold for one [`Report`]:
//!
//! | Rule | Reason code when it fails |
//! |---|---|
//! | the signed list of the start address verified | `start_not_verified` |
//! | the verdict is `consistent`: every listed mirror was fetched, passed every rule of the check and nothing was left unchecked | `mirrors_inconsistent`, `mirrors_partial` or `no_mirrors` |
//! | every mirror served the same signed list as the start address | `mirrors_inconsistent` |
//! | the divergence is `same` or `nothing_to_compare`: no mirror shows other wallets or emails than the start address, no page is one sided and every page was compared | `mirrors_diverge` or `divergence_inconclusive` |
//! | at least two hosts remain | `no_mirrors` |
//!
//! A host that only says it is a mirror, a list that is unsigned, expired, changed or different
//! on the mirror, a mirror that was not reached, a page that was not read and a one sided or
//! different set of wallets or emails each fail one of these rows. The members are the start
//! address and the mirrors of the report. Only the code of the server computes them, from files
//! that carry a verified signature. No page text can name a member or a group.
//!
//! # The id
//!
//! A group has an id: [`HostHash::of_group`], a keyed hash of the sorted member hashes. The same
//! members give the same id in one process run, and a changed member set gives another id. The
//! id is a [`HostHash`], so it fits `Source::mirror_group`, and it is never the hash of a host.
//!
//! # Bounds and limits
//!
//! - At most [`MAX_GROUPS`] groups are kept. The oldest is dropped first, and its hosts then count
//!   as separate sources again.
//! - A new group that shares a member with an older one replaces it, and the union of both is the
//!   new group. This is the same chaining the independence rule uses ("if A is linked to B and B
//!   to C, all three are one source").
//! - A group is never removed by a later check. A later bad result leaves the group as it was,
//!   which can only make the count of independent sources smaller, so the error is on the side of
//!   fewer confirmations.
//! - `consistent` does not show that one operator runs the hosts (see [`crate::mirrors`]). It
//!   shows that they serve the same signed list. A group only says that the grading counts them
//!   once.
//!
//! # Network text
//!
//! The module reads codes and onion addresses that the mirror check parsed. It holds hashes only.
//! `Debug` shows the number of groups and no host.

use super::{Divergence, MirrorVerdict, Report, Verdict};
use crate::audit::HostHash;

/// Most groups held at one time.
pub const MAX_GROUPS: usize = 64;

/// The hosts of a proven group, sorted, or the fixed code of the first rule that failed. `start`
/// is the normalized address that the report is about.
pub fn members(report: &Report, start: &str) -> Result<Vec<String>, &'static str> {
    let Some(digest) = report.start.list_digest.as_deref() else {
        return Err("start_not_verified");
    };
    match report.verdict {
        Verdict::Consistent => {}
        Verdict::Inconsistent => return Err("mirrors_inconsistent"),
        Verdict::Partial => return Err("mirrors_partial"),
        Verdict::NoMirrors => return Err("no_mirrors"),
    }
    // `judge` gives `consistent` only when every mirror is. The check is repeated here so that a
    // report built by hand cannot make a group out of a mirror that was not proven.
    let proven = report.mirrors.iter().all(|m| {
        m.verdict == MirrorVerdict::Consistent && m.list_digest.as_deref() == Some(digest)
    });
    if !proven {
        return Err("mirrors_inconsistent");
    }
    match report.divergence {
        Divergence::Same | Divergence::NothingToCompare => {}
        Divergence::Differs => return Err("mirrors_diverge"),
        Divergence::Inconclusive => return Err("divergence_inconclusive"),
    }
    let mut hosts: Vec<String> = std::iter::once(start.to_owned())
        .chain(report.mirrors.iter().map(|m| m.host.clone()))
        .collect();
    hosts.sort();
    hosts.dedup();
    if hosts.len() < 2 {
        return Err("no_mirrors");
    }
    Ok(hosts)
}

/// A recorded group: its id and how many hosts it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub id: HostHash,
    pub size: usize,
}

#[derive(Clone)]
struct Group {
    id: HostHash,
    /// Sorted by bytes, without repeats, at least two.
    members: Vec<HostHash>,
}

/// The groups of signed mirrors that were proven in this process run.
#[derive(Clone, Default)]
pub struct Groups {
    /// Oldest first.
    groups: Vec<Group>,
}

impl core::fmt::Debug for Groups {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Groups({})", self.groups.len())
    }
}

impl Groups {
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Records a proven group. `id_of` makes the id of a sorted member set
    /// ([`HostHash::of_group`] with the key of the process). A group that shares a member with a
    /// recorded one takes its members in and replaces it. `None` for fewer than two hosts.
    pub fn record(
        &mut self,
        members: &[HostHash],
        id_of: impl Fn(&[HostHash]) -> HostHash,
    ) -> Option<Recorded> {
        let mut all: Vec<HostHash> = members.to_vec();
        for g in &self.groups {
            if g.members.iter().any(|m| members.contains(m)) {
                all.extend(g.members.iter().copied());
            }
        }
        all.sort_by_key(|h| *h.as_bytes());
        all.dedup();
        if all.len() < 2 {
            return None;
        }
        self.groups
            .retain(|g| !g.members.iter().any(|m| all.contains(m)));
        let id = id_of(&all);
        let size = all.len();
        self.groups.push(Group { id, members: all });
        if self.groups.len() > MAX_GROUPS {
            self.groups.remove(0);
        }
        Some(Recorded { id, size })
    }

    /// The group id of `host`, when a check proved it a signed mirror of another host.
    pub fn group_of(&self, host: HostHash) -> Option<HostHash> {
        self.groups
            .iter()
            .find(|g| g.members.contains(&host))
            .map(|g| g.id)
    }
}
