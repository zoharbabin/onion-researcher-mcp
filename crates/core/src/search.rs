//! Pure rules of `onion_search` (plan 8.1, 10.1, 10.5, 11.3, tasks P3-11 and P3-13).
//!
//! The server does the I/O. This module holds the two rules that must not depend on it:
//!
//! | Rule | Where |
//! |---|---|
//! | A hit on a denylisted host is dropped before the merge, so it cannot reach a result, a mirror list or a count of results (control POL-06) | [`drop_denied`] |
//! | "Nothing found" and "could not look" are different answers (control AUD-03) | [`verdict`] |
//!
//! # Verdict
//!
//! | Results | Remote engines asked | Remote engines read | Catalogs read | Verdict |
//! |---|---|---|---|---|
//! | 1 or more | any | any | any | `results` |
//! | 0 | 0 | any | 0 | `could_not_look` (no source at all) |
//! | 0 | 0 | any | 1 or more | `nothing_found` |
//! | 0 | 1 or more | 0 | any | `could_not_look` |
//! | 0 | 1 or more | 1 or more | any | `nothing_found` |
//!
//! "Read" means the source answered and its answer could be read. An engine that timed out, was
//! refused, had an open breaker, or served a page the parser did not understand is not read.
//! When the call asked remote engines, a catalog that was read does not turn "no engine answered"
//! into "nothing found": the remote question stays unanswered. [`Sources::remote_state`] says how
//! much of the remote part was read, so `nothing_found` with a failed engine is visible as partial.
//! There is no single "complete" flag: one flag cannot say both "the catalogs were searched" and
//! "the engines were not asked".

use crate::address::OnionAddress;
use crate::engine::{ParseStatus, ParsedResults};

/// The answer of one search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// At least one result.
    Results,
    /// No result, and the sources that were read have none.
    NothingFound,
    /// No result, and the question was not answered.
    CouldNotLook,
}

impl Verdict {
    /// Fixed code, safe to log and to show.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Results => "results",
            Self::NothingFound => "nothing_found",
            Self::CouldNotLook => "could_not_look",
        }
    }

    /// `false` only for [`Verdict::CouldNotLook`].
    pub const fn looked(self) -> bool {
        !matches!(self, Self::CouldNotLook)
    }
}

/// How many sources a search used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sources {
    /// Catalogs that were searched (loaded, with the local match done).
    pub catalogs_read: usize,
    /// Remote engines the call wanted to ask: the enabled ones, unless the call was local only.
    /// An engine that was skipped (open breaker, budget, denylist) counts here.
    pub remote_asked: usize,
    /// Remote engines whose answer could be read.
    pub remote_read: usize,
}

/// How much of the remote part of a search was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteState {
    /// No engine was asked: `local_only`, a catalog answered, or no engine is on.
    NotAsked,
    /// Every asked engine was read.
    AllRead,
    /// Some asked engines were read, and some were not.
    PartlyRead,
    /// Engines were asked and none was read.
    NoneRead,
}

impl RemoteState {
    /// Fixed code, safe to log and to show.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotAsked => "not_asked",
            Self::AllRead => "all_read",
            Self::PartlyRead => "partly_read",
            Self::NoneRead => "none_read",
        }
    }
}

impl Sources {
    /// What was read of the remote part. A search that asked no engine is `NotAsked`, never
    /// `AllRead`.
    pub const fn remote_state(self) -> RemoteState {
        if self.remote_asked == 0 {
            RemoteState::NotAsked
        } else if self.remote_read == 0 {
            RemoteState::NoneRead
        } else if self.remote_read >= self.remote_asked {
            RemoteState::AllRead
        } else {
            RemoteState::PartlyRead
        }
    }
}

/// The verdict for `results` shown results. See the module docs for the table.
pub const fn verdict(results: usize, s: Sources) -> Verdict {
    if results > 0 {
        return Verdict::Results;
    }
    if s.remote_asked > 0 {
        return if s.remote_read == 0 {
            Verdict::CouldNotLook
        } else {
            Verdict::NothingFound
        };
    }
    if s.catalogs_read == 0 {
        Verdict::CouldNotLook
    } else {
        Verdict::NothingFound
    }
}

/// Removes every hit whose host `is_denied` says is on the denylist. Returns the page and how
/// many hits went.
///
/// A page that had hits and now has none becomes [`ParseStatus::Filtered`]: the engine answered,
/// and everything it listed is blocked. The parser's own `dropped` count is kept.
pub fn drop_denied(
    mut page: ParsedResults,
    is_denied: &dyn Fn(&OnionAddress) -> bool,
) -> (ParsedResults, usize) {
    let before = page.hits.len();
    page.hits.retain(|h| !is_denied(h.link().host()));
    let dropped = before - page.hits.len();
    if dropped > 0 && page.hits.is_empty() && page.status == ParseStatus::Ok {
        page.status = ParseStatus::Filtered;
    }
    (page, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Hit, VORMWEB};

    const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    const B: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";

    fn s(catalogs_read: usize, remote_asked: usize, remote_read: usize) -> Sources {
        Sources {
            catalogs_read,
            remote_asked,
            remote_read,
        }
    }

    #[test]
    #[rustfmt::skip]
    fn verdict_table() {
        // (name, results, sources, want)
        let cases = [
            ("a result", 1, s(0, 0, 0), Verdict::Results),
            ("a result with every engine down", 3, s(0, 2, 0), Verdict::Results),
            ("no source at all", 0, s(0, 0, 0), Verdict::CouldNotLook),
            ("local only, catalog read, no match", 0, s(1, 0, 0), Verdict::NothingFound),
            ("local only, no catalog loaded", 0, s(0, 0, 0), Verdict::CouldNotLook),
            ("one engine, read, empty", 0, s(0, 1, 1), Verdict::NothingFound),
            ("one engine, down", 0, s(0, 1, 0), Verdict::CouldNotLook),
            ("one engine down and a catalog read", 0, s(2, 1, 0), Verdict::CouldNotLook),
            ("two engines, one read", 0, s(0, 2, 1), Verdict::NothingFound),
            ("two engines, none read", 0, s(0, 2, 0), Verdict::CouldNotLook),
        ];
        for (name, results, src, want) in cases {
            assert_eq!(verdict(results, src), want, "{name}");
        }
    }

    #[test]
    fn looked_is_false_only_for_could_not_look() {
        assert!(Verdict::Results.looked());
        assert!(Verdict::NothingFound.looked());
        assert!(!Verdict::CouldNotLook.looked());
        let codes = [
            Verdict::Results,
            Verdict::NothingFound,
            Verdict::CouldNotLook,
        ]
        .map(Verdict::code);
        assert_eq!(codes, ["results", "nothing_found", "could_not_look"]);
    }

    #[test]
    fn remote_state_never_calls_an_unasked_remote_part_read() {
        // (name, sources, want)
        let cases = [
            ("nothing at all", s(0, 0, 0), RemoteState::NotAsked),
            ("catalogs only", s(3, 0, 0), RemoteState::NotAsked),
            ("all read", s(0, 2, 2), RemoteState::AllRead),
            ("one of two", s(0, 2, 1), RemoteState::PartlyRead),
            ("none read", s(5, 1, 0), RemoteState::NoneRead),
        ];
        for (name, src, want) in cases {
            assert_eq!(src.remote_state(), want, "{name}");
        }
        let codes = [
            RemoteState::NotAsked,
            RemoteState::AllRead,
            RemoteState::PartlyRead,
            RemoteState::NoneRead,
        ]
        .map(RemoteState::code);
        assert_eq!(codes, ["not_asked", "all_read", "partly_read", "none_read"]);
    }

    fn hit(host: &str, rank: usize) -> Hit {
        let href = format!("http://{host}/");
        Hit::new(&VORMWEB, &href, "title", "snippet", rank).unwrap()
    }

    fn page(hosts: &[&str]) -> ParsedResults {
        let hits: Vec<Hit> = hosts
            .iter()
            .enumerate()
            .map(|(i, h)| hit(h, i + 1))
            .collect();
        ParsedResults {
            status: if hits.is_empty() {
                ParseStatus::Empty
            } else {
                ParseStatus::Ok
            },
            hits,
            dropped: 7,
        }
    }

    #[test]
    fn denied_hits_are_dropped_and_counted_and_the_rest_stay_in_order() {
        let deny_a = |h: &OnionAddress| h.host() == A;
        let (p, n) = drop_denied(page(&[A, B, A]), &deny_a);
        assert_eq!(n, 2);
        assert_eq!(p.hits.len(), 1);
        assert_eq!(p.hits[0].link().host().host(), B);
        assert_eq!(p.status, ParseStatus::Ok);
        assert_eq!(p.dropped, 7, "the parser's own count is kept");
    }

    #[test]
    fn a_page_with_only_denied_hits_becomes_filtered_not_ok() {
        let deny_all = |_: &OnionAddress| true;
        let (p, n) = drop_denied(page(&[A, B]), &deny_all);
        assert_eq!(n, 2);
        assert!(p.hits.is_empty());
        assert_eq!(p.status, ParseStatus::Filtered);
    }

    #[test]
    fn nothing_denied_changes_nothing() {
        let deny_none = |_: &OnionAddress| false;
        let before = page(&[A, B]);
        let (p, n) = drop_denied(before.clone(), &deny_none);
        assert_eq!(n, 0);
        assert_eq!(p, before);
        // An empty page stays empty, and is never turned into `Filtered`.
        let (p, n) = drop_denied(page(&[]), &|_: &OnionAddress| true);
        assert_eq!((n, p.status), (0, ParseStatus::Empty));
    }
}
