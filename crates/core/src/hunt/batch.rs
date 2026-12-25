//! Which part of its source list a hunt reads. A list longer than one batch gets read over
//! several calls of one subject and mode, by plain rotation.
//!
//! [`Progress`] keeps one order of the positions of the source list, which does not change in a
//! session. A call takes the first ones. After the call, every source that got an answer of its
//! own moves to the back, whatever the answer was. Only a stop of the whole call (a session
//! budget, Tor not ready, the end of the engagement, the call deadline, a cancelled call) leaves
//! sources in front, in their order. So no answer of one source can keep the others from their
//! turn.
//!
//! One case moves a source back with no answer: the call deadline cut it although it had the
//! whole call. It cannot get more time, and in front it would keep the sources after it from
//! their turn for ever. It stays counted as never answered.
//!
//! | Call | Positions taken | After it |
//! |---|---|---|
//! | `next` (also the first) | the first `size` of the order that no running call holds | the answered ones move to the back |
//! | `same`, after such a call | the positions of the last one that got an answer | nothing changes |
//!
//! [`Progress::take`] holds what it gives, so two running calls of one pair read different
//! sources. [`Progress::end`] frees them.

use std::collections::{BTreeMap, BTreeSet};

use crate::status::Status;

/// Did this source get an answer of its own? A page, a failure, a refusal of policy, the
/// denylist or the new host cap, a missing approval and an open host breaker are all answers.
/// A session budget of requests or bytes, Tor not ready and the call deadline stop the whole
/// call, so they are not.
pub fn got_answer(status: Option<Status>, reason: Option<&str>) -> bool {
    status.is_some_and(|s| !matches!(s, Status::TorBootstrapping | Status::TorUnavailable))
        && !matches!(
            reason,
            Some("budget_requests" | "budget_bytes" | "call_deadline")
        )
}

/// The positions of one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// In the order they are read.
    pub positions: Vec<usize>,
    /// The call takes a source that had an answer before. Never for a list of one batch, and
    /// never for `same`.
    pub started_over: bool,
    /// The call reads an earlier batch again and changes nothing.
    again: bool,
}

/// The order of one source list in this session. See the module docs.
#[derive(Debug, Clone, Default)]
pub struct Progress {
    /// Every position once. The front is read next.
    order: Vec<usize>,
    /// Positions that have had an answer.
    answered: BTreeSet<usize>,
    /// Positions that running calls hold, with the number of calls that hold each.
    held: BTreeMap<usize, u32>,
    last: Vec<usize>,
}

impl Progress {
    /// The positions for one call over a list of `total` sources, at most `size`. `same` asks
    /// for the positions of the last call that got an answer.
    pub fn take(&mut self, total: usize, size: usize, same: bool) -> Batch {
        if self.order.is_empty() {
            self.order = (0..total).collect();
        }
        let again = same && !self.last.is_empty();
        let positions = if again {
            self.last.clone()
        } else {
            let free: Vec<usize> = self
                .order
                .iter()
                .copied()
                .filter(|p| !self.held.contains_key(p))
                .take(size)
                .collect();
            if free.is_empty() {
                // Running calls hold every source. Read from the front, which is better than
                // a call that reads nothing.
                self.order.iter().copied().take(size).collect()
            } else {
                free
            }
        };
        for p in &positions {
            *self.held.entry(*p).or_insert(0) += 1;
        }
        let started_over =
            !again && total > size && positions.iter().any(|p| self.answered.contains(p));
        Batch {
            positions,
            started_over,
            again,
        }
    }

    /// Ends a call and frees the positions of `batch`. `answered` are the positions that got
    /// an answer, in the order they were read. `passed` had the whole time of the call and got
    /// none: they move back too, and still count in [`Progress::left`]. Returns false when
    /// nothing changed: a `same` call, or a call with neither (stopped as a whole, or dropped).
    pub fn end(&mut self, batch: &Batch, answered: &[usize], passed: &[usize]) -> bool {
        for p in &batch.positions {
            if let Some(n) = self.held.get_mut(p) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.held.remove(p);
                }
            }
        }
        if batch.again || (answered.is_empty() && passed.is_empty()) {
            return false;
        }
        self.order
            .retain(|p| !answered.contains(p) && !passed.contains(p));
        // The passed ones were not read, so they come before the ones that were.
        self.order.extend_from_slice(passed);
        self.order.extend_from_slice(answered);
        if !answered.is_empty() {
            self.answered.extend(answered);
            self.last.clone_from(&batch.positions);
        }
        true
    }

    /// Sources of a list of `total` that never had an answer.
    pub fn left(&self, total: usize) -> usize {
        total.saturating_sub(self.answered.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 20;

    fn range(a: usize, b: usize) -> Vec<usize> {
        (a..b).collect()
    }

    fn joined(a: (usize, usize), b: (usize, usize)) -> Vec<usize> {
        [range(a.0, a.1), range(b.0, b.1)].concat()
    }

    /// One call in which every source it takes gets an answer.
    fn call(p: &mut Progress, total: usize, same: bool) -> (Vec<usize>, bool, usize) {
        let b = p.take(total, SIZE, same);
        p.end(&b, &b.positions, &[]);
        (b.positions, b.started_over, p.left(total))
    }

    #[test]
    fn each_call_takes_the_front_and_the_answered_go_to_the_back() {
        let mut p = Progress::default();
        assert_eq!(call(&mut p, 45, false), (range(0, 20), false, 25));
        assert_eq!(call(&mut p, 45, false), (range(20, 40), false, 5));
        assert_eq!(
            call(&mut p, 45, false),
            (joined((40, 45), (0, 15)), true, 0)
        );
        assert_eq!(call(&mut p, 45, false), (range(15, 35), true, 0));
    }

    #[test]
    fn a_list_of_one_batch_is_read_whole_each_time() {
        for total in [1, 5, SIZE] {
            let mut p = Progress::default();
            for same in [false, false, true, false] {
                let (mut got, over, left) = call(&mut p, total, same);
                got.sort_unstable();
                assert_eq!((got, over, left), (range(0, total), false, 0), "{total}");
            }
        }
        let mut empty = Progress::default();
        assert_eq!(call(&mut empty, 0, false), (Vec::new(), false, 0));
        assert_eq!(call(&mut empty, 0, true), (Vec::new(), false, 0));
    }

    #[test]
    fn same_reads_the_last_batch_and_changes_nothing() {
        let mut p = Progress::default();
        // With no batch before, `same` is `next`.
        assert_eq!(call(&mut p, 45, true), (range(0, 20), false, 25));
        assert_eq!(call(&mut p, 45, true), (range(0, 20), false, 25));
        assert_eq!(call(&mut p, 45, false), (range(20, 40), false, 5));
        assert_eq!(call(&mut p, 45, true), (range(20, 40), false, 5));
        assert_eq!(
            call(&mut p, 45, false),
            (joined((40, 45), (0, 15)), true, 0)
        );
    }

    #[test]
    fn a_stop_of_the_whole_call_leaves_the_rest_in_front_in_order() {
        let mut p = Progress::default();
        let b = p.take(45, SIZE, false);
        // Stopped after three sources.
        assert!(p.end(&b, &[0, 1, 2], &[]));
        assert_eq!(p.left(45), 42);
        let b = p.take(45, SIZE, false);
        assert_eq!(b.positions, range(3, 23));
        // Stopped before the first one: nothing changes, and `same` is still the batch of the
        // call before.
        assert!(!p.end(&b, &[], &[]));
        assert_eq!(p.take(45, SIZE, false).positions, range(3, 23));
        let mut p = Progress::default();
        call(&mut p, 45, false);
        let stopped = p.take(45, SIZE, false);
        assert!(!p.end(&stopped, &[], &[]));
        assert_eq!(p.take(45, SIZE, true).positions, range(0, 20));
    }

    #[test]
    fn a_source_that_had_a_whole_call_and_no_answer_moves_back_and_stays_counted_as_left() {
        let mut p = Progress::default();
        let b = p.take(45, SIZE, false);
        // The first three never answer in the time of a call.
        assert!(p.end(&b, &[], &[0, 1, 2]));
        assert_eq!(p.left(45), 45);
        // Nothing got an answer, so there is no batch for `same` to read again.
        let same = p.take(45, SIZE, true);
        assert_eq!(same.positions, range(3, 23));
        assert!(!same.started_over);
        p.end(&same, &[], &[]);
        // Behind the ones that wait, and before the ones that were read in this call.
        let b = p.take(45, SIZE, false);
        assert!(p.end(&b, &range(3, 23), &[]));
        assert_eq!(p.order, [range(23, 45), range(0, 3), range(3, 23)].concat());
        let b = p.take(45, SIZE, false);
        assert!(p.end(&b, &range(23, 43), &[43]));
        assert_eq!(p.order[..6], [44, 0, 1, 2, 3, 4]);
        assert_eq!(p.order[p.order.len() - 21..][0], 43);
        assert_eq!(p.left(45), 5);
    }

    #[test]
    fn same_after_a_cut_batch_answers_more_and_still_moves_nothing() {
        let mut p = Progress::default();
        let b = p.take(45, SIZE, false);
        assert!(p.end(&b, &[0, 1, 2], &[]));
        let again = p.take(45, SIZE, true);
        assert_eq!(again.positions, range(0, 20));
        assert!(!p.end(&again, &again.positions, &[3]));
        assert_eq!(p.left(45), 42);
        assert_eq!(p.take(45, SIZE, false).positions, range(3, 23));
    }

    #[test]
    fn running_calls_take_different_sources() {
        let mut p = Progress::default();
        let a = p.take(30, SIZE, false);
        let b = p.take(30, SIZE, false);
        assert_eq!(a.positions, range(0, 20));
        assert_eq!(b.positions, range(20, 30));
        // Every source is held: the third call reads from the front.
        let c = p.take(30, SIZE, false);
        assert_eq!(c.positions, range(0, 20));
        // The first call drops. Positions that the third still holds stay held.
        p.end(&a, &[], &[]);
        assert_eq!(p.take(30, SIZE, false).positions, range(0, 20));
        p.end(&b, &b.positions, &[]);
        p.end(&c, &c.positions, &[]);
        assert_eq!(p.left(30), 0);
    }

    /// A small fixed generator, so a failure repeats.
    fn next_random(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        usize::try_from(*state % 1_000_003).unwrap_or(0)
    }

    /// Every way one source can end that does not stop the whole call.
    const ANSWERS: [(Status, Option<&str>); 9] = [
        (Status::Fetched, None),
        (Status::HttpError, Some("http_status")),
        (Status::Timeout, Some("deadline")),
        (Status::ServiceUnreachable, Some("host_breaker_open")),
        (Status::ApprovalRequired, Some("no_elicitation")),
        (Status::ApprovalRequired, Some("approval_required")),
        (Status::RefusedPolicy, Some("host_not_allowed")),
        (Status::RefusedPolicy, Some("budget_new_hosts")),
        (Status::RefusedDenylist, Some("denylist_hit")),
    ];

    #[test]
    fn whatever_each_source_answers_every_source_gets_a_turn() {
        let mut seed = 0x9e37_79b9_7f4a_7c15;
        for total in 1..=101_usize {
            let turn = total.div_ceil(SIZE) + 1;
            let mut p = Progress::default();
            let mut batches: Vec<Vec<usize>> = Vec::new();
            for _ in 0..60 {
                let same = next_random(&mut seed).is_multiple_of(5);
                let b = p.take(total, SIZE, same);
                let answered: Vec<usize> = b
                    .positions
                    .iter()
                    .copied()
                    .filter(|_| {
                        let (status, reason) = ANSWERS[next_random(&mut seed) % ANSWERS.len()];
                        got_answer(Some(status), reason)
                    })
                    .collect();
                p.end(&b, &answered, &[]);
                if !b.again {
                    batches.push(b.positions);
                }
            }
            for window in batches.windows(turn) {
                let seen: BTreeSet<usize> = window.iter().flatten().copied().collect();
                assert_eq!(seen.len(), total, "{total} sources in {turn} calls");
            }
            assert_eq!(p.left(total), 0, "{total}");
        }
    }

    /// Sources that never answer in the time of a call: each call reads at most three at once, so
    /// the first three in order are cut and every other source waits behind them.
    #[test]
    fn sources_that_are_always_too_slow_never_keep_the_others_from_their_turn() {
        const AT_ONCE: usize = 3;
        for slow in [vec![0, 1, 2], vec![0, 5, 6, 7, 30], (0..19).collect()] {
            let mut p = Progress::default();
            let mut read = BTreeSet::new();
            for _ in 0..45 {
                let b = p.take(45, SIZE, false);
                // The call ends with the first slow sources it meets: the ones before them
                // answer, and the slow ones at once had the whole call when they stand first.
                let ok = b
                    .positions
                    .iter()
                    .position(|x| slow.contains(x))
                    .unwrap_or(b.positions.len());
                let passed: Vec<usize> = b.positions[ok..]
                    .iter()
                    .copied()
                    .take(AT_ONCE)
                    .filter(|x| ok == 0 && slow.contains(x))
                    .collect();
                p.end(&b, &b.positions[..ok], &passed);
                read.extend(b.positions[..ok].iter().copied());
            }
            assert_eq!(read.len(), 45 - slow.len(), "{slow:?}");
            assert_eq!(p.left(45), slow.len(), "{slow:?}");
        }
    }

    #[test]
    fn stops_of_whole_calls_never_lose_a_source() {
        let mut seed = 0x2545_f491_4f6c_dd1d;
        for total in [1, 19, 21, 45, 101] {
            let mut p = Progress::default();
            let mut running: Vec<Batch> = Vec::new();
            for _ in 0..400 {
                if running.len() < 3 && next_random(&mut seed).is_multiple_of(2) {
                    running.push(p.take(total, SIZE, next_random(&mut seed).is_multiple_of(7)));
                } else if !running.is_empty() {
                    let b = running.swap_remove(next_random(&mut seed) % running.len());
                    // The call answers a first part of its batch and then stops.
                    let cut = next_random(&mut seed) % (b.positions.len() + 1);
                    // Some of the rest had the whole call.
                    let passed = cut + next_random(&mut seed) % (b.positions.len() + 1 - cut);
                    p.end(&b, &b.positions[..cut], &b.positions[cut..passed]);
                }
                let mut order = p.order.clone();
                order.sort_unstable();
                assert!(order.is_empty() || order == range(0, total), "{total}");
            }
            for b in running {
                p.end(&b, &[], &[]);
            }
            assert!(p.held.is_empty(), "{total}");
        }
    }

    #[test]
    fn only_a_stop_of_the_whole_call_is_no_answer() {
        for (status, reason) in ANSWERS {
            assert!(got_answer(Some(status), reason), "{status:?} {reason:?}");
        }
        for (status, reason) in [
            (Status::RefusedPolicy, Some("budget_requests")),
            (Status::RefusedPolicy, Some("budget_bytes")),
            (Status::TorBootstrapping, Some("canary_pending")),
            (Status::TorUnavailable, Some("canary_failed")),
            (Status::TorUnavailable, Some("proxy_breaker_open")),
            (Status::Timeout, Some("call_deadline")),
        ] {
            assert!(!got_answer(Some(status), reason), "{status:?} {reason:?}");
        }
        assert!(!got_answer(None, None));
    }
}
