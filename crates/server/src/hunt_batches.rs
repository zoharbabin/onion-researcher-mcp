//! The batch position of each (subject, mode) pair of `onion_hunt`, in memory for the session.
//! The rule is [`onion_researcher_core::hunt::batch`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use onion_researcher_core::engagement::HuntMode;
use onion_researcher_core::hunt::MAX_SOURCES;
use onion_researcher_core::hunt::batch::{Batch, Progress};

type Key = (String, HuntMode);

#[derive(Default)]
pub struct HuntBatches(Mutex<HashMap<Key, Progress>>);

impl HuntBatches {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Progress>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The batch of one call over `total` sources. It is held until [`Held::end`]. A call that
    /// is dropped first (cancelled, or ended by an error) moves nothing.
    pub fn take(&self, subject: &str, mode: HuntMode, total: usize, same: bool) -> Held<'_> {
        let key = (subject.to_owned(), mode);
        let batch = self
            .lock()
            .entry(key.clone())
            .or_default()
            .take(total, MAX_SOURCES, same);
        Held {
            batches: self,
            key,
            batch,
            ended: false,
        }
    }
}

/// The order of a pair after a call.
pub struct Ended {
    /// False when the call changed nothing.
    pub moved: bool,
    /// Sources that never had an answer.
    pub left: usize,
}

pub struct Held<'a> {
    batches: &'a HuntBatches,
    key: Key,
    batch: Batch,
    ended: bool,
}

impl Held<'_> {
    pub fn batch(&self) -> &Batch {
        &self.batch
    }

    /// Ends the call. See [`Progress::end`] for `answered` and `passed`.
    pub fn end(mut self, answered: &[usize], passed: &[usize], total: usize) -> Ended {
        self.ended = true;
        let mut all = self.batches.lock();
        let progress = all.entry(self.key.clone()).or_default();
        let moved = progress.end(&self.batch, answered, passed);
        Ended {
            moved,
            left: progress.left(total),
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if !self.ended
            && let Some(progress) = self.batches.lock().get_mut(&self.key)
        {
            progress.end(&self.batch, &[], &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_call_moves_nothing_and_pairs_do_not_share_a_position() {
        let b = HuntBatches::default();
        let first: Vec<usize> = (0..MAX_SOURCES).collect();
        let held = b.take("s-1", HuntMode::BrandExposure, 45, false);
        assert_eq!(held.batch().positions, first);
        drop(held);
        let held = b.take("s-1", HuntMode::BrandExposure, 45, false);
        assert_eq!(held.batch().positions, first);
        assert_eq!(held.end(&first, &[], 45).left, 45 - MAX_SOURCES);
        // Another subject and another mode start at the top.
        for (subject, mode) in [
            ("s-2", HuntMode::BrandExposure),
            ("s-1", HuntMode::CloneHunt),
        ] {
            assert_eq!(
                b.take(subject, mode, 45, false).batch().positions,
                first,
                "{subject} {mode:?}"
            );
        }
        let held = b.take("s-1", HuntMode::BrandExposure, 45, false);
        assert_eq!(held.batch().positions.first(), Some(&MAX_SOURCES));
    }
}
