//! A budget reservation that cannot leak.
//!
//! A call reserves bytes before it dials and settles after the answer. A client that cancels the
//! call (`notifications/cancelled`) makes the server drop the call at its next await, so the
//! settle line never runs. This guard settles on drop instead. A call that is dropped counts like
//! a failed call: the request and the host stay counted, the reserved bytes go back, and bytes
//! that were read are not charged (the fetcher reports none for a call that did not finish).

use std::sync::{Arc, Mutex, PoisonError};

use onion_researcher_core::budget::Tracker;

#[must_use = "a reservation that is not kept is settled at once as a call that read nothing"]
pub struct Reservation {
    budget: Arc<Mutex<Tracker>>,
    reserved: u64,
    open: bool,
}

impl Reservation {
    /// `reserved` is what `Tracker::reserve` returned.
    pub fn new(budget: &Arc<Mutex<Tracker>>, reserved: u64) -> Self {
        Self {
            budget: Arc::clone(budget),
            reserved,
            open: true,
        }
    }

    /// The normal end: `extra_requests` beyond the first and the `bytes` that were read.
    pub fn settle(mut self, extra_requests: u32, bytes: u64) {
        self.open = false;
        self.tracker().settle(extra_requests, self.reserved, bytes);
    }

    fn tracker(&self) -> std::sync::MutexGuard<'_, Tracker> {
        self.budget.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.open {
            self.tracker().settle(0, self.reserved, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_researcher_core::policy::Policy;

    fn tracker() -> Arc<Mutex<Tracker>> {
        let policy = Policy::from_toml("").unwrap();
        Arc::new(Mutex::new(Tracker::new(policy.budget().session)))
    }

    fn bytes_left(t: &Arc<Mutex<Tracker>>) -> u64 {
        t.lock().unwrap().left().bytes
    }

    #[test]
    fn a_dropped_reservation_gives_the_bytes_back_and_keeps_the_request_and_the_host() {
        let t = tracker();
        let full = t.lock().unwrap().left();
        let r = t.lock().unwrap().reserve("a.onion", 1_000_000).unwrap();
        let guard = Reservation::new(&t, r);
        assert_eq!(bytes_left(&t), full.bytes - 1_000_000);
        drop(guard);
        let left = t.lock().unwrap().left();
        assert_eq!(left.bytes, full.bytes);
        assert_eq!(left.requests, full.requests - 1);
        assert_eq!(left.new_hosts, full.new_hosts - 1);
    }

    #[test]
    fn a_settled_reservation_charges_the_bytes_read_once() {
        let t = tracker();
        let full = t.lock().unwrap().left();
        let r = t.lock().unwrap().reserve("a.onion", 1_000_000).unwrap();
        Reservation::new(&t, r).settle(2, 300);
        let left = t.lock().unwrap().left();
        assert_eq!(left.bytes, full.bytes - 300);
        assert_eq!(left.requests, full.requests - 3);
    }
}
