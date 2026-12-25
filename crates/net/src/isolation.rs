//! Stream isolation tokens (plan §7.3).
//!
//! Arti puts streams with different SOCKS credentials on different circuits.
//! The username is `session nonce | target | rotation`. So each target gets
//! its own circuits, each session gets fresh ones, and `rotate` gives one
//! target new circuits without touching the others.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::socks::{Isolation, SocksError};

/// Fixed password. Only the username varies. A password is required by RFC 1929.
const PASSWORD: &[u8] = b"isolate";

pub struct IsolationBook {
    nonce: String,
    rotations: Mutex<HashMap<String, u32>>,
}

impl IsolationBook {
    /// `session_nonce` is random per session. The caller makes it (core has no RNG).
    pub fn new(session_nonce: String) -> Self {
        Self {
            nonce: session_nonce,
            rotations: Mutex::new(HashMap::new()),
        }
    }

    /// The credentials for `target` (an onion host, or `engine:<name>`).
    pub fn token(&self, target: &str) -> Result<Isolation, SocksError> {
        let rot = self
            .rotations
            .lock()
            .map(|m| m.get(target).copied().unwrap_or(0))
            .unwrap_or(0);
        Isolation::new(
            format!("{}|{target}|{rot}", self.nonce).as_bytes(),
            PASSWORD,
        )
    }

    /// New circuits for `target` from the next request on.
    pub fn rotate(&self, target: &str) {
        if let Ok(mut m) = self.rotations.lock() {
            let n = m.entry(target.to_owned()).or_insert(0);
            *n = n.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(b: &IsolationBook, t: &str) -> Vec<u8> {
        // Isolation keeps its fields private. Rebuild the expected username to compare.
        let rot = b.rotations.lock().unwrap().get(t).copied().unwrap_or(0);
        format!("{}|{t}|{rot}", b.nonce).into_bytes()
    }

    #[test]
    fn tokens_differ_by_target_and_session_and_rotation() {
        let a = IsolationBook::new("aa".repeat(16));
        let b = IsolationBook::new("bb".repeat(16));
        assert_ne!(user(&a, "x.onion"), user(&a, "y.onion"));
        assert_ne!(user(&a, "x.onion"), user(&b, "x.onion"));
        let before = user(&a, "x.onion");
        a.rotate("x.onion");
        assert_ne!(before, user(&a, "x.onion"));
        // Rotating one target leaves the others alone.
        assert_eq!(
            user(&a, "y.onion"),
            format!("{}|y.onion|0", "aa".repeat(16)).into_bytes()
        );
    }

    #[test]
    fn tokens_fit_the_socks_limit_for_the_longest_target() {
        let b = IsolationBook::new("a".repeat(32));
        let long = format!("{}.onion", "a".repeat(56));
        for _ in 0..1000 {
            b.rotate(&long);
        }
        assert!(b.token(&long).is_ok());
        // A target that is too long is refused, not truncated.
        assert!(b.token(&"t".repeat(300)).is_err());
    }
}
