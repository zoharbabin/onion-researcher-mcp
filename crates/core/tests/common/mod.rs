#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Shared helpers for the core integration tests.

use sha3::{Digest, Sha3_256};

/// A valid generated v3 host for a seed. No real service has this address.
pub fn onion(seed: u32) -> String {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        // Mixes the whole seed in, so seeds above 255 stay distinct.
        *b = (seed
            .wrapping_mul(2_654_435_761)
            .wrapping_add(i as u32 * 40_503)
            >> 7) as u8;
    }
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([3u8]);
    let sum = h.finalize();
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&sum[..2]);
    bytes.push(3);
    format!("{}.onion", base32(&bytes))
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out
}
