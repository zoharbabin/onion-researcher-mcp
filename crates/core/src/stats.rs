//! Small statistics for the self-test report.

/// Nearest-rank percentile of `values`, `p` in 1..=100. `None` for an empty slice.
pub fn percentile(values: &[u64], p: u32) -> Option<u64> {
    if values.is_empty() || !(1..=100).contains(&p) {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_unstable();
    let rank = (u64::from(p) * v.len() as u64).div_ceil(100).max(1) as usize;
    v.get(rank - 1).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank() {
        let v: Vec<u64> = (1..=20).collect();
        assert_eq!(percentile(&v, 50), Some(10));
        assert_eq!(percentile(&v, 95), Some(19));
        assert_eq!(percentile(&v, 100), Some(20));
        assert_eq!(percentile(&[7], 95), Some(7));
        assert_eq!(percentile(&[9, 1, 5], 50), Some(5));
    }

    #[test]
    fn refuses_bad_input() {
        assert_eq!(percentile(&[], 50), None);
        assert_eq!(percentile(&[1], 0), None);
        assert_eq!(percentile(&[1], 101), None);
    }
}
