//! A cost check for tests that does not depend on the speed of the machine.

use std::time::{Duration, Instant};

/// Fails when `large` costs far more than eight times `small`, where `small` reads an eighth of
/// the input of `large`. Linear time gives about 8 and quadratic time about 64. The limit is 20,
/// which is 2.5 times the linear factor. A `large` run under `floor` passes, because the ratio
/// of very short runs is mostly noise. A bad ratio is measured again, so one stall on a busy
/// machine does not fail the test.
pub(crate) fn assert_linear(
    name: &str,
    floor: Duration,
    mut small: impl FnMut(),
    mut large: impl FnMut(),
) {
    let mut seen = Vec::new();
    let linear = (0..3).any(|_| {
        let t = Instant::now();
        small();
        let a = t.elapsed();
        let t = Instant::now();
        large();
        let b = t.elapsed();
        seen.push((a, b));
        b < floor || b < a * 20
    });
    assert!(linear, "{name}: eight times the input cost {seen:?}");
}
