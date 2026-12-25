//! Build age. Plan section 18, decision O-4.
//!
//! The build time is compiled in from the build argument `ONION_BUILD_EPOCH`
//! (Unix seconds, `docker/mcp/Dockerfile`). It is read with `option_env!` when
//! the binary is built, so nothing in the process environment can change it
//! later. Empty or unset means a dev build: the age is `unknown` and the server
//! never refuses for age. A value that is set but is not Unix seconds stops the
//! start.
//!
//! The age comes from `core::staleness`. This module only supplies the clock and
//! the fixed texts.

use onion_researcher_core::policy::Staleness;
use onion_researcher_core::staleness::{self, Assessment, Level};
use serde_json::{Value, json};

use crate::audit::Clock;

/// The value compiled in, as text. Tests build `BuildAge` with their own epoch.
pub const COMPILED_EPOCH: Option<&str> = option_env!("ONION_BUILD_EPOCH");

/// Fixed `detail` text for a call refused because the build is too old.
pub const STALE_DETAIL: &str =
    "This build is too old to run. Update the image, or set allow_stale in policy.toml.";
/// Fixed `reason` code for the same refusal.
pub const STALE_REASON: &str = "build_stale";

/// Audit reason codes for a build over the warn limit. A refusal is audited
/// with `STALE_REASON`, on the call that it refuses.
pub const REASON_WARN: &str = "build_stale_warn";
pub const REASON_OVERRIDDEN: &str = "build_stale_overridden";
/// The build time is later than the clock. Written once per run.
pub const REASON_CLOCK_SKEW: &str = "clock_skew";

/// Reads the compiled-in build time. `Ok(None)` for unset or empty. The same
/// range as `scripts/release-compose.py`: 9 to 11 digits.
pub fn parse_epoch(raw: Option<&str>) -> Result<Option<u64>, &'static str> {
    let Some(text) = raw.filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if !(9..=11).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("ONION_BUILD_EPOCH is not Unix seconds (9 to 11 digits)");
    }
    text.parse::<u64>()
        .map(Some)
        .map_err(|_| "ONION_BUILD_EPOCH is not Unix seconds (9 to 11 digits)")
}

/// The build time, the limits and a clock. Judges the age on each call.
pub struct BuildAge {
    epoch: Option<u64>,
    limits: Staleness,
    clock: Clock,
}

impl BuildAge {
    pub fn new(epoch: Option<u64>, limits: Staleness, clock: Clock) -> Self {
        BuildAge {
            epoch,
            limits,
            clock,
        }
    }

    pub fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    /// The age against the clock as it reads now.
    pub fn assess(&self) -> Assessment {
        staleness::assess(&self.limits, self.epoch, (self.clock)() / 1000)
    }
}

/// The reason for the staleness event of a build over the warn limit. `None`
/// below it, and at the refuse limit, where each refused call is the event.
pub fn warn_reason(a: &Assessment) -> Option<&'static str> {
    match (a.level, a.overridden) {
        (Level::Warn, true) => Some(REASON_OVERRIDDEN),
        (Level::Warn, false) => Some(REASON_WARN),
        (Level::Ok | Level::Unknown | Level::Refuse, _) => None,
    }
}

/// The `build` object of `onion_status`.
pub fn status_json(epoch: Option<u64>, a: &Assessment) -> Value {
    // Under clock skew the age is not known: `core` counts it as 0 to keep the
    // level `ok`, but a 0 shown here would read as "built today".
    let age_days = if a.clock_skew { None } else { a.age_days };
    json!({
        "build_epoch": epoch,
        "age_days": age_days,
        "stale": a.level.as_str(),
        "overridden": a.overridden,
        "clock_skew": a.clock_skew,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_parsing_table() {
        let ok = [
            (None, None),
            (Some(""), None),
            (Some("1700000000"), Some(1_700_000_000)),
            (Some("123456789"), Some(123_456_789)),
            (Some("12345678901"), Some(12_345_678_901)),
        ];
        for (raw, want) in ok {
            assert_eq!(parse_epoch(raw), Ok(want), "{raw:?}");
        }
        // Known-false inputs: each must stop the start, not read as `unknown`.
        for bad in [
            "unknown",
            "-1",
            "+1700000000",
            "1700000000 ",
            "17e8",
            "1.7e9",
            "12345678",
            "123456789012",
            "0x6553f100",
            "١٧٠٠٠٠٠٠٠٠",
        ] {
            assert!(parse_epoch(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn warn_reasons_follow_the_level() {
        let limits = |allow| Staleness {
            allow_stale: allow,
            ..Staleness::default()
        };
        let day = 86_400;
        let b = 1_700_000_000;
        let cases = [
            (None, false, 10_000 * day, None),
            (Some(b), false, 89 * day, None),
            (Some(b), false, 90 * day, Some(REASON_WARN)),
            (Some(b), false, 180 * day, None),
            (Some(b), true, 180 * day, Some(REASON_OVERRIDDEN)),
        ];
        for (epoch, allow, age, want) in cases {
            let a = staleness::assess(&limits(allow), epoch, b + age);
            assert_eq!(warn_reason(&a), want, "age {age}");
        }
    }
}
