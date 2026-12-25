//! Build-age check (plan 18, decision O-4).
//!
//! The caller passes the build time and "now" in seconds. This module reads no
//! clock. Limits and the operator override come from `policy::Staleness`.
//!
//! | Build time | Age | Level |
//! |---|---|---|
//! | none | n/a | `unknown`, never refused |
//! | any | below `warn_days` | `ok` |
//! | any | `warn_days` up to `refuse_days` | `warn` |
//! | any | `refuse_days` or more | `refuse`, or `warn` with `overridden` when `allow_stale` is set |
//!
//! A build time after "now" is clock skew. The age counts as 0 and `clock_skew`
//! is set, so a wrong clock cannot refuse a build.

use crate::policy::Staleness;

const SECONDS_PER_DAY: u64 = 86_400;

/// The result of the check. `as_str` gives the value `onion_status` shows as `build.stale`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Unknown,
    Ok,
    Warn,
    Refuse,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Refuse => "refuse",
        }
    }
}

/// Level plus the facts a caller shows next to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment {
    pub level: Level,
    /// Whole days. `None` when the build time is unknown.
    pub age_days: Option<u64>,
    /// The build would be refused, but `allow_stale` kept it at `warn`.
    pub overridden: bool,
    /// The build time is after "now". The age is reported as 0.
    pub clock_skew: bool,
}

/// Judge a build. `build_epoch` and `now` are Unix seconds.
pub fn assess(limits: &Staleness, build_epoch: Option<u64>, now: u64) -> Assessment {
    let Some(build) = build_epoch else {
        return Assessment {
            level: Level::Unknown,
            age_days: None,
            overridden: false,
            clock_skew: false,
        };
    };
    let clock_skew = build > now;
    let age_days = now.saturating_sub(build) / SECONDS_PER_DAY;
    let (level, overridden) = if age_days >= u64::from(limits.refuse_days) {
        if limits.allow_stale {
            (Level::Warn, true)
        } else {
            (Level::Refuse, false)
        }
    } else if age_days >= u64::from(limits.warn_days) {
        (Level::Warn, false)
    } else {
        (Level::Ok, false)
    };
    Assessment {
        level,
        age_days: Some(age_days),
        overridden,
        clock_skew,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = SECONDS_PER_DAY;
    const BUILD: u64 = 1_700_000_000;

    fn limits(allow_stale: bool) -> Staleness {
        Staleness {
            allow_stale,
            ..Staleness::default()
        }
    }

    fn at(allow_stale: bool, age_secs: u64) -> Assessment {
        assess(&limits(allow_stale), Some(BUILD), BUILD + age_secs)
    }

    #[test]
    fn staleness_limits_hold_on_both_sides() {
        // (age in seconds, level, age_days)
        let table = [
            (0, Level::Ok, 0),
            (89 * DAY, Level::Ok, 89),
            (90 * DAY - 1, Level::Ok, 89),
            (90 * DAY, Level::Warn, 90),
            (91 * DAY, Level::Warn, 91),
            (179 * DAY, Level::Warn, 179),
            (180 * DAY - 1, Level::Warn, 179),
            (180 * DAY, Level::Refuse, 180),
            (181 * DAY, Level::Refuse, 181),
            (10_000 * DAY, Level::Refuse, 10_000),
        ];
        for (secs, level, days) in table {
            let a = at(false, secs);
            assert_eq!((a.level, a.age_days), (level, Some(days)), "age {secs}s");
            assert!(!a.overridden && !a.clock_skew, "age {secs}s");
        }
    }

    #[test]
    fn allow_stale_keeps_a_stale_build_at_warn_and_flags_it() {
        for days in [180, 181, 10_000] {
            let a = at(true, days * DAY);
            assert_eq!(a.level, Level::Warn, "{days} days");
            assert!(a.overridden, "{days} days");
        }
        // Below the refuse limit the override changes nothing.
        for days in [0, 89, 90, 179] {
            assert_eq!(at(true, days * DAY), at(false, days * DAY), "{days} days");
        }
    }

    #[test]
    fn unknown_build_time_is_unknown_and_never_refuses() {
        for allow in [false, true] {
            for now in [0, BUILD, u64::MAX] {
                let a = assess(&limits(allow), None, now);
                assert_eq!(a.level, Level::Unknown);
                assert_eq!(a.age_days, None);
                assert!(!a.overridden && !a.clock_skew);
            }
        }
    }

    #[test]
    fn build_after_now_counts_as_age_zero_and_is_flagged() {
        for (build, now) in [(BUILD + 1, BUILD), (u64::MAX, 0), (u64::MAX, BUILD)] {
            let a = assess(&limits(false), Some(build), now);
            assert_eq!(a.level, Level::Ok);
            assert_eq!(a.age_days, Some(0));
            assert!(a.clock_skew);
        }
        // Equal times are not skew.
        assert!(!at(false, 0).clock_skew);
    }

    #[test]
    fn staleness_extreme_times_do_not_overflow() {
        let a = assess(&limits(false), Some(0), u64::MAX);
        assert_eq!(a.level, Level::Refuse);
        assert_eq!(a.age_days, Some(u64::MAX / DAY));
        let a = assess(&limits(true), Some(0), u64::MAX);
        assert_eq!((a.level, a.overridden), (Level::Warn, true));
        let a = assess(&limits(false), Some(u64::MAX), u64::MAX);
        assert_eq!(
            (a.level, a.age_days, a.clock_skew),
            (Level::Ok, Some(0), false)
        );
        // Limits far above the policy cap still compare without overflow.
        let wide = Staleness {
            warn_days: u32::MAX,
            refuse_days: u32::MAX,
            allow_stale: false,
        };
        assert_eq!(assess(&wide, Some(0), u64::MAX).level, Level::Refuse);
    }

    #[test]
    fn staleness_uses_the_policy_limits() {
        let p = crate::policy::Policy::from_toml("[staleness]\nwarn_days = 10\nrefuse_days = 20\n")
            .unwrap();
        let level = |days: u64| assess(p.staleness(), Some(BUILD), BUILD + days * DAY).level;
        assert_eq!(level(9), Level::Ok);
        assert_eq!(level(10), Level::Warn);
        assert_eq!(level(19), Level::Warn);
        assert_eq!(level(20), Level::Refuse);
    }

    #[test]
    fn level_names_match_the_status_tool() {
        let names = [Level::Ok, Level::Warn, Level::Refuse, Level::Unknown].map(Level::as_str);
        assert_eq!(names, ["ok", "warn", "refuse", "unknown"]);
    }
}
