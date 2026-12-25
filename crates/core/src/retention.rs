//! Retention of watcher data (plan 14, "Retention and purge").
//!
//! Pure code: no file, no clock. The `watch` service passes bytes and the time, and does the
//! deleting.
//!
//! | Data | Removed when |
//! |---|---|
//! | An index document or an outbox line | its unix day is more than `retention_days` before today. Exactly `retention_days` old stays. |
//! | The whole engagement state | now is later than `expires` plus `retention_days` days |
//!
//! The watcher keeps both numbers of an engagement in an [`Expiry`] record in that engagement's
//! own folder, so they are still known when `engagement.toml` is replaced.

use crate::engagement::{Engagement, MAX_RETENTION_DAYS};
use crate::index_feed::day_of;
use crate::json::parse::parse;

const SECS_PER_DAY: u64 = 86_400;
/// Keeps an expiry record apart from every other sealed payload of an engagement.
const MAGIC: &[u8] = b"onion-expiry\x01";
const ENCODED_LEN: usize = MAGIC.len() + 8 + 4;
/// The oldest canary pass that still vouches for the clock. A passing canary runs every 10
/// minutes, so an older pass means the clock jumped or the canary stopped.
pub const MAX_CLOCK_PROOF_AGE_SECS: u64 = 15 * 60;

/// When the data of one engagement expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiry {
    /// `expires` of the engagement, Unix seconds.
    pub ends: u64,
    pub retention_days: u32,
}

impl Expiry {
    pub fn of(e: &Engagement) -> Expiry {
        Expiry {
            ends: e.expires(),
            retention_days: e.retention_days(),
        }
    }

    pub fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.ends.to_be_bytes());
        out.extend_from_slice(&self.retention_days.to_be_bytes());
        out
    }

    /// `None` for anything that [`Expiry::encode`] did not make.
    pub fn decode(bytes: &[u8]) -> Option<Expiry> {
        let rest = bytes.strip_prefix(MAGIC)?;
        let ends = u64::from_be_bytes(rest.get(..8)?.try_into().ok()?);
        let retention_days = u32::from_be_bytes(rest.get(8..)?.try_into().ok()?);
        (1..=MAX_RETENTION_DAYS)
            .contains(&retention_days)
            .then_some(Expiry {
                ends,
                retention_days,
            })
    }

    /// True once the whole engagement state must go.
    pub fn purge_due(self, now: u64) -> bool {
        let keep = u64::from(self.retention_days) * SECS_PER_DAY;
        now > self.ends.saturating_add(keep)
    }

    /// The oldest unix day of data that stays at `now`.
    pub fn first_kept_day(self, now: u64) -> u32 {
        day_of(now).saturating_sub(self.retention_days)
    }
}

/// Whether the clock is good enough to delete by. `canary_ok` is true when the last canary
/// passed: its `Date` header then agreed with the clock. `proof_age_secs` is the time since that
/// pass, and `build_epoch` the build time, when the binary has one: a clock before it is wrong.
pub fn clock_verified(
    canary_ok: bool,
    proof_age_secs: Option<u64>,
    build_epoch: Option<u64>,
    now: u64,
) -> bool {
    canary_ok
        && proof_age_secs.is_some_and(|a| a <= MAX_CLOCK_PROOF_AGE_SECS)
        && now > 0
        && build_epoch.is_none_or(|built| now >= built)
}

/// The outbox without the lines older than `first_kept_day`, and how many went. `None` when no
/// line goes. A line whose time cannot be read stays.
pub fn trim_outbox(text: &str, first_kept_day: u32) -> Option<(String, usize)> {
    let mut kept = String::with_capacity(text.len());
    let mut removed = 0;
    for line in text.split_inclusive('\n') {
        let old = parse(line.strip_suffix('\n').unwrap_or(line))
            .and_then(|v| v.get("at")?.num())
            .is_some_and(|at| day_of(at) < first_kept_day);
        if old {
            removed += 1;
        } else {
            kept.push_str(line);
        }
    }
    (removed > 0).then_some((kept, removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = SECS_PER_DAY;

    #[test]
    fn the_purge_is_due_one_second_after_the_end_plus_the_retention() {
        let x = Expiry {
            ends: 1_000 * DAY + 7,
            retention_days: 3,
        };
        let edge = x.ends + 3 * DAY;
        assert!(!x.purge_due(0));
        assert!(!x.purge_due(x.ends));
        assert!(!x.purge_due(edge - 1));
        assert!(!x.purge_due(edge));
        assert!(x.purge_due(edge + 1));
        // No wrap near the top.
        let far = Expiry {
            ends: u64::MAX - 1,
            retention_days: 730,
        };
        assert!(!far.purge_due(u64::MAX));
    }

    #[test]
    fn data_of_exactly_the_retention_age_stays_and_one_day_more_goes() {
        let x = Expiry {
            ends: 0,
            retention_days: 30,
        };
        for now in [100 * DAY, 100 * DAY + DAY - 1] {
            assert_eq!(x.first_kept_day(now), 70, "{now}");
        }
        assert_eq!(x.first_kept_day(5 * DAY), 0);
    }

    #[test]
    fn a_record_round_trips_and_nothing_else_is_read_as_one() {
        let x = Expiry {
            ends: 1_900_000_000,
            retention_days: 90,
        };
        let good = x.encode();
        assert_eq!(Expiry::decode(&good), Some(x));
        let mut long = good.clone();
        long.push(0);
        let mut magic = good.clone();
        magic[0] ^= 1;
        let zero = Expiry {
            retention_days: 0,
            ..x
        }
        .encode();
        let huge = Expiry {
            retention_days: MAX_RETENTION_DAYS + 1,
            ..x
        }
        .encode();
        for bad in [
            &good[..good.len() - 1],
            &long,
            &magic,
            &zero,
            &huge,
            b"",
            b"onion-expiry\x01",
        ] {
            assert_eq!(Expiry::decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_clock_is_verified_only_by_a_recent_canary_pass_and_a_time_after_the_build() {
        let max = MAX_CLOCK_PROOF_AGE_SECS;
        let cases = [
            ("fresh pass", true, Some(0), None, 100, true),
            ("oldest allowed pass", true, Some(max), Some(100), 100, true),
            ("canary failed or skewed", false, Some(0), None, 100, false),
            ("never passed", true, None, None, 100, false),
            (
                "clock jumped forward",
                true,
                Some(max + 1),
                None,
                100,
                false,
            ),
            ("clock reads zero", true, Some(0), None, 0, false),
            ("before the build", true, Some(0), Some(101), 100, false),
        ];
        for (name, ok, age, build, now, want) in cases {
            assert_eq!(clock_verified(ok, age, build, now), want, "{name}");
        }
    }

    #[test]
    fn only_old_lines_leave_the_outbox_and_unreadable_lines_stay() {
        let line = |day: u64| format!("{{\"v\":2,\"at\":{},\"monitor\":\"m\"}}\n", day * DAY);
        let keep = [
            line(10),
            line(11),
            "not json\n".to_owned(),
            "{\"v\":2}\n".to_owned(),
            "{\"at\":\"1\"}\n".to_owned(),
            "{\"at\":1".to_owned(),
        ]
        .concat();
        let text = format!("{}{}{keep}", line(9), line(1));
        assert_eq!(trim_outbox(&text, 10), Some((keep.clone(), 2)));
        assert_eq!(trim_outbox(&keep, 10), None);
        assert_eq!(trim_outbox("", 10), None);
    }
}
