//! Startup self-check, pure part (plan §18, "Startup self-check").
//!
//! The server reads `/proc` and the canary answer. This module only judges the
//! text it is given. Every judge fails closed: a missing field, an odd format
//! or an empty input is a failure, never a pass.
//!
//! | Plan item | What is judged | Items here |
//! |---|---|---|
//! | 1 | `/proc/self/status` | `non_root`, `no_capabilities`, `no_new_privileges`, `seccomp_filter` |
//! | 2 | `/proc/self/mounts` | `read_only_root` |
//! | 3 | `/proc/net/route` (see [`crate::route`]) | `no_default_route` |
//! | 4 | a SOCKS5 greeting answer | `socks_greeting` |
//! | 5 | the canary status and `Date` header | `tor_canary` |
//! | 6 | `policy.toml` parses | `policy_parses` |
//!
//! Every code and message here is fixed text. Nothing from the network or from
//! a file can reach it.

use crate::route;

/// One line of the self-check. The codes are part of the `onion_status` output
/// and of the audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    NonRoot,
    NoCapabilities,
    NoNewPrivileges,
    SeccompFilter,
    ReadOnlyRoot,
    NoDefaultRoute,
    SocksGreeting,
    TorCanary,
    PolicyParses,
}

impl Item {
    pub const COUNT: usize = 9;

    /// Every item, in the order of the plan.
    pub const ALL: [Item; Item::COUNT] = [
        Item::NonRoot,
        Item::NoCapabilities,
        Item::NoNewPrivileges,
        Item::SeccompFilter,
        Item::ReadOnlyRoot,
        Item::NoDefaultRoute,
        Item::SocksGreeting,
        Item::TorCanary,
        Item::PolicyParses,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Item::NonRoot => "non_root",
            Item::NoCapabilities => "no_capabilities",
            Item::NoNewPrivileges => "no_new_privileges",
            Item::SeccompFilter => "seccomp_filter",
            Item::ReadOnlyRoot => "read_only_root",
            Item::NoDefaultRoute => "no_default_route",
            Item::SocksGreeting => "socks_greeting",
            Item::TorCanary => "tor_canary",
            Item::PolicyParses => "policy_parses",
        }
    }

    /// The numbered item of plan §18 that this line belongs to.
    pub const fn plan_item(self) -> u8 {
        match self {
            Item::NonRoot | Item::NoCapabilities | Item::NoNewPrivileges | Item::SeccompFilter => 1,
            Item::ReadOnlyRoot => 2,
            Item::NoDefaultRoute => 3,
            Item::SocksGreeting => 4,
            Item::TorCanary => 5,
            Item::PolicyParses => 6,
        }
    }

    const fn index(self) -> usize {
        match self {
            Item::NonRoot => 0,
            Item::NoCapabilities => 1,
            Item::NoNewPrivileges => 2,
            Item::SeccompFilter => 3,
            Item::ReadOnlyRoot => 4,
            Item::NoDefaultRoute => 5,
            Item::SocksGreeting => 6,
            Item::TorCanary => 7,
            Item::PolicyParses => 8,
        }
    }
}

/// How one item stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pass,
    Fail,
    /// Not decided yet. Only the canary can be pending after start.
    Pending,
}

impl State {
    pub const fn code(self) -> &'static str {
        match self {
            State::Pass => "pass",
            State::Fail => "fail",
            State::Pending => "pending",
        }
    }
}

/// The state of every item. A new value has every item pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Results([State; Item::COUNT]);

impl Default for Results {
    fn default() -> Self {
        Self::pending()
    }
}

impl Results {
    pub const fn pending() -> Self {
        Results([State::Pending; Item::COUNT])
    }

    pub fn set(&mut self, item: Item, state: State) {
        if let Some(slot) = self.0.get_mut(item.index()) {
            *slot = state;
        }
    }

    pub fn get(&self, item: Item) -> State {
        self.0.get(item.index()).copied().unwrap_or(State::Fail)
    }

    /// Items and their state, in plan order.
    pub fn iter(&self) -> impl Iterator<Item = (Item, State)> + '_ {
        Item::ALL.into_iter().map(|i| (i, self.get(i)))
    }

    /// Items that failed, in plan order.
    pub fn failed(&self) -> Vec<Item> {
        self.iter()
            .filter(|(_, s)| *s == State::Fail)
            .map(|(i, _)| i)
            .collect()
    }

    /// True when every item that has to hold before serving (everything but
    /// the canary) passed.
    pub fn startup_ok(&self) -> bool {
        self.iter()
            .filter(|(i, _)| *i != Item::TorCanary)
            .all(|(_, s)| s == State::Pass)
    }
}

// ---------------------------------------------------------------- item 1

/// The four process checks of plan item 1, read from `/proc/self/status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessChecks {
    /// None of the real, effective, saved and file-system UIDs is 0.
    pub non_root: bool,
    /// `CapEff`, `CapPrm` and `CapBnd` are all zero. The bounding set matters
    /// because a non-root process with `cap_add` has `CapEff` 0 but can still
    /// be handed a capability by a file with capability bits.
    pub no_capabilities: bool,
    pub no_new_privileges: bool,
    /// `Seccomp: 2`, filter mode.
    pub seccomp_filter: bool,
}

impl ProcessChecks {
    pub fn all_pass(&self) -> bool {
        self.non_root && self.no_capabilities && self.no_new_privileges && self.seccomp_filter
    }
}

/// Judges the text of `/proc/self/status`. Text that is not a status file
/// fails every check.
pub fn check_status(text: &str) -> ProcessChecks {
    ProcessChecks {
        non_root: field(text, "Uid").is_some_and(all_ids_non_zero),
        no_capabilities: ["CapEff", "CapPrm", "CapBnd"]
            .into_iter()
            .all(|k| field(text, k).is_some_and(is_zero_capability_set)),
        no_new_privileges: field(text, "NoNewPrivs") == Some("1"),
        seccomp_filter: field(text, "Seccomp") == Some("2"),
    }
}

/// Value of the first line `key:<value>`. The key must match in full.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k == key).then(|| v.trim())
    })
}

/// `Uid:` holds four numbers: real, effective, saved set and file system.
fn all_ids_non_zero(value: &str) -> bool {
    let ids: Vec<&str> = value.split_whitespace().collect();
    ids.len() == 4
        && ids.iter().all(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_digit())
                && id.parse::<u32>().is_ok_and(|n| n != 0)
        })
}

/// The kernel prints a capability set as 16 hex digits.
fn is_zero_capability_set(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|b| b == b'0')
}

// ---------------------------------------------------------------- item 2

/// True when the root file system is mounted read-only. The last entry for `/`
/// counts, because a later mount hides an earlier one. No entry for `/` is a
/// failure, and so is an entry that does not list `ro`.
pub fn root_is_read_only(mounts: &str) -> bool {
    let root = mounts
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            (cols.len() >= 4 && cols.get(1) == Some(&"/")).then(|| cols.get(3).copied())
        })
        .next_back()
        .flatten();
    root.is_some_and(|options| {
        let opts: Vec<&str> = options.split(',').collect();
        opts.contains(&"ro") && !opts.contains(&"rw")
    })
}

// ---------------------------------------------------------------- item 3

/// True when `/proc/net/route` lists no way off the local subnet.
pub fn no_default_route(table: &str) -> bool {
    !route::has_exit_route(table)
}

// ---------------------------------------------------------------- item 5

/// Largest gap between the canary's `Date` and the local clock, in seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// How one canary attempt ended. Only [`CanaryOutcome::Pass`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanaryOutcome {
    Pass,
    /// No connection, no answer or a timeout.
    Unreachable,
    /// Answered, but not with a 2xx and a readable `Date` header.
    BadResponse,
    /// Answered, but the `Date` header is more than five minutes from the local clock.
    ClockSkew,
}

impl CanaryOutcome {
    /// Fixed code for the audit trail and `onion_status`.
    pub const fn code(self) -> &'static str {
        match self {
            CanaryOutcome::Pass => "none",
            CanaryOutcome::Unreachable => "unreachable",
            CanaryOutcome::BadResponse => "bad_response",
            CanaryOutcome::ClockSkew => "clock_skew",
        }
    }
}

/// Judges the canary answer. `date` is the raw `Date` header, if any. `now_secs`
/// is the local clock in Unix seconds.
pub fn canary_verdict(status: u16, date: Option<&str>, now_secs: u64) -> CanaryOutcome {
    if !(200..300).contains(&status) {
        return CanaryOutcome::BadResponse;
    }
    let Some(remote) = date.and_then(parse_http_date) else {
        return CanaryOutcome::BadResponse;
    };
    if remote.abs_diff(now_secs) > MAX_CLOCK_SKEW_SECS {
        return CanaryOutcome::ClockSkew;
    }
    CanaryOutcome::Pass
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parses an HTTP date in the fixed format of RFC 9110, for example
/// `Sun, 06 Nov 1994 08:49:37 GMT`, into Unix seconds. Nothing else is
/// accepted. The weekday must match the date.
pub fn parse_http_date(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 29 || !text.is_ascii() {
        return None;
    }
    let weekday_name = text.get(0..3)?;
    let weekday = WEEKDAYS.iter().position(|w| *w == weekday_name)?;
    if text.get(3..5)? != ", " || b[7] != b' ' || b[11] != b' ' || b[16] != b' ' {
        return None;
    }
    if b[19] != b':' || b[22] != b':' || text.get(25..)? != " GMT" {
        return None;
    }
    let day = digits(text.get(5..7)?)?;
    let month_name = text.get(8..11)?;
    let month = u64::try_from(MONTHS.iter().position(|m| *m == month_name)?).ok()? + 1;
    let year = digits(text.get(12..16)?)?;
    let hour = digits(text.get(17..19)?)?;
    let minute = digits(text.get(20..22)?)?;
    let second = digits(text.get(23..25)?)?;
    if year < 1970 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    // 1970-01-01 was a Thursday, index 3 in `WEEKDAYS`.
    if usize::try_from((days + 3) % 7).ok()? != weekday {
        return None;
    }
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Digits only, no sign and no space. `u64::from_str` would accept a plus.
fn digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

const fn is_leap(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(year) => 29,
        _ => 28,
    }
}

/// Days from 1970-01-01 to the given date (year 1970 or later).
const fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let mut days = 0;
    let mut y = 1970;
    while y < year {
        days += if is_leap(y) { 366 } else { 365 };
        y += 1;
    }
    let mut m = 1;
    while m < month {
        days += days_in_month(year, m);
        m += 1;
    }
    days + day - 1
}

// ---------------------------------------------------------------- Tor health

/// What the server says about Tor. Part of `onion_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorState {
    /// The canary has not passed yet.
    Bootstrapping,
    Ready,
    /// The canary passed once and the last check failed.
    Unavailable,
}

impl TorState {
    pub const fn code(self) -> &'static str {
        match self {
            TorState::Bootstrapping => "bootstrapping",
            TorState::Ready => "ready",
            TorState::Unavailable => "unavailable",
        }
    }
}

/// Tracks the canary. Time comes in as a parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TorHealth {
    /// The canary has passed at least once.
    ever_ok: bool,
    last: Option<CanaryOutcome>,
    last_ok_ms: Option<u64>,
}

/// What a caller sees of [`TorHealth`], to detect a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TorView {
    pub state: TorState,
    pub item: State,
    pub last_failure: CanaryOutcome,
}

impl TorHealth {
    pub const fn new() -> Self {
        TorHealth {
            ever_ok: false,
            last: None,
            last_ok_ms: None,
        }
    }

    /// Records one attempt. Returns true when [`TorHealth::view`] changed.
    pub fn record(&mut self, outcome: CanaryOutcome, now_ms: u64) -> bool {
        let before = self.view();
        if outcome == CanaryOutcome::Pass {
            self.ever_ok = true;
            self.last_ok_ms = Some(now_ms);
        }
        self.last = Some(outcome);
        self.view() != before
    }

    pub fn view(&self) -> TorView {
        let state = match (self.ever_ok, self.last) {
            (false, _) => TorState::Bootstrapping,
            (true, Some(CanaryOutcome::Pass)) => TorState::Ready,
            (true, _) => TorState::Unavailable,
        };
        let item = match self.last {
            None => State::Pending,
            Some(CanaryOutcome::Pass) => State::Pass,
            Some(_) => State::Fail,
        };
        TorView {
            state,
            item,
            last_failure: self.last.unwrap_or(CanaryOutcome::Pass),
        }
    }

    /// Whole seconds since the last pass, or `None` if it never passed. A clock
    /// that moved back reads as 0.
    pub fn last_ok_seconds_ago(&self, now_ms: u64) -> Option<u64> {
        self.last_ok_ms.map(|t| now_ms.saturating_sub(t) / 1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_STATUS: &str = "Name:\tonion-researcher\nUmask:\t0022\nState:\tS (sleeping)\n\
Uid:\t65532\t65532\t65532\t65532\nGid:\t65532\t65532\t65532\t65532\n\
CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n\
Seccomp_filters:\t1\n";

    /// Replaces the whole line that starts with `key:`.
    fn with(key: &str, line: &str) -> String {
        GOOD_STATUS
            .lines()
            .map(|l| {
                if l.split_once(':').is_some_and(|(k, _)| k == key) {
                    line
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn without(key: &str) -> String {
        GOOD_STATUS
            .lines()
            .filter(|l| l.split_once(':').is_none_or(|(k, _)| k != key))
            .collect::<Vec<_>>()
            .join("\n")
    }

    // ---- item 1

    #[test]
    fn a_hardened_status_passes_every_process_check() {
        assert!(check_status(GOOD_STATUS).all_pass());
    }

    /// Known-false inputs: each must fail exactly the check it targets.
    #[test]
    fn status_inputs_that_must_fail() {
        // (text, non_root, no_capabilities, no_new_privileges, seccomp_filter)
        let cases: Vec<(String, [bool; 4])> = vec![
            (with("Uid", "Uid:\t0\t0\t0\t0"), [false, true, true, true]),
            (
                with("Uid", "Uid:\t65532\t0\t65532\t65532"),
                [false, true, true, true],
            ),
            (
                with("Uid", "Uid:\t65532\t65532\t0\t65532"),
                [false, true, true, true],
            ),
            (
                with("Uid", "Uid:\t65532\t65532\t65532\t0"),
                [false, true, true, true],
            ),
            (
                with("Uid", "Uid:\t65532\t65532\t65532"),
                [false, true, true, true],
            ),
            (with("Uid", "Uid:\t+0\t1\t1\t1"), [false, true, true, true]),
            (with("Uid", "Uid:\tabc\t1\t1\t1"), [false, true, true, true]),
            (without("Uid"), [false, true, true, true]),
            (
                with("CapEff", "CapEff:\t0000000000000001"),
                [true, false, true, true],
            ),
            (
                with("CapEff", "CapEff:\t000001ffffffffff"),
                [true, false, true, true],
            ),
            (
                with("CapPrm", "CapPrm:\t0000000000002000"),
                [true, false, true, true],
            ),
            (
                with("CapBnd", "CapBnd:\t00000000a80425fb"),
                [true, false, true, true],
            ),
            (with("CapEff", "CapEff:\t0"), [true, false, true, true]),
            (
                with("CapEff", "CapEff:\tzzzzzzzzzzzzzzzz"),
                [true, false, true, true],
            ),
            (without("CapBnd"), [true, false, true, true]),
            (
                with("NoNewPrivs", "NoNewPrivs:\t0"),
                [true, true, false, true],
            ),
            (
                with("NoNewPrivs", "NoNewPrivs:\t"),
                [true, true, false, true],
            ),
            (without("NoNewPrivs"), [true, true, false, true]),
            (with("Seccomp", "Seccomp:\t0"), [true, true, true, false]),
            (with("Seccomp", "Seccomp:\t1"), [true, true, true, false]),
            (with("Seccomp", "Seccomp:\t22"), [true, true, true, false]),
            (without("Seccomp"), [true, true, true, false]),
        ];
        for (text, want) in cases {
            let got = check_status(&text);
            assert_eq!(
                [
                    got.non_root,
                    got.no_capabilities,
                    got.no_new_privileges,
                    got.seccomp_filter
                ],
                want,
                "status text:\n{text}"
            );
            assert!(!got.all_pass());
        }
    }

    #[test]
    fn text_that_is_not_a_status_file_fails_everything() {
        for text in [
            "",
            "garbage",
            "\n\n",
            "Uid",
            "Uid:",
            "CapEff:CapEff:Seccomp:2",
        ] {
            let got = check_status(text);
            assert!(
                !got.non_root
                    && !got.no_capabilities
                    && !got.no_new_privileges
                    && !got.seccomp_filter,
                "input {text:?}"
            );
        }
    }

    #[test]
    fn a_key_must_match_in_full() {
        // `CapEffX` is not `CapEff`, and `NoNewPrivsX` is not `NoNewPrivs`.
        let text = "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nCapEffX:\t0000000000000000\n\
CapPrm:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivsX:\t1\nSeccompX:\t2\n";
        let got = check_status(text);
        assert!(!got.no_capabilities && !got.no_new_privileges && !got.seccomp_filter);
    }

    // ---- item 2

    #[test]
    fn read_only_root_judgement() {
        let ro = "overlay / overlay ro,relatime,lowerdir=/a:/b 0 0\n\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime,size=65536k 0 0\n";
        assert!(root_is_read_only(ro));
        // A tmpfs on /tmp is writable. Only the root entry counts.
        assert!(root_is_read_only(
            "overlay / overlay ro,relatime 0 0\ntmpfs /tmp tmpfs rw 0 0\n"
        ));
        // A later read-only mount over / wins over an earlier read-write one.
        assert!(root_is_read_only(
            "a / ext4 rw 0 0\nb / overlay ro,relatime 0 0\n"
        ));
    }

    /// Known-false inputs.
    #[test]
    fn writable_or_unknown_root_fails() {
        let cases = [
            ("rw root", "overlay / overlay rw,relatime 0 0\n"),
            (
                "ro mount elsewhere only",
                "overlay / overlay rw,relatime 0 0\ntmpfs /tmp tmpfs ro 0 0\n",
            ),
            (
                "a later rw mount hides an earlier ro one",
                "a / overlay ro 0 0\nb / ext4 rw,relatime 0 0\n",
            ),
            ("no root entry", "proc /proc proc ro 0 0\n"),
            ("empty", ""),
            ("garbage", "not a mount table"),
            ("too few columns", "overlay / overlay\n"),
            (
                "ro only as part of another option",
                "overlay / overlay rw,errors=remount-ro 0 0\n",
            ),
            ("ro and rw both", "overlay / overlay ro,rw 0 0\n"),
            ("empty options", "overlay / overlay  0 0\n"),
            (
                "rootfs of a path called /ro",
                "overlay /ro overlay ro 0 0\n",
            ),
            ("readonly spelled out", "overlay / overlay readonly 0 0\n"),
        ];
        for (name, text) in cases {
            assert!(!root_is_read_only(text), "case {name}");
        }
    }

    // ---- item 3

    #[test]
    fn route_judgement_matches_the_route_module() {
        let header =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT";
        let local =
            format!("{header}\neth0\t0000C70A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n");
        let default =
            format!("{local}eth1\t00000000\t0100C70A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n");
        assert!(no_default_route(&local));
        assert!(!no_default_route(&default));
        assert!(!no_default_route(""));
    }

    // ---- item 5

    const NOW: u64 = 1_700_000_000;
    // 2023-11-14 22:13:20 GMT, a Tuesday.
    const NOW_DATE: &str = "Tue, 14 Nov 2023 22:13:20 GMT";

    #[test]
    fn http_date_parses_known_values() {
        let cases = [
            ("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777),
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            (NOW_DATE, NOW),
            ("Thu, 29 Feb 2024 12:00:00 GMT", 1_709_208_000),
            ("Sat, 31 Dec 2022 23:59:59 GMT", 1_672_531_199),
        ];
        for (text, want) in cases {
            assert_eq!(parse_http_date(text), Some(want), "{text}");
        }
    }

    /// Known-false inputs: every one must be rejected.
    #[test]
    fn http_date_rejects_everything_else() {
        let cases = [
            "",
            "garbage",
            "Tue, 14 Nov 2023 22:13:20 UTC",
            "Tue, 14 Nov 2023 22:13:20 gmt",
            "Tue, 14 Nov 2023 22:13:20 GMT ",
            " Tue, 14 Nov 2023 22:13:20 GMT",
            "Tue, 14 Nov 2023 22:13:20",
            // Wrong weekday for the date.
            "Wed, 14 Nov 2023 22:13:20 GMT",
            // Obsolete formats.
            "Tuesday, 14-Nov-23 22:13:20 GMT",
            "Tue Nov 14 22:13:20 2023",
            // Bad month, day, hour, minute, second.
            "Tue, 14 Nev 2023 22:13:20 GMT",
            "Thu, 30 Feb 2023 22:13:20 GMT",
            "Wed, 29 Feb 2023 12:00:00 GMT",
            "Tue, 00 Nov 2023 22:13:20 GMT",
            "Tue, 14 Nov 2023 24:13:20 GMT",
            "Tue, 14 Nov 2023 22:60:20 GMT",
            "Tue, 14 Nov 2023 22:13:60 GMT",
            // Before the epoch.
            "Wed, 31 Dec 1969 23:59:59 GMT",
            // Signs and spaces where digits belong.
            "Tue, +4 Nov 2023 22:13:20 GMT",
            "Tue, 14 Nov 2023 +2:13:20 GMT",
            "Tue,  4 Nov 2023 22:13:20 GMT",
            "Tue, 14 Nov 20+3 22:13:20 GMT",
            // Not ASCII, same byte length.
            "Tue, 14 Nov 2023 22:13:20 GMé",
        ];
        for text in cases {
            assert_eq!(parse_http_date(text), None, "{text:?}");
        }
    }

    #[test]
    fn http_date_never_panics_on_mutated_input() {
        // Cut and change one byte at every position of a good date.
        let good = NOW_DATE.as_bytes();
        for i in 0..good.len() {
            let cut = String::from_utf8_lossy(&good[..i]).into_owned();
            let _ = parse_http_date(&cut);
            for b in [0u8, b' ', b'0', b'9', b'x', 0x7f, 0xff] {
                let mut v = good.to_vec();
                v[i] = b;
                let _ = parse_http_date(&String::from_utf8_lossy(&v));
            }
        }
    }

    #[test]
    fn canary_verdict_table() {
        // (status, date, now, want)
        let table: [(u16, Option<&str>, u64, CanaryOutcome); 14] = [
            (200, Some(NOW_DATE), NOW, CanaryOutcome::Pass),
            (204, Some(NOW_DATE), NOW, CanaryOutcome::Pass),
            // Skew limit: exactly 300 s passes, 301 s does not, on both sides.
            (200, Some(NOW_DATE), NOW + 300, CanaryOutcome::Pass),
            (200, Some(NOW_DATE), NOW - 300, CanaryOutcome::Pass),
            (200, Some(NOW_DATE), NOW + 301, CanaryOutcome::ClockSkew),
            (200, Some(NOW_DATE), NOW - 301, CanaryOutcome::ClockSkew),
            (200, Some(NOW_DATE), NOW + 86_400, CanaryOutcome::ClockSkew),
            (200, None, NOW, CanaryOutcome::BadResponse),
            (200, Some("not a date"), NOW, CanaryOutcome::BadResponse),
            (199, Some(NOW_DATE), NOW, CanaryOutcome::BadResponse),
            (301, Some(NOW_DATE), NOW, CanaryOutcome::BadResponse),
            (404, Some(NOW_DATE), NOW, CanaryOutcome::BadResponse),
            (503, Some(NOW_DATE), NOW, CanaryOutcome::BadResponse),
            (0, Some(NOW_DATE), NOW, CanaryOutcome::BadResponse),
        ];
        for (status, date, now, want) in table {
            assert_eq!(
                canary_verdict(status, date, now),
                want,
                "status {status} date {date:?} now {now}"
            );
        }
    }

    // ---- results and Tor health

    #[test]
    fn items_have_unique_codes_and_cover_plan_items_one_to_six() {
        let mut codes = std::collections::HashSet::new();
        let mut plan = std::collections::BTreeSet::new();
        for (i, item) in Item::ALL.iter().enumerate() {
            assert_eq!(item.index(), i, "{item:?}");
            assert!(codes.insert(item.code()), "duplicate {}", item.code());
            assert!(
                item.code()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{}",
                item.code()
            );
            plan.insert(item.plan_item());
        }
        assert_eq!(plan.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6]);
        // Exhaustive: a new variant breaks the build here until `ALL` is updated.
        for item in Item::ALL {
            match item {
                Item::NonRoot
                | Item::NoCapabilities
                | Item::NoNewPrivileges
                | Item::SeccompFilter
                | Item::ReadOnlyRoot
                | Item::NoDefaultRoute
                | Item::SocksGreeting
                | Item::TorCanary
                | Item::PolicyParses => {}
            }
        }
    }

    #[test]
    fn startup_is_ok_only_when_every_non_canary_item_passed() {
        let mut r = Results::pending();
        assert!(!r.startup_ok());
        for item in Item::ALL {
            r.set(item, State::Pass);
        }
        assert!(r.startup_ok());
        // The canary is not part of the startup gate.
        r.set(Item::TorCanary, State::Pending);
        assert!(r.startup_ok());
        r.set(Item::TorCanary, State::Fail);
        assert!(r.startup_ok());
        // Each other item, failed or pending, blocks the start.
        for item in Item::ALL.into_iter().filter(|i| *i != Item::TorCanary) {
            for bad in [State::Fail, State::Pending] {
                let mut r = Results::pending();
                for other in Item::ALL {
                    r.set(other, State::Pass);
                }
                r.set(item, bad);
                assert!(!r.startup_ok(), "{item:?} {bad:?}");
            }
        }
    }

    #[test]
    fn results_hold_only_enums() {
        // The audit trail takes `Results` as a field that cannot hold text.
        let src = include_str!("selfcheck.rs");
        assert!(src.contains("pub struct Results([State; Item::COUNT]);"));
    }

    #[test]
    fn failed_lists_items_in_plan_order() {
        let mut r = Results::pending();
        r.set(Item::NoDefaultRoute, State::Fail);
        r.set(Item::NonRoot, State::Fail);
        r.set(Item::ReadOnlyRoot, State::Pass);
        assert_eq!(r.failed(), vec![Item::NonRoot, Item::NoDefaultRoute]);
    }

    #[test]
    fn tor_stays_bootstrapping_until_the_first_pass() {
        let mut h = TorHealth::new();
        assert_eq!(h.view().state, TorState::Bootstrapping);
        assert_eq!(h.view().item, State::Pending);
        assert_eq!(h.last_ok_seconds_ago(5_000), None);
        // Every kind of failure before the first pass is still "bootstrapping".
        for f in [
            CanaryOutcome::Unreachable,
            CanaryOutcome::BadResponse,
            CanaryOutcome::ClockSkew,
        ] {
            h.record(f, 1_000);
            assert_eq!(h.view().state, TorState::Bootstrapping, "{f:?}");
            assert_eq!(h.view().item, State::Fail, "{f:?}");
            assert_eq!(h.view().last_failure, f);
        }
        assert_eq!(h.last_ok_seconds_ago(5_000), None);
    }

    #[test]
    fn tor_passes_fails_and_recovers() {
        let mut h = TorHealth::new();
        assert!(h.record(CanaryOutcome::Pass, 10_000));
        assert_eq!(h.view().state, TorState::Ready);
        assert_eq!(h.view().item, State::Pass);
        assert_eq!(h.last_ok_seconds_ago(52_999), Some(42));
        // A repeated pass changes nothing visible.
        assert!(!h.record(CanaryOutcome::Pass, 20_000));
        assert_eq!(h.last_ok_seconds_ago(20_000), Some(0));
        // A failure after the first pass is `unavailable`, never `bootstrapping`.
        assert!(h.record(CanaryOutcome::Unreachable, 30_000));
        assert_eq!(h.view().state, TorState::Unavailable);
        assert_eq!(h.view().last_failure, CanaryOutcome::Unreachable);
        // The time of the last pass is kept.
        assert_eq!(h.last_ok_seconds_ago(30_000), Some(10));
        // A second failure of the same kind is not a change.
        assert!(!h.record(CanaryOutcome::Unreachable, 40_000));
        // A different failure is.
        assert!(h.record(CanaryOutcome::ClockSkew, 50_000));
        assert!(h.record(CanaryOutcome::Pass, 60_000));
        assert_eq!(h.view().state, TorState::Ready);
        // A clock that moved back never underflows.
        assert_eq!(h.last_ok_seconds_ago(1), Some(0));
    }
}
