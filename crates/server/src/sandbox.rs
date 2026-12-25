//! In-process file system sandbox for `mcp` (plan section 18, "Process", task P7-2).
//!
//! The server writes nothing to disk (invariant 10) and reads only a few folders. After start-up
//! it asks the Linux kernel to enforce that with Landlock, so a parser bug cannot create, write,
//! delete, rename or run a file, or read the rest of the file system. Landlock has no right for
//! mode, owner or time changes, so those are not blocked here. The container already has a read-only
//! root and a seccomp allowlist. This is one more layer inside the process.
//!
//! What it does and does not do:
//!
//! | Rule | Detail |
//! |---|---|
//! | Handled | Every file system right of Landlock ABI 3: read, write, execute, create, remove, rename, link, truncate |
//! | Granted | Read file and read folder, under the config folder, the state folder, the key files, the denylist folder, `/proc`, `/sys` and `/dev`. Nothing else is granted: no write, no create, no execute |
//! | Not handled | Mode, owner, time and attribute changes (Landlock has no right for them), network, ioctl on devices (ABI 5), Unix socket connect (ABI 9), signals. The seccomp profile has none of those file calls, and the compose networks limit the network |
//! | When | Before the runtime and any thread exists, so every later thread inherits it. It cannot be lifted |
//! | Scope | The `mcp` command only. `watch` writes the state volume and does not apply it |
//!
//! The report is truthful. [`State::Enforced`] means the kernel enforces every right above. It never
//! says more than the kernel confirmed. `ONION_SANDBOX_REQUIRE=1` makes the server refuse to start
//! unless the state is `enforced` ([`refusal`]). Without it, a sandbox that cannot be applied is
//! reported in `onion_status` and on stderr, and the server runs.
//!
//! Landlock needs three syscalls that `docker/seccomp/mcp.json` allows (and `arti.json` and
//! `watch.json` do not). Inside gVisor the syscalls do not exist, so the state is `unavailable`
//! there. Fixed text only: no path or error text from the kernel reaches a report.

use std::path::PathBuf;

/// `1` makes the sandbox mandatory. `0` or unset leaves it best effort. Anything else stops the start.
pub const REQUIRE_ENV: &str = "ONION_SANDBOX_REQUIRE";

/// Kernel folders the server may read. Fixed.
const SYSTEM_READ: [&str; 3] = ["/proc", "/sys", "/dev"];

/// How far the kernel enforces the sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Every right in the table above is enforced.
    Enforced,
    /// The kernel enforces some of the rights, an older kernel ABI.
    Partial,
    /// No Landlock in this kernel, it is off at boot, or the platform is not Linux.
    Unavailable,
    /// The kernel has Landlock and a later call returned an error, for example `landlock_restrict_self`
    /// refused by a seccomp profile that allows the other two. A profile that blocks the first call
    /// reads as `unavailable`: the crate cannot tell it from a kernel without Landlock.
    Failed,
    /// Nothing tried. Only a test platform reports this.
    NotApplied,
}

impl State {
    pub const fn code(self) -> &'static str {
        match self {
            State::Enforced => "enforced",
            State::Partial => "partial",
            State::Unavailable => "unavailable",
            State::Failed => "failed",
            State::NotApplied => "not_applied",
        }
    }

    /// Fixed text for the stderr line.
    pub const fn detail(self) -> &'static str {
        match self {
            State::Enforced => {
                "landlock enforced: no file can be created, written, deleted or run (mode, owner and time changes are not covered)"
            }
            State::Partial => "landlock partly enforced: the kernel lacks some file system rights",
            State::Unavailable => {
                "landlock unavailable: no Landlock in this kernel, it is off, or the call is blocked"
            }
            State::Failed => "landlock failed: the kernel has it and the call did not succeed",
            State::NotApplied => "landlock not applied",
        }
    }

    /// Every state, for tests and for the status schema.
    pub const ALL: [State; 5] = [
        State::Enforced,
        State::Partial,
        State::Unavailable,
        State::Failed,
        State::NotApplied,
    ];
}

/// What the kernel said. `kernel_abi` is the Landlock ABI it supports, when it has Landlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub state: State,
    pub kernel_abi: Option<u32>,
}

impl Report {
    pub const fn not_applied() -> Self {
        Report {
            state: State::NotApplied,
            kernel_abi: None,
        }
    }

    pub const fn unavailable() -> Self {
        Report {
            state: State::Unavailable,
            kernel_abi: None,
        }
    }
}

/// How the kernel judged the ruleset. A copy of the three answers of the Landlock crate plus an
/// error, so the mapping can be tested on every platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The crate said `FullyEnforced`.
    Full,
    /// The crate said `PartiallyEnforced`.
    Partial,
    /// The crate said `NotEnforced`: no Landlock, or a part the kernel lacks. It reads as
    /// `unavailable`, never as enforced.
    NotEnforced,
    /// A call returned an error.
    Error,
}

/// The state for an outcome. Only `Full` is `enforced`.
pub const fn state_of(outcome: Outcome) -> State {
    match outcome {
        Outcome::Full => State::Enforced,
        Outcome::Partial => State::Partial,
        Outcome::NotEnforced => State::Unavailable,
        Outcome::Error => State::Failed,
    }
}

/// The report for an outcome and the ABI the kernel gave. A failed call carries no ABI.
pub const fn report_of(outcome: Outcome, kernel_abi: Option<u32>) -> Report {
    Report {
        state: state_of(outcome),
        kernel_abi: match outcome {
            Outcome::Error => None,
            _ => kernel_abi,
        },
    }
}

/// The folders and files the server may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    read: Vec<PathBuf>,
}

impl Scope {
    /// The reads of `mcp`: the config folder, the state folder, the two key files, the denylist
    /// folder and the kernel folders. A path that does not exist is not an error: the rule is
    /// skipped, and the server cannot read what is not there.
    pub fn for_mcp(
        config_dir: &std::path::Path,
        state_dir: &std::path::Path,
        state_key_file: &std::path::Path,
        evidence_key_file: Option<&std::path::Path>,
        denylist_dir: &std::path::Path,
    ) -> Self {
        let mut read: Vec<PathBuf> = vec![
            config_dir.to_path_buf(),
            state_dir.to_path_buf(),
            state_key_file.to_path_buf(),
            denylist_dir.to_path_buf(),
        ];
        read.extend(evidence_key_file.map(std::path::Path::to_path_buf));
        read.extend(SYSTEM_READ.iter().map(PathBuf::from));
        // One rule per path. Landlock rules for a folder cover everything below it, so a path
        // inside another one adds nothing, and a repeat is only noise.
        let mut seen: Vec<PathBuf> = Vec::new();
        for p in read {
            if !seen.contains(&p) {
                seen.push(p);
            }
        }
        Scope { read: seen }
    }

    pub fn read_paths(&self) -> &[PathBuf] {
        &self.read
    }
}

/// `ONION_SANDBOX_REQUIRE`: unset, empty or `0` is false, `1` is true, anything else is an error
/// that stops the start. The message names the variable and never the value.
pub fn parse_require(value: Option<&std::ffi::OsStr>) -> Result<bool, String> {
    match value.and_then(|v| v.to_str()) {
        None if value.is_some() => Err(format!("{REQUIRE_ENV} is not valid UTF-8")),
        None | Some("" | "0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(format!("{REQUIRE_ENV} must be 1, 0 or unset")),
    }
}

/// Fixed text when the server must stop: the sandbox is required and the state is not `enforced`.
pub fn refusal(state: State, require: bool) -> Option<&'static str> {
    (require && state != State::Enforced)
        .then_some("the sandbox is required (ONION_SANDBOX_REQUIRE=1) and is not enforced")
}

/// Applies Landlock to the calling thread and every thread it creates later. Call it before the
/// runtime exists. On a platform without Landlock it reports `unavailable`.
pub fn apply(scope: &Scope) -> Report {
    #[cfg(target_os = "linux")]
    {
        linux::apply(scope)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = scope;
        Report::unavailable()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use landlock::{
        ABI, Access, AccessFs, BitFlags, LandlockStatus, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetError, RulesetStatus, path_beneath_rules,
    };

    use super::{Outcome, Report, Scope, report_of};

    /// The oldest ABI that has every right we handle. Version 2 adds refer (a rename or link
    /// across folders) and version 3 adds truncate, so a file cannot be emptied through an open
    /// handle. A kernel below it reports `partial`.
    pub(super) const TARGET: ABI = ABI::V3;

    /// The rights the ruleset handles: all of them up to [`TARGET`]. A right that is handled and
    /// not granted is denied everywhere.
    pub(super) fn handled() -> BitFlags<AccessFs> {
        AccessFs::from_all(TARGET)
    }

    /// The only rights granted, on the read paths of the scope. No execute, no write.
    /// Written without `make_bitflags!`: that macro expands to an `unsafe` block, and
    /// `forbid(unsafe_code)` does not look inside the expansion of a macro of another crate.
    /// `scripts/check-hardening.py` fails if the macro comes back.
    pub(super) fn granted() -> BitFlags<AccessFs> {
        AccessFs::ReadFile | AccessFs::ReadDir
    }

    pub(super) fn outcome_of(status: &RulesetStatus) -> Outcome {
        match status {
            RulesetStatus::FullyEnforced => Outcome::Full,
            RulesetStatus::PartiallyEnforced => Outcome::Partial,
            RulesetStatus::NotEnforced => Outcome::NotEnforced,
        }
    }

    /// The ABI to report: the kernel's own number when it is newer than the crate knows, else the
    /// one the crate used. No Landlock gives none.
    pub(super) fn kernel_abi_of(status: &LandlockStatus) -> Option<u32> {
        match status {
            LandlockStatus::Available {
                effective_abi,
                kernel_abi,
            } => kernel_abi
                .and_then(|v| u32::try_from(v).ok())
                .or(Some(*effective_abi as u32)),
            LandlockStatus::NotEnabled | LandlockStatus::NotImplemented => None,
        }
    }

    /// The whole mapping from what the crate returned to our report. `E` is the crate's error,
    /// which a test cannot build, so the function does not look at it.
    pub(super) fn report_from<E>(result: Result<(RulesetStatus, LandlockStatus), E>) -> Report {
        match result {
            Ok((ruleset, landlock)) => report_of(outcome_of(&ruleset), kernel_abi_of(&landlock)),
            Err(_) => report_of(Outcome::Error, None),
        }
    }

    pub(super) fn apply(scope: &Scope) -> Report {
        report_from(restrict(scope).map(|s| (s.ruleset, s.landlock)))
    }

    /// The ruleset before it has any rule: it handles the rights of [`handled`] and nothing
    /// else. A separate function so a test can look at what it handles. A read-only grant
    /// cannot show the difference between a full and a weaker set in a real run: both deny the
    /// same operations.
    pub(super) fn ruleset() -> Result<Ruleset, RulesetError> {
        Ruleset::default().handle_access(handled())
    }

    fn restrict(scope: &Scope) -> Result<landlock::RestrictionStatus, RulesetError> {
        ruleset()?
            .create()?
            .add_rules(path_beneath_rules(scope.read_paths(), granted()))?
            .restrict_self()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::sandbox::State;

        type Answer = Result<(RulesetStatus, LandlockStatus), ()>;

        fn abi3() -> LandlockStatus {
            LandlockStatus::Available {
                effective_abi: ABI::V3,
                kernel_abi: None,
            }
        }

        #[test]
        fn every_answer_of_the_crate_maps_to_one_report() {
            let cases: [(Answer, State, Option<u32>); 6] = [
                (
                    Ok((RulesetStatus::FullyEnforced, abi3())),
                    State::Enforced,
                    Some(3),
                ),
                (
                    Ok((RulesetStatus::PartiallyEnforced, abi3())),
                    State::Partial,
                    Some(3),
                ),
                (
                    Ok((RulesetStatus::NotEnforced, abi3())),
                    State::Unavailable,
                    Some(3),
                ),
                (
                    Ok((RulesetStatus::NotEnforced, LandlockStatus::NotImplemented)),
                    State::Unavailable,
                    None,
                ),
                (
                    Ok((RulesetStatus::NotEnforced, LandlockStatus::NotEnabled)),
                    State::Unavailable,
                    None,
                ),
                (Err(()), State::Failed, None),
            ];
            for (input, state, abi) in cases {
                let label = format!("{input:?}");
                let got = report_from(input);
                assert_eq!(got.state, state, "{label}");
                assert_eq!(got.kernel_abi, abi, "{label}");
            }
        }

        /// Known-false: nothing but a full enforcement may read as `enforced`.
        #[test]
        fn only_a_full_enforcement_reads_as_enforced() {
            for status in [RulesetStatus::PartiallyEnforced, RulesetStatus::NotEnforced] {
                let got = report_from::<()>(Ok((status, abi3())));
                assert_ne!(got.state, State::Enforced);
            }
            assert_ne!(report_from::<()>(Err(())).state, State::Enforced);
        }

        #[test]
        fn the_abi_is_the_kernels_when_it_is_newer_and_ours_when_not() {
            let cases = [
                (abi3(), Some(3)),
                (
                    LandlockStatus::Available {
                        effective_abi: ABI::V4,
                        kernel_abi: None,
                    },
                    Some(4),
                ),
                (
                    LandlockStatus::Available {
                        effective_abi: ABI::V3,
                        kernel_abi: Some(99),
                    },
                    Some(99),
                ),
                // A number that is not usable falls back to the one the crate used.
                (
                    LandlockStatus::Available {
                        effective_abi: ABI::V3,
                        kernel_abi: Some(-1),
                    },
                    Some(3),
                ),
                (LandlockStatus::NotEnabled, None),
                (LandlockStatus::NotImplemented, None),
            ];
            for (status, want) in cases {
                assert_eq!(kernel_abi_of(&status), want, "{status:?}");
            }
        }

        /// The sandbox handles every right of ABI 3. A change of `TARGET` to ABI 1 drops refer and
        /// truncate. A handled right that is not granted is what makes the sandbox deny it.
        #[test]
        fn the_handled_rights_are_all_of_abi_3() {
            assert_eq!(TARGET as u32, 3);
            let h = handled();
            for right in [
                AccessFs::Execute,
                AccessFs::WriteFile,
                AccessFs::ReadFile,
                AccessFs::ReadDir,
                AccessFs::RemoveDir,
                AccessFs::RemoveFile,
                AccessFs::MakeChar,
                AccessFs::MakeDir,
                AccessFs::MakeReg,
                AccessFs::MakeSock,
                AccessFs::MakeFifo,
                AccessFs::MakeBlock,
                AccessFs::MakeSym,
                AccessFs::Refer,
                AccessFs::Truncate,
            ] {
                assert!(h.contains(right), "{right:?} must be handled");
            }
            assert_eq!(h.len(), 15);
            assert_eq!(h, AccessFs::from_all(ABI::V3));
            assert_ne!(h, AccessFs::from_all(ABI::V1));
        }

        /// The ruleset that `apply` uses handles all of ABI 3. The crate prints the rights a ruleset
        /// handles, so the test compares with a ruleset built from ABI 3 here, and shows that the
        /// comparison is not blind: a ruleset of a weaker ABI prints differently. A call site that
        /// handled fewer rights (ABI 1 or 2) would fail here.
        #[test]
        fn the_ruleset_handles_all_of_abi_3() {
            let built = format!("{:?}", ruleset().unwrap());
            let build = |abi| {
                let r = Ruleset::default().handle_access(AccessFs::from_all(abi));
                format!("{:?}", r.unwrap())
            };
            assert_eq!(built, build(ABI::V3));
            assert_ne!(built, build(ABI::V2));
            assert_ne!(built, build(ABI::V1));
            assert!(
                built.contains("Truncate") && built.contains("Refer"),
                "{built}"
            );
        }

        /// Known-false: no right that changes a file, and not execute, is ever granted.
        #[test]
        fn only_read_file_and_read_dir_are_granted() {
            let g = granted();
            assert_eq!(g.len(), 2);
            assert!(g.contains(AccessFs::ReadFile));
            assert!(g.contains(AccessFs::ReadDir));
            assert!(!g.contains(AccessFs::Execute));
            assert!(!g.contains(AccessFs::WriteFile));
            assert!(!g.contains(AccessFs::Truncate));
            assert!(handled().contains(g));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;

    use super::*;

    #[test]
    fn the_codes_are_fixed_and_unique() {
        let codes: Vec<&str> = State::ALL.iter().map(|s| s.code()).collect();
        assert_eq!(
            codes,
            [
                "enforced",
                "partial",
                "unavailable",
                "failed",
                "not_applied"
            ]
        );
        // The text says what is not covered.
        assert!(
            State::Enforced
                .detail()
                .contains("mode, owner and time changes are not covered")
        );
        for s in State::ALL {
            assert!(s.detail().starts_with(if s == State::NotApplied {
                "landlock not applied"
            } else {
                "landlock "
            }));
        }
    }

    #[test]
    fn what_the_kernel_says_maps_to_one_state() {
        let cases = [
            (Outcome::Full, State::Enforced),
            (Outcome::Partial, State::Partial),
            (Outcome::NotEnforced, State::Unavailable),
            (Outcome::Error, State::Failed),
        ];
        for (outcome, want) in cases {
            assert_eq!(state_of(outcome), want, "{outcome:?}");
        }
    }

    #[test]
    fn a_failed_call_carries_no_abi_and_the_rest_keep_theirs() {
        for outcome in [Outcome::Full, Outcome::Partial, Outcome::NotEnforced] {
            assert_eq!(
                report_of(outcome, Some(3)).kernel_abi,
                Some(3),
                "{outcome:?}"
            );
            assert_eq!(report_of(outcome, None).kernel_abi, None, "{outcome:?}");
        }
        assert_eq!(report_of(Outcome::Error, Some(3)).kernel_abi, None);
    }

    #[test]
    fn require_parses_known_values_and_refuses_the_rest() {
        let ok = [
            (None, false),
            (Some(""), false),
            (Some("0"), false),
            (Some("1"), true),
        ];
        for (v, want) in ok {
            assert_eq!(parse_require(v.map(OsStr::new)), Ok(want), "{v:?}");
        }
        // Known-false: none of these may switch the option on or off by accident.
        for bad in [
            "true", "yes", "on", "2", "01", " 1", "1 ", "-1", "require", "off",
        ] {
            let err = parse_require(Some(OsStr::new(bad))).unwrap_err();
            assert!(err.contains(REQUIRE_ENV), "{bad}");
            // The message never repeats the value (the numbers are in the fixed text).
            if bad.chars().any(|c| c.is_ascii_alphabetic()) {
                assert!(!err.replace(REQUIRE_ENV, "").contains(bad), "{bad}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn require_refuses_a_value_that_is_not_text() {
        use std::os::unix::ffi::OsStrExt;
        let v = OsStr::from_bytes(&[0xff, 0xfe]);
        assert!(parse_require(Some(v)).is_err());
    }

    #[test]
    fn a_required_sandbox_must_be_enforced() {
        // Table: every state, with and without the option.
        for state in State::ALL {
            assert_eq!(refusal(state, false), None, "{state:?} without the option");
            let with = refusal(state, true);
            if state == State::Enforced {
                assert_eq!(with, None);
            } else {
                assert!(with.is_some(), "{state:?} must stop the start");
            }
        }
    }

    #[test]
    fn the_refusal_text_is_fixed() {
        let text = refusal(State::Partial, true).unwrap();
        assert!(text.contains("ONION_SANDBOX_REQUIRE=1"));
        assert!(!text.contains('/'));
    }

    #[test]
    fn the_scope_has_the_reads_and_no_repeat() {
        let scope = Scope::for_mcp(
            Path::new("/config"),
            Path::new("/state"),
            Path::new("/config/state.key"),
            Some(Path::new("/keys/evidence.key")),
            Path::new("/elsewhere/denylist"),
        );
        let paths: Vec<&str> = scope
            .read_paths()
            .iter()
            .filter_map(|p| p.to_str())
            .collect();
        assert_eq!(
            paths,
            [
                "/config",
                "/state",
                "/config/state.key",
                "/elsewhere/denylist",
                "/keys/evidence.key",
                "/proc",
                "/sys",
                "/dev",
            ]
        );
        // The same folder for two roles is one rule.
        let same = Scope::for_mcp(
            Path::new("/proc"),
            Path::new("/state"),
            Path::new("/state"),
            None,
            Path::new("/dev"),
        );
        let n = same
            .read_paths()
            .iter()
            .filter(|p| p.as_os_str() == "/proc")
            .count();
        assert_eq!(n, 1);
        assert_eq!(same.read_paths().len(), 4);
    }

    #[test]
    fn the_scope_grants_no_write_place() {
        let scope = Scope::for_mcp(
            Path::new("/config"),
            Path::new("/state"),
            Path::new("/config/state.key"),
            None,
            Path::new("/denylist"),
        );
        // `/tmp` is a tmpfs of the container. Nothing in the scope may reach it or the root.
        for p in scope.read_paths() {
            assert!(!p.starts_with("/tmp"), "{p:?}");
            assert_ne!(p.as_os_str(), "/", "{p:?}");
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_platform_without_landlock_says_so() {
        let scope = Scope::for_mcp(
            Path::new("/c"),
            Path::new("/s"),
            Path::new("/k"),
            None,
            Path::new("/d"),
        );
        assert_eq!(apply(&scope), Report::unavailable());
    }
}
