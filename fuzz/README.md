# fuzz

Coverage-guided fuzz targets for the parsers and gates of the main workspace. How to run them and
what each target promises: `tests/README.md`, section "Fuzzing". Choices: `plans/DECISIONS.md`.

## Lints (AGENTS.md invariants 6 and 7)

This crate has its own `[workspace]`, so the workspace lints do not run here. Nothing in it ships.
What is done instead:

| Invariant | Here |
|---|---|
| 6, `unsafe` | Every crate root (the library, each target, each example) has `#![forbid(unsafe_code)]`. `scripts/check-fuzz.sh` fails when one is missing. The targets compile under it, so `fuzz_target!` needs no `unsafe` here. |
| 7, no `unwrap`, `expect`, `panic!` | Not applied. A panic is how a target reports a finding, so the checks use `assert!`, `expect` and `panic!` on purpose. The main workspace code under test keeps the rule. |

The fuzz crate may depend on the workspace crates. No workspace crate may depend on it, and
`libfuzzer-sys` stays out of the main `Cargo.lock` (`scripts/check-fuzz.sh`).
