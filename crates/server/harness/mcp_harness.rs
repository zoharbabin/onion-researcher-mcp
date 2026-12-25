//! Test-only twin of `onion-researcher-mcp mcp`. It is built only with the
//! `test-harness` feature, which the package's own dev-dependency turns on, so
//! the image never contains it.
//!
//! It runs the same server code as the real binary, through the same
//! `run_with`, but with injected self-check facts (`facts.rs`): a hardened
//! container, a proxy that answers, and a canary that passes at once. That is
//! what lets the stdio tests run on a developer machine, where the real
//! binary rightly refuses to start. The real binary is exercised in the
//! container suite (`tests/container/run.sh`).
//!
//! `mcp-harness watch` and `mcp-harness net-serve` run the watcher and the `net` service under the
//! same facts.
//!
//! Test knobs. They exist only in this binary:
//!
//! | Variable | Effect |
//! |---|---|
//! | `HARNESS_CANARY=pending` | The canary never finishes: Tor stays `bootstrapping` and nothing is dialed. |
//! | `HARNESS_CANARY=unreachable` | Every canary attempt fails. |
//! | `HARNESS_SANDBOX=enforced\|partial\|unavailable\|failed` | The sandbox report the twin gives (it restricts nothing). `enforced` and `partial` carry kernel ABI 3. Exit 64 for another value. |
//! | `HARNESS_BREAK=<item id>` | The facts that back that self-check item are made false, as removing the control would. Exit 64 for an unknown id. |

mod facts;

use std::process::ExitCode;

use facts::{Canary, Injected};
use onion_researcher_core::selfcheck::CanaryOutcome;
use onion_researcher_mcp::{crash, sandbox};

fn main() -> ExitCode {
    crash::install();
    // The same facts with one control removed. An unknown name is an error, so
    // a typo cannot turn into a test that passes for the wrong reason.
    let mut platform = match std::env::var("HARNESS_BREAK") {
        Ok(item) => match Injected::broken(&item) {
            Some(p) => p,
            None => return ExitCode::from(64),
        },
        Err(_) => Injected::hardened(),
    };
    match std::env::var("HARNESS_CANARY").as_deref() {
        Ok("pending") => platform.canary = Canary::Never,
        Ok("unreachable") => platform.canary = Canary::Always(CanaryOutcome::Unreachable),
        _ => {}
    }
    match std::env::var("HARNESS_SANDBOX").as_deref() {
        Err(_) => {}
        Ok(name) => {
            let (state, abi) = match name {
                "enforced" => (sandbox::State::Enforced, Some(3)),
                "partial" => (sandbox::State::Partial, Some(3)),
                "unavailable" => (sandbox::State::Unavailable, None),
                "failed" => (sandbox::State::Failed, None),
                _ => return ExitCode::from(64),
            };
            platform.sandbox = sandbox::Report {
                state,
                kernel_abi: abi,
            };
        }
    }
    // `mcp-harness watch ...` runs the watcher under the same injected facts.
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((first, rest)) if first == "watch" => {
            onion_researcher_mcp::watch::run_with(platform, rest)
        }
        Some((first, _)) if first == "net-serve" => {
            onion_researcher_mcp::net_serve::run_with(platform)
        }
        _ => onion_researcher_mcp::mcp::run_with(platform),
    }
}
