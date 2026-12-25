//! `selftest`: checks the route table, then fetches the pinned canary through
//! Arti and prints timings to stderr. Manual tool for measurements. The startup
//! self-check of the `mcp` server is in `selfcheck.rs`.

use std::process::ExitCode;
use std::time::Duration;

use onion_researcher_core::{route, stats};
use onion_researcher_net::client::{
    self, ConnectError, FetchError, Fetcher, Limits, Method, Outcome, Request1,
};
use onion_researcher_net::remote::Upstream;
use onion_researcher_net::socks::{self, Isolation};

use crate::selfcheck::{CANARY_HOST, CANARY_PORT};
const TOTAL_DEADLINE: Duration = Duration::from_secs(60);
use crate::config::{NET_SOCKET_ENV, SOCKS_ADDR_ENV as SOCKS_ENV};
use crate::hex::random_hex;

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub repeat: u32,
    pub fresh: bool,
    /// Only the offline route check. No Tor traffic.
    pub route_only: bool,
}

/// Parses `[--repeat N] [--fresh] [--route-only]`. N is 1 to 1000.
pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        repeat: 1,
        fresh: false,
        route_only: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--fresh" => opts.fresh = true,
            "--route-only" => opts.route_only = true,
            "--repeat" => {
                let n = it.next().ok_or("--repeat needs a number")?;
                opts.repeat = n
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=1000).contains(n))
                    .ok_or("--repeat must be 1 to 1000")?;
            }
            _ => return Err("unknown option".into()),
        }
    }
    Ok(opts)
}

fn check_route() -> Result<(), String> {
    let table = std::fs::read_to_string("/proc/net/route")
        .map_err(|e| format!("cannot read /proc/net/route: {}", e.kind()))?;
    if route::has_exit_route(&table) {
        return Err(
            "a route that leaves the local subnet exists: this container can reach beyond the proxy network".into(),
        );
    }
    Ok(())
}

struct Run {
    status: u16,
    bytes: usize,
    ttfb_ms: u64,
    total_ms: u64,
}

async fn one_fetch(proxy: Upstream, user: &str) -> Result<Run, String> {
    let started = std::time::Instant::now();
    let iso = Isolation::new(user.as_bytes(), b"selftest").map_err(|e| e.to_string())?;
    let limits = |started: std::time::Instant| Limits {
        deadline: TOTAL_DEADLINE.saturating_sub(started.elapsed()),
        ..Limits::default()
    };
    let req = Request1 {
        method: Method::Get,
        host: CANARY_HOST,
        port: CANARY_PORT,
        default_port: 80,
        path_and_query: "/",
    };
    let fetched = match proxy {
        Upstream::Socks(addr) => {
            let s = socks::dial(addr, CANARY_HOST, CANARY_PORT, &iso, TOTAL_DEADLINE)
                .await
                .map_err(|e| format!("connect: {e}"))?;
            client::fetch_over(s, &req, limits(started)).await
        }
        // The `net` service dials. Its timings include the hop over the socket.
        Upstream::Net(socket) => match Fetcher::net(socket)
            .fetch(&req, false, &iso, limits(started))
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(ConnectError::Fetch(e)) => Err(e),
            Err(e) => return Err(format!("connect: {e}")),
        },
    };
    let (status, bytes) = match fetched {
        Ok(Outcome::Page(p)) => (p.status, p.body.len()),
        Ok(_) => return Err("fetch: canary answered with a redirect or an unreadable type".into()),
        Err(FetchError::Deadline) => return Err("fetch: deadline exceeded".into()),
        Err(e) => return Err(format!("fetch: {e}")),
    };
    let total = started.elapsed().as_millis() as u64;
    Ok(Run {
        status,
        bytes,
        // The hardened client reads the whole page, so first byte is not measured separately.
        ttfb_ms: total,
        total_ms: total,
    })
}

pub fn run(args: &[String]) -> ExitCode {
    let opts = match parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("selftest: {e}");
            return ExitCode::from(64);
        }
    };
    match run_inner(&opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("selftest: FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_inner(opts: &Options) -> Result<(), String> {
    check_route()?;
    eprintln!("route check: ok (no route off the local subnet)");
    if opts.route_only {
        return Ok(());
    }

    let proxy = crate::config::upstream_from_env(
        std::env::var_os(SOCKS_ENV),
        std::env::var_os(NET_SOCKET_ENV),
    )?
    .ok_or_else(|| format!("{SOCKS_ENV} or {NET_SOCKET_ENV} is not set"))?;
    let session = random_hex(8)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {}", e.kind()))?;

    let mut ttfb = Vec::new();
    let mut total = Vec::new();
    for i in 1..=opts.repeat {
        let token = if opts.fresh {
            random_hex(8)?
        } else {
            session.clone()
        };
        let run = rt.block_on(one_fetch(proxy, &format!("selftest-{token}")))?;
        eprintln!(
            "run {i}: status={} bytes={} ttfb={}ms total={}ms",
            run.status, run.bytes, run.ttfb_ms, run.total_ms
        );
        if run.bytes == 0 || !(200..300).contains(&run.status) {
            return Err(format!(
                "run {i}: canary gave status {} and {} bytes",
                run.status, run.bytes
            ));
        }
        ttfb.push(run.ttfb_ms);
        total.push(run.total_ms);
    }
    if opts.repeat > 1 {
        let p = |v: &[u64], q| stats::percentile(v, q).unwrap_or(0);
        eprintln!(
            "summary ({} runs, fresh={}): ttfb p50={}ms p95={}ms, total p50={}ms p95={}ms",
            opts.repeat,
            opts.fresh,
            p(&ttfb, 50),
            p(&ttfb, 95),
            p(&total, 50),
            p(&total, 95)
        );
    }
    eprintln!("selftest: ok");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_options() {
        assert_eq!(
            parse_options(&args(&[])),
            Ok(Options {
                repeat: 1,
                fresh: false,
                route_only: false
            })
        );
        assert_eq!(
            parse_options(&args(&["--repeat", "20", "--fresh"])),
            Ok(Options {
                repeat: 20,
                fresh: true,
                route_only: false
            })
        );
    }

    #[test]
    fn refuses_bad_options() {
        for bad in [
            &["--repeat"][..],
            &["--repeat", "0"],
            &["--repeat", "1001"],
            &["--repeat", "x"],
            &["--route-only=1"],
            &["--repeat", "-1"],
            &["--url", "http://x"],
            &["extra"],
        ] {
            assert!(parse_options(&args(bad)).is_err(), "{bad:?}");
        }
    }
}
