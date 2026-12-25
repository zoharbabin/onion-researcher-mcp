#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `onion_search` and the state of Tor, in this process: the proxy breaker closes after a canary
//! pass, and a canary that failed after it passed refuses a search. `SearchTool` runs against a
//! fake proxy that is stopped and brought back on the same address. No Tor traffic.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use common::{denylist_dir, http_ok, now_secs, policy, routes};
use onion_researcher_core::budget::Tracker;
use onion_researcher_core::policy::Policy;
use onion_researcher_core::selfcheck::CanaryOutcome;
use onion_researcher_mcp::catalogs::CatalogSet;
use onion_researcher_mcp::denylist::Snapshot;
use onion_researcher_mcp::search_tool::SearchTool;
use onion_researcher_mcp::selfcheck::{Gate, Health};
use onion_researcher_testkit::FakeSocks;
use serde_json::{Map, Value, json};

const ENGINE: &str = "volkancfgpi4c7ghph6id2t7vcntenuly66qjt6oedwtjmyj4tkk5oqd.onion";

fn page() -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/engines/vormweb/results.html");
    std::fs::read_to_string(p).unwrap()
}

fn proxy_script() -> onion_researcher_testkit::Script {
    let body = page();
    routes(move |host, _| {
        assert_eq!(host, ENGINE, "only the engine is asked");
        http_ok("text/html; charset=utf-8", &body)
    })
}

struct Rig {
    tool: SearchTool,
    health: Arc<Health>,
    _deny: common::TempDir,
}

fn rig(tag: &str, proxy: SocketAddr) -> Rig {
    // The engine breaker is set high: only the proxy breaker is under test.
    let text = policy(
        &[],
        "mode = \"discover\"\n\n[search]\nengines = [\"vormweb\"]\nacknowledged = [\"vormweb\"]\ndisabled = [\"ahmia\"]\nbreaker_failures = 10\n",
    );
    let policy = Policy::from_toml(&text).unwrap();
    let deny = denylist_dir(tag, &[], 1200, now_secs());
    let health = Arc::new(Health::new());
    let tool = SearchTool::new(
        &policy,
        Some(proxy.into()),
        Arc::clone(&health),
        Arc::new(Snapshot::load(&deny.0).unwrap()),
        Arc::new(CatalogSet::none()),
        Arc::new(Mutex::new(Tracker::new(policy.budget().session))),
    )
    .unwrap();
    Rig {
        tool,
        health,
        _deny: deny,
    }
}

/// The structured result of one search.
async fn search(tool: &SearchTool) -> Value {
    let args: Map<String, Value> = match json!({ "query": "synthetic archive" }) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let (result, _) = tool.call_at(Some(&args), now_secs(), false).await.unwrap();
    serde_json::to_value(result).unwrap()["structuredContent"].clone()
}

fn engine_reason(r: &Value) -> (String, Option<String>) {
    let e = &r["coverage"]["engines"][0];
    (
        e["outcome"].as_str().unwrap().to_owned(),
        e["reason"].as_str().map(str::to_owned),
    )
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn a_proxy_that_comes_back_is_used_by_search_again_after_a_canary_pass() {
    runtime().block_on(async {
        let proxy = FakeSocks::start(proxy_script()).await;
        let addr = proxy.addr;
        let rig = rig("proxy-back", addr);
        rig.health.record_canary(CanaryOutcome::Pass, 1_000);
        assert_eq!(rig.health.gate(), Gate::Open);
        let r = search(&rig.tool).await;
        assert_eq!(r["outcome"], "results", "{r}");

        // Arti goes away. The first search finds out, the next ones are held by the breaker.
        drop(proxy);
        let r = search(&rig.tool).await;
        assert_eq!(
            engine_reason(&r),
            ("error".to_owned(), Some("proxy_unreachable".to_owned())),
            "{r}"
        );
        for _ in 0..2 {
            let r = search(&rig.tool).await;
            assert_eq!(
                engine_reason(&r),
                ("error".to_owned(), Some("proxy_breaker_open".to_owned())),
                "{r}"
            );
        }

        // Arti is back on the same address. No canary has passed since the trip: still held.
        let _back = FakeSocks::start_at(addr, proxy_script()).await;
        let r = search(&rig.tool).await;
        assert_eq!(
            engine_reason(&r),
            ("error".to_owned(), Some("proxy_breaker_open".to_owned())),
            "{r}"
        );

        // A canary pass closes the proxy breaker: the next search goes through.
        rig.health.record_canary(CanaryOutcome::Pass, 2_000);
        let r = search(&rig.tool).await;
        assert_eq!(r["outcome"], "results", "{r}");
        assert_eq!(engine_reason(&r).0, "ok");
    });
}

#[test]
fn after_a_canary_failure_search_answers_tor_unavailable_and_dials_nothing() {
    runtime().block_on(async {
        let proxy = FakeSocks::start(proxy_script()).await;
        let rig = rig("proxy-gate", proxy.addr);
        rig.health.record_canary(CanaryOutcome::Pass, 1_000);
        assert_eq!(search(&rig.tool).await["outcome"], "results");
        let dialed = proxy.handshakes().len();

        // It passed once and then failed: unavailable until the next pass.
        rig.health.record_canary(CanaryOutcome::Unreachable, 2_000);
        assert_eq!(rig.health.gate(), Gate::Unavailable);
        let r = search(&rig.tool).await;
        assert_eq!(r["status"], "tor_unavailable", "{r}");
        assert_eq!(r["reason"], "canary_failed");
        assert_eq!(r["retryable"], false, "only tor_bootstrapping is retryable");
        assert_eq!(proxy.handshakes().len(), dialed, "a refused search dialed");
        // The refusal cost no search.
        assert_eq!(r["budget"]["searches_left"], 49);

        rig.health.record_canary(CanaryOutcome::Pass, 3_000);
        assert_eq!(search(&rig.tool).await["outcome"], "results");
    });
}

#[test]
fn a_search_that_meets_the_open_proxy_breaker_asks_for_a_canary_check() {
    runtime().block_on(async {
        let proxy = FakeSocks::start(proxy_script()).await;
        let rig = rig("proxy-nudge", proxy.addr);
        rig.health.record_canary(CanaryOutcome::Pass, 1_000);
        let nudged = |health: &Arc<Health>| {
            let health = Arc::clone(health);
            async move {
                tokio::time::timeout(std::time::Duration::from_millis(50), health.canary_nudged())
                    .await
                    .is_ok()
            }
        };
        assert_eq!(search(&rig.tool).await["outcome"], "results");
        assert!(
            !nudged(&rig.health).await,
            "a search with a closed breaker asked for a check"
        );

        // Arti goes away: this search trips the breaker, the next one meets it.
        drop(proxy);
        search(&rig.tool).await;
        let r = search(&rig.tool).await;
        assert_eq!(
            engine_reason(&r),
            ("error".to_owned(), Some("proxy_breaker_open".to_owned())),
            "{r}"
        );
        assert!(
            nudged(&rig.health).await,
            "a search that met the open breaker did not ask for a canary check"
        );
    });
}
