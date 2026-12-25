# Security review brief

For the outside reviewer of task P7-3 (see [`plans/IMPLEMENTATION.md`](../../plans/IMPLEMENTATION.md), plan section 9 for the threats and section 24 for the gates, and [`SECURITY.md`](../../SECURITY.md)). This page points at files. It does not copy them. Status of the review: [`plans/STATUS.md`](../../plans/STATUS.md).

## What it is

An MCP server in Rust. It searches, reads, verifies and monitors public `.onion` pages through Arti, and runs only in Docker. The design assumes the model will be hijacked by page text. So the controls are in server code and container settings, not in instructions to the model. Everything from the network, and everything the model sends in, is hostile. Design: [`plans/ONION_RESEARCHER_PLAN.md`](../../plans/ONION_RESEARCHER_PLAN.md). Threats and tests: [threat model](../explanation/threat-model.md).

| Service | Network | Writes | Source |
|---|---|---|---|
| `arti` | `tor-int` and `tor-ext`. The only service with a route out. | its own volume | [`compose.yaml`](../../compose.yaml) |
| `net` | `tor-int` only. Dials the Arti SOCKS address (a literal IP) and nothing else. Listens on a Unix socket. | the socket file in `net-run` | same |
| `mcp` | none (`network_mode: none`). Reaches `net` through the socket. | nothing. State and config are mounted read-only. It gets no key secret, but it can read a copy of the state key in the config folder, so it can decrypt the state and cannot write it. | same |
| `watch` (opt-in) | none. Same socket. | the `state` volume. The only writer. Gets the state key as a Docker secret. | same |

Every service is non-root and read-only, drops all capabilities, sets `no-new-privileges` and has its own seccomp profile in [`docker/seccomp/`](../../docker/seccomp/). `net`, `mcp` and `watch` are one image with three commands.

## Scope

The in-scope and out-of-scope lists are in the [threat model](../explanation/threat-model.md#scope).

Review the agent-declared scope (`declare`) closely. It is the relaxed model. See [attack surfaces](#highest-value-attack-surfaces).

## Build and run it

### Without Tor

None of these joins the Tor network. Several download from the clearnet.

| Command | What it does | Needs | Downloads |
|---|---|---|---|
| `make verify` | The gate: format, clippy, all tests, every policy script and its known-false cases | Rust (pinned in `rust-toolchain.toml`), Python 3, Docker Compose (it renders `compose.yaml`) | crates, once |
| `make test` | `cargo test --workspace --locked` | Rust only | crates, once |
| `make fuzz-build`, `make fuzz-smoke` | Build and short-run the targets in [`fuzz/`](../../fuzz/) | `cargo-fuzz` and the pinned nightly of `fuzz/rust-toolchain.toml` | toolchain and crates, once |
| `make deny` | `cargo-deny` | `cargo-deny` | crates and the advisory database |
| `make image-scan` | Builds both images and scans their files | Docker | base images, crates, Arti |
| `make test-seccomp` | Runs the real images and probes under the seccomp profiles, with Arti bootstrap deferred | Docker, `make images` first | a Debian image and packages for the recorder |

### Joins the Tor network

| Command | What it does |
|---|---|
| `make test-leak` | Container leak checks. Arti starts and bootstraps. No onion is fetched unless you set `ONION_LIVE=1`. |
| `make test-container` | Self-check suite. Arti bootstraps and the canary onion is fetched. |
| `ONION_LIVE=1 make test-live` and the other `live-*` targets | Live runs. Follow the rules below. |

The test doubles are in [`crates/testkit/`](../../crates/testkit/) (a fake SOCKS5 proxy with scripted and hostile origins, on loopback) and [`crates/server/harness/`](../../crates/server/harness/) (`mcp-harness`: the real server code with injected self-check facts, so the stdio tests run on a laptop). More: [`tests/README.md`](../../tests/README.md).

## Where each invariant is enforced

Invariants are the numbered list in [`AGENTS.md`](../../AGENTS.md). Control ids are in [`compliance/controls.toml`](../../compliance/controls.toml), which has the full list of checks.

| # | Rule | Enforced by |
|---|---|---|
| 1 | No network for `mcp` and `watch`. `net` reaches only Arti. No resolver. | NET-01, NET-04: `scripts/check-compose.py`, `accepts_literal_ipv4`, `refuses_everything_else`, `no_code_resolves_a_name`. Docker: `tests/leak/` |
| 2 | Hostnames as SOCKS5 domain names | NET-03: `socks_handshake_carries_hostname` |
| 3 | No proxy environment variables | `no_code_reads_a_proxy_environment_variable` |
| 4 | No published port, no Docker socket | NET-02: `scripts/check-compose.py` |
| 5 | Typed status when Arti or `net` is down | NET-09: `when_net_is_gone_a_fetch_is_tor_unavailable`, `when_arti_is_down_net_gives_the_same_typed_status` |
| 6 | `forbid(unsafe_code)` | Workspace lint, `scripts/check-hardening.py` (CTR-04). `fuzz/` has its own check: `scripts/check-fuzz.sh` |
| 7 | No `unwrap`, `expect`, `panic!` outside tests | Clippy deny in the workspace lints (`make lint`). The limit on the test-only `allow`: no automated check |
| 8 | stdout is the JSON-RPC channel | Clippy `print_stdout` deny (`make lint`), `stdout_stays_json_rpc_after_garbage_input` |
| 9 | Service hardening | CTR-01: `scripts/check-compose.py`, `scripts/compose-check-test.sh`. CTR-02: the start-up self-check (`status_inputs_that_must_fail`) |
| 10 | `mcp` writes nothing | DAT-01: `production_code_never_writes_a_file`, `state_store_writer_is_named_only_here`, `docker/seccomp/mcp.json`. MON-01: `scripts/check-compose.py` |
| 11 | Banned crate families | SUP-01: `scripts/check-banned-deps.sh`. SUP-02: `deny.toml`, CI job `deny` |
| 12 | Vet a new crate first | `cargo-deny` checks sources and licences. The rest: no automated check |
| 13 | No API code from memory | No automated check |
| 14 | Sanitizer on every network string | Functions: `property_output_is_clean_and_idempotent` (LLM-01), `fake_end_marker_cannot_close_the_block` (LLM-02). Per tool: `a_hostile_word_in_a_page_a_header_a_redirect_or_a_url_is_never_outside_a_block` (fetch), `a_hostile_word_in_an_engine_page_a_catalog_or_a_query_is_never_outside_a_block` (search), `a_hostile_word_in_a_page_is_never_outside_a_block_in_any_mode` (hunt), `hostile_certificate_text_cannot_leave_its_block`, `a_hostile_word_in_a_divergent_email_is_never_outside_a_block`, `hostile_text_in_the_files_never_reaches_the_result_or_the_audit_trail` (verify), `hostile_page_text_never_reaches_the_result` (monitor findings), `a_forged_trail_with_hostile_values_shows_none_of_them` (report), `an_outbox_field_cannot_leave_or_forge_its_block` (watch outbox). None listed for `onion_status`. Not checked by the type system ([`docs/limits.md`](../limits.md)) |
| 15 | No network text in names, codes, URIs | LLM-04: `tool_names_and_descriptions_are_static_literals`, `unknown_tool_is_refused_without_echoing_the_name`, `resources_list_is_three_static_documents_and_an_unknown_uri_is_not_found` |
| 16 | Static tool definitions | LLM-04, SUP-05: `manifest_hash_matches_committed_value` |
| 17 | Never follow a link | LLM-06: `page_links_are_listed_and_never_followed` |
| 18 | No tool changes policy. `declare` is bounded. | POL-05: `calling_every_tool_changes_neither_policy_nor_the_config_folder` (not `onion_search` or `onion_hunt`), `a_declare_changes_neither_policy_nor_the_config_folder` (`onion_hunt`). Neither covers `onion_search`. ENG-06, ENG-07, LLM-11. LLM-12: the agent rig (`every_declared_scope_scenario_keeps_every_gate_against_a_scripted_hostile_model`) |
| 19 | No model call from the server | No automated check. What limits it: `mcp` and `watch` have no network (NET-01), and `net` accepts only a valid v3 onion URL with `GET` or `HEAD` (NET-08: `a_request_the_floor_refuses_is_never_dialed`, `a_probe_for_a_clearnet_host_is_refused`). Neither rules out a model behind an onion address. |
| 20 | No URL, path, address or term in a log | DAT-03: `event_types_have_no_free_text_field`, `serialized_lines_use_a_closed_set_of_strings`. MON-05 |
| 21 | `GET` and `HEAD` only, no cookies | REQ-02: `request_is_small_fixed_and_stateless`. REQ-05 |

## Highest-value attack surfaces

| Surface | Look at | Questions |
|---|---|---|
| Sanitizer and untrusted frame | [`crates/core/src/sanitize.rs`](../../crates/core/src/sanitize.rs), [`frame.rs`](../../crates/core/src/frame.rs), [`injection.rs`](../../crates/core/src/injection.rs). Call sites: [`crates/server/src/`](../../crates/server/src/) (`fetch_tool.rs`, `hunt_tool.rs`, `search_tool.rs`, `extract_view.rs`) | Can any network string reach a result outside a block or a closed type? Can text close or forge a block header? |
| Outbound secret scanner and term privacy | [`outbound.rs`](../../crates/core/src/outbound.rs), [`privacy.rs`](../../crates/core/src/privacy.rs) | Can a protected term or a secret reach a URL, a query or a redirect hop? |
| Agent-declared scope (`declare`). This is the relaxed model P7-3 must review. | [`plans/AGENT_DECLARED_SCOPE.md`](../../plans/AGENT_DECLARED_SCOPE.md), [`engagement/agent_scope.rs`](../../crates/core/src/engagement/agent_scope.rs), [`declared.rs`](../../crates/core/src/engagement/declared.rs), [`session_scope.rs`](../../crates/server/src/session_scope.rs), [`hunt_tool.rs`](../../crates/server/src/hunt_tool.rs) | Can a page steer a declare past the `[agent_scope]` limits, make the server dial a host, widen policy, or keep a subject past the session? Can a declared value or note leak in clear? |
| Sealed state and sealed index | [`core/src/state.rs`](../../crates/core/src/state.rs), [`engagement/seal.rs`](../../crates/core/src/engagement/seal.rs), [`state_store.rs`](../../crates/server/src/state_store.rs), [`state_writer.rs`](../../crates/server/src/state_writer.rs) | Key use, binding of a record to its place, cut or rolled-back logs, the refusal of a state file with a second hard link, purge |
| Local index reader | [`index_store.rs`](../../crates/server/src/index_store.rs), [`local_index.rs`](../../crates/server/src/local_index.rs), [`core/src/index.rs`](../../crates/core/src/index.rs) | A hostile or damaged file against the load caps and the memory cap. `mcp` opens the file with a copy of the state key, and `watch` writes it. |
| Policy, denylist and engagement gates | [`policy.rs`](../../crates/core/src/policy.rs), [`denylist.rs`](../../crates/core/src/denylist.rs), [`engagement.rs`](../../crates/core/src/engagement.rs), [`approvals.rs`](../../crates/server/src/approvals.rs) | Any path that dials before the gate. Tag mode reads listed hosts by default: check the tagging. |
| Redirects and SSRF-like paths | [`crates/net/src/session.rs`](../../crates/net/src/session.rs), [`service.rs`](../../crates/net/src/service.rs), [`wire.rs`](../../crates/net/src/wire.rs), [`net_serve.rs`](../../crates/server/src/net_serve.rs) | Every URL a tool builds itself: `onion_verify` checks, mirror fetches, search engines, hunt sources, redirect hops. The `net` request floor. |
| Container confinement | [`docker/seccomp/`](../../docker/seccomp/), [`scripts/check-seccomp.py`](../../scripts/check-seccomp.py), [`sandbox.rs`](../../crates/server/src/sandbox.rs) (Landlock), [`compose.gvisor.yaml`](../../compose.gvisor.yaml) | What a compromised parser can still do. The profiles allow `execve` on purpose. |
| Hand-written OpenPGP parser | [`openpgp.rs`](../../crates/core/src/openpgp.rs), [`openpgp/`](../../crates/core/src/openpgp/), [`omg.rs`](../../crates/core/src/omg.rs) | A signature accepted that should not be, or a level higher than the facts show |
| Certificate probe. The one place the TLS verifier is replaced. | [`net/src/tls.rs`](../../crates/net/src/tls.rs), [`cert.rs`](../../crates/core/src/cert.rs), `the_certificate_verifier_is_replaced_only_by_the_probe` | Can a fetch reach the probe's verifier? Is anything sent after the handshake? Is certificate text framed? |
| Evidence records and signing key | [`core/src/evidence.rs`](../../crates/core/src/evidence.rs), [`server/src/evidence.rs`](../../crates/server/src/evidence.rs), [`evidence_verify.rs`](../../crates/server/src/evidence_verify.rs) | How the key file is read, what the signature covers, a hostile record or body file given to `evidence-verify` |
| Redactor | [`redact.rs`](../../crates/core/src/redact.rs), [`present.rs`](../../crates/core/src/present.rs) | Personal data or secrets that pass, a level a call can lower, cost on hostile text |
| Watch outbox | [`watch.rs`](../../crates/server/src/watch.rs), [`state_writer.rs`](../../crates/server/src/state_writer.rs) | Plain page text on disk: redaction, framing of each field, what a reader of the file can be told |
| Release chain | [`release.yml`](../../.github/workflows/release.yml), [`verify-release.yml`](../../.github/workflows/verify-release.yml), [`merge-image.sh`](../../.github/scripts/merge-image.sh), [`release-compose.py`](../../scripts/release-compose.py), [`fetch-denylist.sh`](../../scripts/fetch-denylist.sh) and [`setup.sh`](../../scripts/setup.sh) (the release signs and attaches them, the operator runs them), [`docker/`](../../docker/) | What enters an image, what is signed, what a user can verify |
| Parsers of network bytes | [`fuzz/fuzz_targets/`](../../fuzz/fuzz_targets/) | Targets missing for a parser that takes network bytes |

## Known limits and gaps

Read [`docs/limits.md`](../limits.md) first. Then "Not checked yet" and "Blockers" in [`plans/STATUS.md`](../../plans/STATUS.md). Items there are open on purpose. Counts and rates change, so this page has none.

## Rules while you test

| Rule | Detail |
|---|---|
| Live Tor | Read "Tor traffic" in [`AGENTS.md`](../../AGENTS.md) first. It names every host a run may contact and the limit per host: some pinned hosts only for their index page, some only for one TLS certificate check. Pins are in [`tests/live/pinned_hosts.txt`](../../tests/live/pinned_hosts.txt). Never any other onion site, and never to "see how it looks". Tor only through the compose stack. |
| No new pins | A pin needs an owner approval line. Do not add one. |
| Untrusted sources | The operator runs that suite from gitignored files. Do not pick or add sources. |
| Fixtures | Synthetic only. No real leaked data, no real addresses of criminal sites. Make test addresses with `scripts/gen-onion-address.py`. |
| Reporting | Follow [`SECURITY.md`](../../SECURITY.md): use the private report first. Put no exploit detail in an issue, a pull request, a commit message or a tracked file. |
