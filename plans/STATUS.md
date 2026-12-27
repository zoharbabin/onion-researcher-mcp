# Status

Live state of the build. Read this first. Keep it to the current state: change the rows, do not add a session log.

## Now

| Field | Value |
|---|---|
| Stage | Pre-release. Phases 0 to 6 and 8 are built. Phase 7: P7-1 and P7-2 are built, P7-3 (outside review) is open. `current_phase` is in `compliance/controls.toml`. |
| Not built | `own_onion_audit` (guided outside, `docs/outside-verification.md`), clearnet attestation P6-5 (owner decision O-2). |
| Next task | P7-3, the outside security review. It is a human task. The brief is `docs/compliance/security-review.md`. |
| Releases | What each one holds and how it was checked: `docs/releases/`. |
| Open for the owner | The rows of "Blockers". Also O-3 (vanguards `full` or `lite`) and O-11 (an HTML tree builder for the extractor) in `DECISIONS.md`, and which reading of the P8-10 stop rule binds. |

## How to resume

For maintainers and their coding agents. Outside contributors skip this file, see [`CONTRIBUTING.md`](../CONTRIBUTING.md).

1. `git switch main && git pull`, then create a branch (`AGENTS.md`, "Git and PRs").
2. `make verify`. It must pass before you change anything. If it fails, fix that first.
3. Read "Now", "Blockers" and "Not checked yet".
4. Setup and gates: `docs/contributing/development.md`.

## What exists

| Part | Where |
|---|---|
| Pure logic | `crates/core` |
| SOCKS5, HTTP, the wire of `net` | `crates/net` |
| Binary `onion-researcher-mcp` (`mcp`, `watch`, `net-serve`, `audit-verify`, `evidence-verify`, `subjects`, `selftest`) | `crates/server` |
| Test fakes | `crates/testkit` |
| Images, compose, seccomp profiles | `docker/`, `compose.yaml`, `compose.gvisor.yaml` |
| Policy gates | `scripts/check-*`, run by `make verify` and CI |
| Control matrix | `compliance/controls.toml`, shown in `docs/compliance/control-matrix.md` |
| Plugin and analyst agent | `.claude-plugin/`, `agents/onion-analyst.md` |
| Website | `landing/`, published by `.github/workflows/pages.yml`. Its examples are dated real tool output and its numbers come from `docs/measurements.md`: change both together. |
| What each feature does | `docs/`. Measured numbers: `docs/measurements.md`. Limits: `docs/limits.md`. |

## rmcp notes

Read from the `rmcp` source in `~/.cargo/registry/src` (3.12.1, then the diffs to 3.16.0 and 3.17.0) and exercised by the stdio tests in `crates/server/tests`.

| Item | Finding |
|---|---|
| Crate | `rmcp` 3.17.0, released 2026-12-22, Apache-2.0. Owners jamadeo, alexhancock, DaleSeo. Repository `modelcontextprotocol/rust-sdk`. Read from the crates.io API. |
| Features used | `server`, `transport-io`. Not used: `macros`, `client`, `elicitation`, `auth*`, `reqwest*`, `transport-streamable-http-*`, `chrono`, `base64`. |
| Dependency tree | 3.17.0 changes only `src/transport/auth.rs`, behind the `auth` feature, which is off. 3.16.0 adds no crate to `Cargo.lock`. `sha2` is now optional in `rmcp` and off, and `const-oid` left the tree. `make deny` passes. `tracing` is a dependency, but the server installs no subscriber, so it prints nothing. |
| stdio setup | Implement `rmcp::ServerHandler`, then `handler.serve(rmcp::transport::stdio()).await` (trait `rmcp::ServiceExt`) and `running.waiting().await`. `stdio()` is tokio stdin and stdout. It needs the runtime feature `io-std`, which `transport-io` turns on. Stdin EOF ends `waiting()` and the process exits 0. `stdio_pipes()` exists (Linux FIFO fast path, uses `libc`). Not used. |
| Tool registration | No macros. `ServerHandler::list_tools` returns `ListToolsResult::with_all_items(Vec<Tool>)`, and `call_tool` matches the name. `Tool` is `#[non_exhaustive]`: build it with `Tool::new(name, description, Arc<JsonObject>)`. The tool list is a compiled-in `Vec`. Nothing registers tools at run time. |
| Annotations | `ToolAnnotations::new().read_only(b).destructive(b).idempotent(b).open_world(b)`. Wire names are `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`. Unset defaults per the type docs: destructive true, idempotent false, open world true. So set all four. |
| Structured output | `CallToolResult::structured(Value)` sets `structuredContent`, one text block with the same JSON, and `isError: false`. `structured_error` is the error twin. The output schema is set with `Tool::with_raw_output_schema(Arc<JsonObject>)`. We write it by hand. rmcp does not check our result against it on this path (not verified in rmcp code). The test compares the key sets. |
| Errors | `Err(ErrorData::invalid_params(msg, None))` gives JSON-RPC -32602. `Ok(CallToolResult::error(..))` is the tool-level failure that the model sees. Unset methods (`resources/list`, `prompts/list`) answer -32601. |
| Elicitation | Used, without the `elicitation` cargo feature (it only adds `url` and a helper). Era before `2026-07-28`: `Peer::send_request_with_option(ServerRequest::ElicitRequest(..), PeerRequestOptions { timeout })`, then `await_response()`. The reply is an untagged `ClientResult`, so a garbage reply can parse as another variant (`approvals.rs` treats that as a decline). Era `2026-07-28`: the server may not send requests. The call returns `CallToolResponse::InputRequired(InputRequiredResult)`, and the retry carries `input_responses` and `request_state`. `RequestContext::client_capabilities()` and `protocol_version()` work in both eras. An empty `elicitation: {}` means form mode. |
| Protocol versions | The default accepts 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28. A client that asks for 2025-11-25 gets 2025-11-25 over the `initialize` handshake. |
| Bad input | A non-JSON line on stdin was ignored and the next requests were still answered (manual run). `resultType` is not sent to clients on the legacy handshake. |
| Wrong-shape `tools/call` (3.13 on) | `rmcp` answers it before the handler, with the parser text in `error.data.detail`. That text repeats values. `edge::FixedErrors` puts the fixed text in and drops `data`. It also comes before the version and `_meta` checks: such a call with a bad `_meta` is -32602, not -32022. |
| `null` in `tools/call` (3.13 on) | `rmcp` refuses `null` `arguments`, `inputResponses` and `requestState`. `edge::LineGuard` leaves them out, so they read as before. |
| Progress (3.13 on) | `rmcp` keeps state for the progress token of a request. The server sends no progress, so the guard drops the token. |
| Reply over the line limit (3.13 on) | `rmcp` hands the service a made-up error instead of dropping the line. Before `initialize` that ends the session. `edge::FixedErrors` reads past an error of exactly that shape. A client that sends the shape is ignored too. |
| Byte order mark | `rmcp` skips one at the start of a line. The guard does now too, so its rules (also the cursor rule) hold for such a line. |
| Not reaching us | `setLevel` outside the legacy era is -32601 (it was before). Payload logs moved to `trace`. Blank lines, `resultType` fill-in, auth, HTTP, client and task changes. Buffers over 64 KiB are now released. |

## P3-1 engine vetting

Read from clearnet pages of each operator. Live tests may contact an engine marked as kept.

| Engine | Address confirmed by operator | Automated-use terms | `GET`, no JS | Result |
|---|---|---|---|---|
| Ahmia | Yes | Scraping forbidden without permission. `robots.txt` disallows `/search/`. | Yes: `GET /` for a hidden form field, then `GET /search/?q=` with that field. At most 100 characters and 10 words. | Kept, on by default (owner decision, `DECISIONS.md`) |
| VormWeb | Yes (`vormweb.de/navigation/mirrors/`) | None found. Content is CC BY-NC-SA 4.0. | Yes, `GET /en/search?q=`, query of 3 letters or more | Kept, opt-in, off by default |
| OnionLand, Tor66 | No | None found | Form is `GET` | Dropped: no operator-confirmed address |
| Haystak, Torch, Excavator | Not verified | Not verified | Not verified | Dropped |
| Deep Search | n/a | n/a | n/a | Excluded (plan) |

## Not checked yet

| Item |
|---|
| The local index in the real `watch` container at its caps, and a save in the loop. The `mcp` search side with real catalogs and a query that matches many documents. |
| gVisor under the `runsc-uds` runtime (`tests/container/nested.sh gvisor`), Podman, and the stack on a native Linux host. |
| amd64 at run time: the `amd64` seccomp lists come from an `arm64` recording plus a table, and are not recorded. |
| `subjects promote` in the real image. |
| `onion_hunt` against real catalog hosts over Tor, and `declare`, a person run and the approval question in a real client with a real model. Protocol `2025-03-26`. |
| `watch`: a packet capture of its container, the Arti log scan, a hostile page over Tor, the loop over a long time, and tuning of `min_host_gap_seconds` and the session budgets. |
| Hunt precision and redaction on real pages. The fixtures are synthetic. |
| That different SOCKS credentials give different circuits in Arti. The credentials are sent and accepted. |
| Memory of the musl Arti build over days. |
| The denylist refresh over Tor, and `open` mode live. |
| Fuzz targets for hours. Local and weekly runs are short. |
| `fuzz-alert.yml` and the encrypted crash upload of `fuzz.yml` on GitHub. The alert runs only from `main`. The upload needs the repository variable `FUZZ_CRASH_CERT`, which a maintainer has to set. |
| P7-3: the outside security review and red team. |

## Blockers

| Blocker | Detail | Proposed change (owner decides) |
|---|---|---|
| Watch: outbox against invariant 10 | Plan 12 wants a host outbox. Invariant 10 allows writes only to the state volume. The outbox is in the volume. | Keep it, or allow a second writable mount and reword invariant 10. Nothing waits on this. |
| `onion_fetch` engagement check | A broken `engagement.toml` holds every fetch. `watch` monitor source URLs are not checked against protected terms at load. | Confirm both, or change them. |
| Watch: session budget of a long loop | The `[budget.session]` counters count for the life of the process. The loop exits with code 5 when a budget is used up, and the compose restart gives a new one. | Keep it, or reset the budget per day in the fetch path. |
| Arti under gVisor | Arti refuses to start under `runsc`: its process hardening cannot check for a tracer. It starts with `application.permit_debugging = true`, which weakens CTR-04. | `compose.gvisor.yaml` keeps `arti` on the default runtime. Change only by owner decision. |
