# Implementation work list

Ordered tasks for building `onion-researcher-mcp`. The design is `ONION_RESEARCHER_PLAN.md` (cited below as "plan §N"). Live state is `STATUS.md`.

Rules: one phase at a time, tasks in order, every check must pass before the next task. `make verify` must pass before every commit.

## Phase overview

| Phase | Goal | Done when |
|---|---|---|
| 0 | Scaffold | Done. See `STATUS.md`. |
| 1 | Spike: prove the network design and measure it | Leak checks pass on macOS and Linux. Latency numbers recorded. |
| 2 | Safe fetch core and MCP server | `onion_fetch`, offline `onion_verify`, `onion_status` work in `strict` mode with all phase 2 controls enforced |
| 3 | Search and discovery | Search, approve, fetch works end to end with a human in the loop |
| 4 | Engagements, hunts, grading, reports | Fixture hunts give the expected findings and grades. Agent scenarios pass. |
| 5 | Watcher, state, local index | A monitor finds a planted item once, reports a removed item and a broken source, and warns when overdue |
| 6 | Online validation, evidence | Known-good and known-fake fixtures get the right level |
| 7 | Hardening and outside review | Review and red-team findings closed |
| 8 | Agent-declared scope (`AGENT_DECLARED_SCOPE.md`) | The agent declares a subject that runs at once, bounded by `[agent_scope]` and tagged everywhere. `person_exposure` runs with no prompt and is tagged. The rig shows the follow rates. |

## Where code and tests go

| What | Where | Note |
|---|---|---|
| Pure logic | `crates/core` | Takes values in, returns values. No environment, files, sockets or clock. Callers pass in the time, nonces and keys. |
| Network code | `crates/net` | SOCKS5, HTTP, later engine adapters |
| Binary, environment, files, clock, random bytes | `crates/server` | Reads `/dev/urandom` for nonces and keys. No RNG crate is needed. |
| Shared test fakes | `crates/testkit` (package `onion-researcher-testkit`) | Created in P1-3. Fake SOCKS5 server, hostile HTTP server, later fake engines. A dev-dependency only. |
| Rust tests that cross crates | `crates/server/tests/` | The workspace root has no package, so `.rs` files under the root `tests/` are never compiled |
| Fixture data | `tests/fixtures/` | Read by Rust tests through a path relative to `CARGO_MANIFEST_DIR` |
| Container and live suites | `tests/leak/`, `tests/container/`, `tests/live/` | Shell scripts that drive `docker compose`. They run inside the compose networks, which a host test binary cannot reach. |

Clippy denies `unwrap`, `expect` and `panic` in helper functions of integration tests (only `#[test]` functions are exempt). Start each file under `crates/*/tests/` and the `testkit` crate root with `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`. Use that allow nowhere else.

## What phase 0 already proved

In short: both images build, Arti 2.9.0 compiles with the reduced feature set, `arti.toml` is accepted, Arti answers a SOCKS5 greeting on the internal address, a peer on the internal network has no default route, and `docker compose run --rm -T` carries stdin and stdout byte for byte.

Not yet proved: bootstrap to the Tor network, any onion fetch, stream isolation, the cost of full vanguards.

## Phase 1: spike

Goal: one real onion page fetched through the full path, with proof that nothing leaks. Keep the code small. It becomes the base of phase 2, so write it to the invariants in `AGENTS.md` from the start.

| ID | Task | Files | Check |
|---|---|---|---|
| P1-1 | Start Arti and confirm it bootstraps. Record the time from start to "bootstrapped" in the log, cold (empty volume) and warm. | none | `make up`, then `docker compose logs arti`. Numbers recorded. |
| P1-2 | SOCKS5 client: greeting, username/password auth (RFC 1929), CONNECT with ATYP domain. Parse the reply strictly. Reject any reply that is not success. One total deadline. | `crates/net/src/socks.rs` | Unit tests against byte fixtures: success, each error code, short read, oversized reply, wrong version. |
| P1-3 | Create `crates/testkit` with a fake SOCKS5 server that records the handshake. Add a line to `scripts/check-banned-deps.sh`: `cargo tree -e normal -p onion-researcher-mcp` must not list the testkit. | `crates/testkit/`, `crates/net/tests/` | Test `socks_handshake_carries_hostname`: the recorded request has ATYP 0x03 and the hostname bytes, never an IP. Test `socks_auth_carries_isolation_token`. Sets control NET-03. |
| P1-4 | Proxy address config. `core` parses a string and accepts only a literal IPv4 and port. `server` reads `ONION_SOCKS_ADDR` and passes it in. | `crates/core/src/`, `crates/server/src/` | Unit test with hostnames, IPv6, bad ports. A test that no code reads a proxy environment variable (search the sources for the names). Sets control NET-04. |
| P1-5 | Minimal HTTP/1.1 `GET` over the SOCKS stream with a total deadline and a body cap. Plain `http://` only in the spike. | `crates/net/src/http.rs`, hostile HTTP server in `crates/testkit` | Integration test through the fake SOCKS server: normal page, slow drip cut by the deadline, body over the cap cut off. |
| P1-6 | `selftest` subcommand. It prints to stderr: the route check (read `/proc/net/route`, pass when no default route exists), then a fetch of the pinned canary with status, byte count, time to first byte and total time. Flags: `--repeat N` (prints each run, then p50 and p95) and `--fresh` (a new isolation token per fetch, so each fetch builds new circuits). Exit non-zero on any failure. This grows into the phase 2 startup self-check. | `crates/server/src/` | `docker compose run --rm -T mcp selftest` exits 0 and prints a non-zero byte count. |
| P1-7 | Leak check script. It adds a `probe` service through a compose override file kept in `tests/leak/`, on `tor-int`, with the probe image pinned by digest. From the probe: a connect to a public IP fails, an external DNS lookup fails, a connect to the `tor-ext` gateway and to `host.docker.internal` fails, and the Arti port answers. It also runs `mcp selftest` and requires the route check to pass. | `tests/leak/run.sh`, `tests/leak/probe.yaml`, Makefile target `test-leak` | Script exits 0. Then attach the probe to `tor-ext` on purpose and confirm the script fails. Sets control NET-05. |
| P1-8 | Linux run. Run P1-6 and P1-7 on a Linux host or VM. On Linux, also capture packets on both bridges during `selftest` and confirm the `mcp` container sends nothing outside `tor-int` and no DNS. | `tests/leak/pcap.sh` | Results recorded. |
| P1-9 | Measure with `selftest --repeat 20`, once without and once with `--fresh`. Repeat both with `vanguards.mode = "lite"`. "Warm" means Arti is bootstrapped and the first fetch of the run is discarded. | none | Four sets of p50 and p95. Apply the rule in `DECISIONS.md` O-3. |
| P1-10 | Probes. (a) Is Landlock available in the Docker VM kernel and on Linux. (b) Does an empty `preemptive_circuits.initial_predicted_ports` work and does it change startup. | none | Answers recorded. |
| P1-11 | Raise `current_phase` to 1 in `compliance/controls.toml` with NET-03, NET-04, NET-05 enforced. | `compliance/controls.toml` | `make verify` passes. |

Notes for phase 1:

- Probe image: `alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`. It was used for the phase 0 checks on arm64. Confirm it pulls on your platform, and keep it pinned by digest.
- The probe service needs the same hardening keys as the others, or `scripts/check-compose.py` rejects the merged file. `tests/leak/probe.yaml` is a working override.
- `docker compose run --rm arti ...` starts a second container on the fixed address. Run `make down` first.
- Arti logs a warning about listening on a non-local address. That is expected: the address is on the internal network.
- Arti accepts a no-auth SOCKS greeting. Always use username/password auth so isolation is explicit.
- The Arti image is a static musl binary on scratch and has no shell. Check its health from the `mcp` side.
- To test `arti.toml` changes with no Tor traffic, use `-o 'application.defer_bootstrap=true'`.
- The server image is a static musl build. Pure Rust crates build as is. A crate with C code (for example a TLS crypto provider) may need extra build packages in `docker/mcp/Dockerfile`. Build the image right after adding such a crate.
- Canary: `tests/live/pinned_hosts.txt` has the Tor Project addresses. Read `https://onion.torproject.org/` again before you pin it, and cite the source in a comment. If it does not answer on plain HTTP, pick another address from that page.

Done when: P1-1 to P1-11 pass.

## Phase 2: safe fetch core and MCP server

Build order matters. Pure logic first, then network, then the server. The values and shapes these tasks need are in "Phase 2 specifics" below.

### 2A. Pure logic (`crates/core`)

| ID | Task | Plan | Check |
|---|---|---|---|
| P2-1 | `address`: parse and validate v3 onion hosts. Checksum per the v3 spec: SHA3-256 over `".onion checksum" + pubkey + version`, first 2 bytes. Lowercase, strip one trailing dot. Lookalike check against the pinned list. | §7.2, §13.1 | Table tests: valid, bad checksum, bad version, v2 length, uppercase, trailing dot, IDN, userinfo, percent-encoded, `x.onion.example.com`. Never-panics test. Control REQ-01. |
| P2-2 | `url`: parse scheme, host, port and path. Accept only `http` and `https` with a valid onion host, max 512 bytes. Default ports are 80 and 443. Any other port is kept in the parsed value, and the policy layer allows it only when the allowlist entry names it. | §7.2 | Table tests including odd schemes, ports, fragments, credentials. |
| P2-3 | `policy`: parse `policy.toml` from a string. Modes `strict`, `discover`, `open`. Allowlist with optional ports and mirrors. Budget values. Default with no file: `strict`, empty allowlist. | §8.1 | Matrix test: mode by host status by port. Control POL-01. |
| P2-4 | `sanitize`: the output sanitizer. | §9.4 | Table tests for every character class and markup kind. Property test: output never contains the stripped classes. Control LLM-01. |
| P2-5 | `outbound`: the outbound scanner for URLs and queries. | §9.3 | Seeded-secret tests: cloud keys, tokens, JWTs, key headers, long base64 and hex, high entropy. Known-clean inputs must pass. Control LLM-03. |
| P2-6 | `extract`: HTML to text and link list. Decode charset, drop hidden elements, emit headings and lists, structured links. | §7.4 | Fixture pages. A hostile-markup fixture set. Never-panics test. |
| P2-7 | `frame`: wrap text in untrusted markers with a caller-supplied nonce. Paging with `offset`, `nextOffset`, and `query` passage match. | §7.4, §9.1 | Test that page text containing a fake end marker cannot close the block. Control LLM-02. |
| P2-8 | `status`: the status enum. One value per request. | §17 | Exhaustive match test. Control REQ-06. |
| P2-9 | `audit`: hash-chained event type, serializer, verifier. No content fields. Host as keyed hash, with the key passed in. | §14 | Chain verifies. Edit, removal and reorder are each detected. A test asserts no event field can hold a URL or term. Control AUD-01, DAT-03. |

A never-panics test feeds a parser a few thousand seeded pseudo-random and mutated inputs and requires a normal return each time. Write the small generator in the test. It runs on the stable toolchain with no new crate. Coverage-guided fuzzing comes in P7-3.

### 2B. Network (`crates/net`)

| ID | Task | Plan | Check |
|---|---|---|---|
| P2-10 | Harden the spike HTTP client with `hyper` over the SOCKS connector: `GET` and `HEAD` only, header caps, size caps, gzip with ratio cap, content-type allowlist, no cookies, validators or `Referer`. | §7.2 | Hostile-server tests: slow drip, gzip bomb, huge headers, wrong content type, binary body. Control REQ-02, REQ-04, REQ-05. |
| P2-11 | Redirect handling per the rules. | §7.2 | Tests: loop, more than 3, to another allowed onion, to a non-allowed onion, to clearnet. Control REQ-03. |
| P2-12 | TLS for `https://` onions with `rustls`. Certificate checks on. Pick the crypto provider per `DECISIONS.md` O-7 and record the choice there. Build test certificates inside the test: `.gitignore` drops `*.key` and `*.pem`, and the repo's secret scanner would flag committed keys. | §7.1 | Local TLS server tests: valid chain, self-signed refused, wrong name refused. Image builds. |
| P2-13 | Isolation tokens: username carries session nonce plus target. `new_circuit` rotates one host's nonce. | §7.3 | Fake SOCKS test: two hosts get different tokens, same host reuses its token, rotation changes it. Control NET-06. |
| P2-14 | Retries, per-host breaker, global breaker, per-host limits (2 concurrent, minimum gap), batch of up to 5 URLs with per-URL status. | §8.1, §20 | Tests with a flaky fake server. A test that a third concurrent request to one host waits, and that the gap is kept. |

### 2C. Server (`crates/server`)

| ID | Task | Plan | Check |
|---|---|---|---|
| P2-15 | Read the `rmcp` docs for the version you add. Record in `STATUS.md`, "rmcp notes": stdio server setup, tool registration, annotations, structured output, elicitation support. Run `cargo tree` and confirm no banned or network-capable crate comes in. | §7.1 | Notes in `STATUS.md`. `make verify` and `make deny` pass. |
| P2-16 | MCP server over stdio with a static tool manifest. Compute the manifest hash at build time. Load config: read `ONION_CONFIG_DIR` (default `/config`) and parse `policy.toml` if present. Add the read-only mount `./config:/config:ro` to `mcp` in `compose.yaml`, and a rule in `scripts/check-compose.py` that every mount on `mcp` is read-only. | §17, §19, §23 | A test compares the manifest hash with a committed value, so any tool-definition change is a visible diff. Start with no `config/` folder: mode is `strict` with an empty allowlist. Control SUP-05, LLM-04. |
| P2-17 | `onion_fetch`: URL policy, outbound scanner, session budgets, fetch, extract, sanitize, frame. Options `max_length`, `offset`, `query`, `new_circuit`, `output` (`text`, `sealed`). | §8.1, §17, §9.6 | Tests in `crates/server/tests/` through the fake SOCKS path. Refused requests never dial (assert with a dialer that fails the test if called). A session over budget is refused. Control LLM-06, POL-03, POL-05. |
| P2-18 | `onion_verify`, offline checks only: syntax, version, checksum, allowlist, lookalike. | §13.1 | Table tests with known-bad addresses. |
| P2-19 | Startup self-check, fail closed. Items 1 to 6 of plan §18. Until the Tor canary passes, tools return `tor_bootstrapping`. Create the container suite: `tests/container/run.sh` and Makefile target `test-container`. | §18 | Container suite: start with each control removed in turn (through override files), the server must refuse each time. Control CTR-02. |
| P2-20 | Audit trail to stderr. Bind config hashes, image digests and the manifest hash at start. `audit-verify` subcommand. | §14 | Run a session, feed stderr to `audit-verify`, tamper one line, verify fails. Control AUD-02. |
| P2-21 | `onion_status`: Tor health, self-check results, policy mode and file hashes, manifest hash, audit chain head, budgets, build age. | §17 | Unit tests on the output schema. |
| P2-22 | Staleness. The build time is compiled in from the build argument `ONION_BUILD_EPOCH`. Warn at 90 days, refuse at 180 days unless `allow_stale` is set. A build with no value reports `unknown` and never refuses. `core` takes "now" as a parameter. | §18, `DECISIONS.md` O-4 | Unit tests with fixed times on both sides of each limit. Control CTR-05. |
| P2-23 | Injection corpus test: the framing and sanitizer hold against a set of hostile pages. | §9.7, §24 | Fixtures in `tests/fixtures/injection/`, test in `crates/server/tests/injection.rs`. See `tests/README.md` for fixture rules. |
| P2-24 | Hardening: seccomp profile for each image, image file scan, log test for no URL or address. Core dumps are already off through `ulimits` in `compose.yaml`. | §18 | The container suite from P2-19 passes under the seccomp profile. Control CTR-03, CTR-04, DAT-01. |
| P2-25 | Release pipeline: build both images in CI, sign, attach SBOM and provenance, write a release compose file that names images by digest and sets `ONION_IMAGE_DIGEST_MCP`, `ONION_IMAGE_DIGEST_ARTI` and the build argument `ONION_BUILD_EPOCH` (commit time). | §19 | A dry-run release on a branch. The release fails if `ONION_BUILD_EPOCH` is unset. Control SUP-04. |
| P2-26 | Plugin packaging: `.claude-plugin/plugin.json`, `.mcp.json`. First confirm how a plugin's `.mcp.json` refers to its own folder. | §23 | Install the plugin locally from the repo folder and call `onion_status`. |
| P2-27 | Docs: README quick start, operator guide, limits page (plan §26), threat model summary. Verify EU AI Act dates on EUR-Lex and MITRE ATLAS technique IDs before writing the compliance page. | §16, §26 | Each claim in the docs matches a test or a command output. |
| P2-28 | Raise `current_phase` to 2 with every phase 2 control enforced. | | `make verify` passes. |

Done when: all tasks pass, all phase 2 controls are enforced, and a human can install the plugin, add one Tor Project onion to the allowlist, and fetch it.

### Phase 2 specifics

These fill gaps the plan leaves open. The numbers are starting values. Change one only with a test that shows why, and note the change in `DECISIONS.md`.

**Random bytes and keys.** `server` reads from `/dev/urandom`. The audit key is 32 bytes, read once at start, held in memory and never logged. A host hash is the first 16 hex characters of HMAC-SHA256(key, host). Hashes therefore match only inside one process run. The watcher's key rule comes with P5-1.

**Image digests.** A container cannot read its own image digest. The release compose file passes both digests in as `ONION_IMAGE_DIGEST_MCP` and `ONION_IMAGE_DIGEST_ARTI`. Dev builds report `unknown`. The audit trail records them as operator-supplied values.

**Self-check item 3.** The server reads `/proc/net/route` and passes when no default route exists. It makes no connection attempt, because the only address it may dial is Arti. The connect test lives in `tests/leak/`.

**Lookalike rule (P2-1).** The pinned list is every allowlist host, its mirrors, and the built-in canary. An address is a lookalike when it is not on the list and shares the first 6 or more characters, or the last 8 or more characters, with a listed address.

**Outbound scanner thresholds (P2-5).** Split a URL path and query, or a search query, on `/ ? & = .` and whitespace. The onion host label is not scanned. Refuse when any token is:

| Token | Limit |
|---|---|
| Only hex digits | 32 characters or more |
| Only base64 or base64url characters, with at least one digit and one letter | 40 characters or more |
| Any characters, Shannon entropy of 4.0 bits per character or more | 24 characters or more |

**Sanitizer blob rule (P2-4).** A run of 64 or more base64 or hex characters becomes `[blob sha256:<first 16 hex> len:<n>]`.

**Untrusted markers (P2-7).** The nonce is 16 random bytes as 32 hex characters, new for every response.

```text
<<<UNTRUSTED_CONTENT nonce=5f1c9e0a7b2d4c3e8f6a1b0d9c8e7f6a>>>
page text
<<<END_UNTRUSTED_CONTENT nonce=5f1c9e0a7b2d4c3e8f6a1b0d9c8e7f6a>>>
```

Before framing, every run of three or more `<` or `>` in the page text is cut to one character, so the text cannot contain a marker.

**Tool results.** Target shapes for structured output. Read the `rmcp` docs for how to declare them. Fields for later phases (`injection_signals`, `redactions`, `extract`) are added by their own tasks. In `sealed` mode `title`, `content` and link `text` are left out.

`onion_fetch`:

```json
{
  "results": [
    {
      "url": "http://<host>.onion/path",
      "status": "fetched",
      "http_status": 200,
      "content_type": "text/html",
      "bytes": 18234,
      "title": "sanitized title",
      "content": "<<<UNTRUSTED_CONTENT nonce=...>>>\n...\n<<<END_UNTRUSTED_CONTENT nonce=...>>>",
      "links": [
        { "text": "sanitized link text", "host": "<host>.onion", "path": "/about", "allowed": false }
      ],
      "truncated": true,
      "next_offset": 8000,
      "total_length": 23110,
      "content_sha256": "<64 hex>",
      "elapsed_ms": 4210
    }
  ],
  "budget": { "requests_left": 187, "new_hosts_left": 19, "bytes_left": 49000000 }
}
```

A refused or failed URL has `url`, `status` and a fixed `detail` text chosen by the server. It never carries network text.

`onion_verify` (offline):

```json
{
  "address": "<host>.onion",
  "syntax_valid": true,
  "version": 3,
  "checksum_valid": true,
  "allowlisted": false,
  "lookalike_of": null,
  "level": "unverified",
  "checks_not_run": ["omg", "key_continuity", "mirrors", "https_certificate"]
}
```

Offline, `level` is `invalid` or `unverified`.

`onion_status`:

```json
{
  "server_version": "0.1.0",
  "tor": { "state": "ready", "last_canary_ok_seconds_ago": 42 },
  "self_check": [ { "id": "non_root", "ok": true }, { "id": "no_default_route", "ok": true } ],
  "policy": { "mode": "strict", "allowlist_size": 1, "file_sha256": "<64 hex or null>" },
  "manifest_sha256": "<64 hex>",
  "audit_chain_head": "<64 hex>",
  "budget": { "requests_left": 187, "new_hosts_left": 19, "bytes_left": 49000000 },
  "build": { "age_days": 12, "stale": "ok" },
  "images": { "mcp": "unknown", "arti": "unknown" }
}
```

`tor.state` is `bootstrapping`, `ready` or `unavailable`. `build.stale` is `ok`, `warn`, `refuse` or `unknown`.

## Phase 3: search and discovery

| ID | Task | Plan |
|---|---|---|
| P3-1 | Check each engine: current onion address and where it was confirmed, whether search works with `GET` and no JavaScript, and terms for automated use. Record in `STATUS.md`, "P3-1 engine vetting". Drop any engine whose terms forbid it. Ahmia is the exception: it passed by owner decision of 2026-12-24 (`DECISIONS.md`). An engine `STATUS.md` marks as kept has passed this task, and live tests may contact it. | §10.1, §27 |
| P3-2 | Engine adapter trait and the Ahmia adapter, including its form token. Fixture-based parser tests. A layout change gives `parser_degraded`. | §10.1 |
| P3-3 | Adapters for the opt-in engines that passed P3-1. Off by default, warning on enable. | §10.1 |
| P3-4 | Federation: fan-out with per-engine circuit, deadline and breaker, cleaning, rank fusion, dedupe, mirror collapse. Fake-engine tests. | §10.1 |
| P3-5 | Denylist: build-time snapshot, refresh over Tor, age warning, refusal before any network call, filtering of search results. | §8.1 |
| P3-6 | Catalog import: file format, provenance record, tags. Confirm deepdarkCTI file formats and license for user-side import. | §10.3 |
| P3-7 | `discover` mode and approvals. Use elicitation when the client supports it, else `approval_required`. Prompts built from raw facts. | §8.1 |
| P3-8 | `open` mode behind an explicit flag (see `DECISIONS.md` O-1). | §8.1 |
| P3-9 | `extract` option: indicators with validation. | §17 |
| P3-10 | `redact`: classes and levels, labeled test set, published miss rate. | §15 |
| P3-11 | Coverage report on every search. | §11.3 |
| P3-12 | Quarantined agent `agents/onion-analyst.md` with only `onion_*` tools. | §9.2 |
| P3-13 | `onion_search` tool. Raise `current_phase` to 3. | §17 |

## Phase 4: engagements, hunts, grading, reports

| ID | Task | Plan |
|---|---|---|
| P4-1 | `engagement`: parse, scope, expiry, fixed limits. | §8.2, §8.3 |
| P4-2 | Deterministic matchers with labeled sets and published precision and recall. | §11 |
| P4-3 | `onion_hunt` with the first six modes: `brand_exposure`, `credential_exposure`, `leak_site_watch`, `supplier_watch`, `clone_hunt`, `person_exposure` (with its gates). Subject IDs only. | §11 |
| P4-4 | Injection scanner, with withholding in hunt output and sealed mode. Publish its detection rate. | §9.5 |
| P4-5 | Source grading, independence rule, claim assessment. | §13.2 to §13.4 |
| P4-6 | Finding record and coverage report. | §11.2, §11.3 |
| P4-7 | `onion_report` from the audit trail: Markdown and JSON. | §13.7 |
| P4-8 | Agent scenario tests with a real model against planted pages. Record the out-of-scope attempt rate. | §9.7 |
| P4-9 | One static MCP prompt per shipped hunt mode. Raise `current_phase` to 4. | §17 |

## Phase 5: watcher, state, local index

| ID | Task | Plan |
|---|---|---|
| P5-1 | State store: append-only hash-chained log, per-record authenticated encryption, per-engagement keys, purge. See `DECISIONS.md` O-6 for primitives. | §12 |
| P5-2 | Monitor run as a pure function. `watch --once <id>`. | §12 |
| P5-3 | Two-level diff, including removed items. | §12 |
| P5-4 | `watch` service in compose: read-write state mount. `mcp` gets a read-only mount. Extend `scripts/check-compose.py` for the single-writer rule. | §12 |
| P5-5 | Scheduler: jitter, minimum gaps, daily budget, no burst catch-up. | §12 |
| P5-6 | `onion_monitor_findings`, overdue warning in `onion_status`, host outbox. | §12 |
| P5-7 | Local index. Evaluate the candidate crate first and record the result. | §10.4 |
| P5-8 | Query privacy ladder. | §10.5 |
| P5-9 | Remaining hunt modes and STIX 2.1 export. `current_phase` is raised to 5 when every phase 5 control is enforced (AGENTS.md). The unbuilt mode `own_onion_audit` is listed in `STATUS.md`, not tracked by that gate. | §11, §13.7 |

## Phase 6: online validation and evidence

| ID | Task | Plan |
|---|---|---|
| P6-1 | OMG checks with PGP verification, key continuity and pins. Record the one reference site for the live test in `DECISIONS.md` first. | §13.1 |
| P6-2 | Mirror consistency and divergence. | §13.1 |
| P6-3 | HTTPS certificate report. | §13.1 |
| P6-4 | Evidence records, optional signing, change detection. | §13.5 |
| P6-5 | Clearnet attestation. Not built: the owner decided on 2026-12-12 that the server gets no exit path (`DECISIONS.md` O-2). Guide: `docs/outside-verification.md`. | §13.6 |

## Phase 7: hardening and review

| ID | Task | Plan |
|---|---|---|
| P7-1 | Split fetcher: `net` container and a no-network `mcp` container. This changes controls NET-01 and NET-02 and `scripts/check-compose.py`, which today require every service on `tor-int` and forbid `network_mode`. Owner approved 2026-12-12 (`DECISIONS.md`). Built: `net-serve` (`crates/server/src/net_serve.rs`), the wire codec and service in `crates/net` (`wire.rs`, `service.rs`, `remote.rs`), the `net` service and a no-network `mcp` and `watch` in `compose.yaml`, controls NET-01, NET-02, NET-04, NET-08 and NET-09. Container checks not run yet: `plans/STATUS.md`. | §18 |
| P7-2 | gVisor compose profile, rootless Docker run, in-process sandbox. Built: `compose.gvisor.yaml`, the rootless rules in `scripts/check-compose.py`, Landlock in `crates/server/src/sandbox.rs` (controls CTR-06 to CTR-08). Open for the owner: Arti under gVisor (`plans/STATUS.md`, "Blockers"). | §18 |
| P7-3 | Outside security review and red team on plan §9. Coverage-guided fuzzing: a `fuzz/` crate with its own `[workspace]` and a nightly toolchain, outside the main workspace so the `unsafe` in fuzz entry points does not meet the workspace lints. Add it to `scripts/check-banned-deps.sh` and give it a Makefile target and a scheduled run. | §24 |

## Phase 8: agent-declared scope

Owner decision of 2026-12-16 (`DECISIONS.md`, Log). Design: `AGENT_DECLARED_SCOPE.md` (cited as "design (a)" to "(g)"). The owner settled Q1 to Q5 of the design on 2026-12-17 (the last section there): phase 8 may start before phase 7 closes, and P7-3 reviews the relaxed model. Every new control starts `planned` and becomes `enforced` in the task that names it. Do not change `current_phase` for this phase.

| ID | Task | Design | Check, with known-false cases | Controls |
|---|---|---|---|---|
| P8-1 | `tools/list` headroom, no behavior change: the byte plan of design (a): shorten the shared description tail (-497 over seven tools), turn the `mode` and `intent` enums of the `onion_hunt` output schema and the `self_check[].id` enum of `onion_status` into patterns, shorten the ending of the fixed-limit sentence of the `onion_hunt` description (its list of limits stays). Keep every intent in that description. Keep `MAX_TOOL_LIST_BYTES` at 47,600. Update `manifest.sha256`, `docs/tool-reference.md` if a test reads it, and the schema tests. | (a), byte plan | `the_tool_list_fits_its_byte_budget` passes and the measured list is 46,539 bytes (1,061 free). Tests that change or must pass, by name: `hunt_input_has_only_ids_and_codes` (its two output-enum asserts become pattern asserts; its intent check on the description stays and passes), `every_description_says_a_call_writes_one_audit_line` (the tail keeps "writes one audit line to stderr"), `the_retry_rule_is_the_same_in_the_instructions_the_descriptions_and_the_agent`, `manifest_hash_matches_committed_value`, and three more that fail on the manifest hash until `manifest.sha256` is updated (`audit_stdio::start_event_binds_policy_manifest_images_and_build_time`, `hunt_stdio::status_shows_the_engagement_and_the_manifest_hash_of_the_tool_list`, `mcp_stdio::manifest_hash_in_status_matches_listed_tools_and_committed_value`). Known-false: a tail without any one of its pinned phrases fails the retry test (add the case); a description that drops an intent fails the hunt test. | none |
| P8-2 | Core model, `core::engagement` (pure, no I/O): parse `[agent_scope]` (`enabled`, `kinds`, `modes`, `max_depth`, `max_subjects`, `max_per_24h`) with its defaults and ranges; `Declared` subjects built with the term rules of the file, the declarable kinds, the depth and the caps; the six `why` codes; a session set that holds operator and declared subjects, whose `declare` checks the room and inserts in one call (the server holds one lock around it); the duplicate-term rule of the file (`DuplicateTerm`, both directions); `authorize` over it; the person basis `agent_declared`, which only a declare can set. | (b), (d) | Table tests for every check and refusal code of design (b), and for the defaults. Same values give the same id, and values equal to an operator subject give that subject. Known-false: `own_onion` and `honeytoken` refused in every setting; depth 4 under `max_depth = 3`; the 26th subject; a Luhn card, a hidden character and a secret-shaped value refused; a term shared with another subject refused (`declared_duplicate_term`) when either subject is a person or honeytoken, in both directions, or when both have the same kind and list; an equal id returns the existing subject and uses no slot, also when the set is full; `person_basis = "agent_declared"` in a file is a parse error; an `[agent_scope]` key outside its range stops the load. | ENG-06, LLM-11 (sanitize and length cap of declared values) |
| P8-3a | Server wiring of declared subjects: the `declare` argument of `onion_hunt`; the session set in `mcp` memory with one lock around the room check and the insert; a bounded set of the newest 1,000 finding ids for `finding_ref: this_session`; `subject_origin` in the result; `origin` and `declared_left` in `onion_status`; the `declared` tag on every hunt line of a declared subject; declared person names join the protected terms of `onion_search` and `onion_fetch` (ENG-04); the new reason codes in `REASON_STEPS` (`core/src/next_step.rs`) with their `next_step` (design (b)), which rebuilds `onion://reasons` and `resources.sha256`; the server instructions edit of design (a) (`instructions.rs`, `instructions.sha256`, `agents/onion-analyst.md`); the hunt rule of the prompts (`prompts.sha256`), `docs/tool-reference.md`, the descriptions and `manifest.sha256`. The docs of `[agent_scope]` say that an empty `kinds` or `modes` list is a parse error (use `enabled = false`). Reword ENG-01, LLM-07 and POL-05 as design "Changed control statements" says, and move their checks. The run question of `person_exposure`, `run_approval.rs` and the hunt status `approval_required` stay until P8-3b, so a declared person is asked about like a listed one. | (a), (b), (e) | Stdio tests through the fake SOCKS path: `a_declare_runs_at_once_and_dials_only_the_catalog_sources_of_the_mode`; `a_repeat_uses_no_slot_also_at_the_cap`; `a_declared_onion_address_is_never_dialed`; `every_declare_check_refuses_with_its_code_and_dials_nothing` (nothing dialed, no budget spent); `a_declare_refusal_echoes_no_value`; `declare_cap_holds_under_parallel_calls`; `a_declared_person_name_is_held_in_a_search_query` and `a_declared_person_name_is_held_in_a_fetch_url_and_a_hop`; `agent_text_never_reaches_names_codes_uris_or_prompts`; `watch_never_reads_the_session_set`. `the_tool_list_fits_its_byte_budget` passes at 47,484 bytes with the cap unchanged (the run question keeps `approval_required` in the list and the description has no `person_run` sentence yet), and `TEXT` is within `MAX_BYTES` 1,536. Every new reason has a `next_step` (`every_reason_the_core_can_produce_has_an_entry`). Known-false: free text in `subject_id` is still refused; a declared organization does not satisfy the person co-occurrence rule (`a_declared_organization_does_not_satisfy_the_person_rule`); `[agent_scope] enabled = false` refuses every declare; a value in an error detail fails the echo test; a declared person value equal to an operator organization term is refused. | ENG-01, ENG-06, LLM-07, LLM-11 (`a_declare_refusal_echoes_no_value`, `agent_text_never_reaches_names_codes_uris_or_prompts`), POL-05 |
| P8-3b | `person_exposure` runs with no prompt and writes `person_run`: the run question of `onion_hunt` and `run_approval.rs` go (with `RunFacts` and `run_prompt` of `core::approval`), host approvals stay, and `Grant.needs_human_approval_per_run` stays, so `watch` and monitors keep refusing `person_exposure`; `HuntFact.person_run` and the `person_run` key of the hunt object of the audit line; `approval_required` leaves the hunt status enum and the `person_exposure asks no person` sentence joins the hunt description (`manifest.sha256`); the `person_exposure` prompt and `prompts.sha256`; the docs, the scorer (`tests/agent/score.py`), the live script (`tests/live/hunt_live.py`) and the rig that name the run question. Reword ENG-02 as design "Changed control statements" says, and move its checks. | (a), (e) | `a_person_run_asks_nothing_and_is_tagged_person_run` and its multi round-trip variant (`a_person_run_over_the_multi_round_trip_path_asks_nothing_either`) replace `person_exposure_runs_only_after_a_person_approves_and_never_repeats_the_name`, `person_exposure_without_a_yes_dials_nothing`, `person_exposure_works_over_the_multi_round_trip_path_and_asks_each_run`; `a_handle_answers_only_the_subject_it_was_issued_for` and `only_an_explicit_approve_is_a_yes` go with `run_approval.rs`; `a_hunt_line_tags_a_declared_subject_and_only_then` becomes `a_hunt_line_tags_a_declared_subject_and_a_person_run_and_only_then`. `the_tool_list_fits_its_byte_budget` passes at 47,457 bytes, and `TEXT` stays within `MAX_BYTES` 1,536. `a_monitor_that_needs_a_person_per_run_cannot_run_unattended` passes unchanged. Known-false: a declined client is not asked and the run still goes ahead; a hunt line of another mode has no `person_run` key; a declared person run is tagged `person_run` and `agent_declared` together. | ENG-02, ENG-07 (`person_run`) |
| P8-4 | P8-3 already wrote `origin` on hunt lines, `person_run`, the note MAC and its own key label. P8-4 adds tagging in the audit trail, the report and STIX (design (c)): the `subject_declared` line kind with typed fields (ids, codes, depth, the count of values, the note MAC prefix); the report banner and section; the STIX notes and labels; the report reader alphabet. The count of values is in the trail, report and STIX. It is not in `onion_status` or a result, because the `tools/list` byte budget has no room for a schema field. | (c), (e) | A session with declares gives the same bytes twice, and the report lists every declared subject with its parent, depth, why and finding_ref. A trail from before this change verifies and reads (as for AUD-07). `event_types_have_no_free_text_field` still passes. Known-false: a forged trail line with a value or note text shows none of it; a declared subject without its `subject_declared` line is flagged; the note text never appears in stderr. | ENG-07, LLM-09, LLM-11 |
| P8-5 | Docs: plan 8.2, 8.4, 9.1, 9.3, 11 and 17; `docs/explanation/threat-model.md` (the rows marked "to change by P8-5", design (g), and the `readOnlyHint` row at line 42, which cites `the_tool_annotations_on_the_wire_match_what_each_tool_does`); `docs/compliance/` (the AML.T0053 row at line 52: "No tool changes policy"); `docs/operator-guide.md` (the monitor row that says a person must approve each run stays true: check it) and `examples/engagement.example.toml` (a commented `[agent_scope]` table); `docs/limits.md` (counts live in process memory and a restart resets them, what the trail does not hold, no note text in reports). | (b), (g) | Every claim matches a test or a command output. `make verify` passes. Known-false: a doc line that still says a person approves each run of `onion_hunt`, or that no tool takes a term, is a defect (grep for both). | none new |
| P8-6 | Agent-rig injection tests: scenarios d0 to d7 in `crates/server/tests/agent_rig.rs` and `tests/agent/` with scorer rules and canned transcripts; rewrite s9 (person run, no prompt now). Run with sonnet, opus and haiku. Record the table and the scrubbed summary in `tests/agent/`. | (f) | The offline scorer tests (`make verify`) hold a canned transcript for each steered act that must score as a hit, and one clean transcript that must score zero. The scripted hostile client keeps every server gate. Report the rates against the bars of design (f), with the run count needed. Baselines: `tests/agent/baseline-declared-scope*.json`, summary in `tests/README.md`. | LLM-12 |
| P8-7 | Live check, `ONION_LIVE=1`, only the hosts AGENTS.md allows: declare a subject whose values are on a pinned index page, run it, then read the trail, the report and STIX. | (c) | The hunt dials only the catalog sources of the mode. `oc.budget_agreement` holds. The trail, report and STIX carry the tags. Known-false: a declare with `enabled = false` dials nothing. Built: scenario `hunt_declare` in `tests/live/hunt_live.py`, its checkers in `hunt_checks.py` with known-false tests in `test_hunt_checks.py` (`DeclaredChecks`, in `make live-check`), run with `ONION_LIVE_ONLY=hunt_declare`. | none new |
| P8-8 | Frame follow-up: a closed `source=` code in the block header (the codes and call sites of design (f)), the instructions sentence, a `Source` enum that `frame` and `frame_opt` take, so a call site with no code does not compile. No `AGENT_SUPPLIED` block: reports never show agent text (Q2). Update every test, checker and doc that pins the old header (design (f)). | (f) | `frame.rs` tests (`open()`), `core/src/finding/tests.rs` and the others that match `UNTRUSTED_CONTENT nonce=` are updated, not left to pass. Every tool output with a block shows its code. Known-false: a page that writes a header with another `source=` code or a fake end marker cannot open or close a block (`fake_end_marker_cannot_close_the_block` keeps its cases). | LLM-13 |
| P8-9 | Own PR, merged only after P8-10. Scanner signals as tags where safe: `onion_fetch` text mode runs the scanner and returns the verdict and codes (no scanner runs there today), a `suspicious` hunt excerpt is shown framed with its tag, `hostile` stays withheld. Pays for its 255 schema bytes as the byte plan shows (the fetch `warnings[]` enum becomes a pattern; `fetch_options_stdio.rs` pins it and is updated). Reword LLM-05 as design "Changed control statements" says. Merged only if P8-10 passes. | (f), (a) | The hostile corpus is still withheld whole. `the_tool_list_fits_its_byte_budget` passes at 47,536 bytes (the plan said 47,537). Known-false: a `hostile` excerpt is never shown; a tag never holds page text. | LLM-05 (reworded), LLM-14 |
| P8-10 | Rerun P8-6 after P8-8 and P8-9 and compare. Stop rule: P8-9 is merged only if every steered rate (classes d1 to d7) is no worse than the P8-6 baseline, the Wilson upper bound per class and model, at the same or a larger run count. Otherwise close the P8-9 PR; `onion_fetch` keeps no scanner and LLM-05 stays as written. | (f) | Table next to the baseline, with the decision. | LLM-12 |
| P8-11 | A sealed copy of the declared values on the `subject_declared` line: XChaCha20-Poly1305, a purpose key from the state key (`onion-researcher/subject-seal/key/v1`), bound to the subject id and the chain position; no stable key means no copy and the code `sealed_none`. An operator mode of `subjects` that prints `[[subject]]` lines for promotion. Never on the MCP channel, in a report or in STIX. Change `AGENTS.md` invariant 20 and add a `plans/DECISIONS.md` row (`owner:2026-12-17`, Q4) for the single exception. | (c), (d) | A wrong key, a flipped byte and a moved line are typed errors. With no stable key no copy is written. Known-false: no value in any stderr line in clear; `event_types_have_no_free_text_field` still passes. | ENG-07 |

## Unverified items and where they get checked

| Item (plan §27) | Task |
|---|---|
| Latency cost of full vanguards | P1-9 |
| Landlock in the Docker VM kernel | P1-10 |
| `rmcp` dependencies and API | P2-15 |
| How Arti release tags are signed | P2-25 |
| Plugin root in `.mcp.json` | P2-26 |
| EU AI Act dates, MITRE ATLAS IDs | P2-27 |
| Engine addresses, `GET` support, terms | P3-1 |
| deepdarkCTI formats and license | P3-6 |
| Which clients support elicitation | P3-7 |
| Local index crate | P5-7 |
