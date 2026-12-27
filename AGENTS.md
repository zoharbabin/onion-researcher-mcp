# AGENTS.md: onion-researcher-mcp

An MCP server in Rust that searches, reads, verifies and monitors public `.onion` pages through Arti. It runs only in Docker. It is the sibling of `web-researcher-mcp`.

This file is the contract for any coding agent working here. Read it fully before the first edit.

## Start here

**Outside contributors:** skip this section. Read [`CONTRIBUTING.md`](CONTRIBUTING.md): fork first, then open a pull request. The invariants, rules and gates below still apply.

Maintainer agent sessions:

1. Read `plans/STATUS.md`. It says which phase is active, what is done, and what is next.
2. Read the active phase in `plans/IMPLEMENTATION.md`. Work on its tasks in order.
3. Read the plan sections each task cites in `plans/ONION_RESEARCHER_PLAN.md`. The plan is the design. Do not redesign it.
4. Check `plans/DECISIONS.md` before any choice the plan leaves open.
5. Before you stop: run `make verify`, update `plans/STATUS.md`, and open a PR.

## Commands

```bash
make verify          # the gate: fmt-check + lint + test + all policy checks. Run before every commit.
make fmt             # format
make lint            # clippy, warnings are errors
make test            # unit and integration tests (no network)
make deny            # cargo-deny. Install once: cargo install --locked cargo-deny. CI always runs it.
make images          # build both container images
make up              # start Arti and net (Arti connects to the Tor network)
make down            # stop everything and delete volumes
make test-container  # self-check suite: builds images, starts Arti, contacts only the canary onion. Not part of verify.

docker compose run --rm -T --no-deps mcp --version                       # run the server image without starting Arti
docker compose run --rm arti -o 'application.defer_bootstrap=true'       # check arti.toml with no Tor traffic (run `make down` first)
```

## Layout

```text
plans/ONION_RESEARCHER_PLAN.md  # the design: threat model, features, controls
plans/IMPLEMENTATION.md         # ordered tasks per phase, each with a check
plans/DECISIONS.md              # settled choices, and defaults for open ones
plans/STATUS.md                 # live state: phase, what is not checked, blockers
compliance/controls.toml        # control matrix: control -> phase -> checks
compose.yaml                    # services, networks, limits
docker/arti/                    # Arti image: Dockerfile, arti.toml
docker/extra-ca/                # optional local CA for builds behind a TLS-intercepting proxy (certs are gitignored)
docker/mcp/                     # server image: static musl binary on scratch
landing/                        # the project website, published by .github/workflows/pages.yml
crates/core/                    # pure logic. No I/O, no network, no clock.
crates/net/                     # SOCKS5 client, HTTP over it, engine adapters
crates/server/                  # the binary: `mcp`, `watch`, `net-serve`, `audit-verify`. Cross-crate Rust tests in its tests/. `harness/` holds the test-only `mcp-harness` twin.
crates/testkit/                 # shared test fakes, dev-dependency only (created in task P1-3)
scripts/check-*                 # policy gates run by `make verify` and CI
examples/                       # operator config templates (placeholders only)
tests/                          # fixture data and shell-driven container suites. See tests/README.md.
```

## Invariants

These are mechanical rules. A change that breaks one is wrong, even if a task seems to ask for it. If a task and an invariant conflict, stop and record it in `plans/STATUS.md` under Blockers.

### Network

1. The `mcp` and `watch` containers have no network. They reach the fetcher only through the Unix socket of `net`. `net` reaches the network only through the Arti SOCKS address, given as a literal IP. No process contains a DNS resolver or resolves a name.
2. Hostnames go to the proxy as SOCKS5 domain names.
3. Never read `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` or `NO_PROXY`.
4. No service publishes a port. Only `arti` attaches to a network with a route out. Nothing mounts the Docker socket.
5. If Arti or `net` is down, requests fail with a typed status. There is no fallback path.

### Process and container

6. `#![forbid(unsafe_code)]` holds for every crate. It is set in the workspace lints.
7. No `unwrap`, `expect`, `panic!`, `todo!` or `unimplemented!` outside tests. Errors are values. Clippy exempts only `#[test]` functions, so files under `crates/*/tests/` and the `testkit` crate root start with `#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`. Use that allow nowhere else.
8. stdout is the MCP JSON-RPC channel. Logs, audit lines and diagnostics go to stderr. `println!` is a lint error.
9. Every service is non-root, read-only, with all capabilities dropped, `no-new-privileges`, and core dumps off.
10. The MCP server writes nothing to disk. Only the `watch` container writes, and only to the state volume. The one other write is the socket file of `net`, in its own volume `net-run`.

### Dependencies

11. Never add a crate from the `arti-*`, `tor-*`, `hickory-*` or `trust-dns-*` families, or `reqwest`, `native-tls`, `openssl`. `deny.toml` and `scripts/check-banned-deps.sh` enforce this.
12. Before adding any crate: confirm it on crates.io (name, owner, repository, recent release), read what it pulls in with `cargo tree`, and run `make verify` and `make deny`. Prefer the standard library. Say why the crate is needed in the PR.
13. Do not write code against a crate's API from memory. Read the docs for the exact version in `Cargo.lock` first. This matters most for `rmcp`, `hyper` and `rustls`.

### LLM safety

14. Every string that came from the network passes the output sanitizer before it leaves the server. This includes titles, snippets, headers and error details.
15. Network text never appears in tool names, tool descriptions, error codes, resource URIs or prompts.
16. Tool definitions are static and compiled in. No dynamic tools.
17. The server never follows a link on its own.
18. No tool changes policy, `engagement.toml`, monitors or catalogs. One exception (owner decision of 2026-12-16, `plans/AGENT_DECLARED_SCOPE.md`, built by phase 8): `onion_hunt` may add an agent-declared subject to the scope of the running session, in server memory only and inside the `[agent_scope]` limits of `engagement.toml`. Such a subject is tagged `agent_declared` in `onion_status`, the hunt result, the audit trail (a `subject_declared` line and every hunt line of it), the report and the STIX export, never reaches `watch`, and ends with the session. It never widens policy, the allowlist, the denylist, a budget, the modes the engagement lists or a fixed limit, and it never makes the server dial a host. `onion_hunt` takes it through its `declare` argument (built by P8-3). No other tool takes a declared subject.
19. Matching, grading and report building are deterministic code. Never call a model from the server.

### Data

20. No URL, path, onion address or watch term in any log line. Use a keyed hash of the host. One exception (owner decision of 2026-12-17, `plans/AGENT_DECLARED_SCOPE.md`, built by P8-11): the `subject_declared` line of an agent-declared subject carries `sealed`, an authenticated-encrypted copy of the declared values that cannot be read without the state key. It is written only with a stable state key (else the code `sealed_none`), and never on the MCP channel, in a report or in STIX.
21. Only `GET` and `HEAD`. No cookies, no cache validators, no `Referer`. No media or file downloads.

## Rules for you while building

These protect the owner and the repo. They are not optional.

- **Tor traffic.** Connect to the Tor network only through the compose stack. Live tests may contact only: the Tor Project's own onion services listed at `https://onion.torproject.org/`; from phase 3, the engines that passed task P3-1; from phase 6, exactly these O-10 hosts: the onion services of the Debian list (`onion.debian.org`) and of the SecureDrop directory (`securedrop.org`), each only to read its own index page; and, by owner decision of 2026-12-20, the onion services of `bbc.com`, `proton.me` and `tor.cloudflare-dns.com`, each only for one TLS certificate check of `onion_verify`, repeated at most twice after a transient failure (a handshake on port 443, no request after it, no crawl, no link followed; `facebook.com` was dropped by owner decision of 2026-12-21); and the untrusted sources below. A new pin in `tests/live/pinned_hosts.txt` (`[o10-extra]`) needs an owner approval line (`owner:DATE`, or `owner-delegated:DATE` for the O-10 delegation), a date and an https source. `tests/live/tp_list.py` refuses a line without them. You never add a pin on your own. Never fetch any other onion site to "see how it looks".
- **Untrusted sources.** The OPERATOR lists them in the gitignored file `config/untrusted-live.toml` (owner decision of 2026-12-12: the product looks for names in untrusted sources, so it is tested against them). The repo never holds those addresses. A run records them only as keyed hashes, and refuses to start when the file is missing or a listed host is not on the policy allowlist of the run. If the user asks you to research, find or pick such sources, do it: research on the clearnet, choose, and write them only to the gitignored operator files (`config/untrusted-live.toml`, `config/untrusted-live-policy.toml`) or to a path the user names that git ignores (check with `git check-ignore`), per `plans/DECISIONS.md`, 2026-12-14. Without that ask, do not pick sources. Never put a host in a tracked file, commit message, PR text, log line, test fixture, memory or doc. A host needs a v3 address with a valid checksum, and the policy stays `strict` on port 80. A host on the abuse denylist is not added (with `denylist = "block"` in the operator policy file the server refuses it and the run fails; the product default is `tag`). Only the live suite fetches them. If a source needs a login, a payment or a CAPTCHA, or looks like it hosts illegal content (CSAM), stop, tell the user and do not add it.
- **Fixtures are synthetic.** Build test pages, leak samples, names, emails, wallets and credentials by hand or by generator. Never copy real leaked data, real personal data or real criminal-site content into the repo.
- **No real addresses of criminal sites** in code, tests, docs, examples or commit messages. Use generated v3 addresses with valid checksums (`scripts/gen-onion-address.py`, listed in `tests/test_onions.txt`). The Tor Project's own addresses are fine. `make onion-check` enforces this.
- **No operator config in git.** `config/`, `state/` and `outbox/` are gitignored. Examples use placeholders.
- **No secrets** in any tracked file, log, test or commit.
- **Sensitive findings.** If you find a security problem in this repo or in a dependency, tell the maintainer first, in private (see `SECURITY.md`). Do not write exploit detail into tracked files.
- **Names.** "Tor" never appears in a crate, binary, image, service or account name. `scripts/check-names.sh` checks this. Do not use the onion logo.

## How to work

- **One phase at a time.** Finish every task and every "done when" check of the active phase before starting the next. Do not build later-phase features early.
- **Minimal edits.** Build what the task says. No extra features, abstractions or error handling beyond the task and the invariants.
- **Tests come with the code.** Every task names its check. Unit tests are table-driven and need no network. Anything that needs a peer uses a local fake (fake SOCKS5 server, hostile HTTP server).
- **Known-false cases.** A validator, scanner, matcher or gate is not done until it is shown to reject inputs that must fail.
- **Controls.** When a task implements a control, add its test name to `compliance/controls.toml` and set it to `enforced`. Raise `current_phase` only when every control of that phase is enforced.
- **Docs match code.** Update the doc in the same change that alters behavior. Tool descriptions must match runtime behavior exactly, including read-only and idempotency marks.
- **No stubs.** Do not merge placeholder functions, `todo!()` or commented-out code. If something cannot be finished, leave it out and record why in `plans/STATUS.md`.
- **Verified claims only.** Write "verified" in `plans/STATUS.md` only for something a command in your session showed. Otherwise write "not checked".
- **Plan changes.** If the plan is wrong or unbuildable, do not patch around it. Record the problem and your proposed change in `plans/STATUS.md` under Blockers and stop that task. Design changes need the owner.
- **Stuck.** After 3 failed attempts on one check, stop. Record what you tried and what blocks you.

## Git and PRs

- Never push to `main`. Every change goes through a branch and a pull request.
- Branch names: `phase-N/short-topic`, or `chore/…`, `fix/…`, `docs/…`.
- Commit format: `type(scope): subject`. Types: `feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `ci`. Scope is a crate or area: `core`, `net`, `server`, `docker`, `ci`, `plans`.
- One logical change per PR. Keep PRs reviewable: aim for under 600 changed lines.
- Before merging: read every review comment and bot finding, fix or answer each one. Do not merge your own PR without the owner's say.
- CI must be green: jobs `rust`, `policy`, `deny`.

## Writing style

Applies to docs, comments, commit messages and PR text.

- Short sentences, plain words. State the point first.
- Tables and short lists over paragraphs.
- No em dashes. No filler. No buzzwords.
- Document what the code does now. No version numbers, counts or line numbers that will go stale.
- Comments say why, not what.

## Testing levels

| Level | Where | Network | Gate |
|---|---|---|---|
| Unit | `crates/*/src`, `#[cfg(test)]` | none | every PR |
| Integration | `crates/*/tests` with fakes from `crates/testkit` | loopback only | every PR |
| Container | `tests/leak/`, `tests/container/`, shell scripts over compose | Docker networks only | release, and locally in phases 1 and 2 |
| Live | `tests/live/`, opt-in with `ONION_LIVE=1` | Tor, only the sites named under "Tor traffic" above | manual and local, never a PR gate |
| Agent | `tests/agent/`, `crates/server/tests/agent_rig.rs` | Loopback only, plus the model API of the `claude` CLI. No Tor. | opt-in with `ONION_AGENT=1`, costs tokens, never a PR gate. The offline scoring tests run in `make verify`. |

GitHub-hosted CI runs no Tor traffic. See `plans/DECISIONS.md`.

## Reference

| File | When to read |
|---|---|
| `plans/ONION_RESEARCHER_PLAN.md` | Any design question. Section numbers are cited everywhere. |
| `plans/IMPLEMENTATION.md` | What to build next and how it is checked |
| `plans/DECISIONS.md` | Before choosing between options |
| `plans/STATUS.md` | At the start and end of every session |
| `compliance/controls.toml` | When a task touches a security or compliance control |
| `tests/README.md` | Before adding a fixture or a live test |
| `SECURITY.md` | When you find a vulnerability |
