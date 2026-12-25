# Decisions

Settled choices and working defaults for open ones. Check here before choosing between options.

- A **settled** decision is not reopened by a coding agent. If one looks wrong, record why in `STATUS.md` under Blockers and stop that task.
- An **open** decision has a working default. Build to the default. Do not build past the limit the default names.
- New decisions get the next ID or a dated row in the Log. Do not delete a row: mark it superseded and link the new one.
- A row holds the decision and the reason. Keep it short.

## Settled

| ID | Decision | Choice | Why |
|---|---|---|---|
| S-1 | Name | Repo `onion-researcher-mcp`, display name "Onion Researcher", tool prefix `onion_` | Says what it does. Keeps the Tor mark out of every name, as the Tor Project trademark policy asks. |
| S-2 | Shape | Sibling MCP server in its own repo, installed as its own plugin. No shared code or state with `web-researcher-mcp`. | Optional for users. A fault here cannot reach the clearnet server. |
| S-3 | Language | Rust | Memory safety, a static binary with no runtime, strict lints |
| S-4 | Tor client | The `arti` binary in its own container, reached over SOCKS5. No `arti-*` or `tor-*` crate is linked. | Smallest trust base in our process. Arti can be upgraded without a rebuild of the server. |
| S-5 | Runtime | Docker only. No bare-metal mode. | The network isolation is the main safety property, and it lives in the compose file. |
| S-6 | Transport | MCP over stdio only. No HTTP listener, no published port. | Nothing to reach from the network |
| S-7 | Monitors | A headless `watch` container collects and is the only writer of state. The MCP server reads. No model in the collection loop. | Runs without an open session. Keeps fresh hostile content away from a model. |
| S-8 | Hunts | Run only inside a declared engagement with named subjects. The agent may add a session subject with a reason, tagged `agent_declared` (Log, 2026-12-16). | Accountability and scope |
| S-9 | `person_exposure` | Ships, with the gates in plan §8.2 and §11 and the fixed limits in §8.3. No approval prompt per run, every run tagged `person_run` (Log, 2026-12-16). | Owner decision |
| S-10 | Unfiltered engines | Torch and the other unfiltered engines ship as opt-in per engine. Ahmia is the only default. | Owner decision |
| S-11 | Matching, grading, reports | Deterministic server code. The server never calls a model. | Repeatable results. No injection path into findings. |
| S-12 | Compliance stance | Build as if inside a high-risk AI system. Ship controls and evidence. Claim no certification. | Honest and checkable |
| S-13 | Git flow | Branch and pull request for every change. No direct push to `main`. | Owner rule |
| S-14 | Sensitive detail | No exploit detail, notes about a specific unfixed weakness, or secrets in tracked files, issues or pull requests. Report and track them with GitHub private vulnerability reporting (draft security advisories). Stated design limits (plan §8.4 and §26) are not covered by this rule: they are meant to be published. | The repo is public |

## Open, with working defaults

| ID | Question | Working default | Limit |
|---|---|---|---|
| O-1 | Ship the `open` access mode? | Built behind an explicit policy flag. Off by default. Startup warning when on. | Never the default. No test or example enables it against the live network. |
| O-2 | Clearnet attestation (plan §13.6)? | Closed: not built in the server, guided outside (`docs/outside-verification.md`). | The server gets no exit path. Do not build P6-5. |
| O-3 | `vanguards`: `full` or `lite`? | `full`, as set in `docker/arti/arti.toml`. | Judge on `selftest --repeat 20 --fresh` runs, where each fetch builds new circuits. If p95 total time with `full` is over 30 s, or more than twice the `lite` value, ask the owner. Do not switch on your own. |
| O-4 | Refuse to run when the build is stale? | Warn at 90 days, refuse at 180 days, with an operator override in `policy.toml`. | Task P2-22, control CTR-05. |
| O-5 | Live Tor tests in CI? | None on GitHub-hosted runners. Live tests run locally and are opt-in with `ONION_LIVE=1`. | Revisit when a self-hosted runner exists. |
| O-6 | State encryption primitives? | Closed: XChaCha20-Poly1305 and HKDF-SHA256 from RustCrypto (Log, 2026-12-08). | Never hand-roll crypto. |
| O-7 | TLS crypto provider for `rustls`? | Closed: `aws-lc-rs` (Log, 2026-12-08). | No `ring`, `native-tls` or `openssl`. |
| O-8 | License | Closed: MIT, matching the sibling project. | |
| O-9 | Repo visibility | Closed: public from 0.17.0. | |
| O-10 | Reference site for the live OMG test? | Closed: no lawful public reference host with a current signed mirror list exists, and the owner will not host one. Three lawful public indexes are pinned instead. The signed positive path is covered offline by synthetic signed fixtures. `ONION_O10_REF` is an opt-in for an operator with their own host. See `tests/live/O10_RESEARCH.md`. | The bar stays: lawful, well-known, signed list or a verifiable `Onion-Location` relationship. |
| O-11 | Replace the hand-written rules of `core::extract` with an HTML tree builder (`html5ever` fed by our scanner)? | Keep the current rules for now. A tree builder is recommended later. | A new crate needs invariants 12 and 13. Do not start it without the owner. |

## Log

Newest first. "Owner decision" means the project owner chose it.

### Build, release and containers

| Date | Decision | Why |
|---|---|---|
| 2026-12-25 | Arti is built with `docker/arti/Cargo.lock`: the lock inside the Arti crate plus patch updates, used with `--locked`. `docker/arti/lock-changes.txt` names every changed line, `scripts/check-arti-lock.py` fails on any other difference and when `ARTI_VERSION` moves without a new lock, and the image build checks the published lock against the recorded hash. Ignored advisories have their reason in `docker/arti/deny.toml`. When a new Arti ships a clean lock, drop ours. | Owner decision: patch updates, not ignored advisories. |
| 2026-12-25 | Release supply chain: `compose.release.yaml` is signed like the seccomp profiles. A signature passes only from `release.yml` of this repository on the tag under check. Both binaries are built with `cargo auditable`. Both images hold `/licenses`, written by `docker/licenses/collect.sh`; a crate with no licence file needs a line in `docker/licenses/no-licence-file.txt`. `advisories.yml` runs cargo-deny advisories weekly. | A scratch image with a static binary has an SBOM with no crate. A signature from any workflow of the repository is too loose. |
| 2026-12-19 | gVisor uses its own Docker runtime, `runsc-uds`, with `--host-uds=open`. `compose.gvisor.yaml` sets it for `mcp` and `watch` only. `net` and `arti` stay on the default runtime, and `--host-uds=all` is forbidden. `check-compose.py` and `check-nested.py` enforce the name. Owner decision. | The flag applies to every container on a runtime. A runtime of its own leaves other gVisor workloads unchanged. |
| 2026-12-16 | Optional local CA for image builds behind a TLS-intercepting proxy: `docker/extra-ca/*.crt` (gitignored) is installed in the build stage of both Dockerfiles. With no cert, nothing changes. Nothing from the folder reaches the final images, and a gate fails if git tracks a file there. | Such a proxy breaks `make images`. The whole build stage then trusts the CA, so the proxy can read and change build traffic; crates stay checked by `Cargo.lock`. |
| 2026-12-14 | The `arti` image is `scratch` with a static-pie musl binary, and so is the `mcp` image. `docker/arti/musl-pie-gcc` and a musl specs file give static-pie on `aarch64`. The build and `check-image.py` fail on a non-PIE binary or one with an interpreter. The image holds a two-line `passwd` and `group`, because Arti's permission check needs a user database. | Smaller image with no libc, loader or shell. A non-PIE static binary would lose address randomization. |
| 2026-12-14 | All four seccomp profiles allow `clock_gettime`, and `check-seccomp.py` requires it. | A host whose clocksource has no vDSO path (for example `hpet`) makes the real call, and Arti panics at start. gVisor needs it too. |
| 2026-12-14 | `tests/container/nested.sh` starts `arti` and `net` and waits for `net` to be healthy. Rootless nested on Ubuntu 24.04 needs `kernel.apparmor_restrict_unprivileged_userns=0` on the host, and the script does not set it. | `mcp` reaches the network only through `net`. |
| 2026-12-12 | Container hardening gates in `check-compose.py`, each with a known-false case: allowed keys and exact mounts per service, only `no-new-privileges` and one seccomp profile in `security_opt`, no swap, bounded `nofile`, pids, memory and CPU, size-capped logs and tmpfs, and a `net` health check. Not built: `depends_on` health gates (Arti down must stay a typed exit 77), an `arti` health check (no shell), a custom AppArmor profile. | A compose change must not be able to loosen the containers. |
| 2026-12-12 | Split fetcher: `mcp` and `watch` have `network_mode: none`. A `net` service does the fetching and is reached over a Unix socket in the `net-run` volume, one connection and one framed message each way (`crates/net/src/wire.rs`). `net` takes a typed request, re-parses the URL, sends only `GET` or `HEAD` with fixed headers, and can only lower caps. Policy, budgets, approvals, sanitizer and audit stay in `mcp`. `net` runs the `mcp` image. Invariants 1, 5 and 10 of `AGENTS.md` are worded for this. Owner decision. | A byte relay would let a compromised `mcp` ask Arti for any host. Accepted risk: no fairness between sessions (`docs/limits.md`). |
| 2026-12-10 | gVisor override runs `mcp` and `watch` under `runsc`; `arti` stays on `runc`. Rootless rules are checks in `check-compose.py` (CTR-08) only. | Arti's process hardening cannot check for a tracer under gVisor. |
| 2026-12-10 | In-process file sandbox with the `landlock` crate, Linux only, in `mcp` only: `ReadFile` and `ReadDir` under the config folder, state folder, key files, denylist, `/proc`, `/sys` and `/dev`. Best effort by default; `ONION_SANDBOX_REQUIRE=1` stops the start when it is not enforced. `make_bitflags!` is not used, and a gate rejects it. | It holds the `unsafe` for the syscalls, so our crates stay unsafe-free. The macro expands to `unsafe` in the caller, which `forbid(unsafe_code)` does not see. |
| 2026-12-10 | Fuzzing: `cargo-fuzz` with a pinned `libfuzzer-sys`, in `fuzz/` with its own workspace, lockfile, dated nightly and `deny.toml` (which also allows NCSA). Seeds are generated, not committed. Weekly and on request, never on a pull request. Pull requests only compile the targets. | The `unsafe` of `fuzz_target!` never meets the workspace lint. A security finding is reported privately first. |
| 2026-12-25 | Weekly fuzz run: the job log names only the failed target. Failing inputs are uploaded only encrypted to the certificate in `FUZZ_CRASH_CERT`, and are not kept without it. A separate `fuzz-alert.yml` opens the alert issue. | Logs and artifacts of a public repository are public, and a crash can be a security finding. `fuzz.yml` keeps no write permission. |
| 2026-12-09 | `watch` in compose: opt-in profile, the `mcp` image, its own seccomp profile `watch.json`, a named volume `state` that `mcp` mounts read-only, the root key as a compose secret that only `watch` gets, `restart: on-failure:5`. One writable mount per file, plus Arti's own volume. | Only `watch` writes. A plain `up` never needs a key. |
| 2026-12-08 | TLS provider: `aws-lc-rs`. Roots from `webpki-roots` (CDLA-Permissive-2.0). No session resumption. | `ring` is deprecated in `rustls` and had no recent release. |
| 2026-12-08 | The plugin declares the MCP server inline in `.claude-plugin/plugin.json`, not in a root `.mcp.json`. It runs `docker compose ... run --rm -T mcp` through `sh -c`. Config comes from `ONION_CONFIG_HOST_DIR`, default `~/.config/onion-researcher`. | A root `.mcp.json` would load in every coding session in this repo. Claude Code mangles nested defaults in plugin settings. Config survives plugin updates. |

### Network, policy and denylist

| Date | Decision | Why |
|---|---|---|
| 2026-12-23 | Default `budget.session.max_new_hosts` is 100. Owner decision. | With 20, the batch size of `onion_hunt`, a repeated hunt could not reach new hosts. |
| 2026-12-22 | The host can save the audit trail of `mcp` to a file with `ONION_AUDIT_LOG_DIR`, off by default. `scripts/save-audit.sh` stands in front of the compose command; only audit and chain head lines are saved, one file per session, mode 0600. Owner decision. | The plugin runs `run --rm`, so the trail was lost with the session. The server writes nothing (invariant 10). |
| 2026-12-22 | `mcp` keeps no container log by default. `ONION_MCP_LOG_DRIVER=json-file` or `local` keeps one with size caps. Owner decision. | A Docker log writes every tool result, page text included, to the host disk. |
| 2026-12-22 | No image holds the abuse denylist. The operator downloads it with `scripts/setup.sh` into `denylist/` in the config folder (`--from <file>` when the download is blocked). The server checks hash, lines and a floor at each start. Owner decision. | The list is not ours to redistribute, and it must be fresh. |
| 2026-12-22 | `denylist = "block"` with no usable list refuses every tool call. `tag` is unchanged. | `block` is an explicit opt-in, so it must fail closed. |
| 2026-12-19 | The denylist tags by default (`denylist = "tag"`): a listed host is read and every result about it says `denylisted: true`. `block` refuses it before any network call. A tagged source grades `E` at best and is never independent. The docs say that the list includes child abuse services and that reading such text can be an offence in some countries. Owner decision. | The server informs and tags. It does not refuse content it is asked to load; such sites are often the monitoring target. |
| 2026-12-12 | Tag mode details: the media ban, budgets, redaction, outbound holds and injection scanner stay. Only a result that passed the policy checks shows the tag. A bad `denylist` value stops the start. | A typo never turns the list off, and a tag never probes a host the operator did not allow. |
| 2026-12-15 | Audit lines of fetch, search and verify hold `attempts` (dials), and fetch lines also `redirects`. Numbers only, after `bytes`, and old trails still verify. AUD-07. | The budget charges per dial, and the trail must be able to agree with it. |
| 2026-12-15 | A retry pause that is as long as the time left returns the deadline failure at once. | A pause no dial can follow only lets the outer timeout drop the attempt count. |
| 2026-12-08 | `discover` approvals: elicitation in both protocol eras. The question is built from code facts only, the form defaults to `decline`, only an exact `approve` approves, and no answer is `approval_required`. `remember = false` covers only the calls that waited. Approvals are never persisted. `open` mode needs `allow_open_mode = true`, warns, and is never set by a shipped file (`check-open-mode.py`). | A person, not page text, widens what can be fetched. |
| 2026-12-08 | A missing, broken or small denylist never stops the start. In `strict`, allowlisted hosts still work; in `discover` and `open`, an unlisted host is refused (`denylist_untrusted`). Warnings `denylist_stale` (14 days) and `denylist_clock_skew`. `onion_verify` may answer `refused_denylist` for any address. | The list is public, so the membership answer leaks nothing. Unlisted hosts have no other guard. |
| 2026-12-08 | Outbound scanner: a base64 run of 40 or more (`A-Z a-z 0-9 + / =`, with mixed case and a digit) is refused when a 40 character window has at least 4.5 bits per character. `-` and `_` are not in the run. | Secrets cut by `/` into short tokens pass the other rules. With `-` and `_`, ordinary mixed-case paths were refused. |

### Scope, engagement and privacy

| Date | Decision | Why |
|---|---|---|
| 2026-12-18 | One exception to invariant 20 (owner decision of 2026-12-17): the `subject_declared` line carries `sealed`, an XChaCha20-Poly1305 copy of the declared values under a purpose key of the state key, bound to the session, subject and chain position. Only with a stable key (else `sealed_none`). `subjects promote` opens it for the operator. | The operator can turn a declared subject into a file subject without clear terms in any log. |
| 2026-12-16 | Agent-declared scope (owner decision, settled 2026-12-17): the agent may add a session subject through `declare` on `onion_hunt`, with a reason, inside `[agent_scope]` limits, tagged `agent_declared` everywhere. `person_exposure` runs with no prompt and is tagged `person_run`. A `person` may be declared by default. Reports show no note text, only its MAC. `onion_hunt` stays `readOnlyHint: true`. Invariant 18 of `AGENTS.md` holds the exception. Design: `AGENT_DECLARED_SCOPE.md`. | Expanding scope is part of research. The main defense is separating server text from scraped text, and budgets, policy and network limits still apply. |
| 2026-12-14 | Subject ids are assigned by the server: `s-` and 10 hex from HMAC over kind and terms, keyed from the state key (random per start without one, with a warning). The file `id` is a private label, never shown. `subjects` prints the ids for the operator. Owner decision. | The operator should not invent or keep ids, and a secret key stops a caller from confirming a guessed term. |
| 2026-12-13 | `onion_status` lists up to 50 subjects as `{id, kind, modes}`, no term. Unknown subject or mode refusals say `fix_arguments`. | An agent could not fix a call with an unknown id. |
| 2026-12-12 | A held query or fetch says one reason, `protected_term`, for every class; `engagement_invalid` stays separate. `onion_fetch` does not check its `query` argument, which is never sent. Owner decision. | The reply must not reveal the class of a term. |
| 2026-12-11 | `onion_fetch` checks the URL path, query string and every redirect hop against protected terms, with the `Remote` rule, also after up to three rounds of percent-decoding. A broken `engagement.toml` holds every fetch. Server-built URLs are not checked. | A site reads its URL. No file protects nothing. |
| 2026-12-11 | The privacy check reads a query with the word reader and the matcher, after the sanitizer. A text too large to scan counts as a hit. | The ladder holds at least what a hunt finds. |
| 2026-12-10 | `onion_search` holds, not refuses, a query with a protected term: the catalog answer stays and no engine is asked. A broken engagement file holds every remote query. | The catalogs send nothing off the host. |
| 2026-12-08 | Privacy ladder: destinations `Local`, `Catalog`, `Remote`. Open terms reach `Remote`; person and honeytoken terms reach `Catalog`, or `Remote` with `allow_remote_sensitive_terms`; `secret_leak` terms stay `Local`; fixed-limit intents reach nowhere. A term that contains a protected term is held back. Remote terms also pass the outbound scanner. | A term goes no further than its class needs. |
| 2026-12-08 | An id may not equal a term or hold a whole term of 4 or more characters, after folding case, accents and German spellings. | A hint against ids that reveal a target. Ids should mean nothing. |

### Search

| Date | Decision | Why |
|---|---|---|
| 2026-12-24 | Ahmia is searched and is on by default outside `strict` (`[search] disabled = ["ahmia"]` turns it off). It counts as a passed engine for the product and for live tests. The server sends the search form as a browser does, never requests Ahmia's redirect page, and reads Ahmia's help page as `refused`. Owner decision, made knowing that Ahmia's terms forbid scraping without permission and `robots.txt` disallows `/search/`. No permission was asked. | Ahmia is the filtered, best-known onion index. |
| 2026-12-08 | Superseded by 2026-12-24: Ahmia not searched without permission. VormWeb is an opt-in engine. | |
| 2026-12-08 | `onion_search`: `[search]` table, each engine listed and acknowledged, a deadline and a breaker per engine. Off in `strict`. Engines are asked only when no catalog entry matched or the call sets `remote: true`. `local_only` never asks. Denylisted hits are dropped before the merge. Titles and snippets only in the framed `text`. | A query that a catalog answers does not need to leave the host. |
| 2026-12-08 | `coverage.remote` is `not_asked`, `all_read`, `partly_read` or `none_read`. A search that asks no engine is free. A catalog with no accepted entry is failed. One row per host and path. At most 250000 catalog entries. | "Nothing found" must mean that something was read. |

### Page text, redaction and the frame

| Date | Decision | Why |
|---|---|---|
| 2026-12-13 | A string from the network is a value of a closed type or one `UNTRUSTED_CONTENT` block, in every tool, resource and outbox line. `onion_fetch` `url` is the origin and `path_sha256` hashes the path. The evidence `url` is one block, catalog tags of a host are one block, and `extract` email and domain values are one block each. Owner decision. | Page text must never sit outside a marker. |
| 2026-12-12 | `title`, link `text`, link `path`, `content_type`, search `path` and outbox fields are blocks with the nonce of the call. The evidence record holds no free text: unknown header values are dropped and listed in `headers_dropped`. Owner decision. | The record is signed, so it cannot be framed in place. |
| 2026-12-09 | Each hunt excerpt is its own block inside `excerpt.text`, one nonce per call. | The finding stays a self-contained record. |
| 2026-12-09 | Injection scanner: spaced letters are joined only when the result holds a rule word of 3 letters or more. Plain nouns near a link are a hint, secret nouns stay strong. | A download page tripped the scanner. |
| 2026-12-08 | A redaction level in the policy is a floor; `off` needs `allow_unredacted = true`. The query of `onion_fetch` matches the redacted text. `extract` reads the redacted text before the blob stage. | A query must not test whether a secret is on a page. |
| 2026-12-08 | Redaction: `standard` keeps parts (first 6 and last 4 card digits, `j***@domain`), `strict` replaces the span; `special` withholds the sentence. A weak secret label needs a value that looks like one. The published miss rate over all forms is not a real-world estimate. | Keep enough to act on, without the value. |

### Tools and MCP

| Date | Decision | Why |
|---|---|---|
| 2026-12-24 | A hunt call stops after `[budget.hunt] deadline_secs` (30 to 3600, default 90). No tool argument. A cut or unstarted source counts as not tried and stays in front; one that was cut although it started with the first reads moves behind. `watch` and `onion_verify` are not cut. Owner decision. | Slow and dead sources made calls take minutes. |
| 2026-12-24 | `onion_hunt` reads up to 3 sources at once, shared by all hunts of the session. Results, audit lines and the report stay in source order. A source starts beside another only when the budget covers each. Reads are polled in the call task, so a cancel drops them. Owner decision. | One at a time took too long with dead sources; 4 made fetches beside a hunt fail. |
| 2026-12-22 | A repeated `onion_hunt` reads the next batch of 20 sources; `sources: "same"` reads the last one. Every answered source moves to the back, so no source can stop the list. A list over 20 sources never gives `nothing_found`. Owner decision (next batch by default). | A list longer than one batch must be covered. |
| 2026-12-19 | No separate `denylist_source` field: the existing tags are the source statement. | It cost tool-list bytes that the scanner fields needed. |
| 2026-12-13 | MCP 2026-07-28: argument errors are tool results (`invalid_arguments`, `fix_arguments`). `notifications/cancelled` stops the work and charges it as a failed call. `resources/list` never changes. Fixed text for malformed requests and unknown methods. A request line is at most 256 KiB, a repeated key takes the last value, and every line is read one way. Cache hints only on the static lists. Approval replies with extra keys are a decline. `rmcp` errors that echo values are rewritten. | Follow the standard in the safest way, with no request text echoed. |
| 2026-12-13 | Short tool descriptions, the long text in `docs/tool-reference.md`, one `next_step` table in `core::next_step`, mode and intent codes as patterns, one example per input. Three static resources and five workflow prompts. The analyst agent gets every `onion_*` tool and no other. | Best value per byte for agents, with the safety rules still visible. |
| 2026-12-12 | `onion_verify` with `checks: ["mirrors"]` can prove a signed mirror group (all mirrors fetched and passed, no divergence). Hunts count the group as one source. Kept in memory, at most 64 groups. | Signed mirrors must not look like independent confirmation. Unproven sets stay separate. |
| 2026-12-10 | Mirror check: opt-in, a mirror is dialed only if `policy.toml` lists it or a person approved it (every mode), at most 4, one level, one try each. It never raises a level. Wallets and emails that differ are a clone signal. Owner decision on who may be dialed. | A hostile list must not make the server dial anything. |
| 2026-12-10 | OMG checks use a verify-only OpenPGP reader in `core::openpgp` (RFC 9580, v4 only, RSA and Ed25519, SHA-2) on `aws-lc-rs`. No PGP crate. Pins come from `policy.toml`. Levels `invalid`, `unverified`, `self_consistent`, `pinned_match`. A weak-hash revocation or expiry still narrows. A partly pinned signer set is `unverified`. | The PGP crates pull in far more code, including a crate with a timing advisory. |
| 2026-12-10 | Evidence records: opt-in on `onion_fetch`, Ed25519 signed over a fixed line format when `evidence.key` exists, verified by `evidence-verify`. The raw body is a resource only at redaction level `off`. `if_changed_from` compares after a full fetch. | No conditional headers (invariant 21), and no bypass of redaction. |
| 2026-12-10 | Local index: `[watch] local_index`, off by default. Written only by `watch`, sealed, replaced by rename. A failed save never fails the run. | It holds page words. |
| 2026-12-09 | HTTPS certificate report: opt-in `checks: ["https_certificate"]`. A recording verifier keeps the chain and verdict, still checks TLS signatures, and sends nothing after the handshake. Own DER reader in `core::cert`. The level does not rise. | It reads an untrusted chain without trusting it. |
| 2026-12-09 | `onion_report` reads the session lines in memory or `audit-trail.log` in the config folder, with no path argument. It shows codes, counts, hashes and ids only, checks the chain first and says `intact`, `intact_unanchored`, `incomplete` or `damaged`. | A model must not name a file, and page text must not reach a report. |
| 2026-12-09 | STIX 2.1 export: identity, report, grouping and notes, no `indicator` or `observed-data`. UUID v5 ids with a SHA-1 written in `core::report::stix::id`. Official TLP 2.0 markings, at least amber. Checked by `check_bundle`, at most 256 KiB. | The trail holds no observable. Repeatable ids without a new crate. |
| 2026-12-09 | One static prompt per hunt mode, hash pinned in `prompts.sha256`, not in the tool manifest hash. | A prompt change is not a tool change. |

### Hunt modes

| Date | Decision | Why |
|---|---|---|
| 2026-12-11 | `ioc_pivot` reads pages with `core::indicators` and compares normalized values; emails are read before redaction and shown masked; SHA-256 and Monero values are not matchable; link targets are read apart. All catalog hosts. | Written forms of one value must match, with no partial match. |
| 2026-12-11 | `actor_profile` matches handles exactly, takes operator-listed aliases only, and reports nearby identifiers as signals, never values. | No identity resolution. |
| 2026-12-11 | `access_broker_watch` needs an access word and a sale word within 400 bytes of a name or domain. | Either alone gives many false findings. |
| 2026-12-09 | `secret_leak` and `payment_fraud` match on the page before redaction, in memory, and every excerpt is masked and checked again; payment excerpts show every digit as `#` except the owned prefix. `vuln_chatter` needs an exploit or sale word nearby. `source_health` flags seizure banners and canaries older than 90 days; changed mirrors belong to `watch`. | Excerpts fail closed. A mention alone is not a finding. |
| 2026-12-08 | `onion_hunt`: `nothing_found` only when every source was tried and read in full, else `partly_read` or `could_not_look`. Sources are catalog root pages, no engine, no link followed. `credential_exposure` matches before redaction in memory. Flagged text is withheld from excerpts. Person excerpts mask every email address. | No false "all clear". |

### Watch and state

| Date | Decision | Why |
|---|---|---|
| 2026-12-22 | `retention_days` is enforced: each run trims old index documents and outbox lines, and an engagement state goes after `expires` plus `retention_days`. Deletion needs a sealed `expiry` record, a recent canary pass and an unchanged `engagement.toml`, and holds 24 hours on a new record. A purge renames the folder first. Owner decision. | Never delete on a doubt. |
| 2026-12-21 | The local index file cap is 96 MiB. | Index and catalogs together must fit the 512 MiB container. |
| 2026-12-20 | `mcp` keeps a read-only copy of the state key and reads the sealed index; `onion_search` returns hosts only, and an index answer keeps the query from the engines. One load at a time, no cache. Owner decision. | Tamper checks stay, and no new key design is needed. `mcp` can decrypt the state but not write it. |
| 2026-12-20 | The index evicts the oldest documents when full, at most 4 rounds of one sixteenth per page. | A full index must take new pages without a page draining it. |
| 2026-12-09 | Local index: in-house inverted index in `core::index`, AND queries, integer ranking, hard caps, a binary snapshot with a checksum, sealed. `tantivy` rejected. | `tantivy` adds over 100 packages, a thread pool and unsafe code. |
| 2026-12-09 | `onion_monitor_findings` is read only, reads the run log with the key from the config folder, caps at 50 runs and 500 events, and shows no page text. A monitor is overdue after interval, jitter and grace. | A view of hashes needs no framing. |
| 2026-12-09 | `watch`: commands `watch`, `watch --once <id>`, `watch purge <id>`; a start record before the first fetch; a cut page is never a removal; outbox before state; when every source fails on a session budget the loop exits 5 and compose restarts it. | A crash keeps the last whole state, and a restart gives a new budget. |
| 2026-12-09 | `monitors.toml`: bounded intervals, jitter always on, daily request budget, host gap, up to 20 listed sources per monitor, three generic parsers over sanitized text. | A monitor never adds hosts or follows links. |
| 2026-12-08 | Scheduler: fixed floors and ceilings, a rolling 24 hour budget window, a keyed shift per run, one run after downtime. | Fixed times are a fingerprint. |
| 2026-12-08 | Monitor run and diff: a source is down after 2 site failures, failures on this side change nothing, a degraded or empty parse is never a removal, items are keyed hashes, duplicate keys are refused, order is not a change. | No false removals or flapping. |
| 2026-12-08 | State store: XChaCha20-Poly1305 and HKDF-SHA256 per engagement with a random salt; purge deletes salt and log. Hash-chained records; a torn tail or damaged salt fails closed; links and world-writable key files are refused. No log rotation. The `chacha20poly1305` review covers an older version, not XChaCha20; `hkdf` states no audit. | A 24-byte nonce survives a volume restore. Losing the salt destroys the data. |

### Testing and live traffic

| Date | Decision | Why |
|---|---|---|
| 2026-12-21 | The `facebook.com` onion pin is dropped. `tls_onion` expects exactly `bbc.com`, `proton.me`, `tor.cloudflare-dns.com`. Owner decision. | It was never reachable, and its only source was Wikipedia. |
| 2026-12-20 | Https onion pins for one TLS certificate check each (`onion_verify` `https_certificate`, port 443, no request after the handshake, at most two repeats). Only `tls_onion` uses them. `tp_list.load_extra_pins` refuses a bad checksum. Owner decision. | The certificate check was never run against a real https onion service. |
| 2026-12-14 | An agent may research and write untrusted live sources to the gitignored operator files when the user asks (`AGENTS.md`, "Untrusted sources"). Without that ask it picks none. The hosts are never in a tracked file. Owner decision. | The user can ask for it, and the addresses still stay out of the repo. |
| 2026-12-14 | The two O-10 index pins (`onion.debian.org`, `securedrop.org`) carry `owner:2026-12-14`. | Owner approval. |
| 2026-12-14 | The untrusted suite compares two runs by status, class, field set and size class, not by host hash or exact text. A source never read is `blocked`. The frame check leaves out only provably static server sentences. | Pages change a little between sessions. |
| 2026-12-12 | Live tests may contact real untrusted sources that the operator lists in `config/untrusted-live.toml`. Artifacts hold only keyed host hashes, counts and codes. Owner decision. | The product looks for names in untrusted sources, so synthetic fixtures are not enough. |
| 2026-12-12 | O-10: three lawful public indexes with an `Onion-Location` relationship are pinned with date, source and approval. An index is trusted only when its onion copy equals the https copy. `ONION_O10_REF` is the opt-in positive OMG path. | No lawful public site has a current signed mirror list. |
| 2026-12-13 | Rig scenarios t1 to t12 test tool choice and error recovery; `t11` accepts a declined or unavailable approval, `t12` accepts recovery or asking, both saying the ids differ. | Scored by deterministic code; the model run is opt-in. |
| 2026-12-07 | S-1 to S-14 and O-1 to O-10 recorded at scaffold time. | |
