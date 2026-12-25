//! Pure logic for `onion-researcher-mcp`.
//!
//! Rules for this crate (enforced by review and by `scripts/check-banned-deps.sh`):
//!
//! - No I/O, no sockets, no file access, no clock reads. Callers pass data and time in.
//! - Every function is deterministic and safe to fuzz.
//! - No dependency that can open a network connection. `aws-lc-rs` is here for signature checks and hashes only, never for randomness or keys.
//!
//! Built modules:
//!
//! | Module | Purpose | Plan section |
//! |---|---|---|
//! | `address` | v3 onion parsing, checksum, lookalike check | 7.2, 13.1 |
//! | `url` | `http` and `https` request URLs with a valid onion host | 7.2 |
//! | `verify` | offline `onion_verify` checks: syntax, checksum, allowlist, lookalike. The `Level` of the summary | 13.1 |
//! | `openpgp` | verify only: armored public keys, one cleartext signature, key expiry and revocation from verified self signatures. `aws-lc-rs` does the maths | 13.1 |
//! | `omg` | the three OMG files judged against a clock and the operator's pins: canary freshness, signed mirror list, key continuity, the levels `self_consistent` and `pinned_match` | 13.1 |
//! | `mirrors` | which signed mirrors to fetch (a cap), and the comparison of their OMG files (same key, same canonical list, fresh canary) and of the wallets and emails on their root pages, with the verdicts `consistent`, `inconsistent`, `partial` and `no_mirrors`. `mirrors::groups`: the hosts a clean check proves to be signed mirrors, kept as one group id each | 13.1, 13.4 |
//! | `budget` | session counters for the `policy.toml` budgets | 8.1 |
//! | `approval` | the question a person sees before an unlisted host, built from facts only, and the reading of the reply | 8.1, 9.1 |
//! | `denylist` | Ahmia abuse hash list: strict parser, host and parent match, snapshot age, refusal | 8.1 |
//! | `staleness` | build age: ok, warn at 90 days, refuse at 180 days unless overridden | 18 |
//! | `selfcheck` | judges `/proc` text, the canary answer and the Tor health for the startup self-check | 18 |
//! | `redact` | redaction of secrets, cards, IDs, phones, addresses, emails and special-category sentences at `strict`, `standard` or `off` | 15 |
//! | `catalog` | catalog import parsers: Markdown tables, CSV, address list, onion list HTML. Candidates only, never permission | 10.3 |
//! | `engine` | search engine description, request builder, result types, the Ahmia and VormWeb parsers | 10.1 |
//! | `federation` | fan-out plan, circuit breaker, cleaning, rank fusion, mirror collapse, coverage records | 10.1, 11.3 |
//! | `search` | verdict of a search (results, nothing found, could not look) and the denylist drop on engine hits | 8.1, 11.3 |
//! | `indicators` | validated onion, crypto, email, PGP, hash, IPv4, CVE and domain indicators from sanitized text | 17 |
//! | `matcher` | deterministic term matchers (exact, word boundary, normalized, bounded fuzzy) with confidence and reasons, one page at a time | 11, 11.2 |
//! | `finding` | the finding record of a hunt: ids, host hash, grade, match, sanitized excerpt of 280 characters at most, checks, assessment, TLP, suggested severity, next check, stable JSON | 11.2 |
//! | `coverage` | `HuntCoverage`: sources and engines tried, answered and failed with typed reasons, parser warnings, and the verdict that keeps "nothing found" apart from "could not look" | 11.3 |
//! | `grading` | source reliability (`B` to `F`) and item credibility (`2` to `6`) from measured facts, never `A` or `1`. `grading::independence`: sources that share an operator signal, or are proven signed mirrors, count as one. `grading::claims`: a claim becomes `supported`, `contradicted`, `unverified` or `unverifiable` with the checks that ran | 13.2, 13.3, 13.4 |
//! | `engagement` | `engagement.toml` parser, scope, expiry, subject ids, hunt modes and intents, fixed limits, remote-term rule | 8.2, 8.3, 10.5, 11 |
//! | `hunt` | what one hunt does with one page: terms by mode, person co-occurrence, excerpt rules, injection withholding | 8.3, 9.5, 11 |
//! | `injection` | rule-based injection scanner: signals, score, verdict, and withholding of hostile spans | 9.5 |
//! | `index` | local keyword index of sanitized text: words only, AND query with `site:` and date filters, integer ranking in a fixed order, hard size caps | 10.4 |
//! | `index_feed` | what a monitor run adds to the local index: one document per page version, keyed by a keyed hash of the source and the text hash, with counts of what was added, known, refused and over a cap | 10.4 |
//! | `privacy` | the query privacy ladder: classes of terms, how far each may travel (local, catalog, remote), cutting a term list, refusing a typed query that holds a protected term | 10.5, 9.3 |
//! | `diff` | two-level diff of a monitored page: page content hash, then new, changed and removed items as keyed hashes | 12 |
//! | `monitor` | one monitor run as a pure function: scope checks, per-source effects, changes, coverage | 12 |
//! | `retention` | when watcher data expires, the expiry record, the outbox lines that go, and whether the clock may be trusted to delete | 14 |
//! | `schedule` | the watcher's scheduler as a pure function: jitter, gaps between runs and between requests to one host, a rolling daily budget, no burst catch-up after downtime | 12 |
//! | `cert` | facts of the X.509 certificates an `https://` onion service presents (strict bounded DER reader, no signature or chain check) and the report built from them | 13.1 |
//! | `state` | watcher state records: per-engagement keys, hash-chained log of authenticated encrypted records, tamper checks | 12 |
//! | `evidence` | the evidence record of one fetch: hashes, headers, versions, a second fetch, and the canonical bytes a signature covers | 13.5 |
//! | `change` | line sketches of fetched text and the line counts between two of them, for `if_changed_from` | 13.5 |
//! | `next_step` | the one table that maps every status and reason code to a fixed `next_step` of a refusal or error result | 17 |
//!
//! Planned modules, in build order (see `plans/IMPLEMENTATION.md`):
//!
//! | Module | Purpose | Plan section |
//! |---|---|---|
//! | `proxy_addr` | the one address the server may dial | 7.1 |
//! | `route` | judges a route table text for a default route | 18 |
//! | `stats` | percentiles for the self-test | 21 |
//! | `present` | extract, sanitize, page and frame a fetched body for the model | 7.4, 9 |
//! | `policy` | access modes, allowlist, budgets, per-request decision (done). Denylist and approvals are other layers | 8.1 |
//! | `policy` | access modes, allowlist, denylist, budgets | 8.1 |
//! | `sanitize` | output sanitizer for all network-derived strings (built) | 9.4 |
//! | `outbound` | outbound scanner for URL paths, queries and search text (built) | 9.3 |
//! | `extract` | HTML to text, link list, indicator extraction | 7.4, 17 |
//! | `frame` | untrusted markers with a caller-supplied nonce, paging, passage match | 9.1, 9.6 |
//! | `engagement` | engagement scope, expiry, fixed limits | 8.2, 8.3 |
//! | `grading` | source grades, independence, claim assessment | 13 |
//! | `matchers` | deterministic hunt matchers | 11 |
//! | `status` | the status of a request, one value each | 17 |
//! | `audit` | hash-chained audit events | 14 |

pub mod address;
pub mod approval;
pub mod audit;
pub mod budget;
pub mod catalog;
pub mod cert;
pub mod change;
pub mod coverage;
pub mod denylist;
pub mod diff;
pub mod engagement;
pub mod engine;
pub mod evidence;
pub mod extract;
pub mod federation;
pub mod finding;
pub mod frame;
pub mod grading;
pub mod hunt;
pub mod index;
pub mod index_feed;
pub mod indicators;
pub mod injection;
mod json;
pub mod matcher;
pub mod mirrors;
pub mod monitor;
pub mod monitor_history;
pub mod monitor_view;
pub mod monitors_file;
pub mod next_step;
pub mod omg;
pub mod openpgp;
pub mod outbound;
pub mod pageparse;
pub mod policy;
pub mod present;
pub mod privacy;
pub mod proxy_addr;
pub mod redact;
pub mod report;
pub mod retention;
pub mod route;
pub mod runlog;
pub mod sanitize;
pub mod schedule;
pub mod search;
pub mod selfcheck;
pub mod staleness;
pub mod state;
pub mod stats;
pub mod status;
#[cfg(test)]
mod test_time;
pub mod url;
pub mod verify;
