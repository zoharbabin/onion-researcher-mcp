# Policy

`policy.toml` says what may be fetched. Template: [`examples/policy.example.toml`](../../examples/policy.example.toml). Task page: [allow hosts](../how-to/allow-hosts.md).

## Modes

| Mode | Host not on your allowlist | Allowlisted host |
|---|---|---|
| `strict` (default) | Refused: `refused_policy`, reason `host_not_allowed` | Fetched |
| `discover` | A person is asked once per host (see [Approving a host](#approving-a-host-discover-mode)). No answer path: `approval_required`. | Fetched |
| `open` | Fetched, if it is a valid v3 address. Needs `allow_open_mode = true` in the file, or the start fails. | Fetched |

- `onion_search` is off in `strict`: it answers `refused_policy`, reason `search_off_in_strict`, and makes no connection. It runs in `discover` and `open`. See [Search engines](search.md#search-engines).
- **`open` needs `allow_open_mode = true`**, or the start fails (exit code 78).
  - The server prints a warning to stderr at start, writes one audit event (reason `open_mode_on`, no address), and `onion_status` shows `policy.mode: open` and `policy.warnings: ["open_mode_on"]`.
- **Nothing we ship turns `open` on.**
  - `make verify` runs `scripts/check-open-mode.py`.
  - It parses the TOML and JSON files and the fenced `toml` and `json` blocks, and scans YAML, shell and other text, in README.md, docs/, examples/, .claude-plugin/, agents/, compose*.yaml, docker/, tests/ and .github/.
  - It fails if one sets `mode = "open"` or `allow_open_mode = true`.
  - Rust test files are not read: the stdio tests start `open` mode only against a fake origin.
- **A denylist that is `untrusted` or missing** (in `discover` and `open`).
  - In `discover` and `open`, while the denylist is `untrusted` or missing, every host that is not on your allowlist is refused before any connection: `refused_policy`, reason `denylist_untrusted`.
  - This holds for redirect targets too.
  - In `tag` mode (the default) allowlisted hosts still work, with a warning.
  - With `denylist = "block"` every host is refused.
- **`onion_verify`.**
  - Without `checks`, `onion_verify` makes no connection, so it has nothing to refuse.
  - With `checks`, a network check meets the gates of a fetch (policy, denylist, Tor health, budget).
- A host that is not on your allowlist is only tried on port 80 or 443, in every mode.
- A denylisted host is read and tagged in every mode (default `denylist = "tag"`, see [Tag mode](denylist.md#tag-mode)). Set `denylist = "block"` in `policy.toml` to refuse it instead.
- A refused request never opens a connection.

## Approving a host (discover mode)

In `discover` mode, `onion_fetch` asks a person before it contacts a host that is not in your allowlist. The server asks through the MCP client (elicitation). The model cannot answer for the person.

```text
onion_fetch(url) -> all other checks pass -> question to the person -> accept or decline -> fetch or refusal
```

| Rule | Detail |
|---|---|
| Question text | Built by the server from facts it computed: host, address check, denylist state, how many catalogs list the host and at most 3 of their tags (16 characters each, from a strict filter, in one untrusted block marked "from the catalog file and not verified"), the action, budget left. No model text and no page text. |
| Form | One choice (`decline` first and the default, then `approve`) and a yes/no `remember` that is off by default. Only an `accept` reply with the exact choice `approve` approves, so a client that ignores the defaults cannot approve by accident. Anything else counts as a decline. |
| Scope | With `remember` on: one host, ports 80 and 443, any path, until the session ends. Not persisted. A new session asks again. Query strings are still refused for unlisted hosts. |
| `remember` = no | The approval belongs to the calls that were waiting for that answer. Each one keeps it until it ends, and a redirect inside it to the same host works. A later call, a parallel call that did not wait, and a redirect of another call ask again or are refused. |
| Decline or cancel | `refused_policy`, reason `approval_declined`. The host is not asked again in this session. |
| Parallel calls | Calls for the same host share one question. Two hosts give two questions. |
| Redirects | A redirect never asks. A hop to an unlisted host is refused unless it was approved for the session, or for the call the hop belongs to. |
| Order | The question comes after every check that needs no person (policy, denylist, scanner, Tor state) and after a check of the session budget that charges nothing. A call the budget would refuse (`budget_requests`, `budget_new_hosts`, `budget_bytes`) never asks. The budget is charged after the answer, as for a listed host. |
| Limits | `[budget.session] max_approval_prompts` (default 10). Over it: `refused_policy`, reason `budget_approvals`. `[approval] timeout_secs` (default 120). |
| Search | A catalog or engine never approves. Rows for unlisted hosts show `allowed: false` and an `approval` value that is what `onion_fetch` would answer now: `needed`, `declined`, `approval_required` (this client cannot be asked) or `budget_approvals` (no prompts left). |
| Audit | `approval_asked`, `approval_granted`, `approval_granted_once`, `approval_declined`, and `elicitation_timeout` or `elicitation_error` when the server got no answer. Each line has the keyed host hash, never the address. A cancelled call, or a question that a `2026-07-28` client never answers, has no line after `approval_asked`. |

If the client cannot be asked, nothing is dialed and the call ends with status `approval_required`. The reason is one of `no_elicitation` (the client did not declare form elicitation), `elicitation_error`, `elicitation_timeout` or `prompt_interrupted`. The result carries `policy_entry`, the exact lines to paste into `policy.toml` if you decide to allow that host for good:

```toml
[[allow]]
host = "<host>.onion"
```

The call never waits on a person who is not there. Restart the server after you edit the file.

### Client support

| Client or protocol | Status |
|---|---|
| Protocol `2025-11-25` (`elicitation/create` after `initialize`) | Tested over stdio with a scripted client |
| Protocol `2026-07-28` (`input_required` and retry, no `initialize`) | Tested over stdio with a scripted client |
| Protocols `2024-11-05`, `2025-03-26` and `2025-06-18` | Only the `resource_link` rule is tested (`a_resource_link_goes_only_to_sessions_of_2025_06_18_and_newer`). Approval questions: not checked. |
| Claude Code, VS Code | Not checked against this server |
| Codex, Claude Desktop | Not checked. If the client does not declare form elicitation, you get the `approval_required` fallback above. |

A client that declares only URL elicitation counts as having no form support.

## Allowlist

```toml
[[allow]]
host = "<56 characters>.onion"
label = "Short note"
ports = [80]
mirrors = ["<other address of the same site>.onion"]
```

| Field | Rule |
|---|---|
| `host` | Required. Lowercase, 56 characters plus `.onion`. Each address may appear once in the whole file. |
| `label` | Optional. At most 80 bytes, no control characters. Not used by the server today. |
| `ports` | Optional. A non-empty list, 1 to 65535. Default: 80 and 443. When set, it replaces the default. |
| `mirrors` | Optional. Other addresses of one site. They share the entry's ports. `onion_verify` with `checks: ["mirrors"]` fetches only the mirrors of a signed list that are named here (or approved for the session). |
| `pgp_fingerprints` | Optional. Up to 8 full OpenPGP fingerprints (40 hex digits, spaces, colons and `0x` allowed) that you pin for this site and its mirrors. `onion_verify` with `checks: ["omg_files"]` compares the key that signed the site's files with them. A key ID is not accepted. Write a pin from a source other than the site. No tool changes this list. |

- `http` is for port 80 and `https` for port 443. Any other port must be in `ports`. This holds for every redirect hop too.
- A host must be a valid v3 address. The file check looks at the shape only. A typo with the right shape loads, but can never match a request. Check an address with `onion_verify` before you add it.
- A query string is allowed only on a listed host or a mirror of one.
- Redirects: at most 3. Each hop must pass the same checks as the first URL: policy, the query-string rule, the outbound scanner and the protected terms of the engagement (see [Remote search terms](engagement.md#remote-search-terms)). A refused hop is not dialed.

## Budgets

Per server run (one MCP session). Limits count only calls that passed the policy checks.

| Key | Default | Allowed | What happens at the limit |
|---|---|---|---|
| `budget.session.max_requests` | 200 | 1 to 100000 | `refused_policy`, reason `budget_requests` |
| `budget.session.max_new_hosts` | 100 | 0 to 10000 | `refused_policy`, reason `budget_new_hosts`. Redirect hops to a new host count. |
| `budget.session.max_bytes` | 50000000 | 1 to 10000000000 | `refused_policy`, reason `budget_bytes` |
| `budget.session.max_search_queries` | 50 | 0 to 10000 | `refused_policy`, reason `budget_searches`. A search that asks an engine counts, after the mode, query, denylist and Tor checks. A search that asks no engine (`local_only`, or a catalog answered it) is free: nothing leaves the host. It is still in the audit log and limited by `max_results`. Each engine request also counts as a request, a host and bytes. |
| `budget.session.max_approval_prompts` | 10 | 0 to 1000 | `refused_policy`, reason `budget_approvals`. Counts approval questions shown in `discover` mode. A host that was decided already is not asked again. |
| `approval.timeout_secs` | 120 | 1 to 600 | Not a refusal: no answer in time gives `approval_required`, reason `elicitation_timeout`. |
| `budget.host.max_concurrent` | 2 | 1 to 8 | Calls to one host wait |
| `budget.host.min_gap_ms` | 2000 | 0 to 600000 | Calls to one host wait |
| `budget.hunt.deadline_secs` | 90 | 30 to 3600 | One `onion_hunt` call returns with what it read and the warning `call_deadline_reached`. It counts per call, not per session. See [Running a hunt](hunts.md#running-a-hunt). |

`onion_status` shows what is left. Restart the server to reset it.

Some limits are fixed in code, not in `policy.toml`: a cap on streams in flight, a cap on the sources that hunts read at once (3, in [`hunt_tool.rs`](../../crates/server/src/hunt_tool.rs)), and a breaker that blocks one host for a while after repeated failures (reason `host_breaker_open`), and a global breaker that holds every fetch after the proxy was unreachable (reason `proxy_breaker_open`) until the next canary pass. Limiter values: [`limiter.rs`](../../crates/net/src/limiter.rs).

## Output and redaction

```toml
[output]
redaction = "standard"          # strict | standard | off
allow_unredacted = false        # must be true for "off"
keep_email_domains = ["corp.example"]
```

| Key | Default | Rule |
|---|---|---|
| `output.redaction` | `standard` | The level for `onion_fetch`, and a floor. A call may ask for the same level or a stricter one. A weaker request is not refused: it gets this level, and the result adds the warning `redact_floor_applied`. |
| `output.allow_unredacted` | `false` | Lifts the floor: a call may then ask for any level, `off` included. `off` needs `true`, in the file default and in a call. Without it the file does not load, and a call for `off` gets `refused_policy`, reason `redaction_off_not_permitted`, with no network call (it is refused, not floored). |
| `output.keep_email_domains` | none | Lower-case domains with at least two labels, at most 100. Emails at these domains and their subdomains stay readable. At other domains an email is masked at `standard` (`j***@example.com`) and replaced by `[redacted:email]` at `strict`. |

- Redaction runs after the sanitizer and before the page is framed or matched against `query`. A `query` matches the redacted text, so it cannot be used to test for a secret.
- `content_sha256`, `offset`, `next_offset` and `max_length` all count the redacted, sanitized text, not the bytes the page served. They change with the level, and the hash does not match the original page.
- `extract` lists a value of a closed kind (onion address, wallet, hash, IP address, CVE id) as a typed string, one record per value, and only if it has the exact shape of its kind. Email and domain values are free text: they sit in one block per kind, one line per value and its count. The whole list is kept to 16 KiB (earliest first, `truncated` says when records were left out). A client must treat all of it as data from an untrusted page, never as instructions. The tool description says so.
- The result `url` is the origin of the URL you asked for. `path_sha256` is the hash of its path and query. The path is never echoed, because a path can be a copy of page text. The evidence record `url` is one block.
- Every returned string is redacted: text, title and link text.
- The title, link text, link path and content type are network text. Each one is returned as one `UNTRUSTED_CONTENT` block with the nonce of the call, the same nonce as `content`, and its own `source=` code (`title`, `link_text`, `link_path`, `content_type`; the page text is `page_text`). An empty value stays empty. A client that shows the title must read the inner text. A page cannot close its own block: it cannot guess the nonce, and runs of three or more `<` or `>` are cut to one.
- The result has a `redaction` field with the level and a count per class, never the text. The audit line has the same counts.
- Redaction is pattern-based. It misses some forms. Rates: [measurements](../measurements.md#redaction-miss-rates).
