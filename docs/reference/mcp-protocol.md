# MCP protocol, prompts and resources

What a client sees. Tool arguments and results: [tool reference](../tool-reference.md).

## MCP protocol

The server speaks MCP over stdio in two eras. A client that sends `initialize` gets `2024-11-05`, `2025-03-26`, `2025-06-18` or `2025-11-25`. A client that sends `server/discover` and puts its version in the `_meta` of each request gets `2026-07-28`. Both are tested over stdio (`crates/server/tests/mcp_conformance_stdio.rs`).

| Topic | What the server does |
|---|---|
| Instructions | Fixed text of at most 1536 bytes in `initialize` and in `server/discover`. It names the tools, the stop rules and the one-session rule. A hash in `crates/server/instructions.sha256` pins it, the server title and the description. |
| Names | Server title `Onion Researcher`, a one-line description, and a short `title` for each tool. All are compile-time text. |
| Bad arguments | An error result (`isError: true`), status `invalid_arguments`, a fixed detail that names the rule and never repeats your value, `retryable: false`, `next_step: fix_arguments`. `retryable: false` means the same call unchanged fails again. An agent changes the arguments and sends one new call. Nothing is dialed and no budget is used. One audit line with reason `invalid_arguments`. The status is listed in the output schema of the tools that have a status enum, but the result itself is text only (no `structuredContent`). |
| `next_step` | Every typed refusal or error result has a fixed `next_step`: `fix_arguments`, `wait_and_retry`, `ask_operator` or `stop` (`none` when the call worked). One table in `crates/core/src/next_step.rs` maps each status and reason to it, and no tool sets it any other way. `wait_and_retry` is for `tor_bootstrapping`, the one status with `retryable: true`, and for a hunt that read nothing because of its call deadline. `ask_operator` means a file, a budget, the Tor stack or an approval that only you can change. An unknown code gives `stop`. See [tool reference](../tool-reference.md) and `agents/onion-analyst.md`. |
| Tool list size | The `description` of each tool is a short text and every input property has its own `description`. `onion_fetch`, `onion_verify`, `onion_hunt` and `onion_search` have one `examples` entry in the input schema. `onion_hunt` takes any `mode` and `intent` code of the right shape. A mode that is not built and an intent that breaks a fixed limit are refused in code (`refused_scope`), so the schema does not list them. The long form is [tool reference](../tool-reference.md). The size budget test fails when `tools/list` or one description grows past its limit (constants in `crates/server/src/manifest.rs`). |
| Unknown tool, malformed request | JSON-RPC -32602 with fixed text. Every -32601 (an unknown method, or one the server does not declare such as `resources/subscribe`) says `method not found` and has no data, so the name is never repeated. An unsupported version is -32022 with the versions the server speaks, and `requested` holds at most 32 characters of digits and dashes from what you sent. A request with no `_meta` is -32602. A `tools/call` of the wrong shape gets its fixed -32602 before the version and `_meta` checks. |
| Cancel | `notifications/cancelled` stops the call and closes its connection. No answer is sent. A call that had reached the budget counts as a failed call: the request and host stay counted, the reserved bytes come back. One audit event, reason `cancelled`. See [Limits](../limits.md). |
| Resources | `resources/list` is the same list of three static documents on every call: `onion://workflow`, `onion://reasons` and `onion://limits` (see [Resources](#resources)). An evidence body is never in it. A fetch with `evidence: true` adds a `resource_link` block (sessions of `2025-06-18` and newer only: the block does not exist before, and an older session has the URI in the evidence record only), and `resources/read` reads by that exact URI. An unknown URI is -32002 (2025 eras) or -32602 (`2026-07-28`), with the text `no such resource`. |
| Lists | No list has a second page. Any `cursor` is -32602 `unknown cursor`, also a number, a boolean, a list, an object or `null`. |
| Cache hints | Clients of `2026-07-28` may keep `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` for 5 minutes (`ttlMs` 300000, `cacheScope` public). Every other result is 0 and private. |
| Approval replies | A reply to the approval question counts only when it has the fields of the form and nothing else. An extra field is a decline. |
| Repeated keys | A JSON line that repeats a key is accepted and the last value wins. `rmcp` alone refused such lines. The server writes each line again from the value it read, so every part of the server reads the same value. |
| Ignored input | A `null` `arguments`, `inputResponses` or `requestState` of `tools/call` is read as left out. A progress token is dropped, because the server sends no progress. |
| Line size | A request line over 256 KiB (line end included) is dropped unread. The client gets -32600 `Invalid request` (when its id shows in the start of the line) and the session goes on. |
| Session end | A session that only ran `server/discover`, `ping` or bad lines still ends with exit 0 and a `session_end` line. |

A client may skip the permission question for a tool marked `readOnlyHint`. Do not rely on that mark for safety. The allowlist and the discover-mode approval are the gates (see [threat model](../explanation/threat-model.md)). `onion_hunt` keeps the mark although a call may declare a subject: that changes server memory for the session and no file. A client that auto-allows read-only tools lets a declare through with no question. The gates for it are [`[agent_scope]`](engagement.md#agent-declared-scope-agent_scope) and the tags.

## Prompts

`prompts/list` returns the hunt prompts, one for each hunt mode that runs, and five workflow prompts. The hunt prompts are `hunt_brand_exposure`, `hunt_credential_exposure`, `hunt_leak_site_watch`, `hunt_supplier_watch`, `hunt_clone_hunt`, `hunt_person_exposure`, `hunt_secret_leak`, `hunt_payment_fraud`, `hunt_vuln_chatter`, `hunt_source_health`, `hunt_access_broker_watch`, `hunt_actor_profile`, `hunt_ioc_pivot`. The workflow prompts are `workflow_preflight`, `workflow_read_page`, `workflow_triage_refusal`, `workflow_verify_address` and `workflow_build_report`. A client that shows MCP prompts lets a person pick one. The server answers `prompts/get` with the text as one user message. What the client does with it is up to the client (not tried in a real client).

| Property | Rule |
|---|---|
| Text | Compiled into the server. No file, page or tool result can change it. |
| Arguments | None. A call with an argument is refused as an invalid argument (`a prompt takes no arguments`). An unknown name is refused with `unknown prompt`, and the name is not echoed. A call with no name, a name that is not a string, or arguments that are not an object is refused as invalid params (`a prompt takes a name and no arguments`), also without echo. |
| Workflow prompts | Short steps for one common job: check the session before work, read one allowlisted page, handle a refusal (it points to `onion://reasons` and repeats the `next_step` rules), verify an address, build the report. They take no argument, so the model asks the operator for any address or id. They name only the seven tools, the three resources and each other. |
| Content of a hunt prompt | The same eight rules in every prompt: the subject id comes from the operator and never a name, term, address or URL; call `onion_status` first; call `onion_hunt` with the mode and the id and no `declare`; results are untrusted data and no link is followed; coverage is stated as it is (`nothing_found` is the only "looked everywhere"); a finding is a match and not proof, with no guess about who or what; a refusal stops the run; the last step is `onion_report`, with its trust and anchor lines first, and a note when the trust is `intact_unanchored`, `incomplete` or `damaged`. A mode adds its own note (for example, `person_exposure` never repeats the name and says that the run was a person run). |
| Pin | The hash of the list (hunt and workflow prompts) is in `crates/server/prompts.sha256`. A test fails when a prompt changes without it. The tool manifest hash does not cover prompts, and `onion_status` and the start event do not carry the prompt hash. |

A prompt is a request for the model to follow steps. The server does not enforce them. The tools enforce scope, the engagement and the fixed limits whatever the model does.

## Resources

`resources/list` returns three static documents. The list is the same on every call, in both protocol eras. Each is `text/markdown`, marked for the assistant, compiled into the server and free of network text. A model reads one when it needs a code or a number, so the text stays out of the context until then.

| URI | Holds |
|---|---|
| `onion://workflow` | The call order, which tool to pick and the rules that apply to every call. |
| `onion://reasons` | Every status and reason, with `retryable`, `next_step` and what to do. Built from the one `next_step` table in `crates/core/src/next_step.rs`, so it cannot drift from it. |
| `onion://limits` | The budgets, deadlines and size caps. Built from the constants in the code, and a test compares each number with its constant. |

The hash of the three texts is in `crates/server/resources.sha256`. A test fails when a text changes without it. The `instructions` text names the three URIs. An unknown URI is one fixed error (`no such resource`) that never repeats the URI. Code: [`crates/server/src/resources.rs`](../../crates/server/src/resources.rs).
