# Audit trail and reports

Task page: [reports](../how-to/reports.md).

## Audit trail

The server writes one JSON line per event to stderr. stdout carries only MCP messages.

| Event | When |
|---|---|
| `config_bound` | Start: what this run is bound to. [Details](#config_bound) |
| `tool_call` or `refusal` | One per tool call, except `onion_hunt`: it writes one for each source it reads and one for the hunt itself, each with tool `onion_hunt`. A policy or scanner refusal, a bad argument, a stale build and an unknown tool name are `refusal` (an unknown name is not logged). `onion_verify` with `omg_files` or `mirrors` also writes one line per file or page it fetches. |
| `hunt_source` | One per source of a hunt, after the source lines: how the source ended (read or not, grade and its reason codes, catalog count, injection verdict, regions withheld). Keyed host hash, no address. |
| `hunt_finding` | One per finding of a hunt, at most 30 per hunt: the finding id, match kind and matcher, confidence, grades, severity hint, TLP, next check, checks run, claim reason codes. No excerpt. |
| `subject_declared` | One per subject that the calling agent declares. [Details](#subject_declared) |
| `self_check` | At start (reason `startup`, the state of every self-check item). Later, each change of the Tor canary check (reasons `canary_pass`, `canary_unreachable`, `canary_bad_response`, `canary_clock_skew`). |
| `staleness` | The build crosses a warn limit, or the clock is behind the build time |
| `engine_enabled` | Start, once per search engine that is on (not in `strict`). The reason is the engine id. |
| `policy_decision` | `discover` approvals: reasons `approval_asked`, `approval_granted`, `approval_granted_once`, `approval_declined`, `elicitation_timeout`, `elicitation_error`, each with the keyed host hash and never the address. Start in `open` mode: reason `open_mode_on`, no host. `watch` [retention](monitors.md#retention): `retention_purged` with `engagement_id`, `retention_purge_finished`, `retention_trimmed`. |
| `session_end` | The client closes the connection (clean shutdown) |

After `session_end` the server writes one plain line, `onion-researcher-mcp: audit chain head <hex>`.

### `config_bound`

- Holds the hash of `policy.toml`, the tool manifest hash, both image digests, the build time, and the hashes of the engagement, monitors and catalogs files.
- A value that is not set reads `unknown` or `absent`.
- `absent` for a file does not prove it was missing: an engagement file that did not load (unreadable, over 256 KiB or invalid), and a monitors file or catalogs manifest that is unreadable or over its size limit, also read `absent`.
- A report of a trail from before the monitors and catalogs fields shows `not_recorded` for them.

### `subject_declared`

- One per subject that the calling agent declares (`onion_hunt` with `declare`), written when the subject is made and before the first hunt line of it.
- A repeat of a declare and a refused declare write none.

The `declared` object holds:

- `subject` and `parent` (opaque ids), `kind`, `depth` (1 to 5)
- `values` (how many values the declare held, 1 to 10: a count, never the values)
- `why` and `finding_ref` (`none`, `this_session` or `unknown`) as fixed codes
- `note_mac` when the declare had a note: the first 16 hex characters of an HMAC of the note under a key of its own, never the text
- `sealed`: lower case hex of an encrypted copy of the kind and values (XChaCha20-Poly1305, a purpose key of the state key, bound to the session, subject id and `seq`), or the code `sealed_none` (no stable state key) or `sealed_too_large`

A line from before P8-11 has no `sealed` key. No value is in clear in the line.

### Hunt and search lines

- A hunt line holds a `hunt` object: the hunt mode, the engagement id, the engagement file hash, the subject id and `run`, the number of the hunt in this session (1, 2, 3, ...).
- The line of the hunt itself adds the outcome, `complete`, the counts (sources tried, answered and not tried, pages cut, findings, findings listed, pages flagged, regions withheld) and the warning codes.
- A hunt with more than 30 findings writes 30 `hunt_finding` lines (so that a client that never reads stderr cannot fill the pipe).
- The hunt line has the real count.
- A hunt line of a subject that the agent declared has `"origin":"agent_declared"` in the object, and every line of a `person_exposure` call has `"person_run":true`.
- Neither key is on any other line.
- A trail from a released version has neither key, and the report reads it as operator subjects with no person run.
- A hunt line that tags a subject with no `subject_declared` line for it (a cut trail, or a trail from a development build between P8-3 and P8-4, which is in no release) makes the report add `DECLARED WITHOUT A RECORD`.
- The subject id is the opaque one, never the label.
- The engagement id is from the file.
- The line of a refused call holds the object only when the subject is in the file, so a typed id that is not in the file is never logged.
- A search line also holds the outcome, the result count, the catalog hit count, the denylist drop count and one outcome per engine id.
- It holds no query and no address.

### Numbers on fetch lines

A line of a fetch also holds two numbers (a source read of a hunt and a file check of `onion_verify` write the same line). The line of `onion_search` and the line of `onion_verify` hold `attempts` only, for the dials they make themselves:

| Field | Meaning |
|---|---|
| `attempts` | Dials of the call: retries, redirect hops and the second request of `second_fetch` included. It equals the requests the call took from the session budget and the connections to the proxy, with one exception: a call that a breaker stopped before its first dial (`host_breaker_open`, `proxy_breaker_open`), or a fetch whose wait for the limiter hit the deadline before the first dial, is charged 1 request and has `attempts: 0`. `0` also for a call refused before any dial. On `onion_search` it is the sum over the engine requests of the call. An engine request whose deadline ends inside a retry pause is exact too: the session sees that the pause leaves no time for another dial, ends with `timeout` and says the dials it made. On `onion_verify` it is the certificate look (`https_certificate`): 1, or 0 for a look that was refused or stopped before its dial. The file reads of `omg_files` and `mirrors` write their own fetch lines, so a line of `onion_verify` without a look says 0. |
| `redirects` | Redirect hops the call followed. |

A source that never answers shows `attempts: 3` on one line (the call dials up to three times). A page behind one redirect shows `attempts: 2, redirects: 1`. A line from an older server has neither field. `audit-verify` checks the chain only, and the report reader does not read these two fields (it skips them), so both work with old and new lines. Only a fetch writes `redirects`.

A line holds no URL, path, address, query or page text. A host appears as a keyed hash. The key is random, lives in memory, and is never written. The same host has the same hash only inside one run.

Each line carries the hash of the line before it, so an edit, removal or reorder shows up at the next line.

Error and crash lines on stderr hold fixed text only. A crash line names the source location: `onion-researcher-mcp: crashed at <file>:<line>:<column>`.

## Save the audit trail to a file

Set `ONION_AUDIT_LOG_DIR` to an absolute path in the shell that starts the server. The server writes nothing to disk, so `scripts/save-audit.sh` does it on the host. The plugin starts the server through the script. By hand:

```bash
sh scripts/save-audit.sh docker compose run --rm -T mcp
```

| Item | Behavior |
|---|---|
| File | One new file per session: `mcp-audit-<UTC time>-<process id>.log`, mode 0600. A name that is taken (a file, a link, a pipe or anything else) is left alone, and the session runs without saving. |
| Folder | Made with mode 0700. A folder that is there keeps its mode. Use one that only you can write. A symlink is refused. |
| Content | The audit lines and the [chain head line](#audit-trail). No other stderr line, so no Compose message and no warning. |
| Your client | Gets stdout and all of stderr. The exit code and the signals of the session do not change, with one exception: when the client closes stderr before the session ends, Compose alone fails with 255. With this option it ends normally, and the trail is saved. |
| `.env` | Not read. The script runs before Compose. |
| Retention | None. `retention_days` does not cover these files. Delete them yourself. |

If the file cannot be made, the server still runs and stderr has one line, `save-audit: the audit trail is not saved: <reason>`. Where your client shows that line is up to the client, so look for the file after your first session.

`audit-verify` takes a saved file as it is. A session that a signal ended has no `session_end` (exit 3). If the server never ran (Docker is off, for example), the file is empty (exit 1).

A plugin added from GitHub uses the script only after you [update it](../how-to/lifecycle.md#upgrade).

## Keep a Docker log of mcp

Docker keeps no log of `mcp` by default. The log would write every tool result, page text included, to the disk of the host. So `docker logs` fails with an error, and your MCP client gets the audit lines (stderr). A file holds them only with [`ONION_AUDIT_LOG_DIR`](#save-the-audit-trail-to-a-file).

To keep a log, set `ONION_MCP_LOG_DRIVER=json-file` (or `local`) in the shell that starts the server, or in `.env` next to `compose.yaml`. Then:

- The log holds page text in clear on the host disk, at most 3 files of 10 MB. Treat it like the outbox.
- It lasts as long as the container. `run --rm` (the plugin and the commands here) deletes it when the session ends.
- Save the audit lines while the session runs, outside your clone. `docker ps` shows the name:

  ```bash
  ( umask 077
    mkdir -p "$HOME/onion-backup"
    docker logs <container> 2> "$HOME/onion-backup/mcp-audit-$(date -u +%Y%m%dT%H%M%SZ).log" > /dev/null )
  ```

- To keep it after the session, run the server without `--rm`, and remove the container yourself.

Use only `json-file`, `local` or `none`. With a typo, or another driver such as `journald`, the server does not start.

A plugin added from GitHub keeps its old `compose.yaml` until you [update it](../how-to/lifecycle.md#upgrade). Until then Docker logs `mcp` whatever you set, and `run --rm` still deletes that log.

## Capture and verify

Run the server by hand and keep stderr:

```bash
docker compose run --rm -T mcp 2> session.log
```

Then verify (the verifier is in the same image):

```bash
docker compose run --rm -T --no-deps mcp audit-verify - < session.log
docker compose run --rm -T --no-deps mcp audit-verify --head <hex> - < session.log
```

Docker keeps no copy unless you [turn the log on](#keep-a-docker-log-of-mcp). `ONION_AUDIT_LOG_DIR` [saves the audit lines](#save-the-audit-trail-to-a-file). Where a client keeps the server's stderr is up to the client (not checked for Claude Code).

| Exit | Meaning |
|---|---|
| 0 | Chain intact, session ended cleanly. The head is printed. |
| 1 | The chain or a head check failed. The message names the input line. |
| 2 | Bad usage, or the input cannot be read |
| 3 | Chain intact, but there is no `session_end`. The session did not end cleanly, or the log was cut. |

- Use the stderr of **one run**. Two sessions in one input fail at the second start.
- Lines that are not audit lines are skipped. A line that looks like one and does not verify fails.
- The first audit line must be `config_bound`.
- Without `--head`, a pass proves the lines agree with each other. It does not prove the server wrote them. For that, pass `--head` with a copy of the head line (`audit chain head <hex>`) that you saved away from the log. The `audit_chain_head` of `onion_status` is the head at that moment, so it does not match the finished trail.
- A change to the **last** line is found only through the head line or `--head`.
- `docker stop` sends SIGTERM and the server has no handler for it, so that run has no `session_end`. Expect exit 3.
- Retention is up to you.

## Report on the trail

`onion_report` builds a report from the audit trail, with server code only. No model writes it and no page text can reach it, because the trail holds none. It has two arguments, each a fixed word: `source` (`session` or `file`) and `format` (`markdown`, `json` or `stix`). There is no field for a path, a name, a term or an address. A Markdown or STIX report is in the result twice, as the text block and as `text` in the structured result, because some clients show a model only one of the two.

| `source` | Reads | Use it for |
|---|---|---|
| `session` (default) | The lines this server run kept in memory, the first 10000. Checked against the live chain head. | A report at the end of a hunt, in the same session. The report of the live session has no `session_end` line yet. |
| `file` | `audit-trail.log` in the config folder, read only. At most 4194304 bytes. | A report of an earlier run. Copy a [saved file](#save-the-audit-trail-to-a-file) or the stderr of that run there (see [Capture and verify](#capture-and-verify)). It is the same input as `audit-verify`. The server runs as user 65532 and must be able to read the copy. |

The server writes no file. To use `file`, put the trail of one run in the config folder as `audit-trail.log` and call the tool. A missing file is the error `trail_file_missing`. A folder, a link or any file that is not a regular file is `trail_file_unreadable`.

**It checks the trail first.** The first line of the Markdown is `trust: <value>` and the second is `anchor: <value>`. The JSON has the same two values, and `banner`, as its first keys. The report also says which lines it does not use:

| Trust | Meaning |
|---|---|
| `intact` | The chain holds, the first line is the start event, and the head line (file) or the live head (session) matches. |
| `intact_unanchored` | The chain holds, but nothing was compared with the head: a file with no head line, or one whose head line is not a valid one. A change to the last line cannot be seen, and a rebuilt file would pass. The third line of the Markdown says `not anchored: edits to the last line cannot be detected`. |
| `incomplete` | Nothing failed, but lines are missing: a cap cut the trail (10000 lines, 4194304 bytes), or a file has no `session_end` line. |
| `damaged` | A check failed: a line was changed, removed, moved or repeated, the first line is not the start event, a head does not match, a used line holds a value outside the fixed sets, or the file holds no audit line. |

When line L fails the chain check, lines 1 to L-2 are used. The damage is in line L or in the line before it. When a head does not match, the last line is not used. A file that someone rebuilt end to end, with a new head line, passes. The report says what it compared the head with (`live_head`, `head_line` or `none`). For a pass that proves more, give the head from outside the file to `audit-verify --head`.

**What is in a report.**

- Integrity (trust, lines read and used, chain head, problems).
- Scope (period, engagements by id and file hash, subjects, modes, and the purpose code when the loaded `engagement.toml` is the file the trail names).
- Session (policy, manifest, image and engagement hashes, build time, denylist snapshot, self-check states, calls per tool, budget left).
- Every hunt, with its engagement id, subject id, subject origin, whether it was a person run, mode, outcome, `complete`, sources tried, answered and not tried, pages cut, pages flagged, warnings, refusals, approval decisions, budget left, every listed source and every listed finding.
- Policy events (refusals, decisions, redactions per class, injection signals).
- The newest 20 hunts, and 30 findings and 30 sources per hunt, are listed, and at most 50 subjects per engagement and 50 engines.
- The totals count the rest and the report says what a cap left out.
- In the Markdown, alike sources or findings can share a table row, and the rows are not in trail order ([how to read it](../how-to/reports.md#report-this-session)).

**Banner and declared subjects.** When the trail has a declared subject or a `person_exposure` hunt, bold lines come before the first section:

| Line | Means |
|---|---|
| `AGENT-DECLARED SUBJECTS: N in this trail` | N subjects were added by the calling agent, not by you. |
| `DECLARED WITHOUT A RECORD: N subject(s) ...` | Hunt lines tag N subjects, and the trail has no `subject_declared` line for them. The trail was cut (a declare line is missing), or it comes from a development build between P8-3 and P8-4 that is in no release. An edit with an intact chain cannot produce it. Do not trust their provenance. |
| `PERSON RUNS: N person_exposure hunt call(s), M of them on declared subjects` | Nobody was asked before these runs. Only a call whose line has a hunt record counts. A `person_exposure` hunt that lacks the `person_run` tag shows `Person run` as `no` and the note `person_run_untagged`. |

The section "Agent-declared subjects" has one row per subject: session, subject id, kind, parent id, depth, count of values, `why`, `finding_ref`, the first 16 hex characters of the note MAC, time, hunts (and how many were person runs) and notes. Its header says that `why`, the parent and `finding_ref` are claims of the calling agent, which may have read scraped pages. The server checked only that the parent is a known subject and whether the finding id is one it returned this session. Each hunt shows its subject origin.

**What is not in it.** No excerpt, URL, onion address, term, name or page text. No declared value and no note text: only a count and a MAC prefix. The `sealed` field of a `subject_declared` line is checked for its shape and never shown. A source is a keyed host hash, and the key is random per server run, so a hash in the report of an older trail names a host that nobody can look up. Every value is a code, a count, a hash or an id from a fixed set. A used line that holds anything else is counted and not shown. The Markdown puts each value in a code span and has no link, image or HTML.

The same trail gives the same bytes. A call writes one audit line (tool `onion_report`, no report content), and that line is not in the report it belongs to.

### STIX bundle

`format: stix` returns a STIX 2.1 bundle as JSON text. It is built from the same report as the other two forms, so it lists the same hunts and holds the same facts. Save the text as a `.json` file and import it into a STIX tool.

| Object | What it holds |
|---|---|
| `identity` | The tool (`onion-researcher-mcp`). One fixed object. |
| `report` | The whole trail. `created`, `modified` and `published` are the last time of the trail, and `x_onion_period_start` is the first. Has `x_onion_trust`, `x_onion_anchor`, the chain head, the config hashes, the engagements and the policy events. |
| `note` "Trust of the audit trail" | The trust value in words and each problem. Always there. Read it first. |
| `note` "Limits of this bundle" | There only when a cap cut something. Typed counts of hunts, findings, sources and engagements left out. |
| `grouping` | The coverage of the hunts, summed. Context `unspecified`. |
| `note` "Hunt" | One per hunt: mode, subject id, outcome, `complete`, sources and their grades, and `x_onion_started_at`. |
| `note` "Finding" | One per finding: host hash, severity hint, match, source grade, claim assessment, checks run and not run, next check. |
| `marking-definition` | The official TLP 2.0 objects that the bundle uses. |

- **No `indicator` and no `observed-data`.** The trail holds no pattern and no observable. A finding is a note about its hunt.
- **TLP.** A finding note has the TLP of its finding. The identity has no marking. Every other object has the strictest TLP among the listed findings, and at least `amber`, the default of an engagement file.
- **Trust.** `intact_unanchored`, `incomplete` and `damaged` show on the `report` object and in the trust note (`x_onion_trust`, `x_onion_anchor`, `x_onion_problems`). A damaged trail gives the lines before the damage and no others.
- **Ids.** Version 5 UUIDs of the chain head, how the trail was judged (trust, anchor, problems, source), its time span and its totals, and of the session, run and finding numbers. The same trail read the same way gives the same bundle, byte for byte. A longer trail has a new head, so it gives a new `report` id. The same lines read with and without a head line give two `report` ids. A hunt keeps its id.
- **Times.** Each object is a first version, so `created` and `modified` are one time (STIX 2.1, section 3.6): the last time of the trail for the report and the other trail-wide objects, and the last time of the hunt for a hunt or finding note.
- **Size.** At most 262144 bytes. The server builds the objects that are not hunts first, then keeps whole hunts from the newest back while they fit. The `report` object lists at most 50 engagements. The limits note says how many hunts, findings and engagements were left out.
- **No bundle.** A trail with no used line has no time to put on an object. The result is an error with `stix_no_usable_lines` (or `stix_time_out_of_range`) and the trust values. `stix_invalid` is not expected: the bundle was over the size cap even with no hunt in it, or it failed the check below. The `detail` field says which.
- **Checked.** The server checks every bundle against its own strict rules before it returns it. A third-party validator (`stix2-validator`) accepts it. It warns that the ids are not version 4 (code 103) and that `x_onion_*` properties are not extensions (code 401). Both are chosen: the first makes the ids repeatable.

Example (Markdown, a `damaged` trail, shortened):

```text
trust: damaged
anchor: none
not anchored: edits to the last line cannot be detected

# Onion Researcher report

**TRAIL DAMAGED. A check failed and part of the trail is not trustworthy. ...**

## Integrity

| Field | Value |
|---|---|
| Trust | `damaged` |
| Source | `file` |
| Audit lines read | 46 |
| Audit lines used | 7 |
| Head compared with | `none` |

- `chain_broken` Audit line 9 failed the chain check: the line is not a valid audit line. Lines 1 to 7 are used. Line 8 to the end of the trail are not used, because the damage is in line 9 or in the line before it.
```

For the JSON form, the tool returns the same facts as an object in `view_json` (`integrity`, `scope`, `session`, `hunts`, `policy_events`) and a short summary (`trust`, `anchor`, `lines_read`, `lines_used`, `hunts`, `findings`) beside it.
