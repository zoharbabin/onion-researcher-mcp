# Monitors and the watcher

`monitors.toml` and the opt-in `watch` service. Task page: [watch](../how-to/watch.md).

`monitors.toml` says what the `watch` container runs (plan 12). A human writes it, and no tool changes it. The parser is `core::monitors_file`, and a test parses the template. Unknown keys are an error. An error names the field and the line, never a value.

## Rules for the file

| Key | Rule |
|---|---|
| File | At most 128 KiB |
| `[watch] daily_request_budget` | 1 to 10000, default 500. Requests one engagement may make in any rolling 24 hours. One run costs one request per source. |
| `[watch] min_host_gap_seconds` | At least 60, default 1800. Two runs that list one host never start closer than this, also across monitors. |
| `[watch] local_index` | `true` or `false`, default `false`. When true, every page a run reads is added to the local index of the engagement. See "The local index" below. |
| `id` | `a-z`, `0-9`, `-`, `_`. Up to 64 characters, not starting with `-` or `_`. Unique. |
| `engagement` | The id from `engagement.toml`, written in the same alphabet. An engagement id with an upper case letter or a dot cannot name a monitor. |
| `mode`, `subject` | A hunt mode code and a subject of the engagement: its label (`id` in `engagement.toml`, or `s1`... by place) or its opaque id (see `subjects`). A label is stable if you give it. An opaque id lasts only with a state key file. One subject per monitor. |
| `intent` | Optional. The mode's own intent is the default. A fixed-limit intent loads, and every run of it is refused. |
| `interval_minutes` | 15 to 43200. |
| `jitter_percent` | 10 to 50, default 20. There is no way to turn it off: fixed times are a fingerprint. |
| `run_gap_minutes` | At least 5, at most the interval. Default: half the interval. |
| `[[monitor.source]]` | 1 to 20 per monitor. One page each. A host once per monitor. |
| source `address` | A valid v3 onion host. No scheme, no path. |
| source `scheme` | `http` (default) or `https`. |
| source `path` | Default `/`. Starts with `/`, plain characters (`A-Z a-z 0-9 / . _ ~ -`), at most 200 bytes. No query, no fragment, no `//`, no `.` or `..` segment. |
| source `parser` | `line_list`, `list_of_links` or `table_rows`. See below. |
| source `may_be_empty` | Default false. A page with no items after a page with items is a broken parse unless this is true. |

The watcher fetches only the listed addresses. It never adds a host and never follows a link. There are no catalog tags: a tag would add hosts you did not write down. Each source must also pass `policy.toml` and the denylist.

## Parsers

A parser reads the sanitized text of the page. That text has no markup, no link targets and no onion addresses.

| Parser | An item is | Key (what makes it the same item next time) | Fields |
|---|---|---|---|
| `line_list` | A line that is not blank and not a heading | The line | `l` |
| `list_of_links` | A list item line (`- ` or `1. `) | The item text | `t` |
| `table_rows` | A line with a `\|` between cells (a table row) | The first cell | `c1` to `c8` |

- A counter in the key (`views: 12`) turns every refresh into a removed item and a new one. Use `table_rows` and put the stable part in the first cell when the site lets you.
- The same key twice on one page is allowed. The second one is a different item.
- More than 500 items, or text over 8 MiB, is a broken parse (`parser_degraded`). The old page is kept.
- A row with more than 8 cells, a value cut at 512 bytes, or a row whose cell count differs from the first row counts as a parser warning. It shows in the coverage report.
- A parser for one site is later work.

## Running the watcher

`watch` does not check the [build age](configuration.md#build-age): an old build keeps running.

The `watch` container is the same image as `mcp`. It needs `policy.toml`, `engagement.toml` and `monitors.toml` in the config folder, the state folder and the key file. It reads the config once at start. Change a file, then restart it.

| Command | What it does |
|---|---|
| `watch` | The loop. Asks the scheduler what is due, runs it, sleeps (1 to 60 s, 1 s while Tor is not ready). Stops on SIGTERM or SIGINT. After downtime a monitor runs once. The missed runs are counted and never made up. |
| `watch --once <monitor-id>` | One run now. Skips the schedule, not the scope. It still counts for the daily budget and the gaps, because its start record is stored. |
| `watch purge <engagement-id>` | Deletes the state of one engagement: log, salt, outbox and local index. Needs no key. Never runs on its own. A second call does nothing. |

Only monitors of the engagement in `engagement.toml` run. The engagement id must use the same alphabet as a monitor id (see the rules above).

```mermaid
flowchart TD
  due{"A monitor is due?"} -- no --> sleep["Sleep"] --> due
  due -- yes --> scope["Scope check"]
  scope -- refused --> due
  scope --> start["Write the start record"]
  start --> fetch["Fetch each source<br/>(same checks as onion_fetch)"]
  fetch --> diff["Parse and compare with the stored state"]
  diff --> write["Write outbox lines, then the source records"]
  write --> due
```

**A run.** Scope check (engagement window, mode, subject, intent), then the start record, then one fetch per source through the same path as `onion_fetch` and `onion_hunt`: policy, denylist, budgets, sanitizer, redaction. A page that the extractor cut is a broken parse. The engagement window is checked again before each source. A source that fails keeps its old items.

**Exit codes.**

| Code | Meaning |
|---|---|
| 0 | The run finished. A source may have failed. Read the log line. |
| 1 | The state could not be read or written, or the run could not finish. |
| 2 | Wrong arguments. |
| 3 | Refused: unknown monitor, not started, expired, mode or subject not allowed, or the mode is `person_exposure`, which a monitor never runs because nobody is there to ask. No request is made. Nothing is written, except when the window ends in the middle of a run (`engagement_ended_mid_run`): the start record of that run is already stored. |
| 4 | Tor was not ready in time. Nothing was requested and nothing was written. |
| 5 | The loop only. Every source of a run failed on a budget of this side, so nothing can be read until the budget is new. See "Limits" below. |
| 75 | A signal stopped the run. The state is whole. |
| 77, 78 | Self-check failed (also when Arti does not answer), or the config is wrong, a missing or invalid `engagement.toml` included (78). Same as `mcp`. |

**Logs** go to stderr. They hold monitor ids, fixed codes, counts and keyed host hashes. They never hold a host, an address, a path, a URL or a term. The audit lines among them start with the `config_bound` event, so `audit-verify` accepts the stderr of a `watch` container (checked with `make live-watch`). A run ends with one line:

```text
watch: run monitor=mon-leak-sites sources=2 answered=2 new=3 changed=0 removed=1 down=0 up=0 degraded=0 outbox_failed=0
```

With `local_index = true` the line ends with ` index_added=<n> index_known=<n> index_refused=<n> index_evicted=<n> index_error=<code or none>`.

**The outbox** is `outbox.jsonl` in the folder of the engagement inside the state volume. It is plain text, one JSON object per line, up to 16 MiB. Read it with a read-only mount (see the compose notes). It is written before the state, so a crash can repeat lines and never loses them.

| Field | Value |
|---|---|
| `event` | `item_new`, `item_changed`, `item_removed`, `source_down`, `source_up` or `parser_degraded` |
| `v`, `at`, `engagement`, `monitor`, `mode`, `subject` | Format version 2 (version 1 had plain field values), Unix seconds, ids and the mode code. `subject` is the opaque id (`s-` and hex), not the label of `monitors.toml`. |
| `source`, `source_n` | Keyed hash of the source, and its place in the monitor (from 0). No host name. |
| `item` | Keyed hash of the item key |
| `fields` | `item_new` and `item_changed` only: the fields of the item. Sanitized and redacted at the engagement level, control characters turned into spaces, each value cut at 200 characters. Each value is network text, so it is one `UNTRUSTED_CONTENT` block (`<<<UNTRUSTED_CONTENT nonce=... source=monitor_field>>>`, a line feed, the text, a line feed, `<<<END_UNTRUSTED_CONTENT nonce=...>>>`). One fresh nonce for each line. An empty value stays empty. |
| `changed` | `item_changed` only: the names of the fields that changed |

An `item_removed` line has no text: the text of an item is not kept after the run. The outbox is not encrypted: it holds page text, so keep the volume as private as the key. Old lines are removed by [retention](#retention). The file is deleted by `watch purge`, and by removing the volume.

**Purge.** `docker compose --profile watch run --rm --no-deps watch watch purge <engagement-id>`. `--no-deps` keeps `net` and Arti from starting. The image entrypoint is the binary and the service command is `watch`, so the first `watch` is the service and the second is the subcommand. It renames the folder from `e-<hex>` to `p-<hex>`, overwrites the salt with zeros, deletes it and then deletes the folder. A purge that stops half way is finished by the next `watch` run or by the same command. The log is unreadable once the salt is gone, also with a copy of the log and the root key. A copy of the volume that holds the salt keeps the records readable, and so does the plain-text outbox: remove your backups. A purge fails with `state_locked` if a write is in progress. Stop the loop first. It also fails with `state_not_regular_file` when the salt has a second hard link (a hard-link backup does that), because the zeros would go into the other file too: remove the other link, then purge again.

### Retention

The loop and `watch --once` delete expired watcher data. Nothing else does: `mcp` writes nothing, and with no `watch` run nothing expires.

| Data | Deleted when |
|---|---|
| An index document, an outbox line | Its day (UTC) is more than `retention_days` before today. Exactly `retention_days` old stays. |
| The whole state of an engagement, as `watch purge` does it | Now is later than `expires` plus `retention_days` days |
| The run log | Never by itself: it is append-only. It goes with the whole state. |

- Each engagement folder holds an `expiry` record: the engagement id, and `expires` and `retention_days` sealed with the engagement keys. So a folder expires also after you replace `engagement.toml`.
- The run that first sees an overdue engagement does not delete it. When `watch` makes the `expiry` record of a folder and the first verified clock finds it due, that process keeps the folder for 24 hours and logs `retention_held`. The loop then purges it. A later `--once` or a restart may purge it at once.
- A trim writes a new outbox file and renames it over the old one. Follow it with `tail -F`, not `tail -f`. The file keeps its mode, except write bits for group and others.
- A change of `expires` or `retention_days` for the same id applies from the next start of `watch`. A shorter time applies too: an `expires` far enough in the past deletes the state at once.
- A replaced engagement keeps the numbers that `watch` last read. To give it more time, run `watch` once with its file.
- `watch` must be able to start: keep `policy.toml`, `engagement.toml`, `monitors.toml` and the key until the data is gone.
- Backups, the audit trail you saved and reports are yours to delete.

Data is kept, and a code is logged, when there is a doubt:

| Code | Why | What to do |
|---|---|---|
| `retention_config_changed` | `engagement.toml` changed since the start. Nothing is deleted anywhere. | Restart `watch` |
| `retention_no_record` | A folder with no `expiry` file, for example one of an engagement that was replaced before this record existed | `watch purge <id>` |
| `retention_clock_unverified` | Data is due, but no canary passed in the last 15 minutes, or the clock is before the build time | Fix the clock or Tor |
| `retention_key_unproven` | A folder with data has no `expiry` file and an empty log, so nothing shows that the key is the one that wrote the data | Run the monitor once, or `watch purge <id>` |
| `retention_record_changed` | Another process changed the record while the data was checked | Nothing. The next pass reads it again |
| `retention_held` | An overdue folder that had no `expiry` record until this process made one | To keep the data, set a later `expires` in `engagement.toml`. A changed file stops every deletion, and the new time applies after a restart |
| A `state_` code | The record does not open (wrong key, damage), a lock is held, or the folder holds a link, a second hard link or a subfolder | See the code in [limits](../limits.md) |

One line says what a sweep did:

```text
watch: retention purged=1 outbox_removed=0 index_removed=0 codes=none
```

The audit trail gets `retention_purged` (one per engagement that a sweep purged, with `engagement_id`, a keyed hash of its id), `retention_purge_finished` or `retention_trimmed`. `retention_purge_finished` has no id: a purge that stopped half way is not named in the audit trail.

**Limits you should know.**

- The loop and `--once` are two processes that can write one log. Each append is locked, but a whole run is not. Starting `--once` while the loop runs the same monitor can make two runs. Stop the loop first.
- The `[budget.session]` limits of `policy.toml` count for the whole life of the `watch` process, not for each day. A loop that polls a lot reaches `max_requests` (default 200). When every source of a run then fails on a budget, the loop logs `stopping reason=session_budget_used_up` and exits with code 5, and the compose file restarts the service on failure, which gives a new budget. A run where some source still read does not stop the loop. Budget failures do not count as a site being down. Raise `max_requests` (up to 100000) and `max_bytes` to fit your monitors, so the restart is rare. The daily limit of `monitors.toml` is the real rate limit.
- The log is never rotated and stops at 64 MiB (`state_too_large`). Then every run fails until you purge. A first run of a large page costs about 100 KB, later runs cost about 60 bytes per source when nothing changed.
- The watcher does not match items against the terms of the subject. It reports every change of its sources.
- Only the watcher fills the local index. `onion_search` reads it. See below.

## The local index

Off by default. With `[watch] local_index = true` the watcher adds each page it read to a keyword index (plan 10.4). The index holds the set of words of the page, the host that served it and the day. It is saved as the sealed file `index` next to `log` in the folder of the engagement, under the same key, so `watch purge` removes it. `onion_search` searches it after the catalogs and before any engine (see the next table). Pages that only a hunt or `onion_fetch` read are not in it: those run in `mcp`, which writes nothing.

| Rule | Detail |
|---|---|
| What is added | Every page that was read, also a cut page or one that did not parse. Not a source that failed. |
| One page, one document | The key is a keyed hash of the source and the page text. A page that did not change since the last run is skipped and nothing is written. A changed page is a new document, and the old one stays until a cap pushes it out. |
| Caps | 200000 documents, 500000 words, 8000000 word and document pairs, 10000 hosts, 2048 words per page. When a cap is reached, the oldest documents (the oldest day first) are removed, one sixteenth of the index at a time, until the new page fits, at most 4 rounds (about 23 % of the index) for one page, and counted in `index_evicted`. A page that still does not fit is refused and counted in `index_refused`. An evicted page that is still the same is added again on its next run. A page too big for an empty index is refused and counted in `index_refused`. `watch purge` clears the index. The saved file has its own size cap of 96 MiB. With long words the file can reach it before the word or pair caps. Then the oldest documents go, in the same rounds, until the file fits, and are counted in `index_evicted`. |
| Failure | A failed save or a damaged file is counted (`index_error=<code>`) and never fails the run or the state. The file stays as it was. A damaged file is not replaced. To start again, stop `watch` and delete the file `index` in the folder of the engagement. |
| Memory | The whole index is read and written in memory. Each container has a 512 MiB limit. A search in `mcp` near the file cap was measured in the container (peak 253.1 MiB with catalogs at their cap). A save in `watch` at the caps was not measured. See [limits](../limits.md#local-index). |
| Search | `mcp` opens the file with its copy of the state key (`ONION_STATE_KEY_FILE`, else `config/state.key`, the copy `onion_monitor_findings` uses), for the loaded engagement while its window is open. A result is a host with `engines: ["local_index"]` and nothing else. `coverage.index` says `searched` or why not. Without the key copy in `mcp` the code is `state_key_file_missing` and the index gives nothing. |

## Setup and storage

The `watch` service is the monitor runner. It is opt-in: a plain `docker compose up` or `docker compose run mcp` never starts it and never needs a key.

What was run: the watcher ran in its container against Tor. The local index was written and searched in the real containers in one live run (one page, `watch --once`). Saving the index in the loop and at its size caps was not run. See "Not checked yet" in [`plans/STATUS.md`](../../plans/STATUS.md).

Set up the key and the volume first, then start it.

### Layout and the one-writer rule

| Item | Value |
|---|---|
| Image | The same as `mcp` (`onion-researcher/mcp:dev`, or the same digest in a release). `make images` builds it. |
| Network | None (`network_mode: none`). It reaches Arti only through the Unix socket of the `net` service, mounted read-only at `/run/net`. No published port, no route. |
| State volume | Named volume `state` (full name `onion-researcher_state`), mounted at `/state`. |
| Key | Compose file secret `state_key`, read at `/run/secrets/state_key`. |
| Settings | `ONION_NET_SOCKET`, `ONION_STATE_DIR=/state`, `ONION_STATE_KEY_FILE=/run/secrets/state_key`. The `watch` subcommand reads them. |
| Config | Your config folder, read-only at `/config`, as for `mcp`. |

Only `watch` can write the state volume (control MON-01). `mcp` mounts the same volume read-only. The only other writable mounts are Arti's own volume and `net-run`, where `net` makes its socket. `make compose-check` fails when the file breaks this, and also when `mcp` is given the key as a Docker secret. It checks the secret form only, not files: `mcp` can read a copy of the key from the read-only config folder (`/config/state.key`, see [Read the findings](#read-the-findings-through-mcp)). With it `mcp` can decrypt the state and still cannot write it.

Layout inside the volume, from `crates/server/src/state_store.rs`: one folder `e-<32 hex>` per engagement. It holds `salt`, `log`, `expiry`, `outbox.jsonl` and, when `[watch] local_index` is on, `index` (the writer builds it in `index.tmp` and renames it). The folder name is an unkeyed hash of the engagement id. A folder `p-<32 hex>` is a purge that is not finished.

### Create the root key

The key is 32 random bytes as 64 lowercase hex characters in a plain file. One trailing line feed is allowed. Nothing else is (no spaces, no capitals, no CRLF).

```bash
[ -e "$CFG/state.key" ] || ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$CFG/state.key" )
```

`$CFG` is [your config folder](../get-started.md#your-config-folder). The command never replaces a key. `config/` is ignored by the repository, and so is `*.key`. Keep the key out of the image, out of `compose.yaml` and out of any commit. Compose reads it from the config folder. To keep it elsewhere, set `ONION_STATE_KEY_HOST_FILE` to its path, but then `mcp` does not see it.

**Upgrading.** The default key path now follows `ONION_CONFIG_HOST_DIR`. If you set that variable and your key is still in `./config/state.key`, move the key to that folder. `watch` does not start without it.

The key loader refuses a link, a file that is not a plain file, a file of more than 256 bytes, and a file that every user can write (`state_key_file_writable`). A file that others can read is accepted.

The container runs as UID and GID 65532, so it must be able to read the file.

| Host | What happens | Do |
|---|---|---|
| Rancher Desktop on macOS | Checked: a file with mode 0600 owned by the macOS user was readable by UID 65532 in the container. | Nothing. |
| Linux | Not checked here. Docker bind-mounts the host file, so the container sees the host owner and mode. A 0600 file owned by you is not readable by 65532. | `sudo chown "$(id -u)":65532 "$CFG/state.key" && chmod 0640 "$CFG/state.key"`. You keep read and write, group 65532 can read, others get nothing. |
| Docker Desktop | Not checked. | Check with a throwaway container before you rely on it. |

Do not make the key world-readable on a shared machine (`chmod 0444` works but lets every local user read it).

### Back up the key

- Keep a copy offline, away from the volume and from any volume backup. Example: a password manager, or paper in a safe.
- A volume backup plus the key is the whole data. Keep them apart.
- The key alone opens nothing. Each engagement also needs its `salt` file from the volume.
- Lose the key and the records stay unreadable. There is no recovery and no key rotation yet.
- A purge deletes the salt of an engagement, so its records cannot be read even with the key and a copy of the log. A volume backup that still holds the salt keeps them readable. Delete old backups yourself.

### Start it

```bash
docker compose --profile watch up -d watch
docker compose run --rm watch watch --once <monitor-id>
```

The first command starts the loop and the second runs one monitor now. Both start Arti, which connects to Tor. The compose file restarts the service on failure (up to 5 times). See [Running the watcher](#running-the-watcher) for the exit codes.

`docker compose run mcp` is not affected: it needs no key and does not start `watch`.

### Look at the volume read-only

```bash
docker run --rm -v onion-researcher_state:/state:ro alpine ls -la /state
```

Any image with `ls` works. A write fails with "Read-only file system" (checked). Files are created with mode 0600 and folders with mode 0700, so the volume is readable only by UID 65532 and root. The records are encrypted: a listing shows sizes and times, not content.

### Back up or remove the volume

The commands are in [lifecycle](../how-to/lifecycle.md): [back up](../how-to/lifecycle.md#back-up), [restore](../how-to/lifecycle.md#restore) and [delete all watcher data](../how-to/lifecycle.md#delete-all-watcher-data).

`make down` and `docker compose down -v` delete the volume. `docker compose --profile watch down` (no `-v`) keeps it, but removes the watcher's audit trail: [save it first](../how-to/lifecycle.md#save-the-watcher-audit-trail).

Back up with a copy (a tar file), not with hard links. The writer refuses a state file it changes (log, outbox, salt, `index.tmp`) when that file has a second hard link (`state_not_regular_file`), and then a monitor run fails and `watch` stops. A hard-link backup (`cp -al`, rsnapshot, `rsync --link-dest`) on the same file system makes such links. To find them:

```bash
# Files in the state volume with more than one name. Stop watch first.
docker run --rm -v onion-researcher_state:/state:ro alpine find /state -type f -links +1
# On a Linux host, the folder of the volume, to look for the other names there:
docker volume inspect -f '{{ .Mountpoint }}' onion-researcher_state
```

The volume name is `<compose project>_state` (see `docker volume ls`). Delete the backup name of each file, not the live file in the volume: the live file is the state. Once the backup name is gone, the link count of the live file is 1 again and `watch` can write it.

### Read the findings through MCP

`onion_monitor_findings` reads the run log of the loaded engagement and `onion_status` warns about an overdue monitor. Both run in the `mcp` container, read only. They need two things.

| Need | How |
|---|---|
| The state volume | Nothing to do. `compose.yaml` mounts `state` read-only at `/state`. `ONION_STATE_DIR` changes the folder. |
| The key | `mcp` has no Docker secret. It reads `state.key` in the config folder, which it already mounts read-only, or the file named by `ONION_STATE_KEY_FILE`. Keep the key at `state.key` in your config folder. `watch` then gets it as a secret and `mcp` reads it from `/config/state.key`. |
| `monitors.toml` | Read once at start, for the overdue warning. Restart `mcp` after a change. |

The key in the config folder lets any process in `mcp` decrypt the state. The volume stays read-only for it. Keep the folder as private as the key. The loader refuses a link and a key file that every user can write.

**Arguments.** All are ids or small numbers. There is no path, key, name or term.

| Argument | Meaning |
|---|---|
| `engagement_id` (required) | The id in `engagement.toml`. Another id is `refused_scope`, reason `unknown_engagement`. The window must be open. |
| `monitor_id` | Only this monitor. The run numbers do not change. |
| `since_run` or `since_at` | Runs with a number above `since_run`, or that started after `since_at` (Unix seconds). Not both. Pass `next_since_run` of the last call to go on. |
| `max_runs`, `max_events` | 1 to 50 (default 10) and 1 to 500 (default 100). |
| `events_offset` | 0 to 100000 (default 0). Skips this many events of the first run of the call. See "A cut run" below. |
| `history` | 0 to 10 (default 0). With 0 the result has no `history` and no `source_history` key: it is the same bytes as before the argument existed. A number adds a top level `history` (that number) and `source_history` with that many change entries per source. Use a small number: 10 on 50 sources can be about 100 KB, and the result is sent twice (structured content and text). See "Source history" below. |

**Result.** `runs`, oldest first. A run has `run` (its number), `monitor_id`, `at`, `skipped_runs`, `outcome`, `complete`, `coverage` (`tried`, `answered`, `failed`, `not_recorded`, `parser_warnings`) and `sources`. `outcome` is `results` (an event), `nothing_found` (no event, every source read in full), `partly_read` or `could_not_look`. A source that was not recorded (the run stopped) or not read is never "nothing found". **A cut run.** A call shows at most `max_events` events. When the first run has more, it is cut: `events_cut` is true, `next_events_offset` is a number and the call ends there. To get the rest, call again with the same arguments, `since_run` set to `next_since_run` (the run before the cut run) and `events_offset` set to `next_events_offset`. Repeat until `events_cut` is false. Events are counted in order, source by source. When the call shows no run, `next_since_run` is the latest run number of the log.

A source has its keyed hash (the same in every run), whether it was read, its failures in a row, `down`, `degraded` and its events: `item_new`, `item_changed` (with the names of the fields), `item_removed`, `source_down`, `source_up`, `parser_degraded`. Items are hashes. The text of an item is in the outbox.

**Source history.** With `history` above 0 the result has `source_history`: `sources_total`, `returned` and `sources` (at most 50, in log order). Each source has `monitor_id`, `source` (the keyed hash), `runs_listed` (runs that listed it), `runs_read` (runs that read its page), `first_seen` and `last_seen` (`run` and `at` of the first and last run that read the page, in the order of the log, not by clock time. null when none did. `at` is Unix seconds and loses precision above 2^53 in a JavaScript client), `totals` (counts of `item_new`, `item_changed`, `item_removed`, `source_down`, `source_up` and `parser_degraded` over the whole log), `history_total` (runs with at least one event) and `history` (here a list: the newest of those runs, at most the top level `history` of them, oldest first, each with `run`, `at` and the same counts). It reads the whole log of the engagement: `since_run`, `since_at` and the run caps do not narrow it, `monitor_id` does. A source that was listed and never read is not seen. The section reads the same log and adds no write path. Only hashes, numbers and times are in it.

**Errors.** `isError` is true and there is no run. A refusal has `status: refused_scope` and a `reason`: `no_engagement`, `engagement_invalid`, `unknown_engagement`, `engagement_not_started`, `engagement_expired`. Every error result has `retryable: false` and a `next_step`. `unknown_engagement` is `fix_arguments` (use `engagement.id` from `onion_status`). The reasons about the engagement file or the log are `ask_operator`. A log that cannot be read has `status: state_unavailable` and a `reason`:

| Reason | Meaning |
|---|---|
| `state_dir_missing` | The state volume is not mounted here. |
| `state_key_file_missing` | No key file at `ONION_STATE_KEY_FILE` (default `state.key` in the config folder). |
| `state_key_file_unreadable` | The key file is there and the server may not read it. The server runs as UID 65532. Give that user read access and keep the file closed to other users (on Linux, for example a group of 65532 and mode 0440; not checked in a container). |
| `state_bad_key`, `state_key_file_writable`, `state_not_regular_file` | The key file is not a key, every user can write it, or a path is a link or not a plain file, or a state file the writer changes has a second hard link (a hard-link backup of the volume does that: use a copy). |
| `state_authentication_failed` | The key is wrong, or a record was changed. |
| `state_malformed`, `state_bad_version`, `state_out_of_sequence`, `state_broken_chain` | The log is cut, damaged, reordered or has a record removed. |
| `state_key_missing`, `state_salt_damaged` | The `salt` of the engagement is gone or damaged. The records cannot be read. |
| `state_too_large`, `state_io` | The log is over 64 MiB, or a read failed. |
| `runlog_*` | A record has a valid seal and is not a run record. |
| `engagement_not_monitorable` | The engagement id has an upper case letter or a dot. The state cannot hold it. |

Nothing is skipped: a changed, moved or removed record in the middle of the log and a wrong key give an error, never an empty result. **What it cannot see.** The read has no anchor (the head and count seen last), so three kinds of damage are not seen: a cut at a record boundary (the newest records removed), a deleted log and a roll back to an older valid copy. They read as fewer runs or none, so a quiet log is not proof that nothing happened. Keeping the head outside the volume is the fix and is not built (see [limits](../limits.md)). `onion_status` shows the same codes as `monitors.state: unavailable` and gives no warning.

**Read the outbox from the host.** The outbox is the only place with item text. Use a read-only mount:

```bash
docker run --rm -v onion-researcher_state:/state:ro alpine find /state -name outbox.jsonl -exec cat {} +
```

For a folder on the host instead, see the next section.

### Host folder for output (optional)

The plan wants a host outbox folder. The watcher writes its outbox inside the state volume (`outbox.jsonl` in the folder of the engagement), so the compose file has no second writable mount. To get a host folder, back the named volume with a host path in an override file. Do not edit `compose.yaml`.

```yaml
# compose.state-host.yaml
volumes:
  state:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: /srv/onion-state   # must exist. On Linux: owned by 65532, mode 0700
```

```bash
docker compose -f compose.yaml -f compose.state-host.yaml --profile watch up -d watch
```

Do this before the first start, or remove the old volume first. Checked on Rancher Desktop: a container wrote a file into such a volume and it appeared in the host folder. The whole volume is then on the host disk. `make compose-check` reads `compose.yaml` only, so it does not see the override.
