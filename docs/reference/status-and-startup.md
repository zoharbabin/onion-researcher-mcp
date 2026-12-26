# Status and start-up

Read `onion_status`, and fix a server that will not start.

## Reading `onion_status`

| Field | Look for |
|---|---|
| `server.version` | The build you expect |
| `policy.mode` | The mode you set |
| `policy.allowlist_size` | The number of `[[allow]]` entries. 0 in `strict` means nothing can be fetched. |
| `policy.file_sha256` | Matches `shasum -a 256 policy.toml`. `null` means the server found no file: check `ONION_CONFIG_HOST_DIR`. |
| `manifest_sha256` | Same value on every start of one release. A change means a tool definition changed. |
| `audit_chain_head` | The chain head at this moment. Later lines change it, so it does not work with `--head` on the finished trail. |
| `budget` | `requests_left`, `new_hosts_left`, `bytes_left`, `searches_left` |
| `search` | `available` is false in `strict`. Per engine that is on: `breaker` (`closed`, `open`, `half_open`), `consecutive_failures`, `retry_in_secs`, and the outcome and reason of its last search. `breaker: open` means the engine is not asked until the time is up. |
| `catalogs` | `manifest` (`absent`, `ok`, `invalid`), counts of configured, loaded and failed catalogs, entry count, a fixed code per skipped catalog |
| `monitors` | `state`: `ok`, `absent`, `invalid` or `unavailable`, and a fixed `reason`. When `ok`: one entry per monitor of the loaded engagement (`id`, `last_run_at`, `due_by`, `overdue_secs`) and `warnings`. A warning is `{"code": "monitor_overdue", "monitor": <id>, "overdue_secs": <n>}`: no run started by the last run plus the interval, the jitter and a grace of half an interval (at least 15 minutes). It should be empty. A volume that is not mounted or a key that is missing is `unavailable` and gives no warning (see [Read the findings](monitors.md#read-the-findings-through-mcp)). |
| `engagement` | `state` (`absent`, `loaded`, `invalid` with a fixed `error` code), and when loaded: `id`, `sha256` of the file (compare with `shasum -a 256 engagement.toml`), `validity` (`active`, `not_started`, `expired`), `expires_in_secs`, `purpose`, the allowed `modes`, and `subjects`: for each subject (at most 50, then `subjects_not_listed` counts the rest) its opaque `id`, its `kind`, the `modes` that can run on it and its `origin` (`engagement` for a subject of the file, `agent_declared` for one the agent declared this session; the file's subjects come first), and `declared_left`, the number of subjects a declare could still add (the smaller room of `max_subjects` and `max_per_24h`, and 0 when `[agent_scope]` has `enabled = false`). Both change during the session. `warnings` holds fixed codes: `engagement_expires_soon` (fewer than 14 days are left, see [Renew](engagement.md#renew-an-engagement)), `subject_ids_change_on_restart` and `subject_label_like_term`. Never a term, a label, a name, an owner or the basis text. |
| `policy.allow_open_mode`, `policy.warnings` | `warnings` holds `open_mode_on` when the mode is `open`. It should be empty. |
| `approval` | `prompts_left`, `timeout_secs`, and counts of hosts approved and declined this session. Never a host. |
| `denylist` | `mode` is `tag` unless you chose `block`. `level` should be `fresh` and `warnings` empty. `warn`, `clock_skew` and `untrusted` mean run the [denylist setup](../get-started.md#set-up-the-denylist) again and start a new session (see [Abuse denylist](denylist.md#abuse-denylist)). |
| `build.build_epoch`, `age_days`, `stale` | Build age and level (see [build age](configuration.md#build-age)). `overridden` and `clock_skew` explain odd cases. |
| `tor.state` | `ready`, `bootstrapping` (the canary has not passed yet) or `unavailable` (it passed once, and the last check failed) |
| `tor.last_canary_ok_seconds_ago` | `null` until the first pass |
| `tor.last_failure` | `none`, `unreachable`, `bad_response` or `clock_skew` |
| `sandbox.landlock` | `state`: `enforced`, `partial`, `unavailable`, `failed` or `not_applied`. `kernel_abi`: the Landlock version of the kernel, or `null`. `required`: `true` when `ONION_SANDBOX_REQUIRE=1` was set. See [File system sandbox](../explanation/architecture.md#file-system-sandbox). |
| `self_check` | One entry per check: `id`, plan `item` number and `state` (`pass`, `fail` or `pending`). See the table below. |

Not shown yet: image digests (they are only in the start audit event).

A bind mount from a folder the Docker VM does not share arrives empty. The server then starts in `strict` with no allowlist and `file_sha256` is `null`. A folder under `/tmp` on macOS is one example.

## When the server will not start

Two exit codes. In both, stdout stays empty.

| Exit | Meaning |
|---|---|
| 78 | A setting is wrong |
| 77 | The start-up self-check failed |

### Exit 78: settings

The reason is on stderr, prefixed `onion-researcher-mcp: refusing to start:`.

| Message | Cause | Fix |
|---|---|---|
| `policy.toml is invalid: <code> at <field>` | Bad TOML, unknown key, wrong type, out of range, bad host, duplicate host | Fix the named field. An unknown key shows as its table, `?` and its line, for example `output.? line 3`. Its name is not printed. Codes: `policy_syntax`, `policy_unknown_key`, `policy_missing_key`, `policy_wrong_type`, `policy_out_of_range`, `policy_invalid_value`, `policy_bad_host`, `policy_duplicate_host`, `policy_open_mode_not_allowed`, `policy_unredacted_not_allowed` |
| `policy.toml cannot be read (<kind>)` or `is not valid UTF-8` | Permissions, or the path is a folder | Fix the file |
| `ONION_SOCKS_ADDR: ...` | In `mcp` or `watch`: set together with `ONION_NET_SOCKET`. `net-serve` prints `net-serve: refusing to start: socks_addr_invalid` or `socks_addr_unset` | Use `10.199.0.2:9150` on `net`, or leave `compose.yaml` as it is |
| `ONION_IMAGE_DIGEST_MCP must be sha256:<64 lowercase hex> or unset` (or `_ARTI`) | Bad digest | Fix or unset |
| `ONION_SANDBOX_REQUIRE must be 1, 0 or unset` | A typo in the option | Use `1`, `0` or leave it unset |
| `ONION_BUILD_EPOCH is not Unix seconds (9 to 11 digits)` | A bad value was compiled in | Rebuild with a good value |

Exit code 1 means the random source or the TLS setup failed, or the MCP session failed (`net-serve` exits 78 with `tls_setup_failed`). A session failure prints one fixed code:

| Code | Meaning |
|---|---|
| `session_start_unexpected_message` | The client's first messages were not the ones a session starts with |
| `session_start_bad_response` | The server could not build its answer to `initialize` |
| `session_start_initialize_failed` | `initialize` was answered with an error |
| `session_start_transport_error` | An answer could not be written during the start |
| `session_start_cancelled` | The start was cancelled |
| `session_start_failed` | Another start failure |
| `session_failed` | The session started and its task failed |

### Exit 77: self-check

The server checks its own container before it serves anything. It writes one line per failed item, then stops:

```text
onion-researcher-mcp: self-check failed: <id>
onion-researcher-mcp: refusing to start: the startup self-check did not pass
```

The audit trail then holds `config_bound`, a `self_check` event with every item's state, other start events such as `denylist_tag_mode_on`, and `session_end`. No flag or variable turns a check off.

| Id | Plan item | Fails when | Usual cause |
|---|---|---|---|
| `non_root` | 1 | Any of the real, effective, saved or file-system UIDs is 0 | `user: root` in compose |
| `no_capabilities` | 1 | `CapEff`, `CapPrm` or `CapBnd` is not 0 | `cap_add` in compose |
| `no_new_privileges` | 1 | `NoNewPrivs` is not 1, read before the file system sandbox is applied (the sandbox sets the flag itself) | `no-new-privileges` removed |
| `seccomp_filter` | 1 | `Seccomp` is not 2 (filter mode) | `seccomp=unconfined`, or the `seccomp=` line removed from `security_opt` |
| `read_only_root` | 2 | The root file system is not mounted read-only | `read_only: false` |
| `no_default_route` | 3 | A route leaves the local subnet: a default or split-default route, a gateway, or an on-link route outside the private ranges (10/8, 172.16/12, 192.168/16). The compose subnet must be private | `mcp` attached to a network with a way out |
| `socks_greeting` | 4 | The `net` service does not answer over `ONION_NET_SOCKET`, or `net` cannot get a SOCKS5 greeting answered by Arti, or the variable is unset | `net` or Arti is down, or the path is wrong. The server asks once a second for 30 s before it fails, so a slow Arti start is fine |
| `policy_parses` | 6 | `policy.toml` did not parse | A bad policy exits 78 before this point, so you should not see it |

`tor_canary` (plan item 5) is not a start-up check. See below.

With `ONION_SANDBOX_REQUIRE=1` the server also stops, with exit 77 and no `self-check failed` line, when the file system sandbox is not enforced:

```text
onion-researcher-mcp: sandbox: landlock unavailable: ...
onion-researcher-mcp: refusing to start: the sandbox is required (ONION_SANDBOX_REQUIRE=1) and is not enforced
```

The real binary refuses to run outside a hardened container, for example with a bare `docker run`. Run it only through `compose.yaml`.

### Tor canary

After start, a background task fetches the Tor Project canary through Arti and compares its `Date` header with your clock. It retries with growing waits until it passes, and re-checks at a fixed interval after that (values in [`selfcheck.rs`](../../crates/server/src/selfcheck.rs)).

| `tor.state` | `onion_fetch` answers | Meaning |
|---|---|---|
| `bootstrapping` | `tor_bootstrapping`, reason `canary_pending`, retryable | The canary has never passed. Wait and retry. Nothing is dialed. `onion_search` answers the same when it would ask an engine. |
| `ready` | Normal | The last canary check passed |
| `unavailable` | `tor_unavailable`, reason `canary_failed` | It passed once and the last check failed. It clears at the next pass. |

- A policy refusal is never hidden by Tor's state, and a call that cannot run costs no budget.
- After a pass the canary waits 10 minutes. If Arti stops and comes back in that time, a fetch or search that meets the open proxy breaker (`proxy_breaker_open`) asks for a canary check. The check starts at least 10 seconds after the last one ended. The breaker closes when it passes.
- `onion_status` works in every state, and so does `onion_verify` without `checks`. `onion_verify` with `checks: ["https_certificate"]`, `["omg_files"]` or `["mirrors"]` meets the same gates as a fetch: `tor_bootstrapping` and `tor_unavailable` appear in its `https_certificate` object, or as the reason of the files in its `omg_files` and `mirrors` objects, and the offline answer is still returned.
- Before the first pass, every failure keeps the state at `bootstrapping`. Read `tor.last_failure`. `clock_skew` means the canary's `Date` is more than 5 minutes from your clock: fix the clock.

### Check by hand

| Check | Command |
|---|---|
| No route off the proxy network, inside the container | `docker compose run --rm -T --no-deps mcp selftest --route-only` |
| Arti answers, a Tor Project onion is fetched | `docker compose run --rm -T mcp selftest` (uses Tor) |
| Network leak suite | `make test-leak` (from a clone) |
| Self-check suite: baseline start, one control removed at a time, Arti stopped | `make test-container` (from a clone) |

`make test-container` needs Docker and Tor, takes a few minutes, and is not part of `make verify`. It uses its own compose project and subnet. Details: [`tests/README.md`](../../tests/README.md).
