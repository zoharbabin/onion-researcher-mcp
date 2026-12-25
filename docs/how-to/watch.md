# Watch sites on a schedule

The `watch` service reads the pages you list and records what changed. No model runs it.

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

## 1. Prepare

| Need | How |
|---|---|
| `engagement.toml` | [Hunt, step 1](hunt.md#1-say-what-you-hunt-for) |
| `monitors.toml` | Below |
| Each source host allowed in `policy.toml` | [Allow hosts](allow-hosts.md) |
| `state.key` | [Keys](keys.md) |

This copies the sample only when you have no file yet:

```bash
[ -e "$CFG/monitors.toml" ] || cp examples/monitors.example.toml "$CFG/monitors.toml"
```

The sample holds two monitors: `mon-leak-sites` (subject `org-main`) and `mon-supplier` (subject `supplier-1`). Change or delete **both**:

| Set | To |
|---|---|
| `engagement` | Your engagement `id` |
| `subject` | A subject in your `engagement.toml`. A monitor that names a missing one is refused (`unknown_subject`). |
| `address` | A real source. The sample addresses do not exist. |

## 2. Run one monitor now

```bash
docker compose run --rm watch watch --once <monitor-id>
```

This starts Arti, which connects to Tor. A good run ends with a line like:

```text
watch: run monitor=mon-leak-sites sources=2 answered=2 new=3 changed=0 removed=0 down=0 up=0 degraded=0 outbox_failed=0
```

`answered=0` means no source was read.

## 3. Start the schedule

```bash
docker compose --profile watch up -d watch
docker compose --profile watch logs watch
```

| To | Run |
|---|---|
| Stop the watcher | `docker compose --profile watch stop watch` |
| Apply a config change | `docker compose --profile watch restart watch` |
| Stop everything, keep data | `docker compose --profile watch down`. [Save the audit trail](lifecycle.md#save-the-watcher-audit-trail) first: this removes it. |

Stop the schedule before you use `--once` on the same monitor.

## 4. Read what it found

In a session: `Run onion_monitor_findings for engagement <id>.` It gives hashes and field names, not page text. A quiet log is not proof that nothing happened.

The text of new items is in the outbox. It is plain, untrusted page text:

```bash
docker run --rm -v onion-researcher_state:/state:ro alpine find /state -name outbox.jsonl -exec cat {} +
```

## Exit codes

| Code | Means |
|---|---|
| 0 | The run finished. A source may have failed. |
| 1 | The state could not be read or written |
| 2 | Wrong arguments |
| 3 | Refused: unknown monitor, or the engagement does not allow it |
| 4 | Tor was not ready in time |
| 5 | The session budget is used up. Raise `max_requests` in `policy.toml`. |
| 77, 78 | [The server cannot start](troubleshoot.md#the-server-does-not-start) |

Old data is deleted by [retention](lifecycle.md#retention). All rules: [watcher reference](../reference/monitors.md#running-the-watcher).
