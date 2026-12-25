# Upgrade, back up, delete, uninstall

In each new shell, run this in your clone. `$CFG` is [your config folder](../get-started.md#your-config-folder).

```bash
# Plugin only. Skip this line for plain docker compose.
export ONION_CONFIG_HOST_DIR="${ONION_CONFIG_HOST_DIR:-$HOME/.config/onion-researcher}"
CFG="${ONION_CONFIG_HOST_DIR:-$PWD/config}"
```

If you set `ONION_STATE_KEY_HOST_FILE`, set it in that shell too. With a release, work in its folder and add `-f compose.release.yaml` to every `docker compose` command.

> `make down` and `docker compose down -v` **delete your watcher data**. To stop, use `docker compose --profile watch down`. It still deletes the watcher's audit trail, so [save it first](#save-the-watcher-audit-trail).

## Upgrade

Read the [release notes](../releases/) first. If you use the watcher, [save the audit trail](#save-the-watcher-audit-trail): `down` removes it. Then:

```bash
git pull
make images
docker compose --profile watch down
```

A plugin added from GitHub with no clone of your own: run `claude plugin marketplace update onion-researcher` first, then `make images` in `~/.claude/plugins/marketplaces/onion-researcher`.

If you use the plugin, run both commands, however you added it:

```bash
claude plugin marketplace update onion-researcher
claude plugin update onion-researcher@onion-researcher --scope user   # the scope you installed it in
```

A plugin added from GitHub runs from a cached copy, `compose.yaml` included. If that copy looks old after the update, uninstall the plugin and install it again.

Start a new session. If you use the watcher, run `docker compose --profile watch up -d watch`. Your config folder and data stay.

If you set `ONION_CONFIG_HOST_DIR` and your `state.key` is still in `./config`, move the key to your config folder. `watch` does not start without it.

## Refresh the denylist

`onion_status` warns `denylist_stale` when the list is old. Run your [setup command](../get-started.md#set-up-the-denylist) again, start a new session, and restart the watcher.

## Back up

| What | Holds |
|---|---|
| Config folder | Settings and keys |
| Volume `onion-researcher_state` | Watcher log, index and outbox |

What each file holds: [data handling](../compliance/data-handling.md#stored-data).

This writes both backups outside your clone, readable by you only:

```bash
docker compose --profile watch stop watch
( umask 077
  mkdir -p "$HOME/onion-backup/config" "$HOME/onion-backup/state"
  tar czf "$HOME/onion-backup/config/config-backup.tgz" -C "$CFG" .
  docker run --rm -v onion-researcher_state:/state:ro alpine tar czf - -C /state . > "$HOME/onion-backup/state/state-backup.tgz" )
```

- **Now move one of the two elsewhere.** The config backup holds your keys, and the key opens the data in the state backup.
- Never put a backup in your clone.
- The state backup holds the outbox in plain text, and it stays readable after a purge.
- Do not use hard-link backups (`cp -al`, rsnapshot) on the state volume. The watcher then [refuses to write](../reference/monitors.md#back-up-or-remove-the-volume).

## Restore

This replaces your settings and the current watcher data. Close your sessions first, and [save the audit trail](#save-the-watcher-audit-trail) if you want it. Set the two paths to where your backups are.

```bash
docker compose --profile watch down --remove-orphans
mkdir -p "$CFG"
tar xzpf "$HOME/onion-backup/config/config-backup.tgz" -C "$CFG"
docker volume rm onion-researcher_state
docker compose --profile watch up --no-start watch
docker run --rm -i -v onion-researcher_state:/state alpine tar xzf - -C /state < "$HOME/onion-backup/state/state-backup.tgz"
```

`--remove-orphans` also removes a [kept `mcp` container](../reference/audit-and-reports.md#keep-a-docker-log-of-mcp) and its log. Such a container blocks `docker volume rm`.

On Linux, set the [key owner](keys.md#let-the-container-read-them) again.

## Save the watcher audit trail

The trail is the Docker log of the `watch` container, at most 3 files of 10 MB. `down` removes the container, and the log with it.

```bash
docker compose --profile watch stop watch
( umask 077
  mkdir -p "$HOME/onion-backup"
  docker compose --profile watch logs --no-log-prefix watch > "$HOME/onion-backup/watch-audit-$(date -u +%Y%m%dT%H%M%SZ).log" 2>&1 )
```

Each save makes a new file. An empty file means the container was already gone.

## Retention

Only the watcher deletes old data. If it never runs, nothing expires.

| Data | Deleted |
|---|---|
| Index pages, outbox lines | Older than `retention_days` |
| All watcher data of an engagement | `retention_days` after `expires` |
| Backups, saved audit trails, reports | Never. Delete them yourself. |

Keep `policy.toml`, `engagement.toml`, `monitors.toml` and `state.key` until the data is gone. Rules and codes: [retention reference](../reference/monitors.md#retention).

## Delete one engagement now

This cannot be undone.

```bash
docker compose --profile watch stop watch
docker compose --profile watch run --rm --no-deps watch watch purge <engagement-id>
```

`--no-deps` keeps `net` and Arti from starting. Also delete your backups of it.

## Delete all watcher data

This cannot be undone. Close your sessions first, and [save the audit trail](#save-the-watcher-audit-trail) if you want it.

```bash
docker compose --profile watch down --remove-orphans
docker volume rm onion-researcher_state
```

`--remove-orphans` also removes a kept `mcp` container and its log.

## Uninstall

Close your sessions, then:

```bash
claude plugin uninstall onion-researcher@onion-researcher
claude plugin marketplace remove onion-researcher
docker compose --profile watch down -v --remove-orphans
docker image rm onion-researcher/mcp:dev onion-researcher/arti:dev
```

`down -v` deletes the watcher data and its audit trail. To keep the trail, [save it first](#save-the-watcher-audit-trail). `--remove-orphans` removes a kept `mcp` container and its log. Without it, that container and the volumes it uses stay. Your backups stay. Your config folder stays, with its keys. To delete it too (no undo): `rm -rf "$CFG"`.
