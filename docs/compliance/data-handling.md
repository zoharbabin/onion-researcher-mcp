# Data handling

What the tool stores, what leaves your machine, and how to delete it.

| Question | Section |
|---|---|
| What is on disk? | [Stored data](#stored-data) |
| Who else sees data? | [What leaves your machine](#what-leaves-your-machine) |
| When is it deleted? | [Retention](#retention) |
| How do I delete it now? | [Delete](#delete) |
| Where is personal data? | [Personal data](#personal-data) |

The `mcp` server writes no files. Only the opt-in `watch` service stores data, in the `state` volume. Docker also logs container output, but not that of `mcp` unless you turn it on, see [Elsewhere](#elsewhere).

## Stored data

### Config folder

The plugin uses `~/.config/onion-researcher`. Plain `docker compose` uses `./config`. `ONION_CONFIG_HOST_DIR` names another one. You write these files, and the server only reads them.

| Data | Encrypted | Holds |
|---|---|---|
| `policy.toml`, `monitors.toml`, catalogs | No | Onion addresses you chose |
| `engagement.toml` | No | Owner, approver, legal basis, watch terms, person names and emails |
| `state.key`, `evidence.key` | No (they are the secrets) | The keys. Protect the files. |
| `denylist/` | No | The downloaded abuse list (host hashes) |
| `audit-trail.log` | No | Only if you save one there |

### State volume (`watch` only)

One folder per engagement.

| File | Encrypted | Holds |
|---|---|---|
| `log` | Yes | Keyed hashes, counts, ids and codes. No page text. |
| `index` (only with `local_index = true`) | Yes | Words of redacted pages, their hosts and days |
| `outbox.jsonl` | **No** | Sanitized, redacted page text of changed items |
| `expiry` | Partly | Engagement id in clear. Expiry numbers sealed. |
| `salt` | No | Random bytes. Without it the records cannot be read. |

### Elsewhere

| Data | Where | Holds |
|---|---|---|
| Audit trail | stderr of each run. For `mcp`, only your MCP client gets it, unless you save it (next row) or turn the Docker log on. For `watch`, it is the Docker log of the `watch` container. | Codes, counts, ids and keyed host hashes. No URL, address or term. A [declared subject](../reference/engagement.md#agent-declared-scope-agent_scope) has a sealed copy of its values. |
| [Saved audit files of `mcp`](../reference/audit-and-reports.md#save-the-audit-trail-to-a-file), only with `ONION_AUDIT_LOG_DIR` | Your folder on the host, one file per session | The audit trail above and its chain head, with times. No page text. Kept until you delete them. |
| Docker log | On the host, at most 3 files of 10 MB per container | What a container printed. None for `mcp` by default. |
| [Docker log of `mcp`](../reference/audit-and-reports.md#keep-a-docker-log-of-mcp), only if you turn it on | On the host, same size limit | Tool results with page text, and audit lines, in clear. Kept until the container is removed (`run --rm` removes it). |
| Arti cache and state | `arti-data` volume | Tor network and relay data. No pages. |
| Budgets, approvals, declared subjects, evidence bodies | Memory of `mcp` | Gone when the server stops |

## What leaves your machine

| To | What | When |
|---|---|---|
| Onion sites, through Tor | `GET` and `HEAD` requests for a path and query. No cookies, no `Referer`. | Fetch, hunt, verify, watch |
| The Tor Project's onion site, through Tor | A health check request | While the server runs |
| Search engines, through Tor | Your query | A search outside `strict` that no catalog or index answered, or with `remote: true`. Ahmia is on by default. Protected terms are held, with [gaps](../limits.md#protected-terms). `allow_remote_sensitive_terms` lets person names out. |
| Your MCP client and model provider | Every tool argument and result | Always |
| Your local network | That you use Tor | While Arti runs |
| `ahmia.fi`, clearnet, from your host | One download of the abuse list. It sees your IP. | When you run the [setup script](../get-started.md#set-up-the-denylist) |
| Image and package hosts (`ghcr.io` for releases), clearnet | Build downloads and image pulls | When you build or pull the images |

Use a model endpoint with zero retention and no training, in a region you choose.

## Retention

`retention_days` in `engagement.toml` (1 to 730, default 90) applies to `watch` data.

| Data | Deleted when |
|---|---|
| An outbox line or index page | It is more than `retention_days` old (whole UTC days) |
| All state of an engagement, `log` included | `expires` plus `retention_days` has passed |

- **Only a `watch` run deletes** (the loop or `--once`). With no run, nothing expires.
- When in doubt it keeps data, and logs a code. See [retention](../reference/monitors.md#retention).
- Nothing else expires by itself: config files, saved audit trails, reports, backups and client transcripts are yours to delete.
- Gaps: [limits](../limits.md#state-and-retention).

## Delete

The commands are in one place: [upgrade, back up, delete, uninstall](../how-to/lifecycle.md).

| To delete | Go to |
|---|---|
| One engagement | [Delete one engagement now](../how-to/lifecycle.md#delete-one-engagement-now) |
| All watcher data | [Delete all watcher data](../how-to/lifecycle.md#delete-all-watcher-data) |
| Everything on your machine | [Uninstall](../how-to/lifecycle.md#uninstall), then your config folder |
| Saved audit files of `mcp` | Delete the files in your `ONION_AUDIT_LOG_DIR` folder. `retention_days` does not cover them. |
| A Docker log of `mcp` that you turned on | Remove the container: `docker rm <container>` |
| Client transcripts | Your MCP client, and your model provider's process |

- [Back up](../how-to/lifecycle.md#back-up) outside the clone, readable by you only.
- Delete your own backups, saved audit trails and reports. A backed-up `outbox.jsonl` is readable by anyone. The rest of a backup that holds the `salt` file stays readable to whoever has the key.

## Personal data

Dark web pages can hold other people's personal data.

| Place | Personal data it can hold | What limits it |
|---|---|---|
| `engagement.toml` | Names, emails and handles you list | You list only what you need |
| Tool results | Page text | Redaction, `standard` by default |
| Docker log of `mcp` | The same tool results | No log by default. Size limit. |
| `outbox.jsonl`, `index` | Text or words of monitored pages | Redaction, retention. The index is encrypted. |
| Audit trail | No names in clear | Declared values are sealed with the state key |
| Client and model provider | Everything you send and receive | Their terms and settings |

- Redaction is pattern-based and misses items ([rates](../measurements.md#redaction-miss-rates)).
- Redaction `off` works only with `allow_unredacted = true` in `policy.toml`.
- Credential, secret and payment hunts, email lookups of `ioc_pivot` and the mirror check of `onion_verify` read pages before redaction, in memory. What leaves the server is masked or redacted.

## Lawful use

- You are responsible for lawful use, inside an authorized scope. Onion content can be illegal to access in some places.
- `engagement.toml` records purpose, legal basis and dates. It does not prove authorization.
- A person hunt needs a person who is listed or declared. No setting lets a hunt look for a home address, family, location or routine, score a person, or return images or full credential sets.
- `onion_search` and the `query` of `onion_fetch` accept any words, a person's name included.

## Your records

Templates to copy and fill in. They are a start, not legal advice.

- [Data protection impact assessment](../templates/dpia.md)
- [Record of processing activities](../templates/record-of-processing.md)
