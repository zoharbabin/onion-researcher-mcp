# Search engines and catalogs

Where `onion_search` looks. Task page: [search](../how-to/search.md).

## Search engines

| Engine | Default | Turn it |
|---|---|---|
| `ahmia` | On | Off: name it in `disabled` |
| `vormweb` | Off | On: name it in `engines` and acknowledge it in `acknowledged` |

```toml
[search]
engines = ["vormweb"]
acknowledged = ["vormweb"]     # you accept the engine warning
disabled = []                  # ["ahmia"] turns the default engine off
deadline_ms = 45000            # per engine, 1000 to 120000
breaker_failures = 3           # failures in a row that open the breaker, 1 to 10
breaker_open_secs = 120        # how long it stays open, 1 to 3600
```

| Rule | Detail |
|---|---|
| Known ids | Only engines compiled into the build: `ahmia`, `vormweb`. An unknown id stops the start. So does an id in both `engines` and `disabled`. |
| Acknowledgement | An engine in `engines` that is not in `acknowledged` stops the start. An `acknowledged` id that is not in `engines` does too. |
| Old `[engines]` table | Removed. A file that still has it stops the start (unknown key). Use `[search]`. |
| Start notice | For each engine that is on, stderr gets a warning line (the engine sees every query, and its results can include scams and harmful sites) and the audit trail gets an `engine_enabled` event with the engine id. Neither has an address. In `strict` mode there is no event, and a single line says search is off when `engines` names one. |
| Which address | The engine address is part of the build, not of the policy file. It is reachable for the search requests only. It is not on your allowlist, so `onion_fetch` still refuses it. |
| What a search sends | VormWeb: one `GET`. Ahmia: two, inside the one deadline: `/` for the hidden field of its search form, then `/search/` with the query and that field. Both count against the request budget, and with room for only one neither is sent. No cookie, no `Referer`, no redirect followed, 2 MiB read cap for each, on circuits never shared with `onion_fetch`. The query goes through the outbound secret scanner first: a secret is `refused_outbound_secret`, a query over 120 characters is `refused_policy` with reason `query_too_long`. Both make no connection. |
| Engine limits | Ahmia takes at most 100 characters and 10 words. A longer query is not sent to it: its entry has `outcome: error`, reason `query_too_long`. |
| Denylist | By default (`denylist = "tag"`) nothing is dropped: a listed hit stays and has `denylisted: true`, and `coverage.tagged_denylist` counts the tagged hosts. With `denylist = "block"` a hit on a denylisted host is dropped before the merge, and the result only counts them (`coverage.dropped_denylist`). In block mode a denylisted engine address is not asked (reason `denylist_hit`). In tag mode the engine is asked and its entry has `denylisted: true`. The engine address is checked against the list at runtime. The built-in VormWeb address is on the list (checked in December 2026). With `block` a search with only that engine on ends `could_not_look`. With the default `tag` the engine is asked and its results are tagged. With no usable denylist the search is refused (reason `denylist_untrusted`). |
| Tor state | A search that would ask an engine answers `tor_bootstrapping` or `tor_unavailable` like a fetch, with no connection. A search that asks no engine (`local_only`, or a catalog answered it) does not need Tor. |

The engine sees every query you send it. The model provider also sees every result. Do not search for text you would not give to both. See [limits](../limits.md#network-and-privacy).

### Reading a search result

| Field | Meaning |
|---|---|
| `outcome` | `results`, `nothing_found` or `could_not_look` (`isError` is true for `could_not_look` only) |
| `looked` | False when no source could be read. A catalog with no accepted entry is not a source. |
| `coverage.remote` | The engine part: `not_asked` (none was asked), `all_read`, `partly_read` or `none_read`. `nothing_found` with `partly_read` means "nothing in the part that answered". There is no single "complete" flag. |
| `coverage.remote_skipped` | Why no engine was asked: `local_only`, `no_engine_on`, `catalog_answered`, `index_answered`, `protected_term` or `engagement_invalid` (see [Remote search terms](engagement.md#remote-search-terms)). Null when engines were asked. |
| `coverage.engines` | One entry per engine: `outcome` (`ok`, `empty`, `filtered`, `parser_degraded`, `refused`, `timeout`, `breaker_open`, `error`), `read`, a fixed `reason` and `status` when it was not read, `hits`, `dropped`, `elapsed_ms` |
| `parser_degraded` | The engine page did not look like the layout the parser knows. It is not an empty answer. It means the engine changed or the parser is wrong. Ahmia also gives it for a result page from which no link was accepted. |
| `refused` | The engine will not run this query. Ahmia shows a help page instead of results. Nothing was searched, so it is not an empty answer, and it does not count toward the breaker. |
| `coverage.catalogs` | How many catalogs were searched and how many hosts they matched |
| `coverage.capped` | Hits left out: over `max_results`, over 3 per host, or catalog matches not built |
| `coverage.dropped_denylist` | Only with `denylist = "block"`: hits removed for being on the denylist. A number only. |
| `coverage.tagged_denylist` | With `denylist = "tag"` (default): hosts of the hits that are on the denylist and were kept, tagged. A number only. |
| `results[].allowed` | The host is on your allowlist, or `open` mode, or a person approved it in this session. A search result never changes that. |
| `results[].approval` | Only in `discover` mode, only when `allowed` is false. What `onion_fetch` would answer for the host now: `needed` (it will ask a person), `declined` (a person said no, not asked again), `approval_required` (the client did not declare form elicitation) or `budget_approvals` (no approval prompts left) |
| `results[].engines` | Engine ids, and `catalog:<label>` for a local match |
| `text` | Titles and snippets, inside the untrusted markers. `path` and `catalog_tags` (the tags, separated by a space) are one block each. The rest is codes, numbers, hashes, addresses and your own source labels. `sealed` output has no `text`, no `path` and no tags. |

Results are one row per page: the host and the normalized path. Results from several engines are merged by rank, repeats are removed, pages that look like mirrors of each other are collapsed (`mirrors` counts them) and at most 3 results per host are kept. A catalog row is the host root.

When does a search ask the engines?

| Call | Catalogs | Engines |
|---|---|---|
| default | searched | Asked only if no catalog entry and no index page matched. Otherwise `remote_skipped: catalog_answered` or `index_answered`. |
| `remote: true` | searched | Always asked |
| `local_only: true` | searched | Never asked, no Tor needed, no query spent |
| a query that holds a protected term | searched | Never asked, whatever `remote` says (see [Remote search terms](engagement.md#remote-search-terms)) |

`local_only` and `remote` together are an invalid call.

## Catalogs

A catalog is a list of onion addresses you got elsewhere. It gives candidates for a search. It never lets `onion_fetch` reach a host. Put the files and a manifest in `catalogs/` inside the config folder:

```toml
# catalogs/catalogs.toml
[[catalog]]
file = "tor-project.html"        # a plain file name in the same folder
format = "html"                  # markdown | csv | list | html
source = "Tor Project onion list"  # shown as the catalog label
license = "Public page, imported by the operator"
category = "official"            # optional, becomes a tag on every entry
```

| Rule | Detail |
|---|---|
| When it is read | Once at server start. Restart to pick up a change. The folder is mounted read-only. |
| Required keys | `file`, `format`, `source` and `license`. A catalog without one is skipped. |
| Manifest size | At most 32 catalogs and 64 KiB. Over either, no catalog loads. |
| No folder or no manifest | No catalogs, no warning |
| A bad manifest | No catalog loads. `onion_status` shows `catalogs.manifest: invalid` with a fixed code (`manifest_syntax`, `manifest_unknown_key`, `manifest_wrong_type`, `manifest_too_many`, `manifest_too_large`, `manifest_not_utf8`, `manifest_unreadable`). Start prints one line. |
| A bad entry or file | That catalog is skipped. The others load. `catalogs.failures` lists its position and a fixed code (`file_missing`, `file_unreadable`, `too_large`, `not_utf8`, `bad_header`, `entry_bad_file`, `no_entries`, `catalog_entry_cap` and others). The start prints one line per skipped catalog. |
| What a match is | Every word of the query (2 characters or more, at most 8 words) must be in the entry name or its tags. No network. Only the top `max_results` hosts are built and shown. The rest is counted in `coverage.capped`. |
| Size limits | At most 100000 entries per catalog and 250000 over all catalogs. A catalog that would go over is skipped with `catalog_entry_cap`. A file with no accepted entry fails with `no_entries`. |
| What is read | Only a regular file. A link, a folder, a FIFO or a device is `file_unreadable`, and nothing blocks the start. |
| What is shown | `onion_status.catalogs` has labels, formats, entry counts, the file hash and import counts. Never an address, a name or a tag. |

Names and tags in a catalog are third-party text. A search result shows a name only inside the untrusted markers, and shows the tags of a host in one block too (`catalog_tags`). The source label is the text you wrote in `catalogs.toml`, so it stands outside a block. Ask for `local_only: true` to search the catalogs and nothing else. Set `remote: true` to ask the engines even when a catalog entry matched.
