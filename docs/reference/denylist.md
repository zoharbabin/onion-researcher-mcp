# Abuse denylist

The list of abuse hosts you download. Set up: [get started](../get-started.md#set-up-the-denylist).

By default (`denylist = "tag"`), a host on the denylist is read through the normal gates and every result about it is tagged (see [Tag mode](#tag-mode)). With `denylist = "block"`, `onion_fetch` and `onion_verify` refuse a listed host before any network call. In block mode the status is `refused_denylist`, reason `denylist_hit`. `onion_fetch` checks the allowlist first, so a host you did not allow is `refused_policy` and never reaches the list. In block mode a redirect hop that is on the list is stopped before it is dialed, with the same status and reason (`refused_denylist`, `denylist_hit`), and it takes no host slot. In block mode `onion_verify` refuses any listed address, whether or not `policy.toml` allows it, as an error result. That is a yes or no oracle for list membership. The list is public data, so this reveals nothing secret. Do not rely on `onion_verify` to hide whether a host is listed.

| Item | Detail |
|---|---|
| Source | The abuse hash list of Ahmia, `https://ahmia.fi/blacklist/banned/`. One MD5 of a host per line. |
| Licence | Third-party data. The page states no licence. It invites use. No image holds it: you download your own copy. |
| Where | `denylist/` in your config folder: `denylist.txt` and `denylist.meta`. No image holds them. The server reads them at start and never fetches. |
| Fetch | The setup script ([how](../get-started.md#set-up-the-denylist)): one clearnet HTTPS request from your host, not Tor. Run it again to refresh, then start a new session (and restart `watch`). |
| Download checks | HTTPS only (also across redirects), at most 8 MiB, every line 32 lower case hex characters, at least 30000 different entries (the real list has about 60000; the server itself trusts a list of 1000). A failed run keeps the old list. |
| Record | The SHA-256 of the whole list file and the entry count are in the start audit line and in `onion_status`. Check by hand: `docker compose run --rm -T --no-deps mcp denylist-check`. Neither value is a hash of an entry. |

Set up with the command for your install: see [set up the denylist](../get-started.md#set-up-the-denylist).

- The script does not read `.env`, which compose does. If you set `ONION_CONFIG_HOST_DIR` there, set it in your shell too.
- The script writes a starter `policy.toml` (a copy of the template) only when there is none.
- The two files are replaced as one pair. A failed run keeps the old pair. The `denylist/` folder holds nothing else.
- The server runs as UID 65532. The script warns, with the `chmod` to run, when that user may not be able to read the folder.
- `--from <file>` installs a list you saved yourself. The same checks apply. The age of the list is the time of the file.
- A release attaches `setup.sh`, `fetch-denylist.sh` and `policy.example.toml`, signed like the seccomp profiles. Next to `compose.release.yaml` they fill `config/` there.

`onion_status` shows `denylist`: `mode`, `loaded`, `level`, `entries`, `fetched_at`, `age_days`, `sha256` (of the whole list file), `warnings` and, when there is a warning, `detail` (what to run). The start audit line has the level, entry count, `fetched_at` and `sha256`.

| Level | Meaning |
|---|---|
| `fresh` | Fetched less than 14 days ago |
| `warn` | 14 days or older. Still used. Refresh it with the setup script. Warning `denylist_stale`. |
| `clock_skew` | `fetched_at` is after the clock. Age is unknown. Still used. Warning `denylist_clock_skew`. |
| `untrusted` | No list, or fewer than 1000 entries. Do not rely on it. Warning `denylist_untrusted`. |

The warning of the level is on `onion_status` and on every `onion_fetch` result that gets past the policy and query checks, refusals included. A list that is `warn`, `clock_skew` or `untrusted` also prints one stderr line at start (a code and a count, never a hash).

With an `untrusted` list or none (missing files, a bad hash, a bad line), the server still starts. What it then does depends on `denylist` in `policy.toml`:

| Value | With no usable list |
|---|---|
| `"tag"` (default) | In `strict` mode the hosts you allowlisted still work, because you chose them, and results carry the warning. In `discover` and `open` mode an unlisted host is refused (see [Modes](policy.md#modes)), and so is every search. |
| `"block"` | Every tool call for a host is refused, listed hosts included, in every mode: `onion_fetch`, `onion_verify` (also offline, for a valid address), `onion_hunt` (nothing is declared) and `onion_search` answer `refused_policy` with reason `denylist_untrusted` (search in `strict` mode says `search_off_in_strict`). `watch` runs no monitor: `--once` exits 3 and the loop logs the refusal. `onion_status`, `onion_report` and `onion_monitor_findings` still answer, since they reach no host. The Tor health check (canary) still runs. You chose `block`, so a list that cannot be checked blocks. |

 The stderr start warning names a fixed code (`denylist_missing`, `denylist_unreadable`, `denylist_meta_invalid`, `denylist_hash_mismatch` or `denylist_list_invalid`), never list text.

Refusals are audited with the keyed host hash only.

## Tag mode

`policy.toml` takes one top-level key, `denylist`. Put it above every `[table]`.

| Value | A listed host |
|---|---|
| `"tag"` (default, and what no key means) | Not refused. It goes through every other gate (allowlist and mode, ports, outbound scanner, Tor state, budget, breaker, sanitizer, redaction) and every result about it carries the tag `denylisted: true`. |
| `"block"` | Refused before any network call, as above. An explicit operator choice. |

Any other value (`"Tag"`, `"tagg"`, `""`) or a value that is not a string stops the start with exit 78 (`policy_invalid_value` or `policy_wrong_type`). A typo never turns the list off. With a missing or broken list file nothing is listed, and the `denylist_untrusted` rules above apply.

The list includes child abuse services. The server never fetches media or files, but reading the text of such a page can be an offence in some countries. That risk is yours as the operator. In `tag` mode you decide, per host, what to allow (a host outside your allowlist is still not read in `strict` mode). The list does not decide for you.

`denylisted: true` means: the host is on the third-party abuse list, and the server read it anyway because `denylist` is `tag`. The warnings `denylisted_host` and `denylisted_hop` and the audit reason `denylist_tagged` say the same. It is a fact about the list, not a verdict on the page.

Where the tag shows:

| Surface | Tag |
|---|---|
| `onion_status` | `denylist.mode` is `tag` (default) or `block`, with the list level, entry count and age. |
| `onion_fetch` | `denylisted: true` and the warning `denylisted_host`. `final_host_denylisted: true` when a redirect ends on a listed host. `denylisted_hops` counts listed hosts in the middle of the chain, with the warning `denylisted_hop`. Only a result that got past the policy checks has it, so a host you did not allow is `host_not_allowed` and shows nothing about the list. |
| `onion_verify` | `denylisted: true`. A listed mirror adds `mirror_on_denylist`. |
| `onion_search` | A listed hit stays in the list with `denylisted: true`. `coverage.dropped_denylist` is `0` and `coverage.tagged_denylist` counts the tagged hosts. A listed engine is asked and its entry has `denylisted: true`. |
| `onion_hunt` | Source rows and findings of a listed host have `denylisted: true`. The grade is at most `E`, the confidence is `low` and the reasons hold `denylisted_host`. The page never counts as a second source or as independent support for a claim. The result has `denylisted_sources` and the warning `denylisted_host`. |
| `onion_monitor_findings`, `watch` outbox | `denylisted: true` on every source and outbox line of a listed host. If the keys to name a listed source cannot be read, `onion_monitor_findings` sets `denylist_tag_unknown: true` and tags no source. |
| Reports and STIX | `denylisted_host` in the hunt warnings and in the grade reasons of the source, and the decision counts `denylist_tagged` and `denylist_tag_mode_on`. A finding row has no tag of its own: match it to its source by host hash. |
| Approval question (`discover`) | The line reads `Denylist: LISTED on the abuse denylist (tag mode)` for a listed host, so the person knows before answering. The audit trail gets a `denylist_tagged` event next to `approval_asked`. In `block` mode a listed host is refused before any question. |
| Audit trail | One `policy_decision` event with reason `denylist_tagged` per listed host per call, before the call line, with the keyed host hash only. A call that asks a person about a listed host also writes one next to the `approval_asked` event, so that call has two. One `denylist_tag_mode_on` event at start, when a list is loaded. No address and no list hash. |
| stderr | One line at the start of the server and of `watch` that names the mode, when a list is loaded. |

The tag is set by the server from the list. Page text cannot add it, change it or remove it: the page sits inside the content frame and the tag is a typed field outside it. The media ban, `GET` and `HEAD` only, the sanitizer, the redaction floor, the budgets and "never follow a link" are the same in both modes.
