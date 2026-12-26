# Engagements

`engagement.toml` sets the scope of hunts, monitors and person searches. Template: [`examples/engagement.example.toml`](../../examples/engagement.example.toml).

Hunts, monitors and person searches run only inside an active engagement (plan 8.2). The file records intent and scope. It does not prove that the work is authorized. The parser and the checks are `core::engagement`. `onion_hunt` runs them on every call. See [Running a hunt](hunts.md#running-a-hunt).

Copy [`examples/engagement.example.toml`](../../examples/engagement.example.toml) to `engagement.toml` in the config folder.

## Rules for the file

| Rule | Detail |
|---|---|
| Size and encoding | UTF-8, at most 256 KiB. |
| Unknown keys | An error, at any depth. So are an unknown mode, kind, purpose, tlp and basis. |
| Errors | A stable code, a field path such as `subject[1].names[0]`, and a line number. Never text from the file. |
| Times | `starts` and `expires` are unquoted UTC date-times, written exactly `2027-01-01T00:00:00Z`. Not accepted: quotes, a date alone, another offset, a fraction (even `.000`), a lower case `t` or `z`, a space in place of `T`, no seconds. Years 2000 to 2100. `expires` is after `starts`. |
| Window | Active from `starts` to the second before `expires`. Before it the run is refused as `engagement_not_started`. From `expires` on it is refused as `engagement_expired`. |
| `purpose` | `own_org_threat_intel`, `breach_response`, `authorized_security_test`, `academic_research`, `journalism` or `legal_mandate`. |
| `owner`, `approver`, `basis` | Free text, at most 200, 200 and 1000 characters. Stored sanitized, as data. Never read as an instruction. |
| `modes` | A non-empty list, each mode once. The 14 modes are in the example. |
| `redaction` | `strict` or `standard` (default). `off` is not allowed here. |
| `tlp` | `clear`, `green`, `amber` (default), `amber_strict` or `red`. |
| `retention_days` | 1 to 730, in decimal. Default 90. A hex, octal or binary literal (`0x20`) is `engagement_bad_retention`. The `watch` service deletes by it: see [Retention](monitors.md#retention). |
| `allow_remote_sensitive_terms` | Default false. See below. |
| `[agent_scope]` | Optional table, at most once. Limits what the calling agent may declare. See [Agent-declared scope](#agent-declared-scope-agent_scope). |
| Subjects | 1 to 200 `[[subject]]` tables, up to 50 terms per list and 2000 terms in all. A `names` or `values` term is 2 to 120 characters, with no space at the ends. |
| Term characters | No control, bidi, zero-width, tag, private use or other invisible character, and nothing the output sanitizer would change (markup, links, format characters). No combining mark of the blocks U+0300 to U+036F, U+1AB0 to U+1AFF, U+1DC0 to U+1DFF, U+20D0 to U+20FF and U+FE20 to U+FE2F: write `\u00E9`, not `e` plus U+0301 (`engagement_not_normalized`). Decomposed Hangul and other non-Latin decomposed forms are not detected and not deduplicated. |
| Card numbers | A term with 13 to 19 digits in a row (spaces and hyphens allowed between them) that pass the Luhn check is refused (`engagement_card_number`), in every field. A random 13 to 19 digit string passes about one time in ten, so a long digit-only value may be refused by chance. An indicator value that is a hash, a key fingerprint or a wallet address (Ethereum, Bitcoin, Monero, PGP, MD5, SHA-1, SHA-256) is exempt: a digit run inside such a value is no card number. |
| Duplicates | The same term twice in one kind of subject is an error, lower case and with white space collapsed. A term of a `person` or `honeytoken` subject may not appear in any other subject (`engagement_duplicate_term`). |

## Renew an engagement

An engagement ends at `expires`. Hunts, monitors, `onion_monitor_findings` and the local index then stop. The protected-term checks stay on. `onion_status` warns with `engagement_expires_soon` when fewer than 14 days are left. No tool and no agent can extend it.

1. Check that the work is still authorized.
2. Set a later `expires` in `engagement.toml` in your config folder. For the plugin that is `~/.config/onion-researcher/`. Update `basis` and `approver` if they changed.
3. Start a new session. The file is read once at start. Restart a running watcher too.

| After a renewal | |
|---|---|
| Subject ids, `monitors.toml` | Unchanged, as long as you keep the engagement `id`, the terms and `state.key` |
| File hash in the audit trail | New, so a report shows which version of the file a hunt ran under |
| Watcher data | Not all of it may be left. Index pages and outbox lines older than `retention_days` are deleted whatever `expires` says. If you renew more than `retention_days` after the old `expires`, a running watcher may have deleted everything ([retention](monitors.md#retention)). |

## Subjects

| Kind | Term lists |
|---|---|
| `organization`, `brand`, `supplier` | `names`, `domains` |
| `product` | `names` |
| `domain` | `domains` |
| `own_onion` | `onions`: valid v3 addresses. A v2 address, a bad checksum, a scheme or a path is an error. |
| `indicator` | `values`: not free text. Each value is one whole recognised indicator, a `bin_prefix` or a `handle`. See below. |
| `honeytoken` | `values`: planted values and internal names (hostnames, project code names) |
| `person` | `names`, `emails`, and `person_basis` (`self`, `staff_with_notice`, `consent` or `legal_mandate`). The basis is required. |

**Subject ids.** The server gives every subject an opaque id, `s-` and 10 hex characters (for example `s-3f9a01c2de`). You do not type, read or keep one. `onion_status` lists the ids with the kind and modes of each subject, a hunt takes one as `subject_id`, and findings, reports and the audit trail show only that id. A label from the file is never shown.

| What you do to the file | The ids |
|---|---|
| Reorder subjects, reorder terms in a list, add a subject, change letter case or spacing of a term | No id changes. One exception: if two subjects share all 10 hex digits (about 1 in 55 million for 200 subjects), the one that comes first in the file keeps the base id and the later one gets the next counter value, so for that pair the file order decides. |
| Add, remove or edit a term, or move it to another list | The id of that subject changes |
| Use another state key | Every id changes |

The id is a keyed hash (HMAC-SHA-256) of the kind and the terms. The key comes from the state key file (`ONION_STATE_KEY_FILE`, else `state.key` in the config folder), the same file `watch` uses, so `mcp` and `watch` give the same ids. If `watch` has the key but `mcp` has no copy of it, the ids in the `watch` audit trail are stable and differ from the ids the model sees, which are random for each start. Keep the key at `config/state.key` (the default) so both agree. If no key file is readable, the server uses a random key for this start. The ids then change at the next start, the engagement still loads, and `onion_status` `engagement.warnings` holds `subject_ids_change_on_restart`. Put the key file in place for ids that last.

The optional `id` of a subject (`[a-z0-9][a-z0-9_-]{0,31}`, unique) is your own label. Old files with ids load unchanged. A hunt may still name a subject by its label, or by `s1`, `s2` and so on (a subject with no `id`, by its place in the file). Use a label only to name the subject in `monitors.toml`. A label that equals or holds one of the subject's terms loads tagged `subject_label_like_term`. A hunt cannot use it (`unknown_subject`), so a model cannot test a guess of a term with it. Your `monitors.toml` can still name the subject by that label, and the monitor runs. The outbox and the audit line show the opaque id. The label is never shown to a model, and the results show the opaque id. If a label equals one of its subject's terms, or holds one of 4 or more characters (compared lower case, ignoring every character that is not a letter or digit), the file still loads, `engagement.warnings` holds `subject_label_like_term`, and that label no longer works as a name for a hunt. Use the opaque id or another label.

A label is only a hint check: a label that is a fragment of a term (for example `exam` for `Example Corp`) is not tagged. That costs nothing to guess, because the label reaches no output and only names the subject for you. The opaque ids are the protection, not the tag.

To print the values of declared subjects from a trail, run `subjects promote` (see "Promote a subject"). To see which opaque id belongs to which label, run `onion-researcher-mcp subjects` (read only, tab separated: id, kind, label, note). It prints your own label text. Run it in a terminal and do not paste it into a model. With the shipped stack: `docker compose run --rm -T --no-deps mcp subjects`. It needs the state key file and refuses with `state_key_unreadable` without it, so it never prints ids that differ from the server's.

## Indicator values

An indicator value is one of these shapes, checked by `core::indicators` over the whole value, or it is refused as `engagement_bad_indicator`.

| Shape | Examples | Modes that take it |
|---|---|---|
| `cve` | `CVE-2099-0002` (year 1999 to 2099, sequence above 0) | `vuln_chatter`, `source_health` |
| `email` | `ioc@example.net` | `ioc_pivot` only. An email indicator is an IOC. A person's email belongs under a `person` subject. |
| `onion`, `bitcoin`, `monero`, `ethereum`, `pgp_fingerprint`, `md5`, `sha1`, `sha256`, `ipv4`, `domain` | wallets, hashes, addresses | `ioc_pivot`. Also `source_health`, except `email`. |
| `bin_prefix` | 6 to 8 digits | `payment_fraud`, `source_health`. A longer digit run is refused. |
| `handle` | `[A-Za-z0-9_.-]{2,64}`, not all digits, no space | `actor_profile` only |

A value that reads as another shape is that shape. `jane.doe` is a domain, so it does not run under `actor_profile`. Every value of a subject must fit the mode, or the run is refused as `term_shape_not_allowed`. A handle is a handle and not a real identity: the file cannot tell a handle that is also a person's name. Do not list a person that way. Use a `person` subject.

## Agent-declared scope (`[agent_scope]`)

The subjects of the file are your baseline. The calling agent may add one more for the session: `onion_hunt` takes an optional `declare` object (`kind`, `values`, `why`, and optionally `finding_id` and `note`; see the [tool reference](../tool-reference.md#declare)). The subject runs at once. You are not asked, and the agent's reason is a code it picked, not a fact the server checked.

| What it is | Detail |
|---|---|
| Where it lives | In `mcp` memory. `mcp` writes no file, so a restart clears every declared subject and every count below. `watch` never sees it: it reads `engagement.toml` only. |
| What it cannot do | Declare `own_onion` or `honeytoken` (never, in any setting). Widen `policy.toml`, the allowlist, the denylist or a budget. Break a fixed limit. Run a mode the engagement does not list. Dial a declared onion address: it is matched on pages only. |
| Defaults | Permissive. With no table an agent may declare every kind except those two, a person included. |

The table is optional. A key outside its range, a wrong type or an unknown key stops the load, like everywhere else in the file.

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | `true` | `true` or `false` | `false` refuses every declare as `agent_scope_off` (`next_step` `ask_operator`). Listed subjects still run. |
| `kinds` | `organization`, `domain`, `brand`, `product`, `supplier`, `indicator`, `person` | A subset of those seven, each once, not empty | Kinds the agent may declare. Drop `person` to stop person pivots. |
| `modes` | The `modes` of the engagement | A subset of them, each once, not empty | Modes a declared subject may run. |
| `max_depth` | 3 | 1 to 5 | Hops from a listed subject. A listed subject is depth 0. |
| `max_subjects` | 25 | 1 to 200 | Declared subjects in one server process. |
| `max_per_24h` | 25 | 1 to 200 | New declared subjects in any rolling 24 hours of one process. |

An empty `kinds` or `modes` list is a parse error, so the engagement does not load. To turn declares off, write `enabled = false`. A kind or mode outside the lists is refused as `kind_not_declarable` or `mode_not_declarable`. A full set is `agent_scope_full` (`ask_operator`).

Turn declare off:

```toml
[agent_scope]
enabled = false
```

Keep it on, with no person pivots and a short chain:

```toml
[agent_scope]
kinds = ["organization", "domain", "brand", "product", "supplier", "indicator"]
max_depth = 2
```

**Counts reset on restart.** Both caps count in memory. A restart gives back every slot, so `max_per_24h` is a speed limit and not a daily total. `onion_status` `engagement.declared_left` is the smaller room of the two caps, and 0 when `enabled` is false.

**Turning declare off does not bring back a question for a person run.** A listed person run asks nobody, with or without `[agent_scope]`. To stop person hunts, leave `person_exposure` out of `modes` or list no person.

**What the trail does not hold.** A declare writes one `subject_declared` line with ids, fixed codes, a depth, a count of values and a MAC prefix of the note. It holds no value and no note text, in the trail, `onion_status`, the hunt result, the report or STIX. So you can see that a subject was declared, who it hung from and how many values it had. The values are on the line only in the encrypted field `sealed`: see "Promote a subject". The client transcript holds them too.

**Promote a subject.** Put it in `engagement.toml` with the same values in the same lists. With a stable state key it gets the same id, so reports line up. To see what was hunted, run `subjects promote` on the stderr of the session:

```bash
docker compose run --rm -T --no-deps mcp subjects promote - < session.log
```

It opens the `sealed` field of each `subject_declared` line with the state key and prints one `[[subject]]` block per declared subject. Review each block, add `person_basis` for a person, and paste it into `engagement.toml`. The output holds the values an agent declared: read it in a terminal and do not paste it into a model. It does not check the chain: run `audit-verify` first. The copy is written only when the server has a stable state key file. Without one, or when the system gave no random bytes for the nonce, the line says `sealed_none` and the values are only in the client transcript. A subject of more than 3,000 bytes of terms says `sealed_too_large` and has no copy (an agent declare cannot reach it: a matchable term is at most 128 bytes). A copy is bound to its session, subject id and line number, so a copy that was moved or changed does not open. The first copy that does not open stops the command, and it prints nothing on stdout. A count line goes to stderr: `opened`, `sealed_none`, `sealed_too_large`, `no_sealed_field` (a line from before P8-11), `other_audit_lines` and `skipped_lines` (lines that do not start like an audit line).

| Exit | Meaning |
|---|---|
| 0 | The blocks were printed. A trail with audit lines and no `subject_declared` line prints nothing and exits 0. |
| 1 | No readable state key. A line that is unreadable or longer than 8 KiB (`line_too_long`). A copy that does not open (`seal_authentication` or `seal_malformed`, with the number of the input line). No audit line at all (`no_audit_lines`: the wrong file, or a prefix such as the one `docker compose logs` adds to every line). `subject_declared` lines and none with a copy that opened (`no_sealed_copy`). A fixed code is printed on stderr. |
| 2 | Bad usage. |

**Read it back.**

| Where | What you see |
|---|---|
| `onion_status` | `engagement.subjects[].origin` is `engagement` or `agent_declared`. `engagement.declared_left` is the room left. |
| Hunt result | `subject_origin`. |
| Audit trail | `subject_declared`, and `"origin":"agent_declared"` on every hunt line of the subject. |
| Report | A banner (see [Report on the trail](audit-and-reports.md#report-on-the-trail)) and the section "Agent-declared subjects". |

## What an engagement allows

| Check | Refusal code |
|---|---|
| The fixed limits (below). Checked first. | `fixed_limit_*` |
| Before `starts` or from `expires` | `engagement_not_started`, `engagement_expired` |
| Mode not in `modes` | `mode_not_allowed` |
| Subject id not in the file and not declared in this session | `unknown_subject`. The caller reads the valid opaque ids in `onion_status` (`engagement.subjects`) and fixes the call. The scope check does not change. The same code answers an unknown parent of a `declare`. |
| Intent not one of the mode's intents | `intent_not_allowed` |
| Subject kind not one the mode takes | `subject_kind_not_allowed` |
| An indicator value of a shape the mode does not take | `term_shape_not_allowed` |
| `credential_exposure` on a subject with no domain or email term | `subject_incomplete` |

A request names an intent from a closed list. There is no free text. Each mode lists the intents it may run. A person is a subject of `person_exposure` and no other mode, and `person_exposure` takes no other kind. The person is listed with a basis, or declared by the agent (basis `agent_declared`, which a file cannot set). A `person_exposure` run asks nobody. Every run is tagged `person_run` in the audit trail. A monitor has no person at hand, so it still refuses `person_exposure` (`needs_approval`). See [Running a hunt](hunts.md#running-a-hunt).

A permitted request also returns output rules, set by the mode and not by the caller:

| Mode | Rule |
|---|---|
| `credential_exposure` | `never_return_passwords`, `counts_only_credentials` |
| `payment_fraud` | `prefix_only` |
| `person_exposure`, `secret_leak` | `withhold_terms` |

`source_health` takes every subject kind except a person and a honeytoken. The subject only scopes the run: no term is matched or sent. A honeytoken is refused because its values would show in a page excerpt that this mode does not mask. The plan (section 11) names catalog sources and no subject kind, so the list is wide on purpose. The full table is pinned by the test `the_mode_table_is_pinned`.

## Fixed limits

No setting turns these off. A request with one of these intents is refused in every mode, for every subject, inside or outside an engagement.

| Limit | Refused intents |
|---|---|
| `fixed_limit_person_location` | A person's home address, family, location or daily routine |
| `fixed_limit_scoring` | Likelihood to commit a crime, social scoring |
| `fixed_limit_images` | Image search, face match, biometric match |
| `fixed_limit_full_credentials` | A full credential set. Counts and masked samples only. |

## Remote search terms

Person names, honeytokens and internal names stay off remote search engines unless the engagement sets `allow_remote_sensitive_terms = true` (plan 10.5). `secret_leak` matches locally only, so it never sends a term remotely, flag or no flag. The rule is `core::engagement::may_send_remote(mode, kind, engagement)`. `onion_hunt` uses no search engine in this build, so it sends no term anywhere: every built mode matches locally on pages the catalogs list.

`onion_search` applies the same rule to the query text (`core::privacy::check_query`). The server reads `engagement.toml` once at start, so a change to the engagement needs a restart before the check sees it. A term is found when the word reader or the hunt matcher finds it:

- **Word reader:** whole words, lower case, every mark that is not a letter or digit read as a space.
- **Hunt matcher:** the folds of a hunt (accents, fullwidth letters, a short table of Cyrillic and Greek look-alikes, white space), the name forms `Last First`, `Last, First` and initials (`J. Last`), and its boundary rule. An invisible mark (zero-width, soft hyphen and the like) is read as a separator, as part of a word, or both, and a name in swapped order is found too, also with a `|`, `/`, `_`, `-` or `.` between the words. Not found: a percent-encoded query, leet speak, one word of a name, white space inside a word. See [limits](../limits.md).

`onion_fetch` applies the same check to the path and query string of its URL and to every redirect hop. Its `query` argument is not checked: the server only searches the page text with it and sends it nowhere. The host is not read: it is an onion address, not a term. Percent-encoding is decoded first, up to three rounds, so `jane%20example` is held.

| The URL path or query string holds | The call | Reason |
|---|---|---|
| no term of the engagement | fetched | none |
| a person name or email, flag off | `refused_outbound_secret` | `protected_term` |
| a person name or email, flag on | fetched | none |
| a honeytoken or internal name, flag on or off | `refused_outbound_secret` | `protected_term` |
| anything, and `engagement.toml` is there but invalid | `refused_outbound_secret` | `engagement_invalid` |
| anything, and there is no `engagement.toml` | fetched | none |

A held call opens no connection, asks no person, spends no budget and shows the origin only. The audit line carries the status and the same reason, and no term or URL. `onion_hunt` and the checks of `onion_verify` build their own URLs (catalog root pages and fixed file names), so they are not checked. The source URLs in `monitors.toml` are yours and are not checked either. Read the limits of this check in [limits](../limits.md#network-and-privacy).

| The query holds | Engine asked | `coverage.remote_skipped` |
|---|---|---|
| no term of the engagement | yes | null |
| a person name or email, flag off | no | `protected_term` |
| a person name or email, flag on | yes | null |
| a honeytoken or internal name, flag on or off | no | `protected_term` |
| anything, and `engagement.toml` is there but invalid | no | `engagement_invalid` |
| anything, and there is no `engagement.toml` | yes | null |

One code covers every kind of term, so a reply never says whether a person or a honeytoken matched. The one visible difference is your choice: with `allow_remote_sensitive_terms = true` a person term passes while a honeytoken is still held. The catalog answer still comes back. The audit line of a held query carries the same code as `reason`, and no term. A surname alone, a typo, a transliteration or a look-alike letter outside the short table is not found, so the check is a safety net and not a promise. The same is true of the check on `onion_fetch`.

## The audit trail

`Engagement::file_hash` is the SHA-256 of the exact bytes of the file. The start event carries it (`config.engagement`, or `absent`), and every hunt line carries it with the engagement id. Any change to the file, even a space, gives a new hash. The start event also carries `config.monitors` (SHA-256 of `monitors.toml`) and `config.catalogs` (one digest over `catalogs.toml` and the catalog files that loaded, in manifest order). `watch` loads no catalogs, so its start event says `catalogs: absent`. A file that is there but invalid still has its hash.
