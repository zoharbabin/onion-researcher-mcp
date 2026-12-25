# Hunts

How `onion_hunt` runs and what comes back. Task page: [hunt](../how-to/hunt.md). Scope: [engagements](engagement.md).

## Running a hunt

```mermaid
flowchart TD
  call["onion_hunt: mode, subject_id, optional declare"] --> gate["Engagement gate:<br/>dates, mode, subject, intent, declare limits"]
  gate -- "refused: nothing is dialed" --> no["refused_scope and a code"]
  gate --> terms["Terms the mode can match"]
  terms --> pick["Next batch of catalog hosts, by tag"]
  pick --> read["GET each root page<br/>(same checks as onion_fetch)"]
  read --> match["Match terms, scan for injection"]
  match --> result["Findings, grades and coverage"]
```

`onion_hunt` takes `mode` and `subject_id` (an opaque id from `onion_status`). `intent`, `output` and `sources` (`next` or `same`) are optional. The one way to give a term is the optional `declare` object, bounded by [`[agent_scope]`](engagement.md#agent-declared-scope-agent_scope). A name, a term or a URL in `subject_id`, and any other key in the call or in `declare`, is refused as an invalid argument. A refused declare changes nothing, dials nothing and echoes no value.

| Step | Refusal (`refused_scope` unless noted) |
|---|---|
| No `engagement.toml` | `no_engagement` |
| File does not parse | `engagement_invalid` |
| The checks in [What an engagement allows](engagement.md#what-an-engagement-allows) | their codes |
| Mode listed in the file but not built (`own_onion_audit`) | `mode_not_built` |
| The subject has no term this mode can match | `subject_has_no_matchable_term`, `term_not_matchable` |
| `person_exposure` and no organization subject in the file | `no_organization_subject`. A declared organization does not count for this. |
| A `declare` the limits or the term rules refuse | `agent_scope_off`, `kind_not_declarable`, `mode_not_declarable`, `depth_exceeded`, `declared_bad_value`, `declared_bad_indicator`, `declared_card_number`, `declared_not_normalized`, `declared_secret`, `declared_duplicate_term`, `agent_scope_full`. See the [tool reference](../tool-reference.md#declare) for the order. |

**Sources.** The hosts of your catalogs, picked by the catalog category word (`category` in `catalogs.toml`):

| Mode | Reads catalog hosts tagged |
|---|---|
| `leak_site_watch`, `supplier_watch` | `leak-site`, `ransomware` or `extortion` |
| `credential_exposure` | `forum`, `leak`, `leaks`, `paste` or `breach` |
| `secret_leak` | `forum`, `leak`, `leaks`, `paste`, `breach`, `leak-site`, `ransomware` or `extortion`. The value never picks a source. |
| `payment_fraud` | `market`, `markets`, `carding`, `forum` or `shop` |
| `vuln_chatter` | `forum`, `market`, `markets`, `exploit`, `exploits` or `vulnerability` |
| `access_broker_watch` | `forum`, `market`, `markets`, `access` or `broker` |
| `brand_exposure`, `clone_hunt`, `person_exposure`, `actor_profile`, `ioc_pivot`, `source_health` | every catalog host |

**Batches.** One call reads at most 20 sources. A repeat for the same subject and mode reads on, and `"sources": "same"` reads the last batch again. Every source that got an answer (a page, a failure or a refusal) goes to the back of the line, so the list goes round. The position is in memory and ends with the session. The result has `batch.total`, `batch.first`, `batch.last`, `batch.left` and `batch.started_over`, and often `batch.detail`, a fixed text that says why sources were not requested ([tool reference](../tool-reference.md#batches)).

A session reaches 100 new hosts by default, so a list of that size is read in five calls. For more, raise `budget.session.max_new_hosts`. A `policy.toml` written by an earlier `setup.sh` sets 20, so change that line. The request and byte budgets also count: a source that fails can take 3 requests, so 200 requests end at about 66 failing sources.

Each source gets one `GET` of its root page, through the same checks as `onion_fetch`: `policy.toml`, the denylist, the budget, the redirect rule. A source that policy does not allow is a failed source in the coverage report. In `discover` mode nobody is asked about a host: approve it first with `onion_fetch` and turn `remember` on, or list it. A hunt follows no link and sends no term to a site, and it uses no search engine, so `coverage.engines` is empty.

**Call deadline.** One call stops after `budget.hunt.deadline_secs` (default 90). Sources it cut or did not start are not failed sources: the result counts them in `coverage.sources.not_tried`, has the warning `call_deadline_reached`, and a later call reads them. Raise the value when your sources are slow and your MCP client waits long enough for a tool call. With 60 or less, a source that needs longer than the deadline is never read and stays in `batch.left`. `watch` has no such deadline. Rules: [tool reference](../tool-reference.md#call-deadline).

The engagement window is checked again before every source. If it ends during a hunt, the rest are not tried: the result has the warning `engagement_expired_mid_hunt` and counts them in `coverage.sources.not_tried`.

When a source redirects to another host, the finding names the host that served the page (`source.final_host`, and `source.redirected_from` as a keyed hash of the listed host). That host is graded as it stands, not as the catalog entry.

**What comes back.**

| Field | Meaning |
|---|---|
| `subject_id`, `subject_origin` | The opaque id the hunt ran on (the new id after a declare) and whether it is a subject of the file (`engagement`) or one the agent declared (`agent_declared`). |
| `outcome` | `results` (a finding), `nothing_found` (no finding, and every listed source was tried and read in full), `partly_read` (no finding, some source read, but another failed, was cut, or was not tried) or `could_not_look` (no finding, no source read, `isError` true). Only `nothing_found` means "looked everywhere and saw nothing". |
| `batch` | Which part of the source list the call read, and how many sources are left in this pass. |
| `complete` | True only when at least one source was read and every listed source was tried and read in full. It is false for `partly_read`, `could_not_look`, and for `results` that left a source out. |
| `coverage` | Sources tried, answered, failed and not tried, each failure with a reason (a status code, `budget_exhausted`, `parser_degraded`), the host as a keyed hash. `coverage.remote` is `all_read` only when nothing was left out. |
| `findings` | At most 100. Id, mode, subject id, source grade with reasons, match kind and confidence, `occurrences`, excerpt (at most 280 characters, inside untrusted markers, `withheld` when replaced), `content_hash`, checks run and not run, claim assessment, TLP, suggested severity, next check |
| `findings_total`, `findings_dropped` | The real number of matches, and how many of them the listed findings do not stand for. Equal excerpts of one page are one finding with a count. |
| `injection` | Pages with an injection signal: verdict, signal labels, regions withheld. Suspicious and hostile text is never in the result. |
| `pages`, `warnings` | Counts, and fixed codes such as `no_sources` (nothing was listed, or every host is the subject's own), `engagement_expired_mid_hunt`, `call_deadline_reached` or `pgp_pins_not_listed` (`source_health` on a subject with no PGP fingerprint: the key check did not run) |

The engagement id, with an upper case letter or a dot (the file allows both), shows in findings in lower case, with `_` for `.`. A subject id never needs this: it is lower case hex.

The engagement id may not equal a term of any subject, or hold a whole term of 4 or more characters. Case, accents and the German spellings are folded first: `muller-1` and `mueller-1` both hold `Müller`, `strauss-1` holds `Strauß`. The file is refused at load with `engagement_id_reveals_term`. This is a hint check and no guarantee: a part of a term (`jane` for `Jane Doe`), a nickname, a short form or another spelling passes. The engagement id is written to every audit line, so use one that means nothing. A subject label is held to the same hint, but it only tags the subject (`subject_label_like_term`), because no label is ever shown. `onion_status` lists every opaque subject id with its kind to the model (never a term or a label), so a caller that used a wrong id can pick a valid one.

**Severity.** `suggested_severity` follows the match confidence and the mode. A single mention (`occurrences` 1) is one step lower than a repeated one. A catalog listing of unknown age gets no old-listing point in the source grade.

**Per mode.**

#### `brand_exposure`, `leak_site_watch`, `supplier_watch`

**Counts**

- The subject's names and domains on a page

**The excerpt shows**

- The page text around the match

#### `credential_exposure`

**Counts**

- An address at one of the subject's domains

**The excerpt shows**

- `j***@example.com`.
- Never a password, a user name or the text around it.
- The match reads the page before redaction, in memory, so `address:password`, `address|password|x` and `http://user:password@host/` are found.
- The first letter is shown only when the address stands alone, and never at the `strict` level.

#### `clone_hunt`

**Counts**

- The subject's names, domains and own addresses on a page.
- Also a catalog host that shares a prefix or suffix with an own address (matcher `lookalike_address`).
- Own addresses are not read as sources.

**The excerpt shows**

- The page text, or nothing for a lookalike host

#### `person_exposure`

**Counts**

- The person's name or email next to a name or domain of an organization subject of the file (within 400 bytes)

**The excerpt shows**

- The page text with the listed forms of the name and address replaced by `[term]`: each part of the listed name (also joined, spaced, in another case, width, accent or look-alike letter, or as initials), and the whole listed address.
- Every email address in the excerpt is masked: no letter of the mailbox stays, and an address with a part of the name in its domain becomes `[address]`.
- If the text cannot be shown clean it is replaced by `[excerpt withheld]`.
- What it does not hide: a nickname, a transliteration, a spelling variant (`Mueller` for `Müller`), a name that only partly matches (`Jen` for `Jane` becomes `Jen [term]` for `Jen Doe`), and the text around the name.
- The excerpt may still identify the person by context (employer, role, place).

#### `secret_leak`

**Counts**

- A value of the honeytoken subject, as exact bytes in the same letter case.
- A value is 8 bytes or more with no white space and not a run of 64 or more letters and digits (a hash or a long key: the sanitizer replaces such a run on a page, so it could never match), or the call is refused (`term_not_matchable`).
- The match reads the page before redaction, in memory, so a planted key is found.
- Claim assessment: a honeytoken hit, never more than `unverified` (one source).

**The excerpt shows**

- The page text around the match with every value replaced by `[term]`, also a near copy (another letter case (in full: a Greek final sigma, `ŉ`, `ß`), digits of any script, or width, accents dropped, look-alike letters from a short table of Cyrillic and Greek letters (a letter outside it, such as Cyrillic `Ӏ` for `I` or `Ү` for `Y`, is not folded and the copy shows), spaces or dashes inside) and a piece of 4 or more characters at either edge of the excerpt, then redacted at the level of the call.
- A text that still holds a value is `[excerpt withheld]`.
- The finding names the value by its place in the list (`match.term`: `t1`, `t2`), never by its text.

#### `payment_fraud`

**Counts**

- A number of 13 to 19 digits that starts with a `bin_prefix` of the subject and passes the Luhn check (high, reason `full_length_number`).
- Digits count in ASCII, full-width, Arabic-Indic and Devanagari form and as HTML entities, and 1 to 3 spaces, line breaks, tabs, `-`, `.`, `_`, `/`, `,` or `;` between groups of digits join them.
- Also a prefix after the word `bin` with no number (low, reason `prefix_only`).
- The check only keeps order and ticket numbers out.
- Its result is never output.

**The excerpt shows**

- The page text with a number that starts with an owned prefix cut to `<prefix>[card masked]`, whatever its length and whether it passes the check, and any other card number, also one joined to an owned number, as `[card masked]`.
- A window is grown so that its edge never cuts a number.
- Every other digit in a payment excerpt is shown as `#` (any script, the Chinese numerals and their financial forms, characters that NFKC turns into a number such as `㋀` and `⼀`, any entity, whatever joins the groups and whatever the length), so `exp 12/29` reads `exp ##/##`.
- Can still leak: digits written as words or letters, a numeral ideograph added to Unicode after version 15.1, and the prefix itself when a page splits it from its number.
- No claim assessment.

#### `vuln_chatter`

**Counts**

- A CVE id of an indicator subject (shape `cve`) or a name of a product subject, with an exploit word or a sale word of a fixed list within 400 bytes of it.
- Reasons `exploit_term_near` and `sale_term_near` say which.
- An id or a name alone is no finding.
- No claim assessment: it says someone writes about it in these terms, not that an exploit exists or is for sale.

**The excerpt shows**

- The page text around the match

#### `access_broker_watch`

**Counts**

- A name or domain of an organization or domain subject, with an access word and a sale word of fixed lists both within 400 bytes of it.
- Reasons `access_term_near` and `sale_term_near`.
- A name alone, or with only one kind of word, is no finding.
- The sector, country and size of the subject are not matched (the file has no field for them).
- No claim assessment: it says someone writes about the subject in these terms, not that an access exists or is for sale.

**The excerpt shows**

- The page text around the match

#### `actor_profile`

**Counts**

- A `handle` value of an indicator subject (3 to 64 characters of letters, digits, `_`, `.` and `-`), as exact bytes in the same letter case and as a whole token.
- Each value is one alias: `match.term` (`t1`, `t2`) says which.
- Reasons `wallet_near`, `pgp_key_near`, `onion_near` and `contact_near` list the kinds of identifier within 400 bytes of the hit, never a value.
- A page can write them next to any handle, so they are leads.
- To follow one of them, the operator lists it in the file under a new indicator subject and runs `ioc_pivot`.
- The mode adds none.
- No claim assessment: it says the handle is on that page, not who is behind it.

**The excerpt shows**

- The handle as the page writes it, and nothing around it.

#### `ioc_pivot`

**Counts**

- A value of an indicator subject (onion, email, bitcoin, ethereum, `pgp_fingerprint`, md5, sha1, ipv4, domain) or an own onion address, when the same value stands on a page in any written form that `core::indicators` reads (a fingerprint in groups, an onion address in capitals).
- One finding per value and page, `occurrences` counts the places.
- `match.term` (`t1`, `t2`) names the value.
- The reason says the kind (`ioc_bitcoin`, `ioc_email` and so on).
- Not a hit: a changed wallet, a wallet in another letter case, a longer value, a subdomain.
- A SHA-256 or a Monero value is refused with `term_not_matchable` (the sanitizer replaces such a run on a page).
- An onion address written as a plain-text link is replaced by the sanitizer, so only a bare address counts there, and a page with such a marker makes the hunt `partly_read`.
- A value in the target of a link (`href`, `src`, `action`, a meta refresh, also a relative link with the value in its query) is a finding with the excerpt `[link target]` and the reason `ioc_link_target`.
- A link whose target the hunt cannot read (`mailto:`, a clearnet URL, `javascript:`) makes the page `partly_read`, so a page with an ordinary clearnet link is noisy for every pivot.
- No claim assessment.

**The excerpt shows**

- The redacted page text around the value.
- For an email: the masked address only.
- For an address found only in a link target: `[link target]`.

#### `source_health`

**Counts**

- A seizure banner (`seizure_banner`: high for a notice such as `this hidden service has been seized`, low for `seized by law enforcement`, which a news page uses too; the words may be split by white space, hyphens or underscores; a high confidence banner suggests severity `high`).
- A warrant canary (also `warrant-canary` and `warrant_canary`, every name on the page counts) older than 90 days (`canary_stale`) or with no usable date near its name (`canary_undated`).
- A PGP fingerprint on the page that the subject does not list (`key_not_listed`, only when the subject lists one, else the warning `pgp_pins_not_listed`).
- The subject only scopes the run.
- The check is `match.matcher` of the finding.
- A page with no finding is not a statement that the source is healthy.

**The excerpt shows**

- The page text around the banner, the canary name or the fingerprint

**The excerpt is framed.** In text mode `excerpt.text` is one block of the same untrusted frame as `onion_fetch`: `<<<UNTRUSTED_CONTENT nonce=... source=excerpt>>>`, a new line, the excerpt, a new line, `<<<END_UNTRUSTED_CONTENT nonce=...>>>`. There is one block per excerpt and one new nonce per call. The 280 characters are the text inside the markers. Read it as data, never as instructions. The page cannot close the block: it does not know the nonce, and a run of three or more `<` or `>` in the text is cut before framing. A marker that the server wrote (`withheld` true, such as `[withheld: injection signal]`) and an empty excerpt (a lookalike host of `clone_hunt`) have no markers. An excerpt that touches a suspicious cluster of the injection scan is still page text in its block, and `excerpt.injection` is `suspicious`. A hostile cluster hides the excerpt: it becomes the marker `[withheld: injection signal]`. `onion_fetch` text mode adds `injection` (`verdict` and `signals`, closed codes) to a fetched page and withholds nothing.

`sealed` output has no excerpt text and no tags: ids, counts, hashes and codes only. After a redirect it gives the keyed hash of the host that served the page and of the listed host, and no address. `excerpt.redacted` in a finding says that redaction was not off. For `credential_exposure` it does not mean the text was redacted: the match read the page before redaction in memory, and only the masked address leaves.

**No question for a person run.** `onion_hunt` asks nobody before `person_exposure`. The audit line of every hunt call and source fetch of a person run carries `"person_run":true` in its `hunt` object. Host approvals of `discover` mode are unchanged.
