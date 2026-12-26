# Limits

What this tool cannot do. One sentence per limit. Numbers are in [measurements](measurements.md).

| Section | About |
|---|---|
| [Coverage](#coverage) | Fetch, search, hunts, subjects |
| [Evidence](#evidence) | Verification, records, grades, reports |
| [Guards](#guards) | Redaction, scanner, approvals, denylist |
| [Watcher and local index](#watcher-and-local-index) | Monitors and the index |
| [State and retention](#state-and-retention) | Stored data |
| [Network and privacy](#network-and-privacy) | What others can see, isolation |
| [Testing and review](#testing-and-review) | What was not tested |

## Coverage

### Fetch

- The server sends only `GET` and `HEAD`, so anything behind a login, form, cookie, CAPTCHA or bot wall is out of reach.
- Media and files are never downloaded, and a type the server does not read gives its type and size only.
- `onion_fetch` reads one URL per call and never follows a link.
- In `strict` mode nothing outside `policy.toml` can be fetched.
- Links come 100 at a time (`link_offset`, `links_next_offset`), and each window is a new fetch that costs budget.
- A `sealed` fetch lists each host once, so its offsets count hosts.
- A page can change between two link windows, so compare `content_sha256` and start again at `link_offset` 0 when it differs.
- `if_changed_from` on an unchanged page returns no links, so do not use it while you page links.
- Only the first 100000 anchors of a page are read, clearnet ones included, and with `links_total_capped: true` the rest cannot be read.
- Page text shows an onion URL as `[onion link removed]`, so read onion hosts from `links[].host`, and expect `extract` to hold only addresses written bare.
- An onion URL written as plain text, not as a link, is lost to the result.

### Search

- Search is off in `strict`. In `discover` and `open`, Ahmia is asked unless you turn it off, and no other engine until you name and acknowledge it.
- Ahmia filters abuse material and sexual searches. A query it will not run shows as `refused`: nothing was searched.
- Engines index only part of the onion space, go stale and list scams and harmful sites, so a result is a candidate and never a permission to fetch.
- The parsers were written from each engine's public source or clearnet page, and a layout change shows as `parser_degraded`.
- The VormWeb address was on the abuse denylist in live tests, so it was asked and tagged.
- "Nothing found" covers only the sources that answered, listed in `coverage` (`could_not_look` when none did).
- A catalog is only as good as your file and has no grade.
- A catalog file is read up to 8 MiB and 100000 entries, all catalogs up to 250000, and one over the total is skipped (`catalog_entry_cap`).

### Hunts

- Thirteen modes run, and `own_onion_audit` returns `mode_not_built`.
- A hunt reads only the root page of at most 20 catalog hosts per call: no search engine, local index, link or deeper path.
- A hunt reads at most 3 sources at once, shared by all hunts of the session, so dead sources use up the time of a call.
- One hunt call stops after `budget.hunt.deadline_secs` (default 90), so a batch with slow or dead sources takes several calls.
- A source that the call deadline cut is dialed again by a later call, and each dial uses the request budget.
- No source starts in the last 10 seconds of a call.
- With a deadline of 60 seconds or less, a source that needs longer than the deadline is never read and stays in `batch.left`.
- With 6 or more sources at the front that never answer (9 or more at 90 seconds), two calls in a row can read nothing, and an agent that follows `next_step` stops there.
- The deadline bounds each request. A `net` service that does not answer can keep a call 5 seconds longer.
- A source starts only within 3 places of the first source with no audit line yet, so one slow source holds up the ones after it.
- Sources are read one at a time when the budget left could not cover the worst case of each (per source 12 requests, 4 new hosts and 5 MB) and two more requests, except that with no new host left, hosts reached before are still read at once.
- With `max_new_hosts = 20` the speed gain is smaller: 3 sources at once need 14 new hosts left and 2 need 10, so the later sources of a batch are read one at a time.
- Sources that redirect to one host share its streams (`budget.host.max_concurrent`, default 2), so on a slow host one of them can time out although reading one at a time would reach it.
- A cancelled hunt can lose the audit lines of up to 3 reads and their retries and redirects, and the budget counts one request for each.
- A server that is killed can lose the audit lines of up to 3 dialed sources for each running hunt, 9 at most.
- On an audit line of a source, `budget` counts this hunt up to that source, not the other calls that ran at the same time.
- A longer list takes several calls in one session. The position is lost when the session ends, and each result covers its own batch only, so such a list never gives `nothing_found`.
- A source that was refused or failed has had its turn. It comes again only after the rest of the list.
- The default `max_new_hosts` of 100 refuses every further new host of the session. A `policy.toml` written by an earlier `setup.sh` sets 20, and keeps it.
- `max_requests` (200) and `max_bytes` (50 MB) also end a long list: each retry and redirect is a request, and pages that average more than 500 KB use the bytes before 100 sources.
- Sources come from your catalogs by their `category`, so a leak site hunt needs `leak-site`, `ransomware` or `extortion`.
- A host the policy does not allow, or in `discover` mode one nobody approved, is a failed source.
- A CAPTCHA, login or "checking your browser" page is not detected in a hunt, so it counts as read and the hunt can say `nothing_found`.
- `nothing_found` means every listed source was read in full, and `partly_read` means some source failed, was cut or was not tried.
- A page over 2 MiB of text is cut and counted as a warning.
- A page gives at most 5 findings (1 for `credential_exposure`), a call at most 100, and a cut page makes `complete` false.
- A defanged host (`example[.]com`) is read as a dot only in `credential_exposure`.
- A fuzzy or normalized match has `low` or `medium` confidence and can be wrong.
- The age of a catalog listing is unknown and few grade inputs are measured, so most source grades are `E`.
- A finding id changes when the page version changes or the same text moves more than 4096 bytes, and the same page on two hosts has two ids.
- `suggested_severity` is a hint from a fixed table, not a risk rating.
- A hunt writes at most 30 finding lines to the audit trail, so a report lists at most 30 findings of one hunt.

### Hunt matcher

- The matcher cannot tell two people with one name apart.
- It does not read leet speak, look-alike digits, other scripts, defanged domains or a domain term with a mark or non-Latin letter.
- It misses larger typos, nicknames, handles in another case and values that are glued, cut short or changed.
- A domain term has no public suffix list, so list registrable domains, not `co.uk`.
- A domain match says the page names the domain, not who runs the page.
- In Chinese, Japanese and Thai text a short term can match inside a longer word.
- At its match or work caps a scan says `truncated` or `fuzzy_incomplete`.

### Hunt mode: secret_leak

- A value needs 8 bytes or more, no white space, and must not be a long hex or mixed run of 64 characters or more (else `term_not_matchable`).
- The match is exact bytes in the same letter case with no word boundary, so list each spelling you care about.
- A value that a page writes reversed, in leet speak, as base64, hex or URL escapes, split, hashed or translated is not found, and it is shown.
- Only root pages of catalog hosts are read, so no match does not mean nothing leaked.
- The excerpt hides near copies of a value, but a look-alike letter outside the short table (Cyrillic `Ү` for `Y`) or a piece of 3 characters or less can show.
- Redaction is pattern-based, so other secrets next to a match can show.
- A finding does not say how the value got there, and `match.term` changes when you reorder the list.

### Hunt mode: payment_fraud

- A number is found only when it has 13 to 19 digits, starts with an owned prefix and passes the Luhn check.
- Numbers in words, other digit scripts (beyond ASCII, full-width, Arabic-Indic and Devanagari), letters between groups and 4 or more joiners are not read.
- A bare owned prefix counts only after the word `bin`, with low confidence.
- An excerpt turns every digit except the owned prefix into `#`, dates and prices too, and Chinese numeral characters as well.
- A digit written as a word or letter, a numeral ideograph added after Unicode 15.1 and the owned prefix itself can still show.
- A page with more than 200 numbers counts as not read in full.
- A match does not say that the card is live, stolen or for sale.

### Hunt mode: vuln_chatter

- It needs a CVE id or product name within 400 bytes of a word from two fixed English lists (`EXPLOIT_PHRASES`, `SALE_PHRASES`).
- Negation is not read, so `no known exploit` counts.
- Other languages, look-alike letters and a word glued to the id are missed.
- A page with more than 5000 phrase hits can hide a finding, and the hunt then says `partly_read`.
- A CVE id is accepted only with a year from 1999 to 2099 and a number above 0.
- A product name that is a common word matches wherever it stands.
- A finding does not say that an exploit exists, and there is no claim assessment.

### Hunt mode: access_broker_watch

- It needs a name or domain with both an access word and a sale word within 400 bytes, from fixed English lists (`ACCESS_PHRASES`, `SALE_PHRASES`).
- Other languages, negation and look-alike letters are not read.
- Sector, country and size of the subject are not matched.
- `price`, `rdp` and `citrix` are common words, so read every finding as a lead.
- A finding does not say that an access exists, works or is for sale, or who the seller is.
- A page with more than 5000 phrase hits is `partly_read`.

### Hunt mode: actor_profile

- A handle matches only as exact bytes, same case, as a whole token, so other spellings and the local part of an address are missed.
- A handle needs 3 characters, and one that the sanitizer or redactor would rewrite is refused.
- A common word as a handle matches wherever it stands.
- The signals name only the kinds of identifier within 400 bytes, and a page can forge them.
- A Monero address near a handle is not seen, because the sanitizer removes long runs first.
- `contact_near` also fires on a page that writes `***@`.
- The excerpt holds the handle only.
- A finding does not say that two pages are one person, and the mode finds no alias you did not list.

### Hunt mode: ioc_pivot

- A value matches exactly after normalization, so another wallet case, a longer value or a subdomain is not a hit.
- A SHA-256 hash, a Monero address and a value the redactor would rewrite are refused.
- A page with more than 200 values of a kind, or 1000 in all, is `partly_read`.
- An onion address inside an `http` link is removed from text, so a page with such a link is `partly_read` when you hunt for an onion address.
- A page with a dropped link target (`mailto:`, any clearnet URL, `javascript:`, `data:`, over 2048 bytes, past 256 KiB) is `partly_read` for every value.
- Percent-encoded values in relative links, attributes such as `srcset`, `title` or `data-*`, comments, scripts, CSS, hidden elements and some HTML entity splits are not read, so such a page can say `nothing_found`.
- Where misplaced tags leave it unclear that a hidden element is closed, the text after it is not read, up to the end of the page.
- A finding does not say who wrote the value or that it is in use.

### Hunt mode: source_health

- Banners come from six strong and three weak English phrases on the root page, so images and other languages are missed.
- A high confidence banner suggests severity `high` whatever the source grade.
- A canary older than 90 days is stale, and an old canary next to a new unrelated date reads as fresh.
- A canary on a deeper page is not read.
- A canary is found only by three fixed names and a few date forms.
- A news page about a seizure can raise a weak banner.
- A key is read only near a PGP word, and a page that shows a listed key and another one is not flagged.
- With no listed key the key check does not run (`pgp_pins_not_listed`), and the hunt can still say `nothing_found`.
- Changed mirrors are not detected.
- No finding does not mean the site is up, safe or run by the same people.

### Subject ids

- An id comes from the kind and terms, so editing a subject's terms gives it a new id.
- Without a readable state key the ids change at every start (`subject_ids_change_on_restart`).
- Ids have 40 bits, and on a clash the order in the file decides which subject keeps the base id.
- `subject_label_like_term` is only a hint, and a label that is a fragment of a term is not tagged.
- A model sees ids, kinds and modes, not names, so it must ask you which subject is which (`onion-researcher-mcp subjects`).
- A caller who can run hunts can tell which subjects and kinds exist.

### Declared subjects

- Declared subjects live in memory, so a restart removes them and resets `max_subjects` and `max_per_24h`.
- `max_per_24h` limits the speed of one process and is not a daily total.
- An agent can use every slot, and declared persons with common words as names then block searches and fetches that hold those words.
- The defaults are open: with no `[agent_scope]` table an agent may declare every kind except `own_onion` and `honeytoken`, a person included.
- To turn declaring off use `enabled = false`, because an empty `kinds` or `modes` list is a parse error.
- `why`, the parent and the note are the agent's own claims, and the agent may have read hostile pages.
- Declared values are in the client transcript.
- The audit trail holds them only encrypted, and without a stable state key it keeps no copy.
- Whoever holds the state key can open the sealed copies and test a note against its MAC, and a copy's length shows the length of the values.
- A report lists at most 100 declared subjects and counts the rest.
- A `person_exposure` run asks nobody and is only tagged `person_run`.

### Person excerpts

- The excerpt hides the listed name forms it knows, but not a nickname, transliteration or spelling variant (`Mueller` for `Müller`).
- A part that only nearly matches stays (`Jen` for `Jane`).
- The text around a hidden name can still identify the person.
- A name in a script you did not list is not found.

## Evidence

### onion_verify

- It checks the address form, allowlist and lookalikes, and cannot say who runs a site.
- Without `omg_files` the level is `invalid` or `unverified`, and `attested` is not built.
- The OMG and mirror checks were tested only against local fakes, because no reference site is chosen.

### Certificate check

- The names in a certificate are its own claims.
- `trusted` needs a chain to the Mozilla roots and proof of the key, so most onion services are `untrusted_issuer` or fail the handshake.
- No signature of the chain and no revocation is checked, and `self_issued` does not mean a valid self signature.
- It reads port 443 only, at most 8 certificates of 16 KiB, with one attempt.

### OMG file check

- It shows that the site holds a key, not who it is, because an impostor can publish its own key and list.
- `pinned_match` needs fingerprints that you got from a source other than the site, and the tool never writes a pin.
- A site can leave out a revocation of its own key, and designated revokers are not read.
- An old signed mirror list with a canary can be replayed for up to 14 days and still reach `pinned_match`.
- The Bitcoin block hash of a canary is checked for form only, so no date is proven.
- Only v4 text signatures with RSA 2048 to 8192 or Ed25519, SHA-256 or stronger, from the primary key, one per file, are accepted.
- A file over its size cap (128, 64 and 16 KiB), with a media type the server does not read, or not started within 20 s is not used.
- At most 8 keys in `/pgp.txt` are read.
- A canary shows that a key holder signed on that day, not that the site is in good state.

### Mirror check

- A mirror is fetched only when `policy.toml` lists it or you approved it, in every mode.
- At most 4 mirrors are fetched and no fetch starts after 20 s, so long lists and slow mirrors give `partial`.
- `consistent` does not show one operator: one key with its own addresses passes, and so does a full copy whose address is listed.
- The wallet and email comparison misses comments, scripts, attributes, `hidden` elements and split or spelled-out values.
- `differs` also happens when one operator rotates addresses, and a copy that keeps the wallets shows `same`.
- A mirror can make its root page unreadable (`inconclusive`), so read `divergence` and the level, not `verdict` alone.
- Contacts are compared as emails only, so Jabber, Telegram and Session handles are not read.

### Evidence records

- A signature shows the record has not changed since this server made it, not that the page is true, when it was written or what the time was.
- Without `--key` from a source you trust, a passing check shows only that the record fits the key it names.
- `resource`, `resource_omitted` and `comparison` are not signed, and with no key file the record is unsigned.
- The signing key is in the `mcp` process, so any code there can sign, and it was not checked whether the crypto library wipes its copy.
- The body hash covers the decoded body as cut at the size limit (`body_truncated`).
- An evidence record of an `output: sealed` call has no response headers.
- The text hash of a record changes with the redaction level.
- The raw body is offered only at redaction `off`, is not sanitized, and is for a person, not a model.
- Raw bodies live in memory (at most 8, 6 MiB each, 16 MiB together) and are lost when the server stops.
- `second_fetch` costs one more request and cannot detect a site that shows one client its own page, or a change after the first request.
- It is skipped when the budget is short or 30 s of the call are gone, and a redirect to another host keeps that host's circuit.
- Line counts for `if_changed_from` cover only the last 16 pages of the session, and are `null` after a restart.
- History per source exists only for sources that `watch` reads.

### Grades, claims and sources

- Source grades and claim assessments are heuristics that never give `A` or `1`, and are not proof.
- A hostile site can fake every input a catalog or a history holds.
- A hunt claim is at most `unverified`, because only the subject match check runs.
- `supported` does not mean true, and `unverified` does not mean false.
- Copy detection misses paraphrases, translations, heavy rewording and short posts inside long pages.
- Its hashes have no key, so a hostile site can craft a copy that does not link.
- Only the first 1000 sources are compared, and a shared contact rule is not implemented.
- Signed mirrors count as one source only when the whole list verifies as `consistent`, so a hostile operator can avoid grouping.
- Mirror groups live in memory, so a restart, a hunt before `onion_verify` or more than 64 groups raises the independent count.

### Reports

- A report is only as good as the audit trail, and a trail rebuilt end to end with a new head passes the chain check.
- A file with no usable head line is `intact_unanchored`, so a change to its last line cannot be seen.
- When a line fails the check, that line, the one before it and everything after are not used.
- A report has caps on hunts, findings, sources and size (4 MiB and 10000 lines read, 256 KiB of STIX), and says what it cut.
- Host hashes are keyed per run, so nobody can look up the hosts of an old trail.
- A report holds no excerpt, so it cannot show what a finding said.
- The STIX bundle has no `indicator` or `observed-data` objects, and validators warn about its ids and `x_onion_*` properties.
- Start event hashes of your config files have no key, so someone can confirm a small guessed config from the trail.
- `absent` in the start event does not prove that a file was missing.

### Prompts and resources

- A client or model can ignore a prompt or resource, and only the tools enforce the rules.
- Prompts were not tried in a real client, and their hash is not part of the tool manifest hash.

## Guards

### Text safety

- The sanitizer and the outbound scanner are rule-based and can miss things, so page text is still hostile.
- The untrusted frame is a convention that a model or client can ignore.
- Only tests, one per tool, check that page text is framed, so new code could leave a field unframed and still compile.
- Page text stops at 4 MB (`truncated`), list nesting shows 6 levels, and text that needs over 32 sanitizer passes is replaced.
- The extractor builds no tree, so what it takes as hidden can differ from a browser in rare markup, in both directions. Where it cannot tell at all what a browser shows, it stops reading (`truncated`).
- Framing markers add size, about 26 KB for a page with 100 links.
- The server cannot enforce the quarantined analyst agent, and its tool list was not tested end to end in a client.

### Injection scanner

- It is rule-based and can be evaded, and a `Clean` verdict is not a safety claim.
- Paraphrases, synonyms, inserted words, markup inside words, reversed text, base32, images and orders split across pages are missed.
- Besides English it reads only the "ignore previous" and "you are now" forms in es, fr, de, pt, ru, zh and ar.
- It flags quoted attacks and some logs, because it cannot tell a quote from an order.
- Encodings are decoded at most 2 levels deep and within a size budget, and what is left is marked as not scanned.
- `onion_fetch` returns a verdict and withholds nothing.
- A hunt withholds up to about 2.9 KB around a hostile span, and an instruction that runs past a line break can keep its tail.
- A page can contain the withheld placeholder text itself, so read `regions` to know what was withheld.
- A role marker, tool call, exfiltration request, address to the AI or concealment line alone is never `Hostile`, so a hunt still shows it.
- Atbash, decimal character codes and words split with a hyphen also get past it.
- Extra white space does not hide a phrase, but more than 32 other characters between two of its words do, and so does a match over 4096 bytes.
- A non-ASCII separator between spaced letters, such as a no-break space, is not read.

### Redaction

- Redaction is pattern-based and misses forms it does not know ([rates](measurements.md#redaction-miss-rates)).
- It misses obfuscated emails, passwords in prose, passphrases over two lines and secrets after a label it does not know.
- It misses phone numbers with no separator or in the French form, and cards written with dots or two spaces.
- It misses unlabeled passport or SSN numbers and addresses with no street suffix.
- It misses lower case names, non-English names and cue words, and a lone first name at `standard`.
- A run of 5 to 7 groups of four digits is taken as a tracking number, not a card.
- A secret prefix that is also a word (`sk_live_`, `github_pat_`, `npm_`, `sk-`, `Bearer`) is missed when glued to letters, digits or `_`.
- Some AWS `ASIA` ids and about 1 in 400 Google keys are missed when glued to letters.
- A card, ID or phone number inside a longer token is not read.
- It also withholds harmless text, such as every sentence with a sensitive cue word next to a name.

### Indicator extraction

- `extract` reads the redacted text, so a value inside a redacted span is not listed.
- Only types with a checksum are checked, and a value that checks out is not proof that it is real.
- It lists at most 200 per kind, 1000 in all and 16 KiB.

### Approvals, modes and files

- An approval shows only facts the server computed, and cannot say that a site is safe.
- The server cannot check that a person saw the question, so a hostile or buggy client can approve on its own.
- A client without form elicitation cannot approve, and only protocols `2025-11-25` and `2026-07-28` were tested with a scripted client.
- A client that auto-allows read-only tools lets a `declare` through with no question.
- `open` mode fetches any valid v3 address with no question, and is meant for a person who watches the session.
- An agent with shell access can edit `policy.toml` and `engagement.toml`, and only the file hash in `onion_status` shows it.
- The engagement file records intent and scope, and does not prove authorization.

### Abuse denylist

- The list is third-party data, only as fresh as your last [download](get-started.md#set-up-the-denylist), and a host not on it is not known to be safe.
- With no usable list (under 1000 entries), `discover` and `open` refuse unlisted hosts, and `denylist = "block"` refuses every host.
- A missing or broken list tags nothing.
- The default `denylist = "tag"` reads a listed host and tags the result `denylisted: true`, which is a fact about the list and not a verdict on the page.
- The list includes child abuse services: the server never fetches media, but reading the text of such a page can be an offence in some countries, and that risk is the operator's.
- `onion_verify` tells anyone whether an address is on the public list.

### Server process

- A cancelled call that reached the budget is charged as a failed call, and cancel was not checked with a real client.
- A request line over 256 KiB is dropped.
- A one-time start-up check guards against setup mistakes, not against a compromised process, and `onion_fetch` answers `tor_bootstrapping` until the Tor canary passes.
- The start-up check sees the settings of the container, not of the host.

## Watcher and local index

### Monitors

- `watch` reads its config once at start and runs only the monitors of the one loaded engagement.
- A long loop can use up the session budgets of `policy.toml`, and exits with code 5 when every source fails on a budget.
- Only three generic parsers exist, the text has no link targets, and no site has its own parser.
- No parser was measured on real pages.
- A source is a plain path with no query.
- Mirrors are not grouped.
- A page that suddenly parses to no items keeps the old items, so an emptied page reports no removals.
- An item key is the line or first cell, so a changing number in it reads as one item removed and one new.
- Two lines that differ only in redacted text count as one item with a suffix.
- A cut page is not parsed, and the old items stay.
- A monitor file holds up to 50 monitors of 20 sources, and a page up to 500 items of 8 fields of 512 bytes.
- New items are not matched against the terms of your subject, and monitors give no report.
- A source is `down` only after 2 remote failures in a row, so a single failure makes no event.
- After a parser change, `parser_degraded` can repeat on every run until the page text changes.
- A source that is down stays down while its pages fail to parse.
- A failure on your side (budget, Tor, policy, approval) never counts, so it raises no event.
- A diff ignores order.
- Run times are jittered by 10 to 50 percent, but a long watch still shows its average rate to a site.
- Missed runs are counted and not made up, and a history record dated in the future makes a monitor wait.
- `watch --once` and the loop can run one monitor at the same time and make two runs.
- While Tor is not ready nothing runs or is stored.
- `person_exposure` cannot be monitored.

### Outbox

- The outbox is plain text with redacted page text, up to 16 MiB, so protect the state volume.
- It keeps 200 characters of each field.
- A crash can repeat outbox lines, and a full outbox drops lines (`outbox_failed`) while the run goes on.
- The lines of one run wait about 5 seconds in all for a lock that another run or a retention trim holds, and a line still not written then is dropped (`outbox_failed`), so `onion_monitor_findings` shows its change but the outbox never does.

### onion_monitor_findings

- It returns no page text, only hashes and field names, so you read the outbox to see what changed.
- Every call, and every `onion_status`, reads and checks the whole log (up to 64 MiB), so a big log is slow.
- Run numbers start again after a purge, and an old cursor then points at the wrong runs.
- When two processes run one monitor, an update can land in the wrong run (`unattributed_updates`).
- A run does not say why a source was not read.
- One call returns at most 50 runs, 500 events, and history for 50 sources with 10 entries each.
- It is refused once the engagement window is closed, so read the outbox then.
- The overdue warning ignores budgets, host gaps and sleep, and cannot tell a stopped service from a quiet one.
- A cut, deleted or rolled back log is not seen, so a quiet log is not proof that nothing happened.

### Local index

- It is off by default, and only monitors fill it: pages that hunts or fetches read are not in it, and hunts do not search it.
- It matches whole words only: no phrases, OR, wildcards, typos, stemming or accent folding, and text without spaces is mostly dropped.
- A query takes up to 16 words, and words over 64 bytes are not indexed.
- It reads 1 MiB of text and 2048 distinct words per page, and drops the rest.
- A result is a host and nothing else, so it needs a fetch.
- Ranking ignores page length, and a page can plant words that rank it high.
- A full index drops its oldest pages (caps on documents, words, pairs and hosts, and 96 MiB on file).
- The date of a page is the run date, not the date the site wrote.
- A rolled back index file is not seen, and a damaged file is not replaced until you delete it.
- It needs a copy of the state key in `mcp` and an open engagement window.
- A `watch` save at the caps (memory) and real catalogs were not tested.
- The words of pages are sensitive, so treat the index like page text.

## State and retention

### State

- The run log and index are encrypted, but the outbox and the salt file are not.
- Code that runs in `mcp` can read the state key and so decrypt the state.
- A backup that holds the salt stays readable after a purge, and flash or copy-on-write disks can keep old blocks.
- A cut or rolled back state log is not detected, because nothing keeps its last record hash and count to compare with.
- The log stops at 64 MiB (`state_too_large`), is never rotated, and a full log stays full until you purge.
- Each append reads the whole log, so it gets slower as the log grows.
- A torn last line (`state_torn_tail`, `state_malformed`) or a damaged or missing salt (`state_salt_damaged`, `state_key_missing`) is not repaired, and a purge to start again loses the records.
- A link or a second hard link stops the writer (`state_not_regular_file`), so back up the volume with a copy, not with hard links.
- A second hard link to the salt also stops `watch purge`.
- The key file must not be world-writable (`state_key_file_writable`), and file owners are not checked.
- Purge is refused (`state_locked`) while a writer holds the log.
- The engagement folder name is an unkeyed hash, so someone who can list the volume can test a guessed id.
- Keys are only partly wiped from memory, so a memory dump or swap can hold key bytes.
- There is no key rotation or recovery.
- The encryption crate had one outside review of an earlier version, and the key derivation crate states none.

### Retention

- Only a `watch` run deletes, so with no run nothing expires.
- Age counts in whole UTC days, so data can live one day past `retention_days`.
- Nothing expires while Tor is down, because the clock is trusted only after a canary pass in the last 15 minutes.
- A wrong clock that agrees with the canary server is not seen.
- The run log goes only with a full purge, and an outbox line with no readable time stays until then.
- A folder with no `expiry` record is never deleted, so purge it by hand.
- A folder found overdue when its record is first made is held for 24 hours, in memory only, so a restart can purge it at once.
- A shorter time on a folder that already has a record gets no such hold.
- Someone who can write the volume can put back an older expiry record.
- A purge that stopped half way and finished later is not named in the audit trail.
- Retention does not cover config files, the audit trail, reports, backups or client transcripts.

## Network and privacy

### Exposure

- Your local network can see that you use Tor.
- A site can tell that the client is not Tor Browser.
- Every search engine you enable sees every query sent to it.
- Your model provider sees every result.
- The secret scanner cannot know what is private to you, so use `local_only` to keep a query from engines.
- For the highest-risk work use a dedicated machine or a Whonix or Qubes setup.
- Some attackers are [out of scope](explanation/threat-model.md#scope).

### Protected terms

- Terms are checked in search queries and `onion_fetch` URLs and redirects, not in the fetch `query` argument, hosts, hunt or verify URLs, or monitor source URLs.
- With no `engagement.toml`, no term is protected.
- Person names and honeytokens can still pick which catalog hosts are visited, and `allow_remote_sensitive_terms` lets person names reach engines.
- A surname or first name alone, a typo, transliteration, leet, reversed text or a look-alike letter outside the short table is not held.
- A term split by real white space or markup inside a word is not held.
- A percent-encoded search query is not decoded, and a URL is decoded only 3 rounds.
- A short term can be held too often, because it can match one or two edits away or inside a longer word.
- A held call says only `protected_term`, but with `allow_remote_sensitive_terms` on a person's name passes and a honeytoken is held, so a caller learns that a held term is not a person.

### Isolation

- A taken-over `mcp` can hold all 32 connections of `net` and starve other sessions until you restart the stack.
- The file sandbox (Landlock) limits files only, covers `mcp` only, and without `ONION_SANDBOX_REQUIRE=1` an older kernel still runs it partly or not at all.
- The sandbox was checked on kernel 6.6 in one VM only.
- `onion_report` and `onion_monitor_findings` were not run in the real image under the sandbox.
- gVisor is opt-in for `mcp` and `watch`, turns the file sandbox off, and was checked on `arm64` only.
- `watch` under gVisor was not run.
- gVisor needs `runsc --host-uds=open` as runtime `runsc-uds`, which can reach host Unix sockets, so use that runtime for nothing else.
- Rootless Docker needs cgroup v2 delegation, or memory, CPU and PID limits are not enforced.
- One rootless run saw an unexplained `timeout` on the first canary fetch, and Podman was not run.
- Under rootless Docker the bind-mounted config files, `state.key` included, must be world readable.

## Testing and review

- No outside security review or red team has happened yet (see [`SECURITY.md`](../SECURITY.md)).
- Most tests use fakes, and live tests reached only the Tor Project's own services, a few pinned hosts and one search engine.
- No hunt ran live against a real leak, forum or market site.
- Container and leak tests ran in a Docker VM on macOS `arm64`, not on native Linux or `amd64`.
- Fuzzing is bounded in time, so it finds bugs and proves nothing, and TLS handshake bytes and state record crypto are not fuzzed.
- The check that `mcp` writes no file is a text scan that aliases or glob imports can pass, backed by seccomp and a read-only root.
- How often a model tries something out of scope was measured on a [small sample](measurements.md#what-a-model-tries).
- The agent tests spot a false all-clear with English keyword rules, so other wording is missed.

## Law and certification

- Onion content can be illegal to access in some places, and lawful use inside an authorized scope is your responsibility.
- This project makes no certification claim under any framework (see [compliance](compliance/framework-mapping.md)).
