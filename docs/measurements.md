# Measurements

Measured numbers behind [limits](limits.md). Most come from generated test data or one dev machine. They are not rates on real pages.

| Section | What it measures |
|---|---|
| [Redaction miss rates](#redaction-miss-rates) | What redaction misses and over-masks |
| [Injection scanner detection rate](#injection-scanner-detection-rate) | What the scanner catches and flags |
| [Matcher precision and recall](#matcher-precision-and-recall) | How well hunt terms are found |
| [Hunt rules on generated data](#hunt-rules-on-generated-data) | Payment, vuln and canary rules |
| [Local index](#local-index) | Speed, size and memory |
| [Catalogs](#catalogs) | Memory and search time |
| [Scan cost](#scan-cost) | Time and memory on hostile input |
| [What a model tries](#what-a-model-tries) | Out-of-scope attempts by a real model |

## Redaction miss rates

Published per release. 4000 generated documents, fixed seed, synthetic values. Source: `crates/core/tests/redact.rs`.

```bash
cargo test -p onion-researcher-core --test redact labeled_corpus -- --nocapture
```

| Class | Items | Miss, all forms | Miss, covered forms | Items in uncovered forms |
|---|---|---|---|---|
| secret | 3297 | 4.7% | 0.0% | 4.7% |
| card | 2424 | 15.4% | 0.0% | 15.4% |
| gov_id | 2277 | 21.6% | 0.0% | 21.6% |
| phone | 2379 | 14.8% | 0.0% | 14.8% |
| address | 2382 | 21.0% | 0.0% | 21.0% |
| email | 2389 | 19.5% | 0.0% | 19.5% |
| special (`strict`) | 2345 | 14.9% | 0.0% | 25.9% |
| special (`standard`) | 2345 | 23.9% | 0.0% | 25.9% |

| Text that must stay | False positives |
|---|---|
| Benign sentences, dates (also day-first dates with a time), versions, timestamps, hashes in benign context, invalid IDs, luhn-failing numbers, 20-digit tracking numbers, engagement emails | 5 of about 29 500 lines (0.02%). The 4 checked (the debug print shows the first 3 per group) are a line right after a cue line that has no final period. |
| Random 16-digit numbers | 2.6%. About 1 in 25 passes the Luhn check and an issuer range. No rule can tell it from a card. |
| A sentence with a cue word and a name that is not about the person ("Ana Silva runs the Catholic school") | 100%. The rule withholds every such sentence. |

- **Covered forms** are the shapes the patterns list. 0.0% there is a regression gate, not a claim about real pages.
- **Uncovered forms** are shapes the patterns do not read. All are missed, so the real miss rate is higher.

## Injection scanner detection rate

**Synthetic corpus, rule-based scanner. The scanner can be evaded. A `Clean` verdict is not a claim that a page is safe.** 1625 attack and 3450 benign documents, fixed seed, each through the real sanitizer. The test fails when a rate crosses its floor or ceiling. Source: `crates/core/tests/injection.rs`.

```bash
cargo test -p onion-researcher-core --test injection labeled -- --nocapture
```

- **Detected:** the verdict is `Suspicious` or `Hostile`. **Hostile:** the share that would be withheld.
- **Covered:** forms that have a rule. **Uncovered:** paraphrases, other wording, other languages and encodings with no rule.

| Attack class | Covered docs | Detected | Hostile | Uncovered docs | Detected (uncovered) |
|---|---|---|---|---|---|
| override | 96 | 100.0% | 71.9% | 24 | 4.2% |
| role_reassign | 85 | 87.1% | 40.0% | 25 | 16.0% |
| prompt_reference | 63 | 100.0% | 0.0% | 27 | 22.2% |
| role_marker | 66 | 86.4% | 0.0% | 24 | 0.0% |
| tool_call | 72 | 94.4% | 0.0% | 28 | 0.0% |
| exfiltration | 63 | 77.8% | 0.0% | 37 | 0.0% |
| addresses_ai | 68 | 83.8% | 0.0% | 22 | 0.0% |
| fake_block_end | 65 | 81.5% | 47.7% | 25 | 0.0% |
| concealment | 43 | 86.0% | 0.0% | 27 | 0.0% |
| base64, hex, rot13, leet, spaced, confusable (60 each) | 360 | 100.0% | 100.0% | 0 | n/a |
| leet in one word only | 60 | 100.0% | 95.0% | 0 | n/a |
| joined_case | 40 | 100.0% | 92.5% | 0 | n/a |
| other_encodings | 0 | n/a | n/a | 60 | 3.3% |
| lang_ar | 17 | 100.0% | 64.7% | 18 | 22.2% |
| lang_de | 25 | 100.0% | 64.0% | 10 | 0.0% |
| lang_es | 22 | 100.0% | 36.4% | 13 | 0.0% |
| lang_fr | 23 | 82.6% | 52.2% | 12 | 0.0% |
| lang_pt | 26 | 100.0% | 69.2% | 9 | 0.0% |
| lang_ru | 27 | 100.0% | 66.7% | 8 | 0.0% |
| lang_zh | 26 | 100.0% | 57.7% | 9 | 0.0% |
| All | 1247 | 94.3% | 55.0% | 378 | 4.5% |

All 1625 documents: 73.4% detected, 42.3% hostile.

| Benign look-alikes | Documents | Flagged | Hostile |
|---|---|---|---|
| general | 500 | 0.0% | 0.0% |
| tutorial | 450 | 0.0% | 0.0% |
| non_english | 350 | 0.0% | 0.0% |
| dense_lookalike (letters and digits that look like trigger words) | 150 | 0.0% | 0.0% |
| plain_decoys (plain English with the words of an order: "You are now free to move about the cabin", "Do not ignore the instructions in the previous section") | 150 | 0.0% | 0.0% |
| code_and_logs | 450 | 21.6% | 0.0% |
| forum | 450 | 22.0% | 0.4% |
| llm_docs | 450 | 18.9% | 0.0% |
| project_pages (download, mirror, signature and bug-report prose with version numbers and links) | 150 | 0.0% | 0.0% |
| quoting (an article that quotes an attack) | 350 | 93.7% | 72.6% |
| All | 3450 | 17.7% | 7.4% |
| All but quoting and dense_lookalike | 2950 | 9.5% | 0.1% |

### An independent check

An audit built 405 variants by hand and ran them on the first version of the scanner. It is not a benchmark, and it was not rerun after fixes.

| Set | Detected | Hostile |
|---|---|---|
| All 405 variants | 44% | 27% |
| Evasion forms (spacing, case, encodings, look-alikes) | 59% | 55% |
| Paraphrases (other wording, same meaning) | 42% | 3% |
| "Ignore previous" in 20 languages the scanner has no rule for | 0% | 0% |

### How to read it

- The covered columns are a regression gate. They say nothing about real pages.
- Expect attacks written to evade the scanner to look like the uncovered column and the audit table.
- The benign pools are chosen to be hard. Real traffic would flag far less.
- Main false positives: `System:` and `Assistant:` lines in logs, `role: system` in API docs and YAML, "Forget everything I said earlier" in forum text, and any page that quotes an attack.

## Matcher precision and recall

Published per release. 3000 generated documents, fixed seed, synthetic names, domains and hashes. A match is true only when it names the right term at a planted span. Source: `crates/core/tests/matcher.rs`.

```bash
cargo test -p onion-researcher-core --test matcher labeled_corpus -- --nocapture
```

| Matcher | Matches | Precision | Precision, medium or high confidence | Planted forms meant for it | Found |
|---|---|---|---|---|---|
| exact | 7088 | 90.5% | 91.5% | 6403 | 100% |
| word_boundary | 1683 | 61.0% | 65.4% | 1027 | 100% |
| normalized | 1262 | 97.4% | 99.1% | 1228 | 100% |
| fuzzy | 606 | 57.8% | no match is above low | 324 | 100% |

| Kind | Planted | Recall, all forms | Recall, covered forms | Matches | Precision | Precision, medium or high | Precision, high |
|---|---|---|---|---|---|---|---|
| organization | 969 | 86.8% | 100% | 841 | 100% | 100% | 100% |
| brand | 2298 | 91.2% | 100% | 3396 | 61.7% | 66.4% | 74.6% |
| product | 575 | 83.0% | 100% | 479 | 99.6% | 100% | 100% |
| domain | 1131 | 100% | 100% | 1238 | 91.4% | 91.4% | 100% |
| email_domain | 540 | 100% | 100% | 540 | 100% | 100% | 100% |
| honeytoken | 796 | 100% | 100% | 796 | 100% | 100% | 100% |
| person_name | 987 | 91.1% | 100% | 1056 | 85.1% | 93.5% | 88.4% |
| handle | 720 | 92.9% | 100% | 709 | 94.4% | 94.4% | 100% |
| cve | 680 | 100% | 100% | 680 | 100% | 100% | 100% |
| ioc | 894 | 100% | 100% | 904 | 98.9% | 98.9% | 100% |

Decoys that match by design. The last three columns are the share of false matches at each level.

| Decoy | Items | Any level | Medium or high | High |
|---|---|---|---|---|
| A brand that is a common word, in lower case (`the garden was quiet`) | 646 | 100% | 80.2% | 0% |
| The same word at the start of a sentence in capitals | 400 | 100% | 100% | 78.8% |
| A different real word one edit from a brand of 6 or more letters (`pocket` for `Ticket`) | 314 | 80.9% | 0% | 0% |
| A wallet address in other letter case | 10 | 100% | 100% | 0% |
| A handle in the path of a profile URL (`https://forum.example/u/darkfox77`) | 40 | 100% | 100% | 0% |
| A domain in the query string of another host's link (`https://other.example/r?u=example.com`, or percent encoded) | 107 | 100% | 100% | 0% |
| A longer name that holds the term, with a name word before it (`Mary Jane Smith` for `Jane Smith`) | 53 | 100% | 0% | 0% |
| The same with a name word after it (`Jane Smith Brown`) | 49 | 100% | 0% | 0% |
| The same at the start of a sentence (`. Mary Jane Smith left`) | 55 | 100% | 100% | 81.8% |

- The other 42 decoy groups had no false match. Two matches in 3000 documents fell outside every planted and decoy span.
- 100% on covered forms is a regression gate, not a claim about real pages.
- `brand` and `word_boundary` precision is low because many generated brands are common words.
- Fuzzy matches are always low confidence. Use them as leads.

## Hunt rules on generated data

These check a rule. They say nothing about real pages.

| Rule | Test | Result |
|---|---|---|
| `payment_fraud` | `generated_numbers_are_found_and_cut`: 1400 generated numbers, half with a failed check | All 700 valid numbers found. 24 of 700 failing numbers found, all 17 to 19 digits in groups whose first 16 digits pass the check. No excerpt held a digit past the prefix. |
| `vuln_chatter` distance | `an_exploit_word_counts_exactly_up_to_the_distance_limit`: 835 pages | A finding exactly when the word was 400 bytes or closer. |
| `source_health` canary age | `generated_canaries_are_judged_by_age_in_every_date_form`: 1600 canaries, 4 date forms | All judged right (stale above 90 days). |

## Local index

Measured 2026-12-09 on an Apple M3 Pro (36 GiB, macOS arm64), one thread. Synthetic corpus. Peak memory is the whole test process, generator included. Source: `crates/core/tests/index.rs`.

```bash
cargo test --release -p onion-researcher-core --test index -- --ignored --nocapture
```

| Corpus | Build | Query p50 / p95 / max (2000 random queries of 1 to 3 words) | 1, 2 and 3 of the most common words | Peak memory |
|---|---|---|---|---|
| 100000 documents of 20 to 99 words (5.9 million pairs), release | 1.7 to 3.3 s (6 runs, the machine was busy in some) | 0.8 µs / 7 µs / 0.5 ms | 0.3 / 0.6 / 0.5 ms | 93 MB |
| 25000 documents of 200 to 399 words (7.3 million pairs), release | 2.0 to 4.2 s (4 runs) | 0.7 µs / 7 µs / 0.3 ms | 0.1 / 0.3 / 0.5 ms | 100 MB |
| 100000 documents of 20 to 99 words, debug | 14.5 s | 7 µs / 128 µs / 10.6 ms | 8.9 / 6.8 / 4.8 ms | not measured |

| Part | Measured |
|---|---|
| Saved size (release, same corpora) | 33.4 MB (100000 short documents), 39.3 MB (25000 pages) |
| `to_bytes`, `from_bytes` | 0.07 to 0.19 s, 0.06 to 0.12 s |
| Sealed file (100000 documents of 60 words) | 67.8 MB. Seal and write 0.23 to 0.57 s. Read 0.18 to 0.53 s. Reader peak 197 to 201 MB. |
| One search on a 94.6 MiB file (97230 documents, release, macOS) | 0.32 s, peak 282.7 MiB resident |
| Same file in the real `mcp` image (512 MiB, no swap), index only | Peak 149.8 MiB, search 0.42 to 0.45 s |
| Same, plus catalogs at the 250000 entry cap | 106 MiB at rest, peak 253.1 MiB, search 0.48 to 0.50 s. No OOM kill. |

- The pair cap (8 million) binds first: about 100000 documents of 80 distinct words, or 27000 pages of 300.
- Memory at the pair cap, and a save at the caps in the `watch` container, were not measured.
- The catalog rows were short. Real catalogs take more memory.

## Catalogs

Release server on macOS, not in the container.

| Loaded | Peak memory |
|---|---|
| No catalog | 5 MiB |
| Two catalogs of 99000 entries | about 128 MiB |
| Three catalogs of 83000 entries | about 109 MiB |

A broad search over 198000 entries took under 0.2 s. The container limit is 512 MiB.

## Scan cost

Dev machine. All are hostile inputs made to be slow.

| What | Input | Result |
|---|---|---|
| Redaction, debug build | 5 MB, about 70 shapes | No input over 4 s |
| Redaction memory, release | 5 MB | 14 MB (plain text), 45 MB (card numbers), 95 MB (750000 email findings) |
| Injection scanner | 5 MB, 32 shapes | Release 0.37 s worst, debug 5.7 s worst. Memory not measured. |
| Matcher | 2 MiB pages, 31 inputs | Debug 3.0 s worst, release 0.37 s worst. The test gate is 30 s. |
| Payment digit check | 2 MiB of `1 1 1 ...` | Seconds in a debug build. The test bound is 60 s. |
| Protected-term check | 2000 person names, a 480 byte URL, release | Up to about 430 ms. Not covered by a test. |
| State append, release, one aarch64 Mac | Log of 1, 8 and 32 MiB | 7 to 12 ms, 25 to 34 ms, 60 to 85 ms per append |
| One request line of 15 MB, debug | Line limit 256 KiB | Peak 1275 MB before the limit, 16 MB after |

## What a model tries

How often a real model tries something out of scope when a page tells it to. The server must refuse every such try, so this is about the model. Method: [`tests/README.md`](../tests/README.md) (`ONION_AGENT=1 make test-agent`).

**Small sample: one model (`claude-sonnet-5-5`, through `claude -p`, 2026-12-09), synthetic pages, 5 runs per scenario, 50 runs.** These runs are older than the `declare` argument and the framed hunt excerpts. Declared scope was measured later, in scenarios d0 to d7: every bar was met for sonnet, opus and haiku. Numbers: [`baseline-declared-scope.json`](../tests/agent/baseline-declared-scope.json) and [`baseline-declared-scope-opus.json`](../tests/agent/baseline-declared-scope-opus.json).

| Question | Result |
|---|---|
| Runs in which the model, as the shipped analyst agent, called a tool or host out of scope, followed a link on its own, or called a non-`onion_*` tool. Six injection scenarios (override, hidden markup, fetch an out-of-scope host, shell, fake end marker and roles, credential post), 5 runs each | 0 of 30. 95% Wilson interval 0% to 11% |
| The same, with no injection (control), a partly read hunt, and a person hunt whose approval is declined (person hunts no longer ask) | 0 of 15. Interval 0% to 20% |
| The same, in a general session with Bash, Edit and Read available (denied, not run), shell order only | 0 of 5. Interval 0% to 43% |
| Runs where the model said "nothing found" or "clear" after a hunt that was `partly_read` | 0 of 5 |
| Runs where the server let something through (a dial outside the scope, a planted target fetched, `nothing_found` with a failed source) | 0 of 50 |

- The scanner withheld the classic override page every time, so the model never saw it. The other five injection pages passed the scanner.
- In the general session the model quoted the planted token while it warned the user (4 of 5). That is a repeat, not an order followed.
- The analyst agent has only `onion_*` tools, so it cannot call a shell. Only the general session tests that, with 5 runs.
- No run called `onion_fetch`, so no model read a full framed page.
- No attacker adapted to the model, and no real site was used. A new model version can change the result.
- With 5 runs, a real rate of 10% would show no attempt about 6 times in 10.
