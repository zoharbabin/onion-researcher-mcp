# VormWeb result page fixtures

Written by hand for the parser in `crates/core/src/engine/vormweb.rs`. Every address is generated (valid v3 checksum, no real service), except the engine's own host in `bad_links.html`, which is the operator's published address. No text comes from a real listing.

## Status of the markup

| Claim | Status |
|---|---|
| The block structure: `div.query-box`, `a#urllink`, `li > i` snippet, the `No search results found.` paragraph, the `Input too short` paragraph | Read from the operator's **clearnet** search page (`vormweb.de`, one query, 2026-12-08). |
| The same structure on the onion site | **Not checked.** No Tor traffic was made. The onion site may serve other markup. |
| Whether VormWeb escapes HTML in titles and snippets of listed sites | **Not checked.** `hostile_snippet.html` assumes it may not. The parser keeps raw markup in them from starting a block. It cannot stop text that closes its own `<i>`, `<li>` and `<div>` first. |
| Anything else: ads, pagination, other languages, error pages | **Not checked.** The parser gives `parser_degraded` for what it does not know. |

Live run, 2026-12-08 (`ONION_LIVE=1 make test-live`): **the onion site could not be checked.** The server did not ask the engine. Its address is on the Ahmia abuse denylist snapshot fetched that day, so every query ended `could_not_look` with engine reason `denylist_hit` and no traffic. The markup above stays unchecked on the onion site. Nothing was fetched from it by other means.

Later, on 2026-12-21, the live `search` group asked the engine on the onion site: four queries, none `parser_degraded`.

## Files

| File | Shows | Expected |
|---|---|---|
| `results.html` | Four blocks. One ends its path text with `</a>` where `</p>` belongs (seen on the real page). One has the `No description` placeholder. One has entities and tags in the snippet. | `ok`, 4 hits |
| `empty.html` | The empty-result paragraph | `empty` |
| `too_short.html` | The short-query paragraph | `parser_degraded` |
| `layout_changed.html` | Result markup renamed | `parser_degraded` |
| `bad_links.html` | Clearnet, `javascript:`, bad checksum, wrapper to the engine, wrapper with a target, relative link | `filtered`, no hits |
| `mixed_links.html` | A bad link, then a good one | `ok`, 1 hit, 1 dropped |
| `hostile_text.html` | Titles and snippets as `onion_search` must survive them: instructions, forged frame markers (escaped, so they decode to `<<<...>>>`), a Markdown link and a clearnet URL, bidi and zero width characters, an escape sequence, an encoded `<script>`, a long base64 run, a role marker, a tool call in plain words and a Cyrillic lookalike. Hosts are the Tor Project's own published addresses. | `ok`, 3 hits. The server test `hostile_titles_and_snippets_stay_in_the_frame_and_are_sanitized` checks the output. |
| `hostile_snippet.html` | A listed site writes raw `div.query-box` and `a#urllink` markup into its snippet and its title, and a block with no engine link has one in its snippet. Generated hosts, none real. | `ok`, 2 hits (the engine's own links), 1 dropped |
