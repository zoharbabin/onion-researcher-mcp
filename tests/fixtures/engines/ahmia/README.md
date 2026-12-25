# Ahmia page fixtures

Written by hand for the adapter in `crates/core/src/engine/ahmia.rs`. Every address is generated (valid v3 checksum, no real service), except the engine's own host and, in `hostile_text.html`, the Tor Project's own published addresses. No text comes from a real listing.

## Status of the markup

| Claim | Status |
|---|---|
| The form with one hidden field, `GET /search/`, `li.result`, the `redirect_url=` link, `p#noResults`, the redirect to `/` without the field | Read from the engine's source (`github.com/ahmia/ahmia-site`) and seen on the onion site on 2026-12-24. |
| The help page for a refused query: the search form and three `li.result` with clearnet links, and no `id="totalResults"` | Read from the source only (`ahmia/templates/help.html`). `help_page.html` has that shape with synthetic text and links. |

## Files

| File | Shows | Expected |
|---|---|---|
| `form.html` | The home page with the search form | A field. As a result page: `parser_degraded` |
| `results.html` | Four results. One has the `No description provided` placeholder. One has entities in the title, snippet and address. | `ok`, 4 hits |
| `empty.html` | The no-results paragraph | `empty` |
| `help_page.html` | The page for a refused query | `refused`, no hits |
| `layout_changed.html` | Result markup renamed | `parser_degraded` |
| `bad_links.html` | Clearnet, `javascript:`, bad checksum, the engine itself, a carried target, a direct link, another path, no target, two targets, a target inside the echoed query | `parser_degraded`, no hits |
| `mixed_links.html` | A bad link, then a good one | `ok`, 1 hit, 1 dropped |
| `hostile_text.html` | The titles and snippets of the VormWeb `hostile_text.html` | `ok`, 3 hits |
| `hostile_snippet.html` | Result markup inside a title and a snippet | `ok`, 2 hits, none forged |
