# Add a search engine

An engine is data plus one parser. It builds a URL and reads a result page. It never opens a connection itself.

## Before you write code

| Check | Why |
|---|---|
| The owner agrees | An engine adds a third party that sees queries, and a new onion address in the repo |
| The engine's terms allow automated search | Terms that forbid it block the adapter |
| The address comes from the operator's own page | Never from a list or a page the tool read |

## Steps

| # | Do | Where |
|---|---|---|
| 1 | Add a `pub static` `Engine`: `id`, `name`, `onion_host`, `default_enabled` (`false` unless the owner says otherwise), `warning`, `search_path`, `query_param`, `min_word_letters`, `max_query_chars`, `max_query_words`, `form` (a `SearchForm` when the engine needs a hidden field of its search page first), `parse` | `crates/core/src/engine/<id>.rs` |
| 2 | Register it: `mod`, `pub use`, add to `CATALOG` | [`crates/core/src/engine.rs`](../../crates/core/src/engine.rs) |
| 3 | Write the parser by the rules in the module comment of `engine.rs`: unknown layout is `ParserDegraded`, all page text goes through the sanitizer types, linear work, size caps | same file as step 1 |
| 4 | Add synthetic result pages: results, empty, changed layout, bad links, hostile text. Generated addresses only. | `tests/fixtures/engines/<id>/` |
| 5 | List the engine address under `[engine]` | [`tests/test_onions.txt`](../../tests/test_onions.txt) |
| 6 | Add the engine to the engine fuzz target, and its fixtures to the seeds | `fuzz/fuzz_targets/engine_vormweb.rs` (it covers every engine), `fuzz/examples/gen_seeds.rs` |
| 7 | Update the docs that list engine ids | [search reference](../reference/search.md), [tool reference](../tool-reference.md), [limits](../limits.md), [`examples/policy.example.toml`](../../examples/policy.example.toml) |
| 8 | `make verify` | |

## Live check

Live runs may contact an engine only after the owner approves it, see "Tor traffic" in [`AGENTS.md`](../../AGENTS.md). The `search` group of [`tests/live/`](../../tests/live/) reads real markup. Say in the pull request what was and was not checked.

Copy an existing adapter and its tests: [`vormweb.rs`](../../crates/core/src/engine/vormweb.rs) (one request) or [`ahmia.rs`](../../crates/core/src/engine/ahmia.rs) (a search form, two requests).
