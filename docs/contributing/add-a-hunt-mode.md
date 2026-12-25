# Add a hunt mode

A mode says which subjects it takes, which pages it reads, what counts as a finding and what an excerpt may show. It is a design change: get the owner's yes first.

## Fixed rules

- Deterministic code. No model call.
- No new tool argument that takes a term, a URL or free text.
- Never an intent with a fixed limit (location, scoring, images, full credentials).
- Page text is data. An excerpt is cut, redacted and framed.

## Steps

| # | Do | Where |
|---|---|---|
| 1 | Add the mode to `HuntMode` (`ALL`, `code`, `allowed_intents`, `subject_kinds`, `indicator_shapes`) and add its `Intent` | [`crates/core/src/engagement.rs`](../../crates/core/src/engagement.rs), [`engagement/limits.rs`](../../crates/core/src/engagement/limits.rs) |
| 2 | Add it to `BUILT_MODES`, give it source tags, write its match and excerpt rules | [`crates/core/src/hunt/mod.rs`](../../crates/core/src/hunt/mod.rs) |
| 3 | Set its severity | [`crates/core/src/finding.rs`](../../crates/core/src/finding.rs) |
| 4 | Add the `hunt_<mode>` prompt and update `prompts.sha256` | [`crates/server/src/prompts.rs`](../../crates/server/src/prompts.rs) |
| 5 | Name every new code in the tool reference. Tests read it. Update `manifest.sha256` only if a tool definition changed, and say why in the PR. | [tool reference](../tool-reference.md) |
| 6 | Add tests with hits and near misses. Update the mode table test (`the_mode_table_is_pinned`). | `crates/core/src/hunt/` |
| 7 | Add a control for what the mode must never do | [add a control](add-a-control.md) |
| 8 | Update the docs | [hunts](../reference/hunts.md), [engagements](../reference/engagement.md), [hunt how-to](../how-to/hunt.md), [limits](../limits.md), [`examples/engagement.example.toml`](../../examples/engagement.example.toml) |
| 9 | `make verify` | |

The compiler and the tests find most places you miss: `HuntMode` is matched without a catch-all in many of them.
