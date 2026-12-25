# Add a control

A control is one security, safety or compliance rule plus the checks that prove it. All of them are in [`compliance/controls.toml`](../../compliance/controls.toml).

## Steps

1. Add a block:

   ```toml
   [[control]]
   id = "NET-99"
   title = "Short label"
   statement = "What holds, in plain words. Say what it does not cover."
   plan = "9.4"          # plan section it comes from
   phase = 5
   status = "enforced"   # or "planned"
   checks = ["test:my_test_name", "script:scripts/my-check.py"]
   ```

2. Add the test or script. A gate is not done until a known-false case shows it rejects bad input.
3. Rebuild the matrix: `python3 -I scripts/check-docs.py --write`
4. `make verify`

## Check forms

| Form | Means |
|---|---|
| `test:<fn>` | A Rust test function that is not `#[ignore]` |
| `script:<path>` | A script that `make verify`, `ci.yml` or `release.yml` runs |
| `ci:<job>` | A job in `ci.yml` |
| `workflow:<file>:<job>` | A job in another workflow, for release checks |
| `manual:<path>` | A Docker or Tor suite run by hand. Never the only check. |

## Rules

- An `enforced` control needs at least one check that is not `manual:`.
- A control with `phase` at or below `current_phase` must be `enforced`.
- Never raise `current_phase` to skip a control.
- Never delete a control without an owner decision in `plans/DECISIONS.md`.
- `scripts/check-controls.py` enforces these.
