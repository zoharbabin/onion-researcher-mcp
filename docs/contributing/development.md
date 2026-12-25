# Development

Build, check and test. Rules for a change: [CONTRIBUTING](../../CONTRIBUTING.md).

## Build and check

Needs Docker with Compose, Rust (the version in `rust-toolchain.toml`), Python 3.11 or later and `make`.

```bash
make verify          # format, lint, tests and policy gates. Run before every commit.
make images          # build both images
make test-container  # self-check suite: needs Docker and Tor, takes a few minutes
docker compose run --rm -T --no-deps mcp --version
```

`make up` starts Arti and `net`. Arti connects to the Tor network. Test levels: [`tests/README.md`](../../tests/README.md).

## Updating Arti

The `arti` image does not use the lock inside the Arti crate. It uses `docker/arti/Cargo.lock`: that lock plus patch updates.

| Change | Also update |
|---|---|
| A patch update for a crate in Arti's tree | `docker/arti/Cargo.lock`, and one line per changed crate in `docker/arti/lock-changes.txt` |
| A new Arti version | `ARTI_VERSION` and `ARTI_SHA256` in `docker/arti/Dockerfile`, a new lock and change list, and the reasons for the ignored advisories in `docker/arti/deny.toml` |
| A new crate with no licence file (either image) | A reviewed line in `docker/licenses/no-licence-file.txt` |

`make verify` checks the lock and the change list. Why it works this way: [`plans/DECISIONS.md`](../../plans/DECISIONS.md).

## The open-mode gate

`make verify` runs `scripts/check-open-mode.py`. It parses the TOML and JSON files and the fenced `toml` and `json` blocks, and scans YAML, shell and other text, in README.md, docs/, examples/, .claude-plugin/, agents/, compose*.yaml, docker/, tests/ and .github/. It fails if one turns `open` mode on. Rust test files are not read: the stdio tests start `open` mode only against a fake origin.
