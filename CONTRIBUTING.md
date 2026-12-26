# Contributing

Thanks for helping.

| You have | Go to |
|---|---|
| A bug, idea, question or anything else to share | [GitHub issues](https://github.com/zoharbabin/onion-researcher-mcp/issues) |
| A security finding | [Private report](SECURITY.md). Never an issue or PR. |
| A conduct problem | [Private report](CODE_OF_CONDUCT.md#report) |
| A change | Fork, then open a pull request |

Read [`AGENTS.md`](AGENTS.md) first. Its invariants and Tor traffic rules bind people and coding agents alike. Outside contributors skip its "Start here" session steps, and do not update `plans/STATUS.md`.

Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Setup

You need Rust (the version in `rust-toolchain.toml`), Python 3.11 or later, `make` and Docker with Compose.

Fork the repository on GitHub, then clone your fork:

```bash
git clone https://github.com/YOUR-NAME/onion-researcher-mcp
cd onion-researcher-mcp
make verify                              # must pass before you change anything
cargo install --locked cargo-deny        # once, for `make deny`
```

More commands: [development](docs/contributing/development.md).

## The gates

| Command | What it checks | When |
|---|---|---|
| `make verify` | Format, clippy, all tests, every policy script and its known-false cases | Before every commit. Never touches Tor. |
| `make deny` | Advisories, licences, sources, banned crates | When dependencies change. CI always runs it. |
| `make image-scan`, `make test-seccomp` | Image content and seccomp profiles | When Docker files or profiles change. Needs Docker. |

CI runs the jobs `rust`, `policy`, `container-static`, `deny` and `fuzz-build`. All must pass.

## Test levels

| Level | Where | Network |
|---|---|---|
| Unit | `crates/*/src` | None |
| Integration | `crates/*/tests`, with fakes from `crates/testkit` | Loopback only |
| Container | `tests/leak/`, `tests/container/` | Docker, and Tor for some |
| Live | `tests/live/`, opt-in with `ONION_LIVE=1` | Tor, only the hosts in `AGENTS.md` |
| Agent | `tests/agent/`, opt-in with `ONION_AGENT=1` | A model API, costs tokens |
| Fuzz | `fuzz/` | None |

Details: [`tests/README.md`](tests/README.md).

## Change code

| Rule | Detail |
|---|---|
| Tests come with the code | Table-driven, no network. A validator or gate must also show it rejects bad input. |
| Synthetic fixtures only | No real leaked data, personal data or criminal-site addresses. Make test addresses with `python3 -I scripts/gen-onion-address.py` and list them in `tests/test_onions.txt`. |
| Docs match code | Update the docs in the same PR. Tool descriptions must match behavior. |
| Small dependencies | Say why a new crate is needed. See `AGENTS.md`, invariant 12. |

How to add:

- [a search engine](docs/contributing/add-an-engine.md)
- [a hunt mode](docs/contributing/add-a-hunt-mode.md)
- [a control](docs/contributing/add-a-control.md)

Design changes need the owner first. Open an issue.

## Branches, commits and pull requests

| Topic | Rule |
|---|---|
| Branch | `fix/…`, `docs/…` or `chore/…` in your fork. Never push to `main`. |
| Commit | `type(scope): subject`. Types: `feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `ci`. Scope: `core`, `net`, `server`, `docker`, `ci`, `plans`. |
| Size | One logical change. Under 600 changed lines when you can. |
| PR | Fill in the template. Answer every review and bot comment. |
| Merge | Only the maintainer merges. Squash only, after CI passes and every comment is resolved. |

## Writing

Short sentences, plain words, point first. Tables over paragraphs. No em dashes, no buzzwords, no counts or version numbers that go stale. Comments say why, not what.

`make verify` checks links, anchors and images in markdown, and that the [control matrix](docs/compliance/control-matrix.md) matches `compliance/controls.toml`. To rebuild it: `python3 -I scripts/check-docs.py --write`.

## Licence

By contributing you agree that your work is under the [MIT licence](LICENSE).
