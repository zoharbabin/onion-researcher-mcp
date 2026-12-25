# Security policy

## Report a vulnerability

**[Send a private report](https://github.com/zoharbabin/onion-researcher-mcp/security/advisories/new)**

Do not put vulnerability detail in a public issue, a pull request, a commit message or any tracked file. For anything that is not a security or conduct matter, open a [GitHub issue](https://github.com/zoharbabin/onion-researcher-mcp/issues).

Include:

- What you found
- How to reproduce it
- The affected commit or image digest
- The impact you expect

## Scope

See [Scope in the threat model](docs/explanation/threat-model.md#scope) for what is in and out.

## Status

Pre-release. No outside security review yet.

## Read next

| Page | For |
|---|---|
| [Threat model](docs/explanation/threat-model.md) | Threats, controls, tests |
| [Limits](docs/limits.md) | What the tool cannot do |
| [Data handling](docs/compliance/data-handling.md) | What is stored, what leaves, how to delete |

## Contributors and coding agents

- Send the private report before you fix a finding.
- Keep exploit detail, notes about unenforced controls and secrets out of tracked files.
- Secrets live only in a gitignored `.env` or in CI secrets.
