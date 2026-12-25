# Documentation

## Get started

| Page | For |
|---|---|
| [README](../README.md) | What it is, five-command quickstart |
| [Get started](get-started.md) | Install, config folder, denylist, first calls |

## How-to

| Task | Page |
|---|---|
| Let it read more sites | [Allow hosts](how-to/allow-hosts.md) |
| Find sites | [Search](how-to/search.md) |
| Look for your names and data | [Hunt](how-to/hunt.md) |
| Check sites on a schedule | [Watch](how-to/watch.md) |
| Keep ids stable, sign evidence | [Keys](how-to/keys.md) |
| Show what was done | [Reports](how-to/reports.md) |
| Check a claim on the clearnet | [Outside verification](outside-verification.md) |
| Upgrade, back up, delete, uninstall | [Lifecycle](how-to/lifecycle.md) |
| Fix an error | [Troubleshoot](how-to/troubleshoot.md) |
| Lock it down | [Harden](how-to/harden.md) |
| Stronger isolation | [gVisor and rootless Docker](how-to/gvisor-and-rootless.md) |
| Check a release | [Verify a release](how-to/verify-release.md) |

## Reference

| Page | Holds |
|---|---|
| [Tool reference](tool-reference.md) | Arguments and results of each tool |
| [Configuration](reference/configuration.md) | Files, environment variables, build age |
| [Policy](reference/policy.md) | Modes, approvals, allowlist, budgets, redaction |
| [Search engines and catalogs](reference/search.md) | Where search looks |
| [Abuse denylist](reference/denylist.md) | Tag or block |
| [Engagements](reference/engagement.md) | Scope, subjects, agent-declared scope, fixed limits |
| [Hunts](reference/hunts.md) | Modes, sources, results |
| [Monitors and the watcher](reference/monitors.md) | `monitors.toml`, retention, local index |
| [Address checks and evidence](reference/verification.md) | Certificate, signed files, mirrors, evidence records |
| [Audit trail and reports](reference/audit-and-reports.md) | Events, verify, report, STIX |
| [Status and start-up](reference/status-and-startup.md) | `onion_status`, exit codes, self-check |
| [MCP protocol](reference/mcp-protocol.md) | Protocol behavior, prompts, resources |

## Explanation

| Page | Holds |
|---|---|
| [Architecture](explanation/architecture.md) | Containers, network, request flow, sandbox |
| [Threat model](explanation/threat-model.md) | Trust boundaries, threats, controls, tests |
| [Analyst agent](explanation/analyst-agent.md) | Why page text stays away from your main agent |
| [Limits](limits.md) | What the tool cannot do |
| [Measured rates](measurements.md) | How often it misses |

## Compliance and security

Start at the [compliance index](compliance/README.md). It lists every paper and who needs it. Report a vulnerability: [`SECURITY.md`](../SECURITY.md).

## Contributing

| Page | For |
|---|---|
| [Contributing](../CONTRIBUTING.md) | Setup, gates, branches, pull requests |
| [Development](contributing/development.md) | Build and check commands |
| [Add a search engine](contributing/add-an-engine.md), [a hunt mode](contributing/add-a-hunt-mode.md), [a control](contributing/add-a-control.md) | Step by step |
| [Tests](../tests/README.md) | Test levels, fixtures, live runs, fuzzing |
| [`AGENTS.md`](../AGENTS.md) | Rules that always apply, for people and coding agents |
| [`plans/`](../plans/README.md) | Design, decisions and current state |

## Releases

[Release notes](releases/), one page per version.
