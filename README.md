<p align="center"><img src="docs/assets/logo.svg" alt="" width="120"></p>

# Onion Researcher MCP

[Website](https://zoharbabin.com/onion-researcher-mcp/) · [Get started](docs/get-started.md) · [Docs](docs/README.md) · Sister project: [web-researcher-mcp](https://github.com/zoharbabin/web-researcher-mcp)

An MCP server that lets an AI assistant search, read, check and watch public `.onion` pages. It runs only in Docker and reaches the network only through [Arti](https://gitlab.torproject.org/tpo/core/arti), the Tor Project's Tor client in Rust.

**Why.** Dark web pages are hostile input. This server assumes a page will try to take over your model. So the limits sit in server code and container settings, not in the prompt:

| Risk | What the server does |
|---|---|
| A page tells the model what to do | Page text is cleaned and marked as untrusted data. No link is followed on its own. |
| The model leaks a secret in a URL or search | An outbound scanner holds known secret formats and the terms you list |
| A request leaves outside Tor | The server container has no network at all |
| Nobody knows what was done | A hash-chained audit trail and a report built by code. The trail is kept only if [saving is on](docs/reference/audit-and-reports.md#save-the-audit-trail-to-a-file) or your client keeps it. |

**Pre-release. No outside security review yet.** What was verified: [release notes](docs/releases/) and the "Not checked yet" list in [`plans/STATUS.md`](plans/STATUS.md).

## How it works

```mermaid
flowchart LR
  client["AI assistant<br>(MCP client)"] <-->|stdio| mcp
  subgraph host["Your machine, Docker"]
    mcp["mcp: policy, cleaning, audit<br>no network"]
    watch["watch (opt-in): scheduled checks<br>no network"]
    net["net: onion requests only<br>no route out"]
    arti["arti: Tor client"]
    mcp -->|Unix socket| net
    watch -->|Unix socket| net
    net -->|SOCKS5| arti
  end
  arti ==>|the only way out| tor(("Tor network"))
```

## Install

You need Docker with Compose, `git`, `make` and Claude Code. Add the plugin one of two ways.

From GitHub:

```bash
claude plugin install onion-researcher --marketplace zoharbabin/onion-researcher-mcp
cd ~/.claude/plugins/marketplaces/onion-researcher
make images                 # the first build is slow: Arti compiles from source
scripts/setup.sh            # starter policy and abuse denylist
```

Or from a clone, to read or change the code first:

```bash
git clone https://github.com/zoharbabin/onion-researcher-mcp
cd onion-researcher-mcp
make images                 # the first build is slow: Arti compiles from source
claude plugin install onion-researcher --marketplace "$PWD"
scripts/setup.sh            # starter policy and abuse denylist
```

Then start a new Claude Code session and ask `Run onion_status.` When `tor.state` is `ready`, ask:

```text
Fetch http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/
```

That is the Tor Project website, the one host the starter policy allows. Arti stays connected after the session ends. To stop it, run `docker compose --profile watch down` in the same folder.

Other MCP clients, config folder, denylist, certificate errors: [get started](docs/get-started.md). Something failed: [troubleshoot](docs/how-to/troubleshoot.md).

## Tools

| Tool | Does | Uses the network |
|---|---|---|
| `onion_status` | Shows Tor state, policy, budgets and engagement | No |
| `onion_fetch` | Reads one page | Yes |
| `onion_search` | Finds sites in your catalogs, the local index and search engines (Ahmia by default). Off in the default `strict` mode. | Only for engines |
| `onion_verify` | Checks an address. Can also check its certificate, signed files and mirrors | Only for those checks |
| `onion_hunt` | Looks for your names and data on catalog sites | Yes |
| `onion_report` | Builds a report from the audit trail | No |
| `onion_monitor_findings` | Shows what the watcher found | No |

Every tool is read-only: it writes no file. No tool is idempotent: each call writes audit lines. The plugin also ships the agent [`onion-researcher:onion-analyst`](docs/explanation/analyst-agent.md), which reads pages with no shell, files or web.

## Where to go next

| You want to | Read |
|---|---|
| Use it | [Get started](docs/get-started.md), then the [how-to pages](docs/README.md#how-to) |
| Look up a setting or a result field | [Reference](docs/README.md#reference) |
| Understand the design and its limits | [Architecture](docs/explanation/architecture.md), [threat model](docs/explanation/threat-model.md), [limits](docs/limits.md) |
| Check security, privacy, licences | [Compliance index](docs/compliance/README.md) |
| Change the code | [Contributing](CONTRIBUTING.md) |

All pages: [docs index](docs/README.md).

## Sister project

[**web-researcher-mcp**](https://github.com/zoharbabin/web-researcher-mcp) ([website](https://zoharbabin.com/web-researcher-mcp/)) is the clearnet side: web and primary sources, full pages and citation checks. This project reads onion pages only. To check an onion claim with both, follow [check claims outside the container](docs/outside-verification.md).

## Lawful use

Onion content can be illegal to access in some places. You are responsible for using this tool lawfully and inside an authorized scope. The project makes no certification claim. Read [acceptable use](docs/compliance/acceptable-use.md) first.

## Security

Report privately: [`SECURITY.md`](SECURITY.md).

## License

MIT. See [`LICENSE`](LICENSE).

Tor is a trademark of The Tor Project. This project is not endorsed by or affiliated with the Tor Project.
