# The analyst agent

The plugin ships one agent, `onion-researcher:onion-analyst` ([`agents/onion-analyst.md`](../../agents/onion-analyst.md)). It is the quarantined reader of onion pages.

**Why it exists.** Your main agent usually has a shell and file tools. A hostile page can carry text that tries to steer a model. If the main agent reads that text, the page is one step from your shell. The analyst reads the page with no shell, no file tools, no web tools and no Agent tool. Its only tools are the server's `onion_*` tools, and the server already limits those (allowlist, read-only, no config changes). If a page hijacks the analyst, it can reach nothing else. The main agent gets back a short structured summary, not page text.

| | Main agent | `onion-analyst` |
|---|---|---|
| Shell, files, web | Yes (yours) | No |
| `onion_*` tools | Yes | Yes |
| Sees raw page text | Only if you let it | Yes, inside the untrusted frame |
| Returns | Your answer | Claims, `content_sha256` pointers, uncertainty, statuses |

**How to use it.** Ask Claude to use it for onion work, or name it: `@agent-onion-researcher:onion-analyst`. For a whole session: `claude --agent onion-researcher:onion-analyst`.

**What it knows.** The agent file has a table of which tool to use and one worked call with the result shape per tool. It has all seven tools, including `onion_monitor_findings` (read only). It cannot read the three resources: its tool list holds only `onion_*` tools, and the Claude Code docs do not say that a subagent can read MCP resources (the built-in `ReadMcpResourceTool` is not limited to one server, so listing it would widen the agent). The same facts are in each result as `next_step` and `detail`.

**What it does on `approval_required`.** It stops, reports the status to the parent and does not retry.

**What enforces it.**

- `plugin.json` lists the file in `agents`. Listing replaces the default `agents/` scan.
- `tools` in the file holds only names of the form `mcp__plugin_onion-researcher_onion-researcher__onion_*`. That is how Claude Code names a plugin server's tools (`mcp__plugin_<plugin>_<server>__<tool>`). If `tools` were missing, the agent would get every tool.
- `scripts/check-plugin.py` (in `make verify` and CI) fails when the file grants any other tool, uses a wildcard, drops `tools`, or is not listed in `plugin.json`. Control LLM-10.

**What it does not do.**

- The server cannot make a client use the analyst. Nothing stops your main agent from calling `onion_fetch` itself. For clients without agent definitions, use `output: sealed`.
- The gate checks the file. It does not prove that Claude Code enforces the list at runtime. That was not tested end to end (see [limits](../limits.md)).
- A hijacked analyst can still write a misleading summary. Treat its claims as unverified until you check the evidence hash.
- The analyst prompt is a convention. The tool list is the control.
- The analyst has no web tool, so it cannot check a claim against the clearnet. It marks such a claim `unverified`. Your main agent does the outside check by [Check claims outside the container](../outside-verification.md).
- A plugin agent has the lowest priority. A same-named agent in your project, user or managed settings replaces it.
- Tool names include the plugin and server names. If you rename either, update the agent file. The gate will tell you.
