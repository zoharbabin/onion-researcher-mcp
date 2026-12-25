#!/usr/bin/env bash
# Shows that check-plugin.py accepts the real plugin and rejects bad ones.
# Each case edits a throwaway copy of .claude-plugin/ and agents/, runs the check,
# and expects exit 1 and a message that contains the given text.
set -u
cd "$(dirname "$0")/.."
python3 -I scripts/check-plugin.py >/dev/null || { echo "FAIL: real plugin rejected"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0
mut() { # name, expected message text, python that edits d (plugin.json), s (its server) or agent (agent text)
  rm -rf "$tmp/t"; mkdir -p "$tmp/t"
  cp -R .claude-plugin agents "$tmp/t/"
  python3 -I - "$2" "$3" "$tmp/t" <<'PY'
import json, pathlib, sys
_, expr, root = sys.argv[1:4]
root = pathlib.Path(root)
d = json.load(open(root / ".claude-plugin/plugin.json"))
s = d["mcpServers"]["onion-researcher"]
a = root / "agents/onion-analyst.md"
agent = a.read_text()
exec(expr)
json.dump(d, open(root / ".claude-plugin/plugin.json", "w"))
a.write_text(agent)
PY
  out=$(python3 -I scripts/check-plugin.py "$tmp/t/.claude-plugin/plugin.json" 2>&1 >/dev/null)
  rc=$?
  if [ "$rc" = 0 ]; then echo "FAIL: accepted: $1"; fail=1
  elif ! printf '%s' "$out" | grep -qF -- "$2"; then echo "FAIL: $1 rejected for another reason: $out"; fail=1; fi
}
# Manifest and server rules
mut nested-default "nested" 's["args"][1] = s["args"][1] + " ${A:-${HOME}/x}"'
mut env-block "no env block" 's["env"] = {"A": "b"}'
mut sse "must be stdio" 's["type"] = "sse"'
mut privileged "--privileged" 's["args"][1] += " --privileged"'
mut mount "-v " 's["args"][1] += " -v /:/host"'
mut other-compose "compose.yaml" 's["args"][1] = s["args"][1].replace("$CLAUDE_PLUGIN_ROOT/compose.yaml", "/tmp/x.yaml")'
mut second-server "exactly onion-researcher" 'd["mcpServers"]["x"] = s'
# Quarantined agent rules (control LLM-10)
mut agent-not-listed "must list ./agents/onion-analyst.md" 'd["agents"] = []'
mut agent-field-missing "must be a list" 'del d["agents"]'
mut agent-field-string "must be a list" 'd["agents"] = "./agents/onion-analyst.md"'
mut agent-file-missing "does not exist" 'd["agents"].append("./agents/ghost.md")'
mut agent-extra-file-unlisted "is not listed" 'pathlib.Path(root, "agents/other.md").write_text(agent)'
mut agent-path-outside "agent path must look like" 'd["agents"].append("./../x.md")'
mut tools-missing "Without it the agent gets every tool" 'agent = agent.split("tools:")[0] + "---" + agent.split("---", 2)[2]'
mut tools-misspelled "must be spelled" 'agent = agent.replace("\ntools:", "\nTools:")'
mut tools-empty "must list the onion_* tools" 'agent = agent.replace("tools:\n  - mcp__plugin_onion-researcher_onion-researcher__onion_status\n  - mcp__plugin_onion-researcher_onion-researcher__onion_search\n  - mcp__plugin_onion-researcher_onion-researcher__onion_fetch\n  - mcp__plugin_onion-researcher_onion-researcher__onion_verify\n  - mcp__plugin_onion-researcher_onion-researcher__onion_hunt\n  - mcp__plugin_onion-researcher_onion-researcher__onion_report\n  - mcp__plugin_onion-researcher_onion-researcher__onion_monitor_findings\n", "tools:\n")'
mut tool-bash "tool \`Bash\`" 'agent = agent.replace("tools:\n", "tools:\n  - Bash\n")'
mut tool-read "tool \`Read\`" 'agent = agent.replace("tools:\n", "tools:\n  - Read\n")'
mut tool-webfetch "tool \`WebFetch\`" 'agent = agent.replace("tools:\n", "tools:\n  - WebFetch\n")'
mut tool-agent "tool \`Agent\`" 'agent = agent.replace("tools:\n", "tools:\n  - Agent\n")'
mut tool-other-server "is not one of" 'agent = agent.replace("tools:\n", "tools:\n  - mcp__web-researcher__scrape_page\n")'
mut tool-bare-server-name "is not one of" 'agent = agent.replace("tools:\n", "tools:\n  - mcp__onion-researcher__onion_fetch\n")'
mut tool-not-onion "is not one of" 'agent = agent.replace("tools:\n", "tools:\n  - mcp__plugin_onion-researcher_onion-researcher__admin_reset\n")'
mut tool-wildcard-server "wildcard" 'agent = agent.replace("tools:\n", "tools:\n  - mcp__plugin_onion-researcher_onion-researcher__*\n")'
mut tool-wildcard-onion "wildcard" 'agent = agent.replace("tools:\n", "tools:\n  - mcp__plugin_onion-researcher_onion-researcher__onion_*\n")'
mut tool-wildcard-all "wildcard" 'agent = agent.replace("tools:\n", "tools:\n  - \"*\"\n")'
mut tools-inline-bash "tool \`Bash\`" 'agent = agent.split("tools:")[0] + "tools: Bash, Read\n---" + agent.split("---", 2)[2]'
mut ignored-key-mcpservers "key \`mcpServers\`" 'agent = agent.replace("\ntools:", "\nmcpServers: x\ntools:", 1)'
mut ignored-key-permission "key \`permissionMode\`" 'agent = agent.replace("\ntools:", "\npermissionMode: bypassPermissions\ntools:", 1)'
mut agent-has-onion-address "must not contain an onion address" 'agent += "\n" + "a" * 56 + ".onion\n"'
mut no-frontmatter "no frontmatter" 'agent = agent.split("---", 2)[2]'
[ "$fail" = 0 ] && echo "plugin-check: ok"
exit "$fail"
