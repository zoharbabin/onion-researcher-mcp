#!/usr/bin/env python3
"""Plugin manifest rules. Read-only. Run: python3 -I scripts/check-plugin.py [plugin.json]

Claude Code expands `${VAR}` in plugin MCP settings before the server starts,
and it mangles a nested default such as `${A:-${HOME}/x}`. The plugin therefore
does its own defaulting in a shell and reads CLAUDE_PLUGIN_ROOT from the
environment. The checks below keep that true and keep the container rules.

The quarantined agent (plan 9.2) is registered in plugin.json by `agents`, which
replaces the default `agents/` scan. Each agent file must grant only the server's
`onion_*` tools, by their full plugin-qualified names, with no wildcard. A file that
is not listed in `agents` is a failure. If `tools` is missing, Claude Code gives the
agent every tool, so a missing or misspelled `tools` key is a failure too.
"""
import json
import pathlib
import re
import sys

NESTED = re.compile(r"\$\{[^}]*\$\{")
AGENT = "./agents/onion-analyst.md"
# Frontmatter keys a plugin agent may use. The docs say permissionMode, hooks, mcpServers
# and initialPrompt are ignored in plugin agents, so they must not appear.
AGENT_KEYS = {"name", "description", "tools", "model", "effort", "maxTurns", "color"}
V3_ONION = re.compile(r"\b[a-z2-7]{56}\.onion\b")


def qualified_prefix(plugin: str, server: str) -> str:
    """How Claude Code names a plugin server's tools: mcp__plugin_<plugin>_<server>__<tool>."""

    def clean(x: str) -> str:
        return re.sub(r"[^A-Za-z0-9_-]", "_", x)

    return f"mcp__plugin_{clean(plugin)}_{clean(server)}__"


def frontmatter(text: str) -> tuple[dict[str, object], list[str]]:
    """Reads the small YAML subset the agent file uses: `key: value` and `key:` + `- item` lists."""
    errs: list[str] = []
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, ["no frontmatter"]
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration:
        return {}, ["frontmatter is not closed"]
    out: dict[str, object] = {}
    key = None
    for ln in lines[1:end]:
        item = re.match(r"^\s+-\s+(.+?)\s*$", ln)
        if item and key is not None and isinstance(out.get(key), list):
            out[key].append(item.group(1).strip("'\""))  # type: ignore[union-attr]
            continue
        kv = re.match(r"^([A-Za-z][A-Za-z0-9]*):\s*(.*)$", ln)
        if not kv:
            errs.append(f"cannot read frontmatter line `{ln}`")
            continue
        key = kv.group(1)
        if key in out:
            errs.append(f"duplicate frontmatter key `{key}`")
        val = kv.group(2).strip()
        if val == "":
            out[key] = []
        elif key == "tools":
            out[key] = [t.strip().strip("'\"") for t in val.strip("[]").split(",") if t.strip()]
        else:
            out[key] = val
    return out, errs


def agent_problems(doc: dict, root: pathlib.Path) -> list[str]:
    out: list[str] = []
    listed = doc.get("agents")
    if not isinstance(listed, list) or not all(isinstance(a, str) for a in listed):
        return ["plugin.json: `agents` must be a list of ./agents/*.md paths"]
    if AGENT not in listed:
        out.append(f"plugin.json: `agents` must list {AGENT}")
    for rel in listed:
        if not re.fullmatch(r"\./agents/[A-Za-z0-9_-]+\.md", rel):
            out.append(f"{rel}: agent path must look like ./agents/<name>.md")
    on_disk = {"./" + p.relative_to(root).as_posix() for p in (root / "agents").rglob("*.md")}
    for rel in sorted(on_disk - set(listed)):
        out.append(f"{rel}: agent file is not listed in plugin.json `agents`")
    servers = list((doc.get("mcpServers") or {}).keys())
    prefix = qualified_prefix(str(doc.get("name", "")), servers[0] if servers else "")
    allowed = re.compile(re.escape(prefix) + r"onion_[a-z][a-z_]*")
    for rel in listed:
        path = root / rel
        if not path.is_file():
            out.append(f"{rel}: listed in plugin.json but the file does not exist")
            continue
        text = path.read_text(encoding="utf-8")
        fm, errs = frontmatter(text)
        out += [f"{rel}: {e}" for e in errs]
        for k in fm:
            if k.lower() == "tools" and k != "tools":
                out.append(f"{rel}: key `{k}` must be spelled `tools`, or the agent gets every tool")
            elif k not in AGENT_KEYS:
                out.append(f"{rel}: frontmatter key `{k}` is not allowed")
        tools = fm.get("tools")
        if not isinstance(tools, list) or not tools:
            out.append(f"{rel}: `tools` must list the onion_* tools. Without it the agent gets every tool")
            continue
        for t in tools:
            if "*" in t:
                out.append(f"{rel}: wildcard `{t}` is not allowed in tools")
            elif not allowed.fullmatch(t):
                out.append(f"{rel}: tool `{t}` is not one of {prefix}onion_*")
        if V3_ONION.search(text):
            out.append(f"{rel}: must not contain an onion address")
    return out


def problems(doc: dict) -> list[str]:
    out: list[str] = []
    servers = doc.get("mcpServers") or {}
    if set(servers) != {"onion-researcher"}:
        out.append("mcpServers must hold exactly onion-researcher")
    for name, s in servers.items():
        if s.get("type") != "stdio":
            out.append(f"{name}: type must be stdio")
        blob = json.dumps(s)
        if NESTED.search(blob):
            out.append(f"{name}: nested ${{...}} is mangled by the plugin loader")
        if s.get("env"):
            out.append(f"{name}: no env block: defaults live in the shell command")
        cmd = " ".join(s.get("args") or [])
        for must in ("docker compose", "run --rm -T mcp", "$CLAUDE_PLUGIN_ROOT/compose.yaml"):
            if must not in cmd:
                out.append(f"{name}: command must contain `{must}`")
        for banned in ("--privileged", "--cap-add", "--network", "-v ", "--volume", "docker.sock", "--no-deps"):
            if banned in cmd:
                out.append(f"{name}: command must not contain `{banned}`")
    return out


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else ".claude-plugin/plugin.json"
    doc = json.load(open(path, encoding="utf-8"))
    root = pathlib.Path(path).resolve().parent.parent
    errs = problems(doc) + agent_problems(doc, root)
    for e in errs:
        print(f"check-plugin: {e}", file=sys.stderr)
    if not errs:
        print("plugin: ok")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
