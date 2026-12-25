#!/usr/bin/env python3
"""Docs gate.

Fails when:
  - a relative link or image in a markdown file points at a file that is not there
  - a link names a heading anchor that the target file does not have
  - docs/compliance/control-matrix.md differs from what compliance/controls.toml gives

Run: python3 -I scripts/check-docs.py [--root <repo folder>] [--write]
`--write` rewrites the control matrix first. External links are not checked. Operator folders
(config, state, outbox) are never read.
"""
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
MATRIX = "docs/compliance/control-matrix.md"
CONTROLS = "compliance/controls.toml"
SKIP_DIRS = {".git", ".claude", "target", "config", "state", "outbox", "node_modules"}
GROUPS = [
    ("NET", "Network"),
    ("CTR", "Containers"),
    ("REQ", "Requests"),
    ("DAT", "Data"),
    ("POL", "Access policy"),
    ("LLM", "Model safety"),
    ("MCP", "MCP protocol"),
    ("ENG", "Engagements"),
    ("HNT", "Hunt modes"),
    ("FND", "Findings"),
    ("VER", "Verification"),
    ("EVD", "Evidence"),
    ("MON", "Monitors"),
    ("AUD", "Audit"),
    ("SUP", "Supply chain"),
    ("FUZ", "Fuzzing"),
]


def markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    if (root / ".git").exists():
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "*.md"],
            check=True, capture_output=True, text=True,
        ).stdout.split("\n")
        names = [root / n for n in out if n]
    else:
        names = list(root.rglob("*.md"))
    return sorted(
        p for p in names if p.is_file() and not SKIP_DIRS & set(p.relative_to(root).parts[:-1])
    )


def strip_fences(text: str) -> str:
    """The text with fenced code blocks blanked."""
    out, fence = [], ""
    for line in text.split("\n"):
        m = re.match(r"\s*(```+|~~~+)", line)
        if fence:
            if m and m.group(1).startswith(fence):
                fence = ""
            out.append("")
        elif m:
            fence = m.group(1)
            out.append("")
        else:
            out.append(line)
    return "\n".join(out)


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    s = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    # HTML tags go, but not the text of a code span.
    parts = s.split("`")
    parts[::2] = [re.sub(r"<[^>]*>", "", p) for p in parts[::2]]
    s = "".join(parts).strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def anchors(path: pathlib.Path) -> set[str]:
    text = strip_fences(path.read_text(encoding="utf-8"))
    seen: dict[str, int] = {}
    out = set(re.findall(r"<a\s+(?:id|name)=\"([^\"]+)\"", text))
    for m in re.finditer(r"^#{1,6}\s+(.*?)\s*#*$", text, re.M):
        s = slug(m.group(1))
        n = seen.get(s, 0)
        seen[s] = n + 1
        out.add(s if n == 0 else f"{s}-{n}")
    return out


def targets(text: str) -> list[str]:
    text = re.sub(r"`[^`\n]*`", "`x`", strip_fences(text))
    found = re.findall(r"\]\(\s*<?([^()\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)", text)
    found += re.findall(r"<(?:img|a)\b[^>]*?\b(?:src|href)=\"([^\"]+)\"", text)
    return found


def link_errors(root: pathlib.Path) -> list[str]:
    errors, cache = [], {}
    for md in markdown_files(root):
        name = md.relative_to(root).as_posix()
        for target in targets(md.read_text(encoding="utf-8")):
            if re.match(r"[a-z][a-z0-9+.-]*:", target, re.I):
                continue
            path, _, anchor = target.partition("#")
            dest = (md.parent / path).resolve() if path else md.resolve()
            if not dest.exists():
                errors.append(f"{name}: no such file: {target}")
                continue
            if anchor and dest.suffix == ".md":
                if dest not in cache:
                    cache[dest] = anchors(dest)
                if anchor not in cache[dest]:
                    errors.append(f"{name}: no such heading: {target}")
    return errors


def dispatch_only(root: pathlib.Path, name: str) -> bool:
    """True when `workflow_dispatch` is the only trigger of the workflow: someone starts it."""
    path = root / ".github" / "workflows" / name
    if not path.is_file():
        return False
    lines = [re.sub(r"\s+#.*$", "", x) for x in path.read_text(encoding="utf-8").split("\n")]
    for i, line in enumerate(lines):
        m = re.match(r"""["']?on["']?:\s*(.*)$""", line)
        if not m:
            continue
        if m.group(1):
            return re.findall(r"[a-z_]+", m.group(1)) == ["workflow_dispatch"]
        keys = []
        for x in lines[i + 1 :]:
            if re.match(r"[^\s#]", x):
                break
            k = re.match(r"  (?:- )?([A-Za-z_]+)", x)
            if k:
                keys.append(k.group(1))
        return keys == ["workflow_dispatch"]
    return False


def cell(text: str) -> str:
    """Plain text for a table cell: no column break, and no tag made by a `<` outside code."""
    parts = text.split("`")
    parts[::2] = [p.replace("<", "&lt;") for p in parts[::2]]
    return "`".join(parts).replace("|", "\\|")


def folded(names: list[str]) -> str:
    if not names:
        return ""
    body = "<br>".join(f"<code>{n.replace('|', '&#124;')}</code>" for n in names)
    return f"<details><summary>{len(names)}</summary>{body}</details>"


def matrix(root: pathlib.Path) -> str:
    data = tomllib.loads((root / CONTROLS).read_text(encoding="utf-8"))
    rows: dict[str, list[str]] = {}
    for c in data["control"]:
        gate, manual = [], []
        for check in c["checks"]:
            kind, _, target = check.partition(":")
            by_hand = kind == "manual" or (kind == "workflow" and dispatch_only(root, target.partition(":")[0]))
            (manual if by_hand else gate).append(target)
        rows.setdefault(c["id"].split("-")[0], []).append(
            f"| {c['id']} | **{cell(c['title'])}.** {cell(c['statement'])} | {c['status']} | {folded(gate)} | {folded(manual)} |"
        )
    groups = GROUPS + [(k, k) for k in rows if k not in dict(GROUPS)]
    out = [
        "# Control matrix",
        "",
        f"<!-- Generated from {CONTROLS}. Do not edit. Run: python3 -I scripts/check-docs.py --write -->",
        "",
        "Generated from [`compliance/controls.toml`](../../compliance/controls.toml). Index of compliance papers: [compliance](README.md). Select a number to see the names of the checks.",
        "",
        "| Column | Meaning |",
        "|---|---|",
        "| Status | `enforced`: at least one check in the next column runs in `make verify`, CI or the release workflows. It does not mean an outside party tested it. |",
        "| Checks | Test functions, scripts, CI jobs and workflows that run automatically |",
        "| By hand | Docker or Tor suites, and workflows that someone has to start. No automatic gate runs them. |",
    ]
    for key, title in groups:
        if key not in rows:
            continue
        out += ["", f"## {title}", "", "| Id | Control | Status | Checks | By hand |", "|---|---|---|---|---|"]
        out += rows[key]
    return "\n".join(out) + "\n"


def main(argv: list[str]) -> int:
    root, write = ROOT, False
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--write":
            write = True
        elif a == "--root" and args:
            root = pathlib.Path(args.pop(0)).resolve()
        else:
            print("usage: check-docs.py [--root <repo folder>] [--write]", file=sys.stderr)
            return 2
    want = matrix(root)
    dest = root / MATRIX
    if write:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(want, encoding="utf-8")
    errors = link_errors(root)
    if not dest.is_file() or dest.read_text(encoding="utf-8") != want:
        errors.append(f"{MATRIX} is out of date: run python3 -I scripts/check-docs.py --write")
    if errors:
        print("docs problems:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    print("docs: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
